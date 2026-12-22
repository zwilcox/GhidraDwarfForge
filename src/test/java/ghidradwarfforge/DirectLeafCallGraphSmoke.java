package ghidradwarfforge;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.CompilerSpecID;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.task.TaskMonitor;

/**
 * Call graphs with shared callees, recursion and long chains: what a call site may assume
 * must be the union of every function it can reach, whatever order the graph is walked in.
 */
final class DirectLeafCallGraphSmoke {
    private static int checks;

    private DirectLeafCallGraphSmoke() {
    }

    static int run() throws Exception {
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:64:default"));
        Object owner = new Object();
        // The gcc specification: its default convention leaves RDI to the callee, MSABI keeps it.
        var gcc = language.getCompilerSpecByID(new CompilerSpecID("gcc"));
        var program = new ProgramDB("direct-leaf-call-graph", language, gcc, owner);
        try {
            int tx = program.startTransaction("call graph");
            try {
                check(program);
            }
            finally {
                program.endTransaction(tx, false);
            }
        }
        finally {
            program.release(owner);
        }
        return checks;
    }

    /** Each function is a list of instructions: a call target name, "rbx", "r12" or "ret". */
    private static void check(ProgramDB program) throws Exception {
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var block = program.getMemory().createInitializedBlock("code", space.getAddress(0x1000), 0x8000,
            (byte) 0, TaskMonitor.DUMMY, false);
        block.setExecute(true);
        Map<String, List<String>> bodies = new java.util.LinkedHashMap<>();
        // A reaches D twice; D's write must reach A once, through either path.
        bodies.put("A", List.of("B", "C", "ret"));
        bodies.put("B", List.of("D", "ret"));
        bodies.put("C", List.of("D", "ret"));
        bodies.put("D", List.of("rbx", "ret"));
        // E, F and J call each other; G only calls into them.
        bodies.put("E", List.of("F", "ret"));
        bodies.put("F", List.of("J", "ret"));
        bodies.put("J", List.of("E", "ret"));
        bodies.put("G", List.of("E", "ret"));
        bodies.put("H", List.of("ret"));
        // MSABI keeps RDI; the default convention H follows does not.
        bodies.put("M", List.of("H", "ret"));
        bodies.put("N", List.of("ret"));
        for (int index = 0; index < 20; index++) {
            bodies.put("K" + index, index < 19 ? List.of("K" + (index + 1), "ret") : List.of("r12", "ret"));
        }
        Map<String, Address> entries = new HashMap<>();
        int offset = 0x1000;
        for (String name : bodies.keySet()) {
            entries.put(name, space.getAddress(offset));
            offset += 0x40;
        }
        Map<String, List<Instruction>> decoded = new HashMap<>();
        for (var body : bodies.entrySet()) {
            Address entry = entries.get(body.getKey());
            byte[] bytes = encode(entry, body.getValue(), entries);
            program.getMemory().setBytes(entry, bytes);
            var range = new AddressSet(entry, entry.add(bytes.length - 1));
            require(new DisassembleCommand(entry, range, true).applyTo(program, TaskMonitor.DUMMY), "decode " + body.getKey());
            var function = program.getFunctionManager().createFunction(body.getKey(), entry, range, SourceType.USER_DEFINED);
            function.setCallingConvention(body.getKey().equals("M") || body.getKey().equals("N") ? "MSABI"
                : program.getCompilerSpec().getDefaultCallingConvention().getName());
            var listed = new ArrayList<Instruction>();
            program.getListing().getInstructions(range, true).forEachRemaining(listed::add);
            decoded.put(body.getKey(), List.copyOf(listed));
        }
        // The same verdicts whichever function the walk starts from.
        List<List<String>> orders = List.of(
            List.of("A", "E", "G", "H", "M", "N", "K0", "B", "D"),
            List.of("D", "B", "K0", "N", "M", "H", "G", "E", "A"),
            List.of("J", "G"), List.of("F"), List.of("K10", "K0"));
        int callerOffset = 0x7000;
        for (List<String> roots : orders) {
            Map<Address, String> sites = new java.util.LinkedHashMap<>();
            var caller = new ArrayList<Instruction>();
            for (String root : roots) {
                Address site = space.getAddress(callerOffset);
                callerOffset += 5;
                byte[] call = encode(site, List.of(root), entries);
                program.getMemory().setBytes(site, call);
                require(new DisassembleCommand(site, new AddressSet(site, site.add(4)), false)
                    .applyTo(program, TaskMonitor.DUMMY), "decode call to " + root);
                caller.add(program.getListing().getInstructionAt(site));
                sites.put(site, root);
            }
            try {
                verify(roots, sites, caller, program, bodies, entries, decoded);
            }
            catch (RuntimeException failure) {
                // A malformed graph walk fails here, not with a wrong answer.
                throw new AssertionError(roots + " inspection failed", failure);
            }
        }
    }

    private static void verify(List<String> roots, Map<Address, String> sites, List<Instruction> caller,
            ProgramDB program, Map<String, List<String>> bodies, Map<String, Address> entries,
            Map<String, List<Instruction>> decoded) throws Exception {
        var rbx = program.getRegister("RBX");
        var rdi = program.getRegister("RDI");
        var r12 = program.getRegister("R12");
        var calls = DirectLeafCalls.inspect(program, caller, TaskMonitor.DUMMY);
        require(calls != null && calls.size() == roots.size(), roots + " inspected");
        for (var site : sites.entrySet()) {
            String root = site.getValue();
            var leaf = calls.get(site.getKey());
            String label = roots + " " + root;
            boolean writesRbx = List.of("A", "B", "C", "D").contains(root);
            boolean writesR12 = root.startsWith("K");
            require(leaf.preserves(rbx, TaskMonitor.DUMMY) == !writesRbx, label + " RBX through every path");
            require(leaf.preserves(r12, TaskMonitor.DUMMY) == !writesR12, label + " R12 through the chain");
            require(leaf.preserves(rdi, TaskMonitor.DUMMY) == root.equals("N"),
                label + " RDI needs every reachable convention to keep it");
            boolean recursive = List.of("E", "F", "J", "G").contains(root);
            require((leaf.memory() == null) == recursive, label + " memory proof stops at recursion");
            // The breadth-first order of the earlier per-function walk.
            var expected = new ArrayList<Instruction>();
            var seen = new java.util.HashSet<String>();
            var work = new java.util.ArrayDeque<String>(List.of(root));
            while (!work.isEmpty()) {
                String name = work.removeFirst();
                if (!seen.add(name)) continue;
                expected.addAll(decoded.get(name));
                for (String step : bodies.get(name)) if (entries.containsKey(step)) work.add(step);
            }
            require(leaf.instructions().equals(expected), label + " reachable instructions");
            require(leaf.instructions() == leaf.instructions(), label + " instructions listed once");
        }
    }

    private static byte[] encode(Address at, List<String> steps, Map<String, Address> entries) {
        var bytes = new ByteArrayOutputStream();
        for (String step : steps) {
            switch (step) {
                case "ret" -> bytes.write(0xc3);
                case "rbx" -> bytes.writeBytes(new byte[] { (byte) 0xbb, 1, 0, 0, 0 });
                case "r12" -> bytes.writeBytes(new byte[] { 0x41, (byte) 0xbc, 1, 0, 0, 0 });
                default -> {
                    long next = at.getOffset() + bytes.size() + 5;
                    int displacement = Math.toIntExact(entries.get(step).getOffset() - next);
                    bytes.write(0xe8);
                    for (int shift = 0; shift < 32; shift += 8) bytes.write(displacement >>> shift);
                }
            }
        }
        return bytes.toByteArray();
    }

    private static void require(boolean condition, String message) {
        checks++;
        if (!condition) throw new AssertionError(message);
    }
}
