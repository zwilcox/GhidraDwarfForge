package ghidradwarfforge.targets;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.unwind.GhidraUnwindInstructions;
import ghidradwarfforge.unwind.UnwindCalls;
import ghidradwarfforge.unwind.UnwindFlow;
import ghidradwarfforge.unwind.UnwindStackSeparation;

import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/** The original instructions, register effects and return/argument evidence for one Windows function. */
record WindowsI386Capture(UnwindCalls.Body<Address> body, Map<Address, byte[]> instructions,
        Map<Address, Address> targets, int parameterBytes, int purge, List<UnwindStackSeparation.Region> data) {
    private static final Set<String> MNEMONICS = Set.of("push", "pop", "mov", "lea", "add", "sub", "cmp",
        "inc", "dec", "xor", "and", "or", "test", "nop", "call", "ret", "jmp", "jz", "jnz", "jl", "jle",
        "jg", "jge", "ja", "jae", "jb", "jbe");
    private static final Set<Integer> PREFIXES = Set.of(0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0x66, 0x67,
        0xf0, 0xf2, 0xf3);

    static WindowsI386Capture capture(Program program, Function function, WindowsI386Input original, long delta,
            TaskMonitor monitor) throws IOException, CancelledException {
        if (function == null || function.hasNoReturn() || function.hasVarArgs() || function.getCallFixup() != null ||
                function.getCallingConventionName() == null ||
                !Set.of("__cdecl", "__stdcall", "__fastcall", "__thiscall").contains(function.getCallingConventionName()) ||
                function.getBody().getNumAddressRanges() != 1 || !function.getEntryPoint().equals(function.getBody().getMinAddress())) {
            throw new IllegalArgumentException("expected a contiguous ordinary entry and fixed signature");
        }
        int parameters = stackParameters(function);
        var targets = new HashMap<Address, Address>();
        var decoded = GhidraUnwindInstructions.capture(program, function, (instruction, task) -> {
            task.checkCancelled();
            for (String mode : List.of("addrsize", "opsize")) {
                var register = program.getRegister(mode);
                var value = register == null ? null : instruction.getRegisterValue(register);
                if (value == null || !java.math.BigInteger.ONE.equals(value.getUnsignedValue())) {
                    throw new IllegalArgumentException("unproved 32-bit instruction mode");
                }
            }
            if (!MNEMONICS.contains(instruction.getMnemonicString().toLowerCase(Locale.ROOT))) {
                throw new IllegalArgumentException("unsupported frame instruction " + instruction);
            }
        }, instruction -> {
            Address[] destinations = instruction.getFlows();
            if (destinations.length != 1 || instruction.getFlowType().isComputed()) {
                throw new IllegalArgumentException("unresolved direct call");
            }
            targets.put(instruction.getAddress(), destinations[0]);
            return new UnwindFlow.Call(Set.of(), 0, null, "placeholder replaced by verified callee");
        }, monitor);
        var instructions = new TreeMap<Address, byte[]>();
        var data = new TreeMap<Long, UnwindStackSeparation.Region>();
        var returns = new HashSet<Address>();
        var sites = new HashMap<UnwindCalls.Site<Address>, Address>();
        Integer purge = null;
        for (var item : decoded.graph().entrySet()) {
            monitor.checkCancelled();
            var address = item.getKey();
            var observation = decoded.observations().get(address);
            if (!observation.omissions().isEmpty()) throw new IllegalArgumentException("unmodeled instruction at " + address);
            byte[] bytes = HexFormat.of().parseHex(observation.bytes());
            instructions.put(address, bytes);
            int opcode = Byte.toUnsignedInt(bytes[0]);
            if (PREFIXES.contains(opcode)) throw new IllegalArgumentException("unproved instruction prefix");
            long preferred = AddressNormalizer.toPreferredAddress(address.getOffset(), delta, 32);
            long absolute = original.verify(preferred, bytes, delta);
            var node = item.getValue();
            if (opcode == 0xa3) {
                if (absolute < 0) throw new IllegalArgumentException("unsupported absolute store");
                data.put(absolute, new UnwindStackSeparation.Region(absolute, Math.addExact(absolute, 3)));
            }
            for (int i = 0; i < node.effects().size(); i++) {
                var effect = node.effects().get(i);
                if (effect instanceof UnwindFlow.Call) {
                    if (opcode != 0xe8 || bytes.length != 5 || targets.get(address) == null) {
                        throw new IllegalArgumentException("unverified near call");
                    }
                    sites.put(new UnwindCalls.Site<>(address, i), targets.get(address));
                }
                if (effect instanceof UnwindFlow.Store && !ordinaryStore(opcode, bytes)) {
                    throw new IllegalArgumentException("store lacks a stack or relocated image operand at " + address);
                }
            }
            if (node.successors().isEmpty()) {
                var ins = program.getListing().getInstructionAt(address);
                int amount = opcode == 0xc3 && bytes.length == 1 ? 0 : opcode == 0xc2 && bytes.length == 3 ?
                    Byte.toUnsignedInt(bytes[1]) + (Byte.toUnsignedInt(bytes[2]) << 8) : -1;
                if (amount < 0 || (purge != null && purge != amount) || (amount != 0 && amount != parameters) ||
                        Arrays.stream(ins.getPcode()).filter(op -> op.getOpcode() == PcodeOp.RETURN).count() != 1) {
                    throw new IllegalArgumentException("inconsistent return or stack parameter cleanup");
                }
                purge = amount;
                returns.add(address);
            }
        }
        if (purge == null) throw new IllegalArgumentException("no decoded return");
        return new WindowsI386Capture(new UnwindCalls.Body<>(function.getEntryPoint(), decoded.graph(), sites, returns),
            instructions, Map.copyOf(targets), parameters, purge, List.copyOf(data.values()));
    }

    private static boolean ordinaryStore(int opcode, byte[] bytes) {
        if ((opcode >= 0x50 && opcode <= 0x57) || opcode == 0x68 || opcode == 0x6a || opcode == 0xe8 ||
                opcode == 0xa3) return true;
        if (bytes.length < 2) return false;
        int modrm = Byte.toUnsignedInt(bytes[1]);
        if (opcode == 0xff && ((modrm >>> 3) & 7) == 6) return true;
        // MOV [ESP + optional displacement], r32, with no scaled index or address-size override.
        return opcode == 0x89 && (modrm >>> 6) != 3 && (modrm & 7) == 4 && bytes.length >= 3 && bytes[2] == 0x24;
    }

    private static int stackParameters(Function function) {
        if (function.getSignatureSource() == SourceType.DEFAULT || function.hasCustomVariableStorage()) {
            throw new IllegalArgumentException("no ordinary ABI-backed parameter layout");
        }
        int next = 4;
        var slots = new TreeMap<Integer, Integer>();
        for (var parameter : function.getParameters()) {
            var storage = parameter.getVariableStorage();
            if (storage.isRegisterStorage()) continue;
            if (!storage.isStackStorage() || storage.getStackOffset() < 4 || storage.size() <= 0) {
                throw new IllegalArgumentException("unknown stack argument extent");
            }
            int bytes = Math.multiplyExact(Math.ceilDiv(storage.size(), 4), 4);
            if (slots.put(storage.getStackOffset(), bytes) != null) throw new IllegalArgumentException("overlapping stack parameters");
        }
        for (var item : slots.entrySet()) {
            if (item.getKey() != next) throw new IllegalArgumentException("noncontiguous stack arguments");
            next = Math.addExact(next, item.getValue());
        }
        return next - 4;
    }
}
