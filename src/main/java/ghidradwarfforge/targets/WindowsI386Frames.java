package ghidradwarfforge.targets;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeProcedureFrame;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.unwind.UnwindCalls;
import ghidradwarfforge.unwind.UnwindFlow.*;
import ghidradwarfforge.unwind.UnwindStackSeparation;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Consumer;

/** Closed-group verification of 32-bit Windows integer frames, against original image bytes. */
public final class WindowsI386Frames {
    static final List<String> PRESERVED = List.of("EBX", "EBP", "ESI", "EDI");
    private WindowsI386Frames() { }

    public static List<FunctionFrameEvidence> extract(Program program, PeImage image, FileDigests.Observation observed,
            List<FunctionSymbol> functions, long delta, TaskMonitor monitor, Consumer<String> diagnostic)
            throws IOException, CancelledException {
        if (image.machine() != 0x14c || image.is64Bit() ||
                !program.getLanguageID().getIdAsString().equals("x86:LE:32:default") ||
                !java.util.Set.of("windows", "clangwindows").contains(program.getCompilerSpec().getCompilerSpecID().getIdAsString())) return List.of();
        var path = observed.path();
        observed.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        var results = new TreeMap<Address, FunctionFrameEvidence>();
        var failures = new HashSet<Address>();
        var space = program.getAddressFactory().getDefaultAddressSpace();
        try (var channel = FileChannel.open(path, StandardOpenOption.READ)) {
            var bytes = new WindowsI386Input(image, channel, monitor::isCancelled);
            for (var symbol : functions) {
                monitor.checkCancelled();
                Address root = space.getAddress(AddressNormalizer.toGhidraAddress(symbol.address(), delta, 32));
                if (results.containsKey(root) || failures.contains(root)) continue;
                try {
                    var group = new LinkedHashMap<Address, WindowsI386Capture>();
                    var pending = new ArrayDeque<Address>();
                    pending.add(root);
                    int nodes = 0;
                    while (!pending.isEmpty()) {
                        monitor.checkCancelled();
                        var next = pending.removeFirst();
                        if (group.containsKey(next)) continue;
                        if (group.size() >= 1024) throw new IllegalArgumentException("callee closure exceeds the frame proof budget");
                        var capture = WindowsI386Capture.capture(program, program.getFunctionManager().getFunctionAt(next),
                            bytes, delta, monitor);
                        nodes = Math.addExact(nodes, capture.body().graph().size());
                        if (nodes > 65536) throw new IllegalArgumentException("instruction count exceeds the frame proof budget");
                        group.put(next, capture);
                        pending.addAll(capture.targets().values());
                    }
                    var contract = contract(program, group);
                    var bodies = new LinkedHashMap<Address, UnwindCalls.Body<Address>>();
                    var purges = new LinkedHashMap<Address, Integer>();
                    group.forEach((entry, capture) -> {
                        bodies.put(entry, capture.body());
                        purges.put(entry, capture.purge());
                    });
                    var proof = UnwindCalls.verify(bodies, contract, purges, monitor::isCancelled);
                    for (var entry : group.keySet()) {
                        monitor.checkCancelled();
                        if (!results.containsKey(entry) && !failures.contains(entry)) {
                            try {
                                results.put(entry, WindowsI386FrameRows.project(group.get(entry), group,
                                    proof.flows().get(entry), contract, delta, monitor));
                            } catch (IllegalArgumentException | ArithmeticException unavailable) {
                                failures.add(entry);
                                diagnostic.accept("Omitted x86 frame at " + entry + " (" + unavailable.getMessage() + ")");
                            }
                        }
                    }
                } catch (IllegalArgumentException | ArithmeticException unavailable) {
                    failures.add(root);
                    diagnostic.accept("Omitted x86 frame for " + symbol.qualifiedDisplayName() + " (" + unavailable.getMessage() + ")");
                }
            }
        } catch (IllegalArgumentException | IOException unsupportedImage) {
            diagnostic.accept("Omitted x86 frames (" + unsupportedImage.getMessage() + ")");
        }
        observed.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        return List.copyOf(results.values());
    }

    /** Expose exact physical stack coordinates outside the ambiguous call-cleanup boundaries. */
    public static Map<Long, PeProcedureFrame> procedureFrames(List<FunctionFrameEvidence> frames, TaskMonitor monitor)
            throws CancelledException {
        var result = new HashMap<Long, PeProcedureFrame>();
        var stack = new PdbContent.Register("ESP", 0, 32);
        for (var frame : frames) {
            monitor.checkCancelled();
            if (!frame.stackRegister().equals(stack.name())) continue;
            var intervals = new ArrayList<PeProcedureFrame.StackInterval>();
            long functionEnd = frame.address() + frame.size();
            for (int index = 0; index < frame.rows().size(); index++) {
                monitor.checkCancelled();
                var row = frame.rows().get(index);
                long end = index + 1 < frame.rows().size() ? frame.rows().get(index + 1).address() : functionEnd;
                if (row.cleanupBoundary() || row.callerOffset() < 4 ||
                        Long.compareUnsigned(row.address(), frame.address()) < 0 ||
                        Long.compareUnsigned(end, functionEnd) > 0 ||
                        Long.compareUnsigned(row.address(), end) >= 0) continue;
                intervals.add(new PeProcedureFrame.StackInterval(new PdbContent.Range(row.address(), end),
                    stack, 4 - row.callerOffset(), PdbContent.FrameBase.NONE));
            }
            result.putIfAbsent(frame.address(), new PeProcedureFrame(frame.size(), null, intervals));
        }
        return Map.copyOf(result);
    }

    private static Cell cell(Program program, String name) {
        var register = program.getRegister(name);
        if (register == null || !register.isBaseRegister() || register.getBitLength() != 32) {
            throw new IllegalArgumentException("missing physical 32-bit register " + name);
        }
        return new Cell(Bank.REGISTER, register.getAddress().getOffset(), 4);
    }

    private static UnwindCalls.Contract contract(Program program, Map<Address, WindowsI386Capture> group) {
        var stack = cell(program, "ESP");
        var counter = cell(program, "EIP");
        var saved = new LinkedHashMap<Cell, Incoming>();
        for (int id = 0; id < PRESERVED.size(); id++) saved.put(cell(program, PRESERVED.get(id)), new Incoming(id, 4));
        var values = new LinkedHashMap<Cell, Value>(saved);
        values.put(stack, new StackAddress(0, 4));
        var memory = Map.<Slot, Value>of(new Slot(0, 4), new ReturnAddress(4));
        var regions = new TreeMap<Long, UnwindStackSeparation.Region>();
        for (var capture : group.values()) {
            for (var region : capture.data()) regions.put(region.first(), region);
        }
        // In the ordinary Windows process ABI, the loader-mapped image and the OS-allocated thread stack
        // occupy separate address ranges. Only image operands bound to original storage qualify here.
        var separation = regions.isEmpty() ? UnwindStackSeparation.NONE : new UnwindStackSeparation(4,
            List.copyOf(regions.values()), "Windows thread stack disjoint from original loader-mapped data operands");
        return new UnwindCalls.Contract(new State(values, memory), stack, counter, saved, 4, separation);
    }
}
