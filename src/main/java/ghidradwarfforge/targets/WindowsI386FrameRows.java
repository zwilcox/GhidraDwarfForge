package ghidradwarfforge.targets;

import ghidra.program.model.address.Address;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.unwind.UnwindCalls;
import ghidradwarfforge.unwind.UnwindFlow.*;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Projects proven physical stack and saved-register facts into instruction-bounded rows. */
final class WindowsI386FrameRows {
    private record ArgumentArea(long start, long end) { }
    private WindowsI386FrameRows() { }

    static FunctionFrameEvidence project(WindowsI386Capture function, Map<Address, WindowsI386Capture> group,
            Result<Address> flow, UnwindCalls.Contract contract, long delta, TaskMonitor monitor) throws CancelledException {
        var usedSlots = new HashMap<Incoming, Slot>();
        var outgoing = new ArrayList<ArgumentArea>();
        var ambiguous = new HashSet<Address>();
        for (var item : function.instructions().entrySet()) {
            monitor.checkCancelled();
            var address = item.getKey();
            var state = flow.before().get(address);
            depth(state, contract);
            for (var reg : contract.preserved().entrySet()) {
                var id = reg.getValue();
                if (id.equals(state.values().get(reg.getKey()))) continue;
                var stored = state.memory().entrySet().stream().filter(slot -> id.equals(slot.getValue())).toList();
                if (stored.size() != 1 || stored.getFirst().getKey().offset() > -4) {
                    throw new IllegalArgumentException("no unique saved stack location for " + WindowsI386Frames.PRESERVED.get(id.register()));
                }
                var slot = stored.getFirst().getKey();
                var old = usedSlots.putIfAbsent(id, slot);
                if (old != null && !old.equals(slot)) throw new IllegalArgumentException("saved register moves between stack slots");
            }
            if (function.targets().containsKey(address)) {
                var callee = group.get(function.targets().get(address));
                long start = -depth(state, contract);
                if (start + callee.parameterBytes() > 0) throw new IllegalArgumentException("outgoing arguments outside caller frame");
                if (callee.parameterBytes() != 0) outgoing.add(new ArgumentArea(start, start + callee.parameterBytes()));
                if (callee.purge() != 0) {
                    ambiguous.add(address);
                    ambiguous.add(address.add(item.getValue().length));
                }
            }
        }
        var entry = function.body().entry();
        long first = preferred(entry, delta);
        long prologueEnd = first;
        long fixedDepth = 0;
        for (var item : function.instructions().entrySet()) {
            monitor.checkCancelled();
            int opcode = Byte.toUnsignedInt(item.getValue()[0]);
            boolean push = opcode >= 0x50 && opcode <= 0x57 || opcode == 0x68 || opcode == 0x6a ||
                opcode == 0xff && item.getValue().length >= 2 && (item.getValue()[1] & 0x38) == 0x30;
            boolean subtract = (opcode == 0x81 || opcode == 0x83) && item.getValue().length >= 2 &&
                Byte.toUnsignedInt(item.getValue()[1]) == 0xec;
            if (!push && !subtract) break;
            long nextDepth = depth(flow.after().get(item.getKey()), contract);
            if (nextDepth <= fixedDepth) throw new IllegalArgumentException("nonallocating stack prologue");
            long old = fixedDepth;
            if (outgoing.stream().anyMatch(slot -> slot.start() < -old && -nextDepth < slot.end())) break;
            fixedDepth = nextDepth;
            prologueEnd = preferred(item.getKey(), delta) + item.getValue().length;
        }

        var rows = new ArrayList<FunctionFrameEvidence.Row>();
        long end = first;
        for (var item : function.instructions().entrySet()) {
            monitor.checkCancelled();
            long address = preferred(item.getKey(), delta);
            if (address != end) throw new IllegalArgumentException("noncontiguous frame");
            end += item.getValue().length;
            var state = flow.before().get(item.getKey());
            long depth = depth(state, contract);
            if (!new ReturnAddress(4).equals(state.memory().get(new Slot(0, 4)))) {
                throw new IllegalArgumentException("entry return slot unavailable");
            }
            long locals = Math.min(depth, fixedDepth);
            var saved = new ArrayList<FunctionFrameEvidence.Saved>();
            for (var itemSlot : usedSlots.entrySet()) {
                var slot = itemSlot.getValue();
                if (!itemSlot.getKey().equals(state.memory().get(slot))) continue;
                if (slot.offset() >= -locals && slot.offset() + 4 <= 0) {
                    // Fixed frame accounting uses the full interval before subtracting its saved registers.
                    saved.add(new FunctionFrameEvidence.Saved(WindowsI386Frames.PRESERVED.get(itemSlot.getKey().register()),
                        slot.offset() - 4));
                } else {
                    throw new IllegalArgumentException("saved register outside the fixed prologue");
                }
            }
            saved.sort(Comparator.comparingLong(FunctionFrameEvidence.Saved::callerOffset).reversed());
            locals -= 4L * saved.size();
            var row = new FunctionFrameEvidence.Row(address, 4 + depth, ambiguous.contains(item.getKey()), locals, saved);
            if (rows.isEmpty() || !sameState(rows.getLast(), row)) rows.add(row);
        }
        return new FunctionFrameEvidence(first, end - first, function.parameterBytes(), prologueEnd, "ESP", rows);
    }

    private static long depth(State state, UnwindCalls.Contract contract) {
        if (state == null || !(state.values().get(contract.stackPointer()) instanceof StackAddress current) ||
                current.offset() > 0 || current.offset() < -0x7fff_fff0 || (current.offset() & 3) != 0) {
            throw new IllegalArgumentException("no proved integral stack depth at an instruction");
        }
        return -current.offset();
    }

    private static long preferred(Address address, long delta) {
        return AddressNormalizer.toPreferredAddress(address.getOffset(), delta, 32);
    }

    private static boolean sameState(FunctionFrameEvidence.Row a, FunctionFrameEvidence.Row b) {
        return a.callerOffset() == b.callerOffset() && a.cleanupBoundary() == b.cleanupBoundary() &&
            a.localBytes() == b.localBytes() && a.saved().equals(b.saved());
    }
}
