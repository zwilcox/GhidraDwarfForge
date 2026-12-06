package ghidradwarfforge;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.targets.MipsReturnMode;

/** Where a register value stops being provably unchanged along the function's straight-line prefix. */
final class RegisterPrefixEnds {
    private RegisterPrefixEnds() {
    }

    static List<Instruction> prefixInstructions(Program program, Function function,
            TaskMonitor monitor) throws CancelledException {
        List<Instruction> instructions = new ArrayList<>();
        var instructionsByAddress = new HashMap<ghidra.program.model.address.Address, Instruction>();
        var iterator = program.getListing().getInstructions(function.getBody(), true);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = iterator.next();
            for (PcodeOp operation : instruction.getPcode()) {
                monitor.checkCancelled();
                if (InstructionEffects.unprovenStore(program, operation)) {
                    return null;
                }
            }
            instructions.add(instruction);
            instructionsByAddress.put(instruction.getAddress(), instruction);
        }
        // A second entry can target an offcut byte inside a listed instruction,
        // not just an instruction start. Inspect every referenced destination.
        var destinations = program.getReferenceManager()
            .getReferenceDestinationIterator(function.getBody(), true);
        while (destinations.hasNext()) {
            monitor.checkCancelled();
            var destination = destinations.next();
            if (destination.equals(function.getEntryPoint())) {
                continue;
            }
            var references = program.getReferenceManager().getReferencesTo(destination);
            while (references.hasNext()) {
                monitor.checkCancelled();
                var reference = references.next();
                var type = reference.getReferenceType();
                if (type.isFlow()) {
                    Instruction predecessor = instructionsByAddress.get(reference.getFromAddress());
                    boolean ordinaryFallthrough = type == ghidra.program.model.symbol.RefType.FALL_THROUGH &&
                        predecessor != null && instructionsByAddress.containsKey(destination) &&
                        destination.equals(predecessor.getFallThrough()) &&
                        destination.equals(predecessor.getMaxAddress().next());
                    if (!ordinaryFallthrough) {
                        return null;
                    }
                }
            }
        }
        return List.copyOf(instructions);
    }

    /** The start address denotes an empty prefix when no boundary is proven. */
    static long registerPrefixEnd(long start, long end, List<Instruction> instructions,
            Register register, TaskMonitor monitor) throws CancelledException {
        return registerPrefixEnd(start, end, instructions, List.of(register), false, monitor);
    }

    static long registerPrefixEnd(long start, long end, List<Instruction> instructions,
            List<Register> registers, boolean exactDecodedLength, TaskMonitor monitor)
            throws CancelledException {
        return registerPrefixEnd(start, end, instructions, registers, exactDecodedLength,
            Map.of(), monitor);
    }

    static long registerPrefixEnd(long start, long end, List<Instruction> instructions,
            Register register, Map<ghidra.program.model.address.Address, DirectLeafCalls.Leaf> calls,
            TaskMonitor monitor) throws CancelledException {
        return registerPrefixEnd(start, end, instructions, List.of(register), !calls.isEmpty(),
            calls, monitor);
    }

    static long registerPrefixEnd(long start, long end, List<Instruction> instructions,
            List<Register> registers, boolean exactDecodedLength,
            Map<ghidra.program.model.address.Address, DirectLeafCalls.Leaf> calls, TaskMonitor monitor)
            throws CancelledException {
        return registerPrefixEnd(start, end, instructions, registers, exactDecodedLength,
            calls, false, monitor);
    }

    static long registerPrefixEnd(long start, long end, List<Instruction> instructions,
            List<Register> registers, boolean exactDecodedLength,
            Map<ghidra.program.model.address.Address, DirectLeafCalls.Leaf> calls,
            boolean stopAtMemoryWrite, TaskMonitor monitor) throws CancelledException {
        long expected = start;
        long firstWriteEnd = start;
        boolean returned = false;
        for (int index = 0; index < instructions.size(); index++) {
            Instruction instruction = instructions.get(index);
            monitor.checkCancelled();
            if (returned || instruction.getAddress().getOffset() != expected ||
                    instruction.isInDelaySlot() || instruction.getDelaySlotDepth() < 0 ||
                    instruction.getFlowOverride() != FlowOverride.NONE ||
                    (exactDecodedLength && (instruction.isLengthOverridden() ||
                        instruction.isFallThroughOverridden() || instruction.getLength() <= 0 ||
                        instruction.getParsedLength() != instruction.getLength()))) {
                return start;
            }
            long next = UnsignedAddress.endExclusive(instruction.getMaxAddress().getOffset(), 1);
            if (Long.compareUnsigned(next, expected) <= 0 || Long.compareUnsigned(next, end) > 0 ||
                    (exactDecodedLength && next != UnsignedAddress.endExclusive(expected, instruction.getLength()))) {
                return start;
            }
            long terminalEnd = next;
            if (instruction.getDelaySlotDepth() != 0) {
                if (!endsWithDelaySlots(instructions, index, end, monitor)) return start;
                terminalEnd = end;
            }
            boolean returns = false;
            PcodeOp[] operations = instruction.getPcode();
            for (PcodeOp operation : operations) {
                if (exactDecodedLength) {
                    monitor.checkCancelled();
                }
                switch (operation.getOpcode()) {
                    case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND,
                        PcodeOp.CALLIND,
                        PcodeOp.UNIMPLEMENTED -> { return start; }
                    case PcodeOp.CALLOTHER -> {
                        if (MipsReturnMode.isNotification(instruction, operation)) continue;
                        // Only the state before this final machine return is
                        // observable in the invocation. Reuse the stable-register
                        // boundary proof without treating any userop as pure.
                        if (next != end || !InstructionEffects.ordinaryTerminalReturn(instruction, operations) ||
                                operation.getNumInputs() == 0 || operation.getInput(0) == null ||
                                !operation.getInput(0).isConstant() ||
                                instruction.isLengthOverridden() || instruction.isFallThroughOverridden() ||
                                instruction.getLength() <= 0 ||
                                instruction.getParsedLength() != instruction.getLength() ||
                                next != UnsignedAddress.endExclusive(expected, instruction.getLength())) {
                            return start;
                        }
                    }
                    case PcodeOp.CALL -> {
                        var effects = calls.get(instruction.getAddress());
                        if (effects == null) return start;
                        if (firstWriteEnd == start) {
                            for (Register register : registers) {
                                monitor.checkCancelled();
                                if (!effects.preserves(register, monitor)) {
                                    firstWriteEnd = next;
                                    break;
                                }
                            }
                        }
                    }
                    case PcodeOp.RETURN -> returns = true;
                    default -> { }
                }
            }
            var flow = instruction.getFlowType();
            if (returns) {
                if (!flow.isTerminal() || flow.isCall() || terminalEnd != end ||
                        instruction.getFallThrough() != null) {
                    return start;
                }
                returned = true;
            }
            else if (!(flow.isFallthrough() || calls.containsKey(instruction.getAddress())) ||
                    instruction.getFallThrough() == null ||
                    instruction.getFallThrough().getOffset() != next) {
                return start;
            }
            if (firstWriteEnd == start && stopAtMemoryWrite && InstructionEffects.writesMemory(instruction)) {
                firstWriteEnd = next;
            }
            if (firstWriteEnd == start) {
                for (Register register : registers) {
                    if (exactDecodedLength) {
                        monitor.checkCancelled();
                    }
                    if (InstructionEffects.writesRegister(instruction, register)) {
                        firstWriteEnd = next;
                        break;
                    }
                }
            }
            if (instruction.getDelaySlotDepth() != 0) {
                if (!returns) return start;
                // Ghidra folds delay-slot effects into the owner's p-code.
                // A write there ends availability at the slot address, so no
                // partially executed delayed transfer acquires a location.
                index += instruction.getDelaySlotDepth();
            }
            expected = terminalEnd;
        }
        return returned && expected == end
            ? firstWriteEnd == start && stopAtMemoryWrite ? end : firstWriteEnd : start;
    }

    /** Only a fully decoded final return and its adjacent ordinary delay slots. */
    private static boolean endsWithDelaySlots(List<Instruction> instructions, int index, long end,
            TaskMonitor monitor) throws CancelledException {
        Instruction owner = instructions.get(index);
        int count = owner.getDelaySlotDepth();
        if (count <= 0 || count > instructions.size() - index - 1 || index + count + 1 != instructions.size() ||
                !owner.getFlowType().isTerminal() || owner.getFlowType().isCall() || owner.getFallThrough() != null ||
                owner.isLengthOverridden() || owner.isFallThroughOverridden() || owner.getLength() <= 0 ||
                owner.getLength() != owner.getParsedLength()) return false;
        var next = owner.getMaxAddress().next();
        for (int slot = 1; slot <= count; slot++) {
            monitor.checkCancelled();
            Instruction delayed = instructions.get(index + slot);
            if (next == null || !next.equals(delayed.getAddress()) || !delayed.isInDelaySlot() ||
                    delayed.getDelaySlotDepth() != 0 || delayed.getFlowOverride() != FlowOverride.NONE ||
                    !delayed.getFlowType().isFallthrough() || delayed.isLengthOverridden() ||
                    delayed.isFallThroughOverridden() || delayed.getLength() <= 0 ||
                    delayed.getLength() != delayed.getParsedLength() ||
                    delayed.getMaxAddress().getOffset() + 1 != delayed.getAddress().getOffset() + delayed.getLength()) return false;
            for (PcodeOp operation : delayed.getPcode()) {
                switch (operation.getOpcode()) {
                    case PcodeOp.BRANCH, PcodeOp.CBRANCH, PcodeOp.BRANCHIND, PcodeOp.CALL, PcodeOp.CALLIND,
                        PcodeOp.RETURN, PcodeOp.CALLOTHER, PcodeOp.UNIMPLEMENTED -> { return false; }
                    default -> { }
                }
            }
            next = delayed.getMaxAddress().next();
            if (!Objects.equals(next, delayed.getFallThrough())) return false;
        }
        // A final slot at the end of a 32-bit space has no successor Address,
        // but its exclusive endpoint still fits in the exporter's 64-bit range.
        long last = instructions.getLast().getMaxAddress().getOffset();
        return last != -1L && UnsignedAddress.endExclusive(last, 1) == end;
    }
}
