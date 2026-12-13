package ghidradwarfforge;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.GhidraVariableStorage.StorageInterval;

/** Local-variable locations that hold from a complete definition until their first possible overwrite. */
final class LocalPrefixes {
    private LocalPrefixes() {
    }

    static List<StorageInterval> localPrefix(Program program, Function function,
            Variable variable, TargetRegisterMap registers, Storage rejected,
            TaskMonitor monitor) throws CancelledException {
        monitor.checkCancelled();
        VariableStorage storage = variable.getVariableStorage();
        if (!(rejected instanceof UnavailableStorage unavailable) ||
                unavailable.reason() != OmissionReason.UNKNOWN_LIFETIME ||
                !(variable instanceof ghidra.program.model.listing.LocalVariable) ||
                variable.getSource() != ghidra.program.model.symbol.SourceType.USER_DEFINED ||
                variable.getProgram() != program || variable.getFunction() != function ||
                function.getProgram() != program || variable.getFirstUseOffset() <= 0 ||
                storage == null || !variable.isValid() || !variable.hasAssignedStorage() ||
                storage.getProgramArchitecture() != program || !storage.isValid() ||
                storage.isBadStorage() || storage.isForcedIndirect() || variable.getLength() <= 0 ||
                variable.getDataType().getLength() != variable.getLength() ||
                storage.size() != variable.getLength() ||
                function.getBody().getNumAddressRanges() != 1 ||
                !function.getEntryPoint().equals(function.getBody().getMinAddress())) {
            return List.of();
        }
        if (storage.getVarnodeCount() > 1) {
            if (!PeLoader.PE_NAME.equals(program.getExecutableFormat())) return List.of();
            return CompositeLocalLifetime.prove(program, function, variable, registers, monitor);
        }
        Register register = variable.getRegister();
        if (!storage.isRegisterStorage() || storage.getVarnodeCount() != 1 || register == null ||
                register.getBitLength() != variable.getLength() * 8L ||
                !storage.getFirstVarnode().getAddress().equals(register.getAddress())) {
            return List.of();
        }
        Register base = register.getBaseRegister();
        boolean attached = false;
        for (Variable other : function.getAllVariables()) {
            monitor.checkCancelled();
            if (other == variable) {
                attached = true;
                continue;
            }
            VariableStorage otherStorage = other.getVariableStorage();
            if (otherStorage == null || !other.hasAssignedStorage()) {
                continue;
            }
            if (!otherStorage.isValid()) {
                return List.of();
            }
            for (Varnode node : otherStorage.getVarnodes()) {
                if (node.getAddress().getAddressSpace().equals(base.getAddress().getAddressSpace()) &&
                        node.getOffset() < Math.addExact(base.getOffset(), base.getMinimumByteSize()) &&
                        Math.addExact(node.getOffset(), node.getSize()) > base.getOffset()) {
                    return List.of();
                }
            }
        }
        Storage mapped = GhidraRegisterStorage.map(register, variable.getLength(), registers, "local");
        if (!attached || !mapped.available()) {
            return List.of();
        }
        var entry = function.getEntryPoint();
        ghidra.program.model.address.Address firstUse;
        try {
            firstUse = entry.addNoWrap(variable.getFirstUseOffset());
        }
        catch (ghidra.program.model.address.AddressOverflowException overflow) {
            return List.of();
        }
        if (!function.getBody().contains(firstUse) || entry.getAddressSpace().isOverlaySpace()) {
            return List.of();
        }
        List<Instruction> instructions = RegisterPrefixEnds.prefixInstructions(program, function, monitor);
        if (instructions == null) {
            return List.of();
        }
        long start = entry.getOffset();
        long end = UnsignedAddress.endExclusive(function.getBody().getMaxAddress().getOffset(), 1);
        Instruction firstInstruction = program.getListing().getInstructionAt(firstUse);
        if (firstInstruction == null) {
            return List.of();
        }
        boolean definesStart = InstructionEffects.writesRegister(firstInstruction, base);
        if (definesStart && !RegisterStability.completeRegisterDefinition(firstInstruction, register, variable.getLength())) {
            return List.of();
        }
        long availableStart = definesStart
            ? UnsignedAddress.endExclusive(firstInstruction.getMaxAddress().getOffset(), 1) : firstUse.getOffset();
        if (Long.compareUnsigned(availableStart, end) >= 0) {
            return List.of();
        }
        // Validate the entire body, including effects after the proposed range.
        // No call exception is provided. The definition must have completed
        // before the first state at which the location is offered to GDB.
        long firstWrite = RegisterPrefixEnds.registerPrefixEnd(start, end, instructions, List.of(base), true, monitor);
        if (firstWrite == start || Long.compareUnsigned(firstWrite, availableStart) > 0) {
            return List.of();
        }
        boolean lastDefinitionComplete = false;
        boolean provenStart = false;
        long boundary = end;
        for (Instruction instruction : instructions) {
            monitor.checkCancelled();
            if (instruction.getAddress().getAddressSpace() != entry.getAddressSpace() ||
                    instruction.getMaxAddress().getAddressSpace() != entry.getAddressSpace()) {
                return List.of();
            }
            boolean writes = InstructionEffects.writesRegister(instruction, base);
            if (instruction.getAddress().compareTo(firstUse) < 0 && writes) {
                lastDefinitionComplete = RegisterStability.completeRegisterDefinition(instruction, register,
                    variable.getLength());
            }
            if (instruction.getAddress().equals(firstUse)) {
                if (!definesStart && (writes || !lastDefinitionComplete)) {
                    return List.of();
                }
                for (PcodeOp operation : instruction.getPcode()) {
                    for (Varnode input : operation.getInputs()) {
                        provenStart |= storage.getFirstVarnode().equals(input);
                    }
                }
                provenStart |= definesStart;
            }
            if (instruction.getAddress().compareTo(firstUse) > 0 && writes && boundary == end) {
                boundary = UnsignedAddress.endExclusive(instruction.getMaxAddress().getOffset(), 1);
            }
        }
        if (!provenStart) {
            return List.of();
        }
        List<StorageInterval> result = new ArrayList<>();
        result.add(new StorageInterval(start, availableStart, GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
            "curated register local value is not established before its proven start")));
        result.add(new StorageInterval(availableStart, boundary, mapped));
        if (Long.compareUnsigned(boundary, end) < 0) {
            result.add(new StorageInterval(boundary, end, GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
                "curated register local was overwritten; later storage is not established")));
        }
        return List.copyOf(result);
    }
}
