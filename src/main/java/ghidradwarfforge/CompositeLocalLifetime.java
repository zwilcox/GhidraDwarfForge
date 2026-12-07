package ghidradwarfforge;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.GhidraVariableStorage.StorageInterval;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;

/** Proves when every part of a saved joined-register local is resident in a straight-line leaf. */
final class CompositeLocalLifetime {
    private CompositeLocalLifetime() { }

    // LocalPrefixes checks ownership, source, the contiguous function body, first use and storage validity.
    static List<StorageInterval> prove(Program program, Function function, Variable variable,
            TargetRegisterMap registers, TaskMonitor monitor) throws CancelledException {
        var storage = variable.getVariableStorage();
        var carriers = new ArrayList<Register>();
        var bases = new ArrayList<Register>();
        var pieces = new ArrayList<Piece>();
        boolean bigEndian = program.getLanguage().isBigEndian();
        for (var node : storage.getVarnodes()) {
            monitor.checkCancelled();
            var register = node.isRegister() ? program.getRegister(node) : null;
            if (register == null || register.getBitLength() != node.getSize() * 8L ||
                    !register.getAddress().equals(node.getAddress()) || bases.contains(register.getBaseRegister())) {
                return List.of();
            }
            var mapped = GhidraRegisterStorage.map(register, node.getSize(), registers, "joined local piece");
            if (!GhidraRegisterStorage.appendPieces(pieces, mapped, register.getBitLength(), bigEndian)) return List.of();
            carriers.add(register);
            bases.add(register.getBaseRegister());
        }
        boolean owned = false;
        for (var other : function.getAllVariables()) {
            monitor.checkCancelled();
            if (other == variable) owned = true;
            else if (other.hasAssignedStorage()) {
                var otherStorage = other.getVariableStorage();
                if (otherStorage == null || !otherStorage.isValid() || bases.stream().anyMatch(otherStorage::intersects)) {
                    return List.of();
                }
            }
        }
        var entry = function.getEntryPoint();
        if (!owned || entry.getAddressSpace().isOverlaySpace()) return List.of();
        Address definition;
        try {
            definition = entry.addNoWrap(variable.getFirstUseOffset());
        }
        catch (AddressOverflowException overflow) {
            return List.of();
        }
        var instructions = RegisterPrefixEnds.prefixInstructions(program, function, monitor);
        long start = entry.getOffset();
        long end = UnsignedAddress.endExclusive(function.getBody().getMaxAddress().getOffset(), 1);
        if (instructions == null || RegisterPrefixEnds.registerPrefixEnd(start, end, instructions, bases, true, monitor) == start) {
            return List.of();
        }
        var complete = new HashSet<Register>();
        long liveStart = start;
        long liveEnd = end;
        for (var instruction : instructions) {
            monitor.checkCancelled();
            int order = instruction.getAddress().compareTo(definition);
            boolean wrotePiece = false;
            for (var carrier : carriers) {
                if (!InstructionEffects.writesRegister(instruction, carrier.getBaseRegister())) continue;
                wrotePiece = true;
                if (RegisterStability.completeRegisterDefinition(instruction, carrier, carrier.getMinimumByteSize())) {
                    complete.add(carrier);
                }
                else complete.remove(carrier);
            }
            long next = UnsignedAddress.endExclusive(instruction.getMaxAddress().getOffset(), 1);
            if (order == 0) {
                if (!wrotePiece || complete.size() != carriers.size()) return List.of();
                liveStart = next;
            }
            else if (order > 0 && wrotePiece) {
                liveEnd = next;
                break;
            }
        }
        if (liveStart == start || Long.compareUnsigned(liveStart, liveEnd) >= 0) return List.of();
        var result = new ArrayList<StorageInterval>();
        result.add(new StorageInterval(start, liveStart, GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
            "joined local is unavailable before all saved register pieces are defined")));
        result.add(new StorageInterval(liveStart, liveEnd, new CompositeStorage(bigEndian ? pieces : pieces.reversed())));
        if (Long.compareUnsigned(liveEnd, end) < 0) {
            result.add(new StorageInterval(liveEnd, end, GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
                "a register piece was overwritten; the complete joined value is unavailable")));
        }
        return List.copyOf(result);
    }
}
