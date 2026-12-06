package ghidradwarfforge;

import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/** Evidence-constrained translation of Ghidra listing variable storage. */
public final class GhidraVariableStorage {
    public record StackDepthInterval(long start, long end, int depth, boolean known) {
        public StackDepthInterval {
            if (Long.compareUnsigned(end, start) <= 0) {
                throw new IllegalArgumentException("invalid stack-depth interval");
            }
        }
    }

    public record StackDepthProfile(String registerName,
            List<StackDepthInterval> intervals) {
        public StackDepthProfile {
            if (registerName == null || intervals == null) {
                throw new IllegalArgumentException("invalid stack-depth profile");
            }
            intervals = List.copyOf(intervals);
        }
    }

    public record StorageInterval(long start, long end, Storage storage) {
        public StorageInterval {
            if (Long.compareUnsigned(end, start) <= 0 || storage == null) {
                throw new IllegalArgumentException("invalid Ghidra storage interval");
            }
        }
    }

    private GhidraVariableStorage() {
    }

    /**
     * Returns a stable register location only when the parameter has one simple
     * mapped register and no instruction can overwrite or call-clobber it.
     */
    public static Storage stableParameter(Program program, Function function,
            Parameter parameter, TargetRegisterMap registers, TaskMonitor monitor)
            throws CancelledException {
        return stableParameter(program, function, parameter, parameter.getVariableStorage(), registers, monitor);
    }

    static Storage stableParameter(Program program, Function function, Parameter parameter,
            VariableStorage storage, TargetRegisterMap registers, TaskMonitor monitor)
            throws CancelledException {
        // Dynamic parameters can have effective storage while their symbol row is unassigned.
        if (storage == null || storage.isUnassignedStorage()) {
            return unavailable(OmissionReason.UNASSIGNED,
                "Ghidra parameter has no assigned storage");
        }
        if (!storage.isValid() || storage.isBadStorage() || storage.isForcedIndirect()) {
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                "parameter storage is invalid, indirect, or unsupported");
        }
        if (storage.getVarnodeCount() > 1) {
            return stableComposite(program, function, storage, parameter.getLength(),
                registers, monitor, "parameter");
        }
        if (storage.isStackStorage()) {
            return stackStorage(storage, parameter.getLength(), "parameter");
        }
        if (!storage.isRegisterStorage()) {
            // A byte-exact varnode can be a valid register slice even when the
            // language has no named alias of that width (for example, three
            // bytes of an aggregate). Resolve only through mapped registers
            // whose actual physical extent contains the complete slice.
            var node = storage.getFirstVarnode();
            if (node != null && node.isRegister() && node.getSize() == parameter.getLength() &&
                    storage.size() == parameter.getLength()) {
                monitor.checkCancelled();
                var view = RegisterByteSlice.mapped(program, node, registers);
                if (view != null) {
                    return RegisterStability.stableRegister(program, function, view.container(), view.storage(), monitor,
                        "parameter slice");
                }
            }
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                "parameter is neither one direct register nor one stack slot");
        }
        return RegisterStability.stableRegister(program, function, program.getRegister(storage.getFirstVarnode()),
            parameter.getLength(), registers, monitor, "parameter");
    }

    /**
     * Refines an otherwise rejected incoming register or register/stack parameter. The value
     * exists at the first writing instruction (before it executes), and becomes
     * unavailable at its fall-through address unless a separate ordered p-code
     * proof establishes one completed register backup before that instruction.
     * A composite has only a complete incoming prefix and a whole-value tail;
     * no surviving piece or compound backup is inferred.
     * An empty result leaves the original conservative rejection unchanged.
     */
    public static List<StorageInterval> parameterPrefix(Program program, Function function,
            Parameter parameter, TargetRegisterMap registers, Storage rejected,
            TaskMonitor monitor) throws CancelledException {
        return ParameterPrefixes.parameterPrefix(program, function, parameter, parameter.getVariableStorage(), registers,
            rejected, monitor);
    }

    /** Returns one exact stack or provably stable register local. */
    public static Storage stableLocal(Program program, Function function,
            Variable variable, TargetRegisterMap registers, TaskMonitor monitor)
            throws CancelledException {
        VariableStorage storage = variable.getVariableStorage();
        if (storage == null || !variable.hasAssignedStorage() ||
                storage.isUnassignedStorage()) {
            return unavailable(OmissionReason.UNASSIGNED,
                "Ghidra local has no assigned storage");
        }
        if (!storage.isValid() || storage.isBadStorage() || storage.isForcedIndirect()) {
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                "local storage is invalid, indirect, or unsupported");
        }
        if (storage.getVarnodeCount() > 1) {
            if (variable.getFirstUseOffset() != 0) {
                return unavailable(OmissionReason.UNKNOWN_LIFETIME,
                    "composite local does not become live at function entry");
            }
            return stableComposite(program, function, storage, variable.getLength(),
                registers, monitor, "local");
        }
        if (storage.isStackStorage()) {
            if (variable.getFirstUseOffset() != 0) {
                // A stored offset alone proves no lifetime. The separate raw
                // stack-definition proof may establish bounded intervals.
                return unavailable(OmissionReason.UNKNOWN_LIFETIME,
                    "stack local has unsupported nonzero first-use offset " +
                        variable.getFirstUseOffset() + "; its lifetime is not established");
            }
            for (Variable other : function.getAllVariables()) {
                monitor.checkCancelled();
                var otherStorage = other.getVariableStorage();
                if (other != variable && otherStorage != null && other.hasAssignedStorage() &&
                        otherStorage.isValid() && storage.intersects(otherStorage)) {
                    return unavailable(OmissionReason.UNKNOWN_LIFETIME,
                        "stack local shares storage with another saved variable; its lifetime is not established");
                }
            }
            return stackStorage(storage, variable.getLength(), "local");
        }
        if (!storage.isRegisterStorage()) {
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                "local is neither one direct register nor one stack slot");
        }
        if (variable.getFirstUseOffset() != 0) {
            return unavailable(OmissionReason.UNKNOWN_LIFETIME,
                "register local does not become live at function entry");
        }
        return RegisterStability.stableRegister(program, function, variable.getRegister(),
            variable.getLength(), registers, monitor, "local");
    }

    /**
     * A curated function-owned register local may start at an exact read-only
     * instruction after a completed full-width definition, or immediately after
     * its recorded first-use instruction defines the whole register value.
     * This preserves the analyst's binding, not an inferred original lexical scope.
     */
    public static List<StorageInterval> localPrefix(Program program, Function function,
            Variable variable, TargetRegisterMap registers, Storage rejected,
            TaskMonitor monitor) throws CancelledException {
        return LocalPrefixes.localPrefix(program, function, variable, registers, rejected, monitor);
    }

    private static Storage stableComposite(Program program, Function function,
            VariableStorage storage, int byteSize, TargetRegisterMap registers,
            TaskMonitor monitor, String description) throws CancelledException {
        if (storage.size() != byteSize) {
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                description + " composite storage does not exactly match its size");
        }
        List<Piece> pieces = new ArrayList<>();
        // Ghidra's AddressXML serializes join pieces most-significant first,
        // for both computed and explicit storage. Preserve that order while
        // checking each piece so the existing first omission stays unchanged.
        for (Varnode varnode : storage.getVarnodes()) {
            if (!varnode.isRegister()) {
                return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                    description + " composite contains a non-register piece");
            }
            Storage piece = RegisterStability.stableRegister(program, function, program.getRegister(varnode),
                varnode.getSize(), registers, monitor, description + " piece");
            if (!piece.available()) {
                return piece;
            }
            if (!GhidraRegisterStorage.appendPieces(pieces, piece, Math.multiplyExact(varnode.getSize(), 8),
                    program.getLanguage().isBigEndian())) {
                return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                    description + " register pieces do not cover the complete varnode");
            }
        }
        // DWARF concatenates pieces in object memory order. Normalize only
        // the completed list; each register's LSB-relative slice is unchanged.
        return new CompositeStorage(program.getLanguage().isBigEndian() ? pieces : pieces.reversed());
    }

    private static Storage stackStorage(VariableStorage storage, int expectedSize,
            String description) {
        Varnode varnode = storage.getFirstVarnode();
        if (varnode == null || varnode.getSize() != expectedSize) {
            return unavailable(OmissionReason.UNSUPPORTED_STORAGE,
                description + " stack slot does not exactly match its declared size");
        }
        return new StackStorage(storage.getStackOffset());
    }

    /**
     * Resolves a raw Ghidra stack coordinate against the analyzed stack-pointer
     * depth at each instruction. Unknown depths remain explicit unavailable gaps.
     */
    public static StackDepthProfile stackDepthProfile(Program program,
            Function function, TaskMonitor monitor) throws CancelledException {
        Register pointer = program.getCompilerSpec().getStackPointer();
        if (pointer == null) {
            return new StackDepthProfile("", List.of());
        }
        Register base = pointer.getBaseRegister();
        CallDepthChangeInfo depths = new CallDepthChangeInfo(function, monitor);
        var truncated = TruncatedStackDepth.prove(program, function, pointer, monitor);
        List<StackDepthInterval> result = new ArrayList<>();
        InstructionIterator instructions = program.getListing()
            .getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            long start = instruction.getAddress().getOffset();
            long end = UnsignedAddress.endExclusive(instruction.getMaxAddress().getOffset(), 1);
            int depth = truncated.getOrDefault(instruction.getAddress(), depths.getSPDepth(instruction.getAddress()));
            boolean known = depth != Function.UNKNOWN_STACK_DEPTH_CHANGE &&
                depth != Function.INVALID_STACK_DEPTH_CHANGE;
            if (!result.isEmpty()) {
                StackDepthInterval previous = result.get(result.size() - 1);
                if (previous.end() == start && previous.depth() == depth &&
                        previous.known() == known) {
                    result.set(result.size() - 1,
                        new StackDepthInterval(previous.start(), end, depth, known));
                    continue;
                }
            }
            result.add(new StackDepthInterval(start, end, depth, known));
        }
        return new StackDepthProfile(base.getName(), result);
    }

    /** Resolves one raw Ghidra stack coordinate against a shared function profile. */
    public static List<StorageInterval> stackIntervals(StackDepthProfile profile,
            StackStorage stack, TargetRegisterMap registers) {
        if (profile.registerName().isBlank()) {
            return List.of();
        }
        List<StorageInterval> result = new ArrayList<>();
        for (StackDepthInterval interval : profile.intervals()) {
            Storage resolved = interval.known()
                ? registers.registerRelative(profile.registerName(),
                    Math.subtractExact(stack.byteOffset(), (long) interval.depth()))
                : unavailable(OmissionReason.UNKNOWN_LIFETIME,
                    "stack-pointer depth is unknown at address 0x" +
                        Long.toUnsignedString(interval.start(), 16));
            result.add(new StorageInterval(interval.start(), interval.end(), resolved));
        }
        return List.copyOf(result);
    }

    static UnavailableStorage unavailable(OmissionReason reason,
            String diagnostic) {
        return new UnavailableStorage(reason, diagnostic);
    }
}
