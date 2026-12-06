package ghidradwarfforge;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.GhidraVariableStorage.StackDepthInterval;
import ghidradwarfforge.GhidraVariableStorage.StackDepthProfile;
import ghidradwarfforge.GhidraVariableStorage.StorageInterval;

/** Incoming parameter locations that hold only before their first possible overwrite. */
final class ParameterPrefixes {
    private ParameterPrefixes() {
    }

    static List<StorageInterval> parameterPrefix(Program program, Function function,
            Parameter parameter, VariableStorage storage, TargetRegisterMap registers, Storage rejected,
            TaskMonitor monitor) throws CancelledException {
        if (rejected instanceof UnavailableStorage && hasStackPiece(storage)) {
            return mixedParameterPrefix(program, function, parameter, storage, registers, monitor);
        }
        if (!(rejected instanceof UnavailableStorage unavailable) ||
                unavailable.reason() != OmissionReason.REGISTER_MODIFIED) {
            return List.of();
        }
        if (storage == null) {
            return List.of();
        }
        boolean composite = storage.getVarnodeCount() > 1;
        if (!composite && (storage.getVarnodeCount() != 1 || !storage.isRegisterStorage())) {
            return List.of();
        }
        Register register = composite ? null : program.getRegister(storage.getFirstVarnode());
        if ((!composite && register == null) ||
                function.getBody().getNumAddressRanges() != 1 ||
                !function.getEntryPoint().equals(function.getBody().getMinAddress())) {
            return List.of();
        }
        Storage mapped;
        List<Register> bases = new ArrayList<>();
        if (composite) {
            // The first REGISTER_MODIFIED result may have hidden invalid later
            // pieces. Revalidate the entire value before constructing intervals.
            var formal = parameter.getFormalDataType();
            int bytes = parameter.getLength();
            if (bytes <= 0 || formal == null || formal.getLength() != bytes ||
                    storage.size() != bytes || !storage.isValid() || storage.isBadStorage() ||
                    storage.isUnassignedStorage() || storage.isForcedIndirect()) {
                return List.of();
            }
            Varnode[] nodes = storage.getVarnodes();
            if (nodes == null || nodes.length != storage.getVarnodeCount()) {
                return List.of();
            }
            List<Piece> pieces = new ArrayList<>();
            var pieceEnds = new ArrayList<ghidra.program.model.address.Address>();
            long total = 0;
            for (int index = 0; index < nodes.length; index++) {
                monitor.checkCancelled();
                Varnode node = nodes[index];
                if (node == null || !node.isRegister() || node.getSize() <= 0) {
                    return List.of();
                }
                Register pieceRegister = program.getRegister(node);
                // Big-endian low slices need not start at the full register's
                // address. Require the language's exact address/size lookup
                // before mapping the slice relative to the least significant bit.
                if (pieceRegister == null || pieceRegister != program.getLanguage()
                        .getRegister(node.getAddress(), node.getSize())) {
                    return List.of();
                }
                Storage piece = GhidraRegisterStorage.map(pieceRegister, node.getSize(), registers,
                    "parameter piece");
                if (!GhidraRegisterStorage.appendPieces(pieces, piece, Math.multiplyExact(node.getSize(), 8),
                        program.getLanguage().isBigEndian())) {
                    return List.of();
                }
                ghidra.program.model.address.Address nodeEnd;
                try {
                    nodeEnd = node.getAddress().addNoWrap(node.getSize() - 1L);
                }
                catch (ghidra.program.model.address.AddressOverflowException invalidRange) {
                    return List.of();
                }
                for (int previous = 0; previous < index; previous++) {
                    monitor.checkCancelled();
                    Varnode other = nodes[previous];
                    if (node.getAddress().getAddressSpace().equals(other.getAddress().getAddressSpace()) &&
                            node.getAddress().compareTo(pieceEnds.get(previous)) <= 0 &&
                            other.getAddress().compareTo(nodeEnd) <= 0) {
                        return List.of();
                    }
                }
                total += node.getSize();
                if (total > bytes) {
                    return List.of();
                }
                pieceEnds.add(nodeEnd);
                bases.add(pieceRegister.getBaseRegister());
            }
            if (total != bytes) {
                return List.of();
            }
            mapped = new CompositeStorage(program.getLanguage().isBigEndian() ? pieces : pieces.reversed());
        }
        else {
            mapped = GhidraRegisterStorage.map(register, parameter.getLength(), registers, "parameter");
            if (!mapped.available()) {
                return List.of();
            }
        }
        List<Instruction> instructions = RegisterPrefixEnds.prefixInstructions(program, function, monitor);
        if (instructions == null) {
            return List.of();
        }
        long start = function.getEntryPoint().getOffset();
        long end = UnsignedAddress.endExclusive(function.getBody().getMaxAddress().getOffset(), 1);
        var calls = composite ? Map.<ghidra.program.model.address.Address, DirectLeafCalls.Leaf>of()
            : DirectLeafCalls.inspect(program, instructions, monitor);
        if (calls == null) {
            return List.of();
        }
        long boundary = composite
            ? RegisterPrefixEnds.registerPrefixEnd(start, end, instructions, bases, true, monitor)
            : RegisterPrefixEnds.registerPrefixEnd(start, end, instructions, register.getBaseRegister(), calls, monitor);
        if (boundary == start) {
            return List.of();
        }
        List<StorageInterval> result = new ArrayList<>();
        result.add(new StorageInterval(start, boundary, mapped));
        var formalType = parameter.getFormalDataType();
        // A storage-width copy is not evidence for a differently sized formal
        // value. Keep the established prefix when this narrower proof fails.
        RegisterCopyLifetime.Backup backup = !composite && formalType != null &&
                formalType.getLength() == parameter.getLength() &&
                storage.size() == parameter.getLength()
            ? RegisterCopyLifetime.prove(program, start, end, instructions,
                storage.getFirstVarnode(), parameter.getLength(), registers, calls, monitor)
            : null;
        if (backup != null) {
            long firstHandoff = boundary;
            result.add(new StorageInterval(boundary, backup.end(), backup.storage()));
            boundary = backup.end();
            // Each completed backup establishes the incoming bits at its own
            // handoff. Compose the same proof from that boundary onward. Facts
            // from before the handoff cannot resurrect a killed value. Every
            // iteration must advance, so the decoded body bounds the chain.
            // Every call in a suffix still requires the inspected graph proof.
            while (Long.compareUnsigned(boundary, end) < 0 && backup.bits() != null &&
                    function.getProgram() == program && storage.getProgramArchitecture() == program &&
                    parameter.getFunction() == function && parameter.getOrdinal() >= 0 &&
                    function.getParameter(parameter.getOrdinal()) == parameter && parameter.getFirstUseOffset() == 0 &&
                    storage.isValid() && !storage.isBadStorage() && !storage.isForcedIndirect()) {
                List<Instruction> suffix = new ArrayList<>();
                for (Instruction instruction : instructions) {
                    monitor.checkCancelled();
                    if (Long.compareUnsigned(instruction.getAddress().getOffset(), firstHandoff) >= 0) {
                        suffix.add(instruction);
                    }
                }
                var next = RegisterCopyLifetime.prove(program, firstHandoff, end, suffix,
                    backup.bits(), parameter.getLength(), registers, calls, monitor);
                // A self-copy/widening can preserve the first fact while still
                // being a physical write in the second proof. Require agreement
                // on the handoff instead of joining two different boundaries.
                if (next == null || next.start() != boundary || Long.compareUnsigned(next.end(), boundary) <= 0) {
                    break;
                }
                result.add(new StorageInterval(boundary, next.end(), next.storage()));
                firstHandoff = boundary;
                boundary = next.end();
                backup = next;
            }
        }
        boolean spilled = false;
        if (backup == null && !composite && formalType != null &&
                formalType.getLength() == parameter.getLength() && storage.size() == parameter.getLength() &&
                function.getProgram() == program && storage.getProgramArchitecture() == program &&
                parameter.getFunction() == function && parameter.getOrdinal() >= 0 &&
                function.getParameter(parameter.getOrdinal()) == parameter && parameter.getFirstUseOffset() == 0 &&
                storage.isValid() && !storage.isBadStorage() && !storage.isForcedIndirect()) {
            var spill = StackSpillLifetime.prove(program, start, end, instructions,
                storage.getFirstVarnode(), parameter.getLength(), registers, monitor);
            if (spill != null) {
                result.add(new StorageInterval(boundary, spill.end(), spill.storage()));
                boundary = spill.end();
                spilled = true;
            }
        }
        if (Long.compareUnsigned(boundary, end) < 0) {
            result.add(new StorageInterval(boundary, end, GhidraVariableStorage.unavailable(
                spilled ? OmissionReason.UNKNOWN_LIFETIME : OmissionReason.REGISTER_MODIFIED,
                (spilled ? "proven parameter stack spill may have changed before address 0x" :
                    "proven parameter register storage was overwritten before address 0x") +
                    Long.toHexString(boundary) + "; later storage is not established")));
        }
        if (!composite && result.stream().anyMatch(interval -> !interval.storage().available())) {
            return StackValueFlow.extendUnavailable(result,
                StackValueFlow.prove(program, function, parameter, storage, registers, monitor));
        }
        return List.copyOf(result);
    }

    static boolean hasStackPiece(VariableStorage storage) {
        if (storage == null || storage.getVarnodeCount() < 2 || storage.getVarnodes() == null) {
            return false;
        }
        for (Varnode node : storage.getVarnodes()) {
            if (node != null && node.getAddress().isStackAddress()) {
                return true;
            }
        }
        return false;
    }

    private static List<StorageInterval> mixedParameterPrefix(Program program, Function function,
            Parameter parameter, VariableStorage storage, TargetRegisterMap registers, TaskMonitor monitor)
            throws CancelledException {
        monitor.checkCancelled();
        var formal = parameter.getFormalDataType();
        int bytes = parameter.getLength();
        // Stack analysis and listing instructions must describe the same
        // attached parameter/function/program, not a detached storage sketch.
        if (function.getProgram() != program || storage.getProgramArchitecture() != program ||
                parameter.getFunction() != function ||
                parameter.getOrdinal() < 0 || function.getParameter(parameter.getOrdinal()) != parameter ||
                parameter.getFirstUseOffset() != 0 ||
                bytes <= 0 || formal == null || formal.getLength() != bytes ||
                storage.size() != bytes || !storage.isValid() || storage.isBadStorage() ||
                storage.isForcedIndirect() || storage.isUnassignedStorage() ||
                function.getBody().getNumAddressRanges() != 1 ||
                !function.getEntryPoint().equals(function.getBody().getMinAddress())) {
            return List.of();
        }
        Varnode[] nodes = storage.getVarnodes();
        if (nodes.length != storage.getVarnodeCount()) {
            return List.of();
        }
        List<Piece> pieces = new ArrayList<>();
        List<Register> bases = new ArrayList<>();
        var ends = new ArrayList<ghidra.program.model.address.Address>();
        long total = 0;
        for (int index = 0; index < nodes.length; index++) {
            monitor.checkCancelled();
            Varnode node = nodes[index];
            if (node == null || node.getSize() <= 0) {
                return List.of();
            }
            Storage piece;
            if (node.isRegister()) {
                Register register = program.getRegister(node);
                if (register == null || register != program.getLanguage()
                        .getRegister(node.getAddress(), node.getSize())) {
                    return List.of();
                }
                piece = GhidraRegisterStorage.map(register, node.getSize(), registers, "incoming mixed piece");
                if (!(piece instanceof RegisterStorage)) {
                    return List.of();
                }
                bases.add(register.getBaseRegister());
            }
            else if (node.getAddress().isStackAddress()) {
                // Ghidra permits one non-register carrier at a target-dependent
                // end of the join. Check the loaded-language convention.
                int stackIndex = program.getLanguage().isBigEndian() ? nodes.length - 1 : 0;
                if (index != stackIndex || node.getAddress().getAddressSpace() !=
                        program.getAddressFactory().getStackSpace() ||
                        (node.getOffset() < 0 && node.getOffset() > -((long) node.getSize()))) {
                    return List.of();
                }
                piece = new StackStorage(node.getOffset());
            }
            else {
                return List.of();
            }
            ghidra.program.model.address.Address end;
            try {
                end = node.getAddress().addNoWrap(node.getSize() - 1L);
            }
            catch (ghidra.program.model.address.AddressOverflowException invalid) {
                return List.of();
            }
            for (int previous = 0; previous < index; previous++) {
                monitor.checkCancelled();
                if (node.getAddress().getAddressSpace().equals(nodes[previous].getAddress().getAddressSpace()) &&
                        node.getAddress().compareTo(ends.get(previous)) <= 0 &&
                        nodes[previous].getAddress().compareTo(end) <= 0) {
                    return List.of();
                }
            }
            total += node.getSize();
            if (total > bytes) {
                return List.of();
            }
            ends.add(end);
            pieces.add(new Piece(piece, Math.multiplyExact(node.getSize(), 8)));
        }
        if (total != bytes || bases.isEmpty()) {
            return List.of();
        }
        List<Instruction> instructions = RegisterPrefixEnds.prefixInstructions(program, function, monitor);
        if (instructions == null) {
            return List.of();
        }
        long start = function.getEntryPoint().getOffset();
        long end = UnsignedAddress.endExclusive(function.getBody().getMaxAddress().getOffset(), 1);
        // Any possible memory write ends this first bounded proof, even a
        // store that might target a disjoint frame slot. No alias inference.
        long boundary = RegisterPrefixEnds.registerPrefixEnd(start, end, instructions, bases, true,
            Map.of(), true, monitor);
        if (boundary == start) {
            return List.of();
        }
        StackDepthProfile profile = GhidraVariableStorage.stackDepthProfile(program, function, monitor);
        if (profile.intervals().isEmpty() || profile.registerName().isBlank() ||
                !profile.intervals().getFirst().known() || profile.intervals().getFirst().depth() != 0 ||
                profile.intervals().getFirst().start() != start) {
            return List.of();
        }
        if (!program.getLanguage().isBigEndian()) {
            pieces = pieces.reversed();
        }
        List<StorageInterval> result = new ArrayList<>();
        for (StackDepthInterval interval : profile.intervals()) {
            monitor.checkCancelled();
            long limit = UnsignedAddress.min(boundary, interval.end());
            if (Long.compareUnsigned(interval.start(), limit) >= 0) {
                break;
            }
            Storage value = GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
                "incoming mixed storage has no proven stack-pointer depth");
            if (interval.known()) {
                List<Piece> resolved = new ArrayList<>();
                for (Piece piece : pieces) {
                    monitor.checkCancelled();
                    Storage location = piece.storage() instanceof StackStorage stack
                        ? registers.registerRelative(profile.registerName(),
                            Math.subtractExact(stack.byteOffset(), (long) interval.depth()))
                        : piece.storage();
                    if (!location.available()) {
                        return List.of();
                    }
                    resolved.add(new Piece(location, piece.bitSize()));
                }
                value = new CompositeStorage(resolved);
            }
            result.add(new StorageInterval(interval.start(), limit, value));
        }
        if (Long.compareUnsigned(boundary, end) < 0) {
            result.add(new StorageInterval(boundary, end, GhidraVariableStorage.unavailable(OmissionReason.UNKNOWN_LIFETIME,
                "incoming mixed storage may have been overwritten; later storage is not established")));
        }
        return List.copyOf(result);
    }
}
