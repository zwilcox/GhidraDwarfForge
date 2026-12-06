package ghidradwarfforge;

import java.util.ArrayList;
import java.util.List;

import ghidra.program.model.lang.Register;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/** Maps Ghidra register slices and pairs to the target ABI's DWARF storage. */
final class GhidraRegisterStorage {
    private GhidraRegisterStorage() {
    }

    static Storage map(Register register, int byteSize,
            TargetRegisterMap registers, String description) {
        if (register == null) {
            return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                "Ghidra did not resolve the " + description + " register");
        }
        Register base = register.getBaseRegister();
        long requiredBits = Math.multiplyExact((long) byteSize, 8L);
        if (requiredBits <= 0 || requiredBits > register.getBitLength() ||
                requiredBits > Integer.MAX_VALUE) {
            return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                description + " size does not fit its Ghidra register");
        }
        var logicalSlice = registers.registerSlices().get(register.getName());
        if (logicalSlice != null) {
            for (Register parent = register.getParentRegister(); parent != null; parent = parent.getParentRegister()) {
                if (!parent.getName().equals(logicalSlice.parent())) continue;
                if (register.getBitLength() != logicalSlice.bitSize() || requiredBits != logicalSlice.bitSize() ||
                        parent.getBitLength() != logicalSlice.parentBits() || parent.getBaseRegister() != base ||
                        !parent.getAddress().getAddressSpace().equals(register.getAddress().getAddressSpace()) ||
                        register.getAddress().subtract(parent.getAddress()) != logicalSlice.byteOffset()) {
                    break;
                }
                return registers.register(parent.getName(), logicalSlice.valueBitOffset(), Math.toIntExact(requiredBits));
            }
            return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                description + " logical register slice disagrees with the loaded language");
        }
        var pair = registers.registerPairs().get(register.getName());
        if (pair != null) {
            // The isolated target description supplies the ABI meaning. The
            // loaded language must independently agree on both physical slices.
            if (register != base || requiredBits != register.getBitLength()) {
                return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                    description + " is not the complete paired register");
            }
            List<Piece> pieces = new ArrayList<>();
            long bits = 0;
            for (var expected : pair) {
                Register child = null;
                for (Register candidate : register.getChildRegisters()) {
                    if (candidate.getName().equals(expected.registerName())) {
                        child = candidate;
                        break;
                    }
                }
                if (child == null || child.getBaseRegister() != base ||
                        child.getLeastSignificantBitInBaseRegister() != expected.baseBitOffset() ||
                        child.getBitLength() != expected.bitSize()) {
                    return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                        description + " paired register disagrees with the loaded language");
                }
                pieces.add(new Piece(registers.register(child.getName(), 0, expected.bitSize()),
                    expected.bitSize()));
                bits += expected.bitSize();
            }
            if (bits != requiredBits) {
                return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                    description + " paired pieces do not cover its size");
            }
            return new CompositeStorage(pieces);
        }
        // The physical base may be a wider, unmapped vector or paired register.
        // Describe the value through a mapped logical register that contains it;
        // write detection still checks the entire base alias in the caller.
        for (Register candidate = register; candidate != null;
                candidate = candidate.getParentRegister()) {
            if (registers.dwarfNumbers().containsKey(candidate.getName())) {
                int offset = Math.subtractExact(register.getLeastSignificantBitInBaseRegister(),
                    candidate.getLeastSignificantBitInBaseRegister());
                if (offset < 0 || Math.addExact((long) offset, requiredBits) >
                        candidate.getBitLength()) {
                    return new UnavailableStorage(OmissionReason.UNSUPPORTED_STORAGE,
                        description + " does not fit its mapped enclosing register");
                }
                return registers.register(candidate.getName(), offset,
                    Math.toIntExact(requiredBits));
            }
        }
        return registers.register(base.getName(),
            register.getLeastSignificantBitInBaseRegister(), Math.toIntExact(requiredBits));
    }

    static boolean appendPieces(List<Piece> pieces, Storage storage, int bits, boolean bigEndian) {
        if (storage instanceof RegisterStorage register && register.bitSize() == bits) {
            pieces.add(new Piece(register, bits));
            return true;
        }
        if (storage instanceof CompositeStorage group && group.totalBitSize() == bits) {
            // A register pair is already in memory order. Accumulate the Ghidra
            // join most-significant first until every varnode has been checked.
            pieces.addAll(bigEndian ? group.pieces() : group.pieces().reversed());
            return true;
        }
        return false;
    }
}
