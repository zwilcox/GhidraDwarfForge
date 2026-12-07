package ghidradwarfforge.locations;

import java.nio.ByteOrder;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/** Canonical register names, physical slices and object-piece order admitted by the target profile. */
public record TargetRegisterMap(String target, String provenance, Set<String> registerNames,
        Map<String, List<PairPiece>> registerPairs, Map<String, RegisterSlice> registerSlices,
        ByteOrder registerStorageByteOrder, String languageId) {
    /** Expected physical child position; list order describes object memory. */
    public record PairPiece(String registerName, int baseBitOffset, int bitSize) {
        public PairPiece {
            if (registerName == null || registerName.isBlank() ||
                    baseBitOffset < 0 || bitSize <= 0) {
                throw new IllegalArgumentException("invalid paired-register piece");
            }
        }
    }

    /** Logical ABI bits and their independently checked physical language placement. */
    public record RegisterSlice(String parent, int parentBits, int byteOffset, int bitSize, int valueBitOffset) {
        public RegisterSlice {
            if (parent == null || parent.isBlank() || parentBits <= 0 || byteOffset < 0 ||
                    bitSize <= 0 || valueBitOffset < 0 || (long) byteOffset * 8 + bitSize > parentBits ||
                    (long) valueBitOffset + bitSize > parentBits) {
                throw new IllegalArgumentException("invalid logical register slice");
            }
        }
    }

    public TargetRegisterMap(String target, String provenance, Set<String> names) {
        this(target, provenance, names, Map.of(), Map.of(), null, null);
    }

    public TargetRegisterMap(String target, String provenance, Set<String> names, Map<String, List<PairPiece>> pairs) {
        this(target, provenance, names, pairs, Map.of(), null, null);
    }

    public TargetRegisterMap(String target, String provenance, Set<String> names, Map<String, List<PairPiece>> pairs,
            Map<String, RegisterSlice> slices, ByteOrder byteOrder) {
        this(target, provenance, names, pairs, slices, byteOrder, null);
    }

    public TargetRegisterMap withLanguage(String concreteLanguageId) {
        return new TargetRegisterMap(target, provenance, registerNames, registerPairs, registerSlices,
            registerStorageByteOrder, concreteLanguageId);
    }

    public TargetRegisterMap {
        if (target == null || target.isBlank() || provenance == null || provenance.isBlank() ||
                registerNames == null || registerNames.isEmpty() || registerPairs == null || registerSlices == null ||
                (languageId != null && languageId.isBlank())) throw new IllegalArgumentException("invalid target register map");
        var sorted = new TreeSet<String>();
        for (String name : registerNames) {
            if (name == null || name.isBlank()) throw new IllegalArgumentException("missing canonical register name");
            sorted.add(name);
        }
        registerNames = Collections.unmodifiableSet(sorted);
        Map<String, List<PairPiece>> pairs = new TreeMap<>();
        for (var entry : registerPairs.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null ||
                    entry.getValue().size() != 2) {
                throw new IllegalArgumentException("invalid paired-register description");
            }
            var pieces = List.copyOf(entry.getValue());
            if (pieces.get(0).registerName().equals(pieces.get(1).registerName()) ||
                    pieces.stream().anyMatch(piece -> !sorted.contains(piece.registerName()))) {
                throw new IllegalArgumentException("unmapped or duplicate paired-register child");
            }
            PairPiece low = pieces.get(0).baseBitOffset() < pieces.get(1).baseBitOffset()
                ? pieces.get(0) : pieces.get(1);
            PairPiece high = low == pieces.get(0) ? pieces.get(1) : pieces.get(0);
            if (low.baseBitOffset() != 0 || high.baseBitOffset() != low.bitSize()) {
                throw new IllegalArgumentException("paired-register pieces overlap or have a gap");
            }
            pairs.put(entry.getKey(), pieces);
        }
        registerPairs = Collections.unmodifiableMap(pairs);
        var slices = new TreeMap<String, RegisterSlice>();
        for (var entry : registerSlices.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null ||
                    !registerNames.contains(entry.getValue().parent())) {
                throw new IllegalArgumentException("unmapped logical register slice");
            }
            slices.put(entry.getKey(), entry.getValue());
        }
        registerSlices = Collections.unmodifiableMap(slices);
    }

    public Storage register(String ghidraName, int valueBitOffset, int bitSize) {
        if (ghidraName == null || !registerNames.contains(ghidraName)) return unavailable(ghidraName);
        return new RegisterStorage(new RegisterIdentity(target, languageId, ghidraName), valueBitOffset, bitSize);
    }

    public Storage registerRelative(String ghidraName, long byteOffset) {
        if (ghidraName == null || !registerNames.contains(ghidraName)) return unavailable(ghidraName);
        return new RegisterRelativeStorage(new RegisterIdentity(target, languageId, ghidraName), byteOffset);
    }

    private UnavailableStorage unavailable(String name) {
        return new UnavailableStorage(OmissionReason.UNMAPPED_REGISTER,
            "target " + target + " has no audited mapping for Ghidra register " + (name == null ? "<null>" : name));
    }
}
