package ghidradwarfforge.locations;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.elf.MipsAbiFlags;

import ghidradwarfforge.locations.VariableStorageModel.DwarfRegister;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;

/**
 * Isolated target register-number descriptions. Values mirror the named
 * Ghidra 12.2 {@code *.dwarf} mapping resource, using the canonical ARM
 * double-register subset required by AADWARF32; generic storage code never
 * infers a DWARF number from a register name or ordinal.
 */
public record TargetRegisterMap(String target, String provenance,
        Map<String, Integer> dwarfNumbers, Map<String, List<PairPiece>> registerPairs,
        Map<String, RegisterSlice> registerSlices, ByteOrder registerStorageByteOrder) {
    private static final String GHIDRA_MAPPING_ROOT =
        "Ghidra 12.2 processor DWARF register mapping: ";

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

    public TargetRegisterMap(String target, String provenance, Map<String, Integer> dwarfNumbers) {
        this(target, provenance, dwarfNumbers, Map.of());
    }

    public TargetRegisterMap(String target, String provenance, Map<String, Integer> dwarfNumbers,
            Map<String, List<PairPiece>> registerPairs) {
        this(target, provenance, dwarfNumbers, registerPairs, Map.of(), null);
    }

    public TargetRegisterMap {
        if (target == null || target.isBlank() || provenance == null ||
                provenance.isBlank() || dwarfNumbers == null || dwarfNumbers.isEmpty() || registerPairs == null ||
                registerSlices == null) {
            throw new IllegalArgumentException("invalid target register map");
        }
        Map<String, Integer> sorted = new TreeMap<>();
        for (Map.Entry<String, Integer> entry : dwarfNumbers.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() ||
                    entry.getValue() == null || entry.getValue() < 0 ||
                    sorted.put(entry.getKey(), entry.getValue()) != null) {
                throw new IllegalArgumentException("invalid or duplicate register mapping");
            }
        }
        dwarfNumbers = Collections.unmodifiableMap(new LinkedHashMap<>(sorted));
        Map<String, List<PairPiece>> pairs = new TreeMap<>();
        for (var entry : registerPairs.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null ||
                    entry.getValue().size() != 2) {
                throw new IllegalArgumentException("invalid paired-register description");
            }
            var pieces = List.copyOf(entry.getValue());
            if (pieces.get(0).registerName().equals(pieces.get(1).registerName()) ||
                    pieces.stream().anyMatch(piece -> !sorted.containsKey(piece.registerName()))) {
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
                    !dwarfNumbers.containsKey(entry.getValue().parent())) {
                throw new IllegalArgumentException("unmapped logical register slice");
            }
            slices.put(entry.getKey(), entry.getValue());
        }
        registerSlices = Collections.unmodifiableMap(slices);
    }

    /** Additional pair semantics require explicit original-ELF ABI evidence. */
    public static TargetRegisterMap forElf(String target, ElfImage elf, BooleanSupplier cancelled)
            throws IOException {
        TargetRegisterMap ordinary = forTarget(target);
        if ((target.equals("arm") || target.equals("arm32")) && elf.machine() == 40 && !elf.is64Bit() &&
                elf.byteOrder() == ByteOrder.BIG_ENDIAN && (elf.flags() & 0xffc00000L) == 0x05800000L) {
            // Pinned LEBE languages reuse ARM*_le.sla physical register layout,
            // despite their big-endian data override. Numeric S-register halves
            // still have the AADWARF32 meaning: even low, odd high in Dn.
            var slices = new LinkedHashMap<String, RegisterSlice>();
            for (int index = 0; index < 32; index++) {
                slices.put("s" + index, new RegisterSlice("d" + index / 2, 64, (index % 2) * 4,
                    32, (index % 2) * 32));
            }
            return new TargetRegisterMap(target, ordinary.provenance() + "; EABI5 BE8 LEBE physical slices",
                ordinary.dwarfNumbers(), ordinary.registerPairs(), slices, ByteOrder.LITTLE_ENDIAN);
        }
        if (!target.equals("mips") && !target.equals("mipsel")) {
            return ordinary;
        }
        boolean bigEndian = elf.byteOrder() == ByteOrder.BIG_ENDIAN;
        if (!target.equals(bigEndian ? "mips" : "mipsel") ||
                !MipsAbiFlags.observe(elf, cancelled).fp32PairContract()) {
            return ordinary;
        }
        Map<String, List<PairPiece>> pairs = new LinkedHashMap<>();
        for (int first = 0; first < 32; first += 2) {
            PairPiece low = new PairPiece("f" + first, 0, 32);
            PairPiece high = new PairPiece("f" + (first + 1), 32, 32);
            pairs.put("f" + first + "_" + (first + 1),
                bigEndian ? List.of(high, low) : List.of(low, high));
        }
        return new TargetRegisterMap(target, ordinary.provenance() +
            "; explicit ELF32 O32 MIPS32r2 FP32 ABI record; paired FPR children", ordinary.dwarfNumbers(), pairs);
    }

    /**
     * Explicit firmware FPU selection: AADWARF32 D registers 256+n remain only
     * for n below the selected bank size. Storage in a register the selected
     * core lacks is then omitted, never described.
     */
    public TargetRegisterMap withArmVfpBank(int doubleRegisters, String basis) {
        if (!(target.equals("arm") || target.equals("arm32")) || doubleRegisters < 0 ||
                doubleRegisters > 32 || basis == null || basis.isBlank()) {
            throw new IllegalArgumentException("invalid ARM floating-point register bank selection");
        }
        var numbers = new LinkedHashMap<String, Integer>();
        dwarfNumbers.forEach((name, number) -> {
            if (number < 256 || number >= 288 || number - 256 < doubleRegisters) numbers.put(name, number);
        });
        var pairs = new LinkedHashMap<String, List<PairPiece>>();
        registerPairs.forEach((name, pieces) -> {
            if (pieces.stream().allMatch(piece -> numbers.containsKey(piece.registerName()))) pairs.put(name, pieces);
        });
        var slices = new LinkedHashMap<String, RegisterSlice>();
        registerSlices.forEach((name, slice) -> {
            if (numbers.containsKey(slice.parent())) slices.put(name, slice);
        });
        return new TargetRegisterMap(target, provenance + "; " + basis, numbers, pairs, slices,
            registerStorageByteOrder);
    }

    public static TargetRegisterMap forTarget(String target) {
        return switch (target) {
            case "x86" -> x86_32();
            case "x86_64" -> x86_64();
            case "aarch64" -> aarch64();
            case "arm", "arm32" -> arm32();
            case "mips", "mipsel", "mips64", "mips64el" -> mips(target);
            case "riscv32", "riscv64" -> riscv(target);
            default -> throw new IllegalArgumentException(
                "no audited DWARF register map for target " + target);
        };
    }

    public Storage register(String ghidraName, int valueBitOffset, int bitSize) {
        Integer dwarfNumber = dwarfNumbers.get(ghidraName);
        if (dwarfNumber == null) {
            return unavailable(ghidraName);
        }
        return new RegisterStorage(new DwarfRegister(ghidraName, dwarfNumber,
            lowBytePieceBits(dwarfNumber)),
            valueBitOffset, bitSize);
    }

    /**
     * DW_OP_piece leaves partial-register placement to the ABI. Only the
     * validated AMD64/AAPCS64 general-register profiles opt into low-bit byte
     * pieces; other mappings retain explicit DW_OP_bit_piece offsets.
     */
    private int lowBytePieceBits(int dwarfNumber) {
        return switch (target) {
            case "x86_64" -> dwarfNumber <= 15 ? 64 : 0;
            case "aarch64" -> dwarfNumber <= 31 ? 64 : 0;
            default -> 0;
        };
    }

    public Storage registerRelative(String ghidraName, long byteOffset) {
        Integer dwarfNumber = dwarfNumbers.get(ghidraName);
        if (dwarfNumber == null) {
            return unavailable(ghidraName);
        }
        return new RegisterRelativeStorage(
            new DwarfRegister(ghidraName, dwarfNumber, lowBytePieceBits(dwarfNumber)), byteOffset);
    }

    private UnavailableStorage unavailable(String ghidraName) {
        String display = ghidraName == null ? "<null>" : ghidraName;
        return new UnavailableStorage(OmissionReason.UNMAPPED_REGISTER,
            "target " + target + " has no audited DWARF mapping for Ghidra register " +
                display);
    }

    private static TargetRegisterMap x86_32() {
        Map<String, Integer> result = new LinkedHashMap<>();
        String[] general = { "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP", "eflags" };
        for (int index = 0; index < general.length; index++) {
            put(result, index, general[index]);
        }
        putRange(result, 21, 8, "XMM", 0);
        return new TargetRegisterMap("x86",
            GHIDRA_MAPPING_ROOT + "Processors/x86/data/languages/x86.dwarf; general and XMM registers", result);
    }

    private static TargetRegisterMap x86_64() {
        Map<String, Integer> result = new LinkedHashMap<>();
        put(result, 0, "RAX");
        put(result, 1, "RDX");
        put(result, 2, "RCX");
        put(result, 3, "RBX");
        put(result, 4, "RSI");
        put(result, 5, "RDI");
        put(result, 6, "RBP");
        put(result, 7, "RSP");
        putRange(result, 8, 8, "R");
        put(result, 16, "RIP");
        putRange(result, 17, 16, "XMM", 0);
        putRange(result, 33, 8, "ST", 0);
        putRange(result, 41, 8, "MM", 0);
        put(result, 49, "rflags");
        put(result, 50, "ES");
        put(result, 51, "CS");
        put(result, 52, "SS");
        put(result, 53, "DS");
        put(result, 54, "FS");
        put(result, 55, "GS");
        put(result, 62, "TR");
        put(result, 63, "LDTR");
        put(result, 64, "MXCSR");
        return new TargetRegisterMap("x86_64",
            GHIDRA_MAPPING_ROOT + "Processors/x86/data/languages/x86-64.dwarf", result);
    }

    private static TargetRegisterMap aarch64() {
        Map<String, Integer> result = new LinkedHashMap<>();
        putRange(result, 0, 31, "x", 0);
        put(result, 31, "sp");
        putRange(result, 64, 32, "q", 0);
        return new TargetRegisterMap("aarch64",
            GHIDRA_MAPPING_ROOT + "Processors/AARCH64/data/languages/AARCH64.dwarf",
            result);
    }

    private static TargetRegisterMap arm32() {
        Map<String, Integer> result = new LinkedHashMap<>();
        putRange(result, 0, 13, "r", 0);
        put(result, 13, "sp");
        put(result, 14, "lr");
        put(result, 15, "pc");
        // AADWARF32 assigns no number to CPSR or the floating-point status
        // registers. GDB interprets 16 and 17 as the legacy FPA registers f0 and f1.
        // Arm's DWARF ABI describes scalar single-precision slices through
        // canonical double-precision registers; 64..95 are legacy numbering.
        putRange(result, 256, 32, "d", 0);
        return new TargetRegisterMap("arm",
            GHIDRA_MAPPING_ROOT + "Processors/ARM/data/languages/ARMneon.dwarf; " +
                "canonical D-register subset: ARM AADWARF32 2025Q4",
            result);
    }

    private static TargetRegisterMap mips(String target) {
        Map<String, Integer> result = new LinkedHashMap<>();
        String[] lowRegisters = { "zero", "at", "v0", "v1" };
        for (int index = 0; index < lowRegisters.length; index++) {
            put(result, index, lowRegisters[index]);
        }
        putRange(result, 4, 4, "a", 0);
        putRange(result, 8, 8, "t", 0);
        putRange(result, 16, 8, "s", 0);
        put(result, 24, "t8");
        put(result, 25, "t9");
        put(result, 26, "k0");
        put(result, 27, "k1");
        put(result, 28, "gp");
        put(result, 29, "sp");
        put(result, 30, "s8");
        put(result, 31, "ra");
        putRange(result, 32, 32, "f", 0);
        return new TargetRegisterMap(target,
            GHIDRA_MAPPING_ROOT + "Processors/MIPS/data/languages/mips.dwarf", result);
    }

    /**
     * RISC-V psABI DWARF numbering: x0-x31 are 0-31 and f0-f31 are 32-63.
     * Ghidra names the same registers by their ABI mnemonics. Vector and CSR
     * numbers are deliberately absent until a profile validates them.
     */
    private static TargetRegisterMap riscv(String target) {
        Map<String, Integer> result = new LinkedHashMap<>();
        String[] fixed = { "zero", "ra", "sp", "gp", "tp" };
        for (int index = 0; index < fixed.length; index++) {
            put(result, index, fixed[index]);
        }
        putRange(result, 5, 3, "t", 0);
        put(result, 8, "s0");
        put(result, 9, "s1");
        putRange(result, 10, 8, "a", 0);
        putRange(result, 18, 10, "s", 2);
        putRange(result, 28, 4, "t", 3);
        putRange(result, 32, 8, "ft", 0);
        put(result, 40, "fs0");
        put(result, 41, "fs1");
        putRange(result, 42, 8, "fa", 0);
        putRange(result, 50, 10, "fs", 2);
        putRange(result, 60, 4, "ft", 8);
        String resource = target.equals("riscv32") ? "riscv32.dwarf" : "riscv64.dwarf";
        return new TargetRegisterMap(target,
            GHIDRA_MAPPING_ROOT + "Processors/RISCV/data/languages/" + resource +
                "; RISC-V ELF psABI DWARF register numbers", result);
    }

    private static void putRange(Map<String, Integer> result, int dwarfStart,
            int count, String prefix) {
        putRange(result, dwarfStart, count, prefix, dwarfStart);
    }

    private static void putRange(Map<String, Integer> result, int dwarfStart,
            int count, String prefix, int nameStart) {
        for (int index = 0; index < count; index++) {
            put(result, dwarfStart + index, prefix + (nameStart + index));
        }
    }

    private static void put(Map<String, Integer> result, int dwarfNumber,
            String ghidraName) {
        if (result.put(ghidraName, dwarfNumber) != null) {
            throw new IllegalStateException("duplicate register " + ghidraName);
        }
    }
}
