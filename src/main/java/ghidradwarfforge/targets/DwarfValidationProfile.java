package ghidradwarfforge.targets;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.Map;

/** Target-specific ELF relocation and call-frame encodings consumed by the independent checker. */
public final class DwarfValidationProfile {
    private DwarfValidationProfile() {}

    /** AADWARF64 call-frame augmentations B (return-address B-key) and G (tagged stack). */
    public static boolean hasAarch64FrameMarkers(int machine) { return machine == 183; }

    public static boolean hasWideFrameAdvance(int machine) { return machine == 8; } // DW_CFA_MIPS_advance_loc8

    /** GNU MIPS CIEs select $sp with DW_CFA_def_cfa_register and an implicit zero offset. */
    public static boolean startsCfaWithStackRegister(int machine, int register) {
        return machine == 8 && register == 29;
    }

    public static boolean hasRegisterWindowSave(int machine) {
        return machine == 2 || machine == 18 || machine == 43; // SPARC, SPARC32PLUS and SPARCV9
    }

    public static boolean hasReturnAddressSigning(int machine) { return machine == 183; } // DW_CFA_AARCH64_negate_ra_state

    public static boolean hasMixedEndianRelocationInfo(int machine, boolean wide, ByteOrder order) {
        return machine == 8 && wide && order == ByteOrder.LITTLE_ENDIAN;
    }

    // Each map pairs the ABI relocation number with its field width in bytes. Zero bytes
    // denotes a linker marker which leaves the underlying field unchanged.
    private static final Map<Integer, Integer> WORD = Map.of(0, 0, 1, 4);
    private static final Map<Integer, Integer> WORD_OR_QUAD = Map.of(0, 0, 1, 4, 2, 8);
    private static final Map<Integer, Integer> SPARC = Map.of(0, 0, 3, 4, 23, 4, 32, 8, 54, 8);
    private static final Map<Integer, Integer> BPF = Map.of(0, 0, 1, 8, 10, 4);
    private static final Map<Integer, Integer> AARCH64 = Map.of(0, 0, 257, 8, 258, 4, 259, 2);
    private static final Map<Integer, Integer> IA64_LE = Map.of(0, 0, 0x25, 4, 0x27, 8);
    private static final Map<Integer, Integer> IA64_BE = Map.of(0, 0, 0x24, 4, 0x26, 8);
    private static final Map<Integer, Map<Integer, Integer>> ABSOLUTE_FIELDS = Map.ofEntries(
        Map.entry(2, SPARC), Map.entry(18, SPARC), Map.entry(43, SPARC),
        Map.entry(3, Map.of(0, 0, 1, 4, 20, 2, 22, 1)),               // i386
        Map.entry(4, Map.of(0, 0, 1, 4, 2, 2, 3, 1)),                 // M68K
        Map.entry(8, Map.of(0, 0, 1, 2, 2, 4, 18, 8)),                // MIPS
        Map.entry(15, WORD), Map.entry(20, WORD), Map.entry(42, WORD), Map.entry(252, WORD),
        Map.entry(21, Map.of(0, 0, 1, 4, 38, 8)),                      // PowerPC64
        Map.entry(22, Map.of(0, 0, 1, 1, 3, 2, 4, 4, 22, 8)),          // s390
        Map.entry(40, Map.of(0, 0, 2, 4)),                            // ARM
        Map.entry(62, Map.of(0, 0, 1, 8, 10, 4, 12, 2, 14, 1)),        // x86-64
        Map.entry(83, Map.of(0, 0, 1, 4, 4, 2)),                      // AVR
        Map.entry(94, Map.of(0, 0, 1, 4, 64, 4)),                     // Xtensa
        Map.entry(105, Map.of(0, 0, 1, 4, 5, 2)),                     // MSP430
        Map.entry(133, Map.of(0x0d, 4, 0x19, 2)),                     // SHARC
        Map.entry(164, Map.of(0, 0, 6, 4)),                           // Hexagon
        Map.entry(175, Map.of(112, 0, 0, 4, 50, 8)),                  // Elbrus
        Map.entry(243, WORD_OR_QUAD), Map.entry(258, WORD_OR_QUAD), Map.entry(0x9026, WORD_OR_QUAD),
        Map.entry(247, BPF), Map.entry(263, BPF));

    // Plain signed PC-relative data fields used by ELF unwind tables.
    private static final Map<Integer, Map<Integer, Integer>> FRAME_PC_FIELDS = Map.of(
        3, Map.of(2, 4, 21, 2, 23, 1),              // i386: PC32, PC16, PC8
        20, Map.of(26, 4),                           // R_PPC_REL32
        21, Map.of(26, 4),                           // R_PPC64_REL32
        22, Map.of(5, 4),                            // R_390_PC32
        243, Map.of(57, 4),                          // R_RISCV_32_PCREL
        62, Map.of(2, 4, 13, 2, 15, 1, 24, 8),     // x86-64: PC32, PC16, PC8, PC64
        40, Map.of(3, 4, 56, 4),                    // ARM: REL32, REL32_NOI
        183, Map.of(260, 8, 261, 4, 262, 2));       // AArch64: PREL64, PREL32, PREL16

    public static int frameRelativeWidth(int machine, int type) {
        return FRAME_PC_FIELDS.getOrDefault(machine, Map.of()).getOrDefault(type, 0);
    }

    /** Width of an ordinary absolute relocation, zero for a marker, or -1 for an unsupported type. */
    public static int relocationWidth(int machine, boolean wide, ByteOrder order, int type) {
        if (machine == 94 && ((type >= 17 && type <= 19) || (type >= 57 && type <= 63))) return 0;
        var fields = switch (machine) {
            case 183 -> wide ? AARCH64 : WORD;
            case 50 -> order == ByteOrder.LITTLE_ENDIAN ? IA64_LE : IA64_BE;
            default -> ABSOLUTE_FIELDS.get(machine);
        };
        return fields == null ? -1 : fields.getOrDefault(type, -1);
    }

    /** The AMD64 LP64 and ILP32 psABIs both mandate explicit addends for ordinary ELF relocation tables. */
    public static boolean requiresRela(int machine) { return machine == 62; }

    /** R_MIPS_16 relocates the low signed halfword of a four-byte storage unit. */
    public static boolean usesSignedLowHalfword(int machine, int type) { return machine == 8 && type == 1; }

    public static long relocateSignedLowHalfword(boolean wide, long symbol, long addend, long stored) throws IOException {
        // MIPS64 computes in a 64-bit word. MIPS32 sign-extends st_value before adding.
        long result = (wide ? symbol : (int)symbol) + addend + stored;
        if (result != (short)result) throw new IOException("absolute ELF relocation exceeds operand width");
        return Short.toUnsignedLong((short)result);
    }

    /** Full 64-bit writes and the tested modulo-word relocations in the i386, ARM and MIPS ABIs. */
    public static boolean wrapsAbsoluteWord(int machine, int type, int width) {
        return width == 8 || (machine == 3 && type == 1) || ((machine == 40 || machine == 8) && type == 2);
    }

    /** These checked fields admit results representable as either signed or unsigned integers. */
    public static boolean admitsSignedAbsolute(int machine, int type) {
        return (machine == 3 && (type == 20 || type == 22)) ||
            (machine == 62 && (type == 12 || type == 14)) ||
            (machine == 183 && (type == 258 || type == 259));
    }

    public static boolean inPlaceAddend(int machine, int type) { return machine == 94 && type == 1; }
}
