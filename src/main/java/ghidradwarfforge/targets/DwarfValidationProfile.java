package ghidradwarfforge.targets;

import java.nio.ByteOrder;

/** Target-specific ELF relocation and call-frame encodings consumed by the independent checker. */
public final class DwarfValidationProfile {
    private DwarfValidationProfile() {}

    public static boolean hasWideFrameAdvance(int machine) { return machine == 8; } // DW_CFA_MIPS_advance_loc8

    public static boolean hasRegisterWindowSave(int machine) {
        return machine == 2 || machine == 18 || machine == 43; // SPARC, SPARC32PLUS and SPARCV9
    }

    public static boolean hasReturnAddressSigning(int machine) { return machine == 183; } // DW_CFA_AARCH64_negate_ra_state

    public static boolean hasMixedEndianRelocationInfo(int machine, boolean wide, ByteOrder order) {
        return machine == 8 && wide && order == ByteOrder.LITTLE_ENDIAN;
    }

    public enum RelocationKind { NONE, ABSOLUTE, UNSUPPORTED }

    /** Only ordinary integer fields can be relocated by adding the symbol value to the addend. */
    public static RelocationKind relocation(int machine, boolean wide, ByteOrder order, int type) {
        boolean absolute;
        switch (machine) {
            case 3 -> absolute = type == 1 || type == 20 || type == 22; // i386
            case 62 -> absolute = type == 1 || type == 10 || type == 12 || type == 14; // x86-64, unsigned fields
            case 40 -> absolute = type == 2; // ARM
            case 183 -> absolute = wide ? type >= 257 && type <= 259 : type == 1; // AArch64
            case 8 -> absolute = type == 1 || type == 2 || type == 18; // MIPS
            case 4 -> absolute = type >= 1 && type <= 3; // M68K
            case 2, 18, 43 -> absolute = type == 3 || type == 23 || type == 32 || type == 54; // SPARC variants
            case 15, 20, 42, 252 -> absolute = type == 1; // PA-RISC, PowerPC, SuperH, C-SKY
            case 21 -> absolute = type == 1 || type == 38; // PowerPC64
            case 22 -> absolute = type == 1 || type == 3 || type == 4 || type == 22; // s390
            case 50 -> absolute = order == ByteOrder.LITTLE_ENDIAN ? // IA-64 DIR32/64 LSB or MSB
                type == 0x25 || type == 0x27 : type == 0x24 || type == 0x26;
            case 83 -> absolute = type == 1 || type == 4; // AVR
            case 94 -> {
                // Xtensa linker relaxation markers preserve the value already stored in the field.
                if ((type >= 17 && type <= 19) || (type >= 57 && type <= 63)) return RelocationKind.NONE;
                absolute = type == 1 || type == 64;
            }
            case 105 -> absolute = type == 1 || type == 5; // MSP430
            case 133 -> { // SHARC ADDR_VAR and ADDR_VAR16 are contiguous data fields.
                return type == 0x0d || type == 0x19 ? RelocationKind.ABSOLUTE : RelocationKind.UNSUPPORTED;
            }
            case 164 -> absolute = type == 6; // Hexagon
            case 175 -> { // Elbrus uses zero for 32_ABS and 112 for NONE.
                if (type == 112) return RelocationKind.NONE;
                return type == 0 || type == 50 ? RelocationKind.ABSOLUTE : RelocationKind.UNSUPPORTED;
            }
            case 243, 258, 0x9026 -> absolute = type == 1 || type == 2; // RISC-V, LoongArch, Alpha
            case 247, 263 -> absolute = type == 1 || type == 10; // BPF, SBF
            default -> { return RelocationKind.UNSUPPORTED; }
        }
        if (type == 0) return RelocationKind.NONE;
        return absolute ? RelocationKind.ABSOLUTE : RelocationKind.UNSUPPORTED;
    }

    public static boolean inPlaceAddend(int machine, int type) { return machine == 94 && type == 1; }
}
