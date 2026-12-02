package ghidradwarfforge.targets;

/** Target-specific ELF relocation and call-frame encodings consumed by the independent checker. */
public final class DwarfValidationProfile {
    private DwarfValidationProfile() {}

    public static boolean hasWideFrameAdvance(int machine) { return machine == 8; } // DW_CFA_MIPS_advance_loc8

    public static boolean hasRegisterWindowSave(int machine) {
        return machine == 2 || machine == 18 || machine == 43; // SPARC, SPARC32PLUS and SPARCV9
    }

    public static boolean hasReturnAddressSigning(int machine) { return machine == 183; } // DW_CFA_AARCH64_negate_ra_state

    public static boolean hasMixedEndianRelocationInfo(int machine, boolean wide, java.nio.ByteOrder order) {
        return machine == 8 && wide && order == java.nio.ByteOrder.LITTLE_ENDIAN;
    }

    public static boolean absolute(int machine, boolean wide, int type) {
        return switch (machine) {
            case 3 -> type == 1 || type == 20 || type == 22; // i386
            case 62 -> type == 1 || type == 10 || type == 11 || type == 12 || type == 14; // x86-64
            case 40 -> type == 2; // ARM
            case 183 -> wide ? type >= 257 && type <= 259 : type == 1; // AArch64
            case 8 -> type == 1 || type == 2 || type == 18; // MIPS
            case 4 -> type >= 1 && type <= 3; // M68K
            case 2, 18, 43 -> type == 3 || type == 23 || type == 32 || type == 54; // SPARC variants
            case 15, 20, 42, 252 -> type == 1; // PA-RISC, PowerPC, SuperH, C-SKY
            case 21 -> type == 1 || type == 38; // PowerPC64
            case 22 -> type == 1 || type == 3 || type == 4 || type == 22; // s390
            case 50 -> type >= 0x24 && type <= 0x27; // IA-64
            case 83 -> type == 1 || type == 4; // AVR
            case 94 -> type == 1 || type == 64; // Xtensa
            case 105 -> type == 1 || type == 5; // MSP430
            case 133 -> (type >= 0x0b && type <= 0x0d) || (type >= 0x10 && type <= 0x14) || type == 0x19; // SHARC
            case 164 -> type == 6; // Hexagon
            case 175 -> type == 0 || type == 50 || type == 51; // Elbrus
            case 243, 258, 0x9026 -> type == 1 || type == 2; // RISC-V, LoongArch, Alpha
            case 247, 263 -> type == 1 || type == 10; // BPF, SBF
            default -> false;
        };
    }

    public static boolean none(int machine, int type) {
        if (machine == 175) return type == 112;
        if (machine == 94 && ((type >= 17 && type <= 19) || (type >= 57 && type <= 63))) return true;
        return type == 0;
    }

    public static boolean inPlaceAddend(int machine, int type) { return machine == 94 && type == 1; }
}
