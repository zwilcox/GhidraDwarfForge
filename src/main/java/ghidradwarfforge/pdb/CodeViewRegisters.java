package ghidradwarfforge.pdb;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalInt;

/**
 * CodeView register numbers by machine, keyed by a register's canonical name in the
 * machine's Ghidra language and the bits a value occupies. The numbers are cvconst.h's
 * {@code CV_REG_*}, {@code CV_AMD64_*} and {@code CV_ARM64_*} values, as LLVM 18's
 * {@code CodeViewRegisters.def} also lists them. Like clang, a scalar in the low bits of a
 * vector register uses the whole vector register: its type says how many bits to read.
 *
 * <p>The canonical names are Ghidra 12.2's: on x86 and x86-64 ({@code ia.sinc}) the widest
 * general purpose register and {@code ZMMn} for the vector registers; on AArch64
 * ({@code AARCH64instructions.sinc}) {@code xn}, {@code xzr} and {@code sp}, and {@code zn}
 * for the vector registers.
 */
public final class CodeViewRegisters {
    static final int I386 = 0x014c;
    static final int AMD64 = 0x8664;
    static final int ARM64 = 0xaa64;

    /** For each general purpose register: its 64-, 32- and 16-bit and low and high byte numbers. */
    private static final Object[][] AMD64_GENERAL = {
        {"RAX", 328, 17, 9, 1, 5},
        {"RBX", 329, 20, 12, 4, 8},
        {"RCX", 330, 18, 10, 2, 6},
        {"RDX", 331, 19, 11, 3, 7},
        {"RSI", 332, 23, 15, 324, 0},
        {"RDI", 333, 24, 16, 325, 0},
        {"RBP", 334, 22, 14, 326, 0},
        {"RSP", 335, 21, 13, 327, 0},
    };
    private static final int AMD64_R8 = 336;
    private static final int AMD64_R8B = 344;
    private static final int AMD64_R8W = 352;
    private static final int AMD64_R8D = 360;
    private static final int AMD64_ST0 = 128;
    private static final int AMD64_XMM0 = 154;
    private static final int AMD64_XMM8 = 252;
    private static final int AMD64_YMM0 = 368;

    /** For each x86 general purpose register: its 32- and 16-bit and low and high byte numbers. */
    private static final Object[][] X86_GENERAL = {
        {"EAX", 17, 9, 1, 5},
        {"ECX", 18, 10, 2, 6},
        {"EDX", 19, 11, 3, 7},
        {"EBX", 20, 12, 4, 8},
        {"ESP", 21, 13, 0, 0},
        {"EBP", 22, 14, 0, 0},
        {"ESI", 23, 15, 0, 0},
        {"EDI", 24, 16, 0, 0},
    };
    private static final int X86_ST0 = 128;
    private static final int X86_XMM0 = 154;

    private static final int ARM64_W0 = 10;
    private static final int ARM64_WZR = 41;
    /** X29 and X30 follow X28; LLVM names them FP and LR. */
    private static final int ARM64_X0 = 50;
    private static final int ARM64_SP = 81;
    private static final int ARM64_ZR = 82;
    private static final int ARM64_S0 = 100;
    private static final int ARM64_D0 = 140;
    private static final int ARM64_Q0 = 180;
    private static final int ARM64_B0 = 230;
    private static final int ARM64_H0 = 270;

    private static final Map<String, Encoding> AMD64_TABLE = amd64();
    private static final Map<String, Encoding> X86_TABLE = x86();
    private static final Map<String, Encoding> ARM64_TABLE = arm64();

    /** A CodeView register number and the width of that register in bits. */
    private record Encoding(int number, int bits) {
    }

    private CodeViewRegisters() {
    }

    /**
     * The CodeView number of the register bits on the COFF machine, or empty when the writer
     * can't express them, so a caller can report the location instead of writing it. The
     * writer uses the same lookup and rejects content whose registers it can't express.
     */
    public static OptionalInt find(int machine, PdbContent.Register register) {
        Encoding encoding = encoding(machine, register);
        return encoding == null ? OptionalInt.empty() : OptionalInt.of(encoding.number());
    }

    /**
     * The width in bits of the CodeView register that {@link #find} selects, or empty when it
     * selects none. It exceeds the slice's own size when the slice has no register of its own,
     * such as a scalar in the low bits of an XMM register; a debugger then reads only as much
     * as the variable's type, or for a piece the member's extent, allows.
     */
    public static OptionalInt bits(int machine, PdbContent.Register register) {
        Encoding encoding = encoding(machine, register);
        return encoding == null ? OptionalInt.empty() : OptionalInt.of(encoding.bits());
    }

    /**
     * The CodeView number of the register bits on the machine.
     *
     * @throws IllegalArgumentException when the machine has no table or the table has no such
     *     register bits
     */
    static int number(int machine, PdbContent.Register register) {
        return find(machine, register).orElseThrow(() -> new IllegalArgumentException(String.format(
            "no CodeView register for bits %d+%d of %s on machine 0x%04x", register.bitOffset(), register.bitSize(),
            register.name(), machine)));
    }

    /**
     * Whether the writer gives a whole-function local the single record MSVC writes for it
     * on the machine: x86 and x64. ARM64 cdb shows no variable for an {@code S_REGREL32}
     * from {@code sp} (hosted run 47724170977), so there a local keeps {@code S_LOCAL} and
     * its range, as clang writes it.
     */
    static boolean wholeFunctionRecords(int machine) {
        return machine == I386 || machine == AMD64;
    }

    /**
     * Whether {@code S_BPREL32} can hold a location measured from {@code base} on the
     * machine. The record's offset is from the frame pointer, which on x86 is EBP, the base
     * {@link PdbContent.FrameBase#FRAME_POINTER} names there; MSVC writes the record for EBP
     * frames. Elsewhere the writer names the register, in {@code S_REGREL32}.
     */
    static boolean framePointerRecord(int machine, PdbContent.FrameBase base) {
        return machine == I386 && base == PdbContent.FrameBase.FRAME_POINTER;
    }

    private static Encoding encoding(int machine, PdbContent.Register register) {
        Map<String, Encoding> table = switch (machine) {
            case I386 -> X86_TABLE;
            case AMD64 -> AMD64_TABLE;
            case ARM64 -> ARM64_TABLE;
            default -> Map.of();
        };
        return table.get(key(register.name(), register.bitOffset(), register.bitSize()));
    }

    private static String key(String name, int bitOffset, int bitSize) {
        return name + ":" + bitOffset + ":" + bitSize;
    }

    /** Adds a slice whose CodeView register is exactly the slice. */
    private static void exact(Map<String, Encoding> table, String name, int bitOffset, int bitSize, int number) {
        table.put(key(name, bitOffset, bitSize), new Encoding(number, bitSize));
    }

    private static Map<String, Encoding> amd64() {
        Map<String, Encoding> table = new HashMap<>();
        for (Object[] row : AMD64_GENERAL) {
            String name = (String) row[0];
            exact(table, name, 0, 64, (Integer) row[1]);
            exact(table, name, 0, 32, (Integer) row[2]);
            exact(table, name, 0, 16, (Integer) row[3]);
            exact(table, name, 0, 8, (Integer) row[4]);
            if ((Integer) row[5] != 0) {
                exact(table, name, 8, 8, (Integer) row[5]);
            }
        }
        for (int index = 0; index < 8; index++) {
            String name = "R" + (8 + index);
            exact(table, name, 0, 64, AMD64_R8 + index);
            exact(table, name, 0, 32, AMD64_R8D + index);
            exact(table, name, 0, 16, AMD64_R8W + index);
            exact(table, name, 0, 8, AMD64_R8B + index);
        }
        for (int index = 0; index < 8; index++) {
            exact(table, "ST" + index, 0, 80, AMD64_ST0 + index);
        }
        for (int index = 0; index < 16; index++) {
            int xmm = index < 8 ? AMD64_XMM0 + index : AMD64_XMM8 + index - 8;
            // Ghidra's x86-64 language nests XMMn in YMMn and, with AVX-512, in ZMMn. Scalars
            // in the low bits use the whole XMM register, as clang writes them.
            for (String base : new String[] {"XMM" + index, "YMM" + index, "ZMM" + index}) {
                for (int bits : new int[] {32, 64, 128}) {
                    table.put(key(base, 0, bits), new Encoding(xmm, 128));
                }
            }
            exact(table, "YMM" + index, 0, 256, AMD64_YMM0 + index);
            table.put(key("ZMM" + index, 0, 256), new Encoding(AMD64_YMM0 + index, 256));
        }
        return Map.copyOf(table);
    }

    private static Map<String, Encoding> x86() {
        Map<String, Encoding> table = new HashMap<>();
        for (Object[] row : X86_GENERAL) {
            String name = (String) row[0];
            exact(table, name, 0, 32, (Integer) row[1]);
            exact(table, name, 0, 16, (Integer) row[2]);
            if ((Integer) row[3] != 0) {
                exact(table, name, 0, 8, (Integer) row[3]);
                exact(table, name, 8, 8, (Integer) row[4]);
            }
        }
        for (int index = 0; index < 8; index++) {
            exact(table, "ST" + index, 0, 80, X86_ST0 + index);
            // Ghidra nests XMMn in YMMn and ZMMn in 32-bit mode too. CodeView numbers only
            // XMM0 to XMM7 for x86, and LLVM lists no x86 YMM registers.
            for (String base : new String[] {"XMM" + index, "YMM" + index, "ZMM" + index}) {
                for (int bits : new int[] {32, 64, 128}) {
                    table.put(key(base, 0, bits), new Encoding(X86_XMM0 + index, 128));
                }
            }
        }
        return Map.copyOf(table);
    }

    private static Map<String, Encoding> arm64() {
        Map<String, Encoding> table = new HashMap<>();
        for (int index = 0; index <= 30; index++) {
            String name = "x" + index;
            exact(table, name, 0, 64, ARM64_X0 + index);
            exact(table, name, 0, 32, ARM64_W0 + index);
        }
        exact(table, "xzr", 0, 64, ARM64_ZR);
        exact(table, "xzr", 0, 32, ARM64_WZR);
        // CodeView has no number for WSP.
        exact(table, "sp", 0, 64, ARM64_SP);
        for (int index = 0; index < 32; index++) {
            // Ghidra's qn, dn, sn, hn and bn are the low bits of the scalable vector register zn.
            String name = "z" + index;
            exact(table, name, 0, 128, ARM64_Q0 + index);
            exact(table, name, 0, 64, ARM64_D0 + index);
            exact(table, name, 0, 32, ARM64_S0 + index);
            exact(table, name, 0, 16, ARM64_H0 + index);
            exact(table, name, 0, 8, ARM64_B0 + index);
        }
        return Map.copyOf(table);
    }
}
