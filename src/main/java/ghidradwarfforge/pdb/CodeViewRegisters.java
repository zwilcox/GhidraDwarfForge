package ghidradwarfforge.pdb;

import java.util.HashMap;
import java.util.Map;
import java.util.OptionalInt;

/**
 * CodeView register numbers by machine, keyed by a register's canonical name and the bits a
 * value occupies. The numbers are cvconst.h's {@code CV_AMD64_*} values, as LLVM's
 * {@code CodeViewRegisters.def} also lists them. Like clang, a scalar in the low bits of a
 * vector register uses the whole vector register: its type says how many bits to read.
 */
public final class CodeViewRegisters {
    static final int AMD64 = 0x8664;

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

    private static final Map<String, Encoding> AMD64_TABLE = amd64();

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

    private static Encoding encoding(int machine, PdbContent.Register register) {
        return machine == AMD64 ? AMD64_TABLE.get(key(register.name(), register.bitOffset(), register.bitSize()))
            : null;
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
}
