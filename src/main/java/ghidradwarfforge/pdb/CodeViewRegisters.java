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

    private static final Map<String, Integer> AMD64_TABLE = amd64();

    private CodeViewRegisters() {
    }

    /**
     * The CodeView number of the register bits on the COFF machine, or empty when the writer
     * can't express them, so a caller can report the location instead of writing it. The
     * writer uses the same lookup and rejects content whose registers it can't express.
     */
    public static OptionalInt find(int machine, PdbContent.Register register) {
        if (machine != AMD64) {
            return OptionalInt.empty();
        }
        Integer number = AMD64_TABLE.get(key(register.name(), register.bitOffset(), register.bitSize()));
        return number == null ? OptionalInt.empty() : OptionalInt.of(number);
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

    private static String key(String name, int bitOffset, int bitSize) {
        return name + ":" + bitOffset + ":" + bitSize;
    }

    private static Map<String, Integer> amd64() {
        Map<String, Integer> table = new HashMap<>();
        for (Object[] row : AMD64_GENERAL) {
            String name = (String) row[0];
            table.put(key(name, 0, 64), (Integer) row[1]);
            table.put(key(name, 0, 32), (Integer) row[2]);
            table.put(key(name, 0, 16), (Integer) row[3]);
            table.put(key(name, 0, 8), (Integer) row[4]);
            if ((Integer) row[5] != 0) {
                table.put(key(name, 8, 8), (Integer) row[5]);
            }
        }
        for (int index = 0; index < 8; index++) {
            String name = "R" + (8 + index);
            table.put(key(name, 0, 64), AMD64_R8 + index);
            table.put(key(name, 0, 32), AMD64_R8D + index);
            table.put(key(name, 0, 16), AMD64_R8W + index);
            table.put(key(name, 0, 8), AMD64_R8B + index);
        }
        for (int index = 0; index < 8; index++) {
            table.put(key("ST" + index, 0, 80), AMD64_ST0 + index);
        }
        for (int index = 0; index < 16; index++) {
            int xmm = index < 8 ? AMD64_XMM0 + index : AMD64_XMM8 + index - 8;
            // Ghidra's x86-64 language nests XMMn in YMMn and, with AVX-512, in ZMMn.
            for (String base : new String[] {"XMM" + index, "YMM" + index, "ZMM" + index}) {
                for (int bits : new int[] {32, 64, 128}) {
                    table.put(key(base, 0, bits), xmm);
                }
            }
            table.put(key("YMM" + index, 0, 256), AMD64_YMM0 + index);
            table.put(key("ZMM" + index, 0, 256), AMD64_YMM0 + index);
        }
        return Map.copyOf(table);
    }
}
