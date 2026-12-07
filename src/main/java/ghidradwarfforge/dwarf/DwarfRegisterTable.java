package ghidradwarfforge.dwarf;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;

/** The audited DWARF register numbers and ABI bit-piece policy for each supported target. */
public record DwarfRegisterTable(String target, String provenance, Map<String, Integer> numbers) {
    private static final String GHIDRA_MAPPING_ROOT =
        "Ghidra 12.2 processor DWARF register mapping: ";

    private static final Map<String, DwarfRegisterTable> TABLES = Map.of(
        "x86", x86_32(), "x86_64", x86_64(), "aarch64", aarch64(), "arm", arm32(),
        "mips", mips("mips"), "mipsel", mips("mipsel"), "mips64", mips("mips64"), "mips64el", mips("mips64el"),
        "riscv32", riscv("riscv32"), "riscv64", riscv("riscv64"));

    public DwarfRegisterTable {
        if (target == null || target.isBlank() || provenance == null || provenance.isBlank() ||
                numbers == null || numbers.isEmpty()) throw new IllegalArgumentException("invalid DWARF register table");
        var sorted = new TreeMap<String, Integer>();
        for (var entry : numbers.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank() || entry.getValue() == null || entry.getValue() < 0) {
                throw new IllegalArgumentException("invalid DWARF register assignment");
            }
            sorted.put(entry.getKey(), entry.getValue());
        }
        numbers = Collections.unmodifiableMap(sorted);
    }

    public record Encoding(int number, int lowBytePieceBits) {
        public Encoding {
            if (number < 0 || lowBytePieceBits < 0 || lowBytePieceBits % Byte.SIZE != 0) {
                throw new IllegalArgumentException("invalid DWARF register or byte-piece contract");
            }
        }
    }

    public static DwarfRegisterTable forTarget(String target) {
        var table = TABLES.get(target.equals("arm32") ? "arm" : target);
        if (table == null) throw new IllegalArgumentException("no audited DWARF register map for target " + target);
        return table;
    }

    /** Return the assignments admitted by this image's register-storage profile. */
    public static Map<String, Integer> numbersFor(TargetRegisterMap profile) {
        var numbers = new TreeMap<>(forTarget(profile.target()).numbers());
        numbers.keySet().retainAll(profile.registerNames());
        return Collections.unmodifiableMap(numbers);
    }

    /** A neutral identity may be known to another backend and absent from the DWARF map. */
    public static Encoding lookup(RegisterIdentity register) {
        var table = TABLES.get(register.target().equals("arm32") ? "arm" : register.target());
        return table == null ? null : table.encoding(register);
    }

    public Encoding encoding(RegisterIdentity register) {
        Integer number = numbers.get(register.ghidraName());
        if (!register.target().equals(target) && !(target.equals("arm") && register.target().equals("arm32"))) return null;
        if (number == null) return null;
        // Validated AMD64 and AAPCS64 general registers support low byte pieces.
        int lowBits = switch (target) {
            case "x86_64" -> number <= 15 ? 64 : 0;
            case "aarch64" -> number <= 31 ? 64 : 0;
            default -> 0;
        };
        return new Encoding(number, lowBits);
    }

    private static DwarfRegisterTable x86_32() {
        Map<String, Integer> result = new LinkedHashMap<>();
        String[] general = { "EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP", "eflags" };
        for (int index = 0; index < general.length; index++) {
            put(result, index, general[index]);
        }
        putRange(result, 21, 8, "XMM", 0);
        return new DwarfRegisterTable("x86",
            GHIDRA_MAPPING_ROOT + "Processors/x86/data/languages/x86.dwarf; general and XMM registers", result);
    }

    private static DwarfRegisterTable x86_64() {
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
        return new DwarfRegisterTable("x86_64",
            GHIDRA_MAPPING_ROOT + "Processors/x86/data/languages/x86-64.dwarf", result);
    }

    private static DwarfRegisterTable aarch64() {
        Map<String, Integer> result = new LinkedHashMap<>();
        putRange(result, 0, 31, "x", 0);
        put(result, 31, "sp");
        putRange(result, 64, 32, "q", 0);
        return new DwarfRegisterTable("aarch64",
            GHIDRA_MAPPING_ROOT + "Processors/AARCH64/data/languages/AARCH64.dwarf",
            result);
    }

    private static DwarfRegisterTable arm32() {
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
        return new DwarfRegisterTable("arm",
            GHIDRA_MAPPING_ROOT + "Processors/ARM/data/languages/ARMneon.dwarf; " +
                "canonical D-register subset: ARM AADWARF32 2025Q4",
            result);
    }

    private static DwarfRegisterTable mips(String target) {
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
        return new DwarfRegisterTable(target,
            GHIDRA_MAPPING_ROOT + "Processors/MIPS/data/languages/mips.dwarf", result);
    }

    /**
     * RISC-V psABI DWARF numbering: x0-x31 are 0-31 and f0-f31 are 32-63.
     * Ghidra names the same registers by their ABI mnemonics. Vector and CSR
     * numbers are deliberately absent until a profile validates them.
     */
    private static DwarfRegisterTable riscv(String target) {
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
        return new DwarfRegisterTable(target,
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
