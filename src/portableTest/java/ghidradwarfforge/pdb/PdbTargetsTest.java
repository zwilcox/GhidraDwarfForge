package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.OptionalInt;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The experimental targets: ARM32, MIPS, PowerPC and SH4. Their register tables, machine
 * types and frame bases. The ARM32 references are clang 16's -O0 and -O2 builds of
 * {@code src/test/pdb/locals/locals.c} for thumbv7, linked by lld 18. No toolchain at hand
 * writes PDBs for the others, so their tables are checked against cvconst.h's numbers.
 */
class PdbTargetsTest {
    private static final Path REFERENCE = Path.of("src/test/pdb/locals");
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HexFormat.of().parseHex("3c5e7a9b1d2f40618293a4b5c6d7e8f9"), 1, 0x9b7a5e3cL);
    private static final long BASE = 0x400000L;
    private static final long TEXT = BASE + 0x1000;
    private static final PdbContent.FrameBase NONE = PdbContent.FrameBase.NONE;
    private static final PdbContent.Data CALLS = new PdbContent.Data("calls", false, BASE + 0x3000, "int");
    private static final int[] EXPERIMENTAL = {CodeViewRegisters.ARMNT, CodeViewRegisters.R4000,
        CodeViewRegisters.POWERPC, CodeViewRegisters.SH4};
    private static final int DBI_STREAM = 3;
    private static final int DBI_MACHINE = 58;

    private static PdbContent.Register register(String name, int bits) {
        return new PdbContent.Register(name, 0, bits);
    }

    private static List<PdbContent.Range> code(long start, long end) {
        return List.of(new PdbContent.Range(TEXT + start, TEXT + end));
    }

    private static PdbContent.Frame frame(long size) {
        return new PdbContent.Frame(size, 0, NONE, NONE);
    }

    private static PdbContent.Procedure procedure(String name, long start, long length, PdbContent.Frame frame,
            PdbContent.Scope scope) {
        return new PdbContent.Procedure(name, true, TEXT + start, length, name, List.of(), frame, scope);
    }

    private static PdbContent.Block block(long start, long end, PdbContent.Scope scope) {
        return new PdbContent.Block(TEXT + start, TEXT + end, scope);
    }

    private static PdbContent.Scope scope(List<PdbContent.Local> locals, PdbContent.Block... blocks) {
        return new PdbContent.Scope(locals, List.of(), List.of(blocks));
    }

    private static PdbContent.Local local(String name, String type, boolean parameter, PdbContent.Location... at) {
        return new PdbContent.Local(name, type, parameter, List.of(at));
    }

    /** A variable at an offset from ARM's stack pointer, over [start, end) of the text section. */
    private static PdbContent.Local stack(String name, String type, boolean parameter, int offset, long start,
            long end) {
        return local(name, type, parameter, new PdbContent.RegisterRelative(register("sp", 32), offset,
            code(start, end)));
    }

    /** clang -O0 on ARM32: every variable at an offset from SP. */
    private static List<PdbContent.Procedure> armOptimizationZero() {
        return List.of(
            procedure("scopes", 0, 122, frame(28), new PdbContent.Scope(
                List.of(stack("count", "int", true, 20, 8, 122), stack("step", "int", true, 24, 8, 122),
                    stack("total", "int", false, 16, 8, 122)),
                List.of(CALLS),
                List.of(block(24, 72, scope(List.of(stack("i", "int", false, 12, 24, 72)),
                        block(38, 64, scope(List.of(stack("total", "int", false, 8, 38, 64)))))),
                    block(72, 104, scope(List.of(stack("i", "int", false, 4, 72, 104)),
                        block(76, 96, scope(List.of(stack("i", "int", false, 0, 76, 96))))))))),
            procedure("split", 122, 34, frame(16), scope(List.of(
                stack("value", "pair", true, 8, 128, 156), stack("copy", "pair", false, 0, 128, 156)))),
            procedure("aligned", 156, 92, frame(96), scope(
                List.of(stack("seed", "int", true, 76, 178, 248), stack("block", "int[8]", false, 32, 178, 248)),
                block(178, 212, scope(List.of(stack("i", "int", false, 28, 178, 212)))))),
            procedure("entry", 248, 72, frame(32), scope(List.of(stack("value", "pair", false, 16, 256, 320)))));
    }

    /** clang -O2 on ARM32: registers, a structure in two registers, and a stack array. */
    private static List<PdbContent.Procedure> armOptimizationTwo() {
        List<PdbContent.Location> pair = List.of(new PdbContent.RegisterPiece(register("r0", 32), 0, code(82, 94)),
            new PdbContent.RegisterPiece(register("r1", 32), 4, code(82, 94)));
        return List.of(
            procedure("scopes", 0, 82, frame(16), new PdbContent.Scope(
                List.of(local("count", "int", true, new PdbContent.InRegister(register("r0", 32), code(0, 72))),
                    local("step", "int", true, new PdbContent.InRegister(register("r1", 32), code(0, 82)))),
                List.of(CALLS),
                List.of(block(70, 76, scope(List.of(local("i", "int", false,
                        new PdbContent.InRegister(register("r1", 32), code(70, 82)))),
                    block(70, 76, scope(List.of(local("i", "int", false,
                        new PdbContent.InRegister(register("r0", 32), code(70, 72))))))))))),
            procedure("split", 82, 12, frame(0), scope(List.of(new PdbContent.Local("value", "pair", true, pair),
                new PdbContent.Local("copy", "pair", false, pair)))),
            procedure("aligned", 96, 112, frame(64), scope(
                List.of(local("seed", "int", true, new PdbContent.InRegister(register("r0", 32), code(96, 180))),
                    stack("block", "int[8]", false, 0, 116, 180)),
                block(116, 150, PdbContent.Scope.EMPTY))),
            procedure("entry", 208, 52, frame(24), PdbContent.Scope.EMPTY));
    }

    private static PdbContent content(int machine, long textSize, long rdataSize, long pdataSize, long relocSize,
            List<PdbContent.Procedure> procedures) {
        List<PdbSection> sections = List.of(PdbSymbolsTest.section(".text", 0x1000, textSize, 0x60000020L),
            PdbSymbolsTest.section(".rdata", 0x2000, rdataSize, 0x40000040L),
            PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L),
            PdbSymbolsTest.section(".pdata", 0x4000, pdataSize, 0x40000040L),
            PdbSymbolsTest.section(".reloc", 0x5000, relocSize, 0x42000040L));
        var module = new PdbContent.Module("locals.obj", "locals.obj", PdbContent.Language.C, procedures, List.of());
        return new PdbContent(IDENTITY, machine, BASE, sections, List.of(module), List.of(), PdbLocalsTest.TYPES);
    }

    private static PdbContent arm(boolean optimized) {
        return optimized ? content(CodeViewRegisters.ARMNT, 0x104, 0xc4, 0x18, 0x14, armOptimizationTwo())
            : content(CodeViewRegisters.ARMNT, 0x140, 0xd0, 0x20, 0x18, armOptimizationZero());
    }

    private static Path write(Path directory, String name, PdbContent content) throws IOException {
        Path pdb = directory.resolve(name);
        Files.write(pdb, PdbWriter.write(content));
        return pdb;
    }

    @Test
    void arm32ProceduresMatchClang(@TempDir Path directory) throws IOException, InterruptedException {
        assertEquals(Files.readString(REFERENCE.resolve("locals-thumbv7-O0.symbols")),
            ProcedureSymbols.of(write(directory, "O0.pdb", arm(false)).toString()));
        assertEquals(Files.readString(REFERENCE.resolve("locals-thumbv7-O2.symbols")),
            ProcedureSymbols.of(write(directory, "O2.pdb", arm(true)).toString()));
    }

    /** A procedure for each experimental target, with a variable in a register, on the stack and in pieces. */
    private static PdbContent sample(int machine, String value, String stackPointer, String low, String high) {
        var variables = scope(List.of(
            local("count", "int", true, new PdbContent.InRegister(register(value, 32), code(0, 16))),
            local("total", "int", false, new PdbContent.RegisterRelative(register(stackPointer, 32), 4, code(4, 16))),
            new PdbContent.Local("value", "pair", false, List.of(
                new PdbContent.RegisterPiece(register(low, 32), 0, code(8, 16)),
                new PdbContent.RegisterPiece(register(high, 32), 4, code(8, 16))))));
        var procedure = new PdbContent.Procedure("scopes", true, TEXT, 16, "scopes", List.of(), frame(8), variables);
        return content(machine, 0x10, 0x10, 0x10, 0x10, List.of(procedure));
    }

    private static PdbContent sample(int machine) {
        return switch (machine) {
            case CodeViewRegisters.ARMNT -> sample(machine, "r0", "sp", "r2", "r3");
            case CodeViewRegisters.R4000 -> sample(machine, "a0", "sp", "v0", "v1");
            case CodeViewRegisters.POWERPC -> sample(machine, "r3", "r1", "r4", "r5");
            case CodeViewRegisters.SH4 -> sample(machine, "r4", "r15", "r0", "r1");
            default -> throw new IllegalArgumentException("not an experimental target");
        };
    }

    /**
     * llvm-pdbutil 18 names the registers of x86, x64, ARM and ARM64 only. It prints another
     * machine's register numbers with x86's names, or as {@code unknown (n)} where x86 has
     * none, such as MIPS's sp, 39. The check reads past those names, and the register table
     * tests check the numbers.
     */
    @Test
    void llvmPdbutilReadsATestPdbForEachTarget(@TempDir Path directory) throws IOException, InterruptedException {
        String[] processors = {"arm nt", "mips", "powerpc 601", "sh4"};
        for (int index = 0; index < EXPERIMENTAL.length; index++) {
            int machine = EXPERIMENTAL[index];
            Path pdb = write(directory, "target.pdb", sample(machine));
            String all = PdbWriterTest.pdbutil("dump", "-all", pdb.toString());
            String unnamed = all.replaceAll("register = unknown \\(\\d+\\),", "register = n,");
            assertFalse(unnamed.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt|unknown).*"),
                PdbWriterTest.brief(all));
            assertTrue(all.contains("machine = " + processors[index] + ", Ver = "), processors[index]);
            var dbi = new MsfReader(Files.readAllBytes(pdb)).stream(DBI_STREAM);
            assertEquals(machine, Short.toUnsignedInt(dbi.getShort(DBI_MACHINE)), processors[index]);
        }
    }

    /** The register names llvm-pdbutil prints for each slice, as {@code S_DEFRANGE_REGISTER} records. */
    private static List<String> registerNames(Path directory, String[][] cases)
            throws IOException, InterruptedException {
        List<PdbContent.Local> locals = new ArrayList<>();
        for (String[] row : cases) {
            locals.add(local("v" + locals.size(), null, false, new PdbContent.InRegister(
                new PdbContent.Register(row[0], Integer.parseInt(row[1]), Integer.parseInt(row[2])), code(0, 4))));
        }
        var procedure = new PdbContent.Procedure("registers", true, TEXT, 4, null, List.of(), null, scope(locals));
        String symbols = ProcedureSymbols.of(write(directory, "registers.pdb",
            content(CodeViewRegisters.ARMNT, 0x10, 0x10, 0x10, 0x10, List.of(procedure))).toString());
        Matcher matcher = Pattern.compile("register = (\\w+),").matcher(symbols);
        List<String> found = new ArrayList<>();
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        return found;
    }

    @Test
    void arm32RegisterTableMatchesLlvmsNames(@TempDir Path directory) throws IOException, InterruptedException {
        String[][] cases = {
            {"r0", "0", "32", "ARM_R0"}, {"r7", "0", "32", "ARM_R7"}, {"r11", "0", "32", "ARM_R11"},
            {"r12", "0", "32", "ARM_R12"}, {"sp", "0", "32", "ARM_SP"}, {"lr", "0", "32", "ARM_LR"},
            {"q0", "0", "32", "ARM_FS0"}, {"q0", "32", "32", "ARM_FS1"}, {"q0", "64", "32", "ARM_FS2"},
            {"q0", "96", "32", "ARM_FS3"}, {"q7", "96", "32", "ARM_FS31"}, {"q0", "0", "64", "ARM_ND0"},
            {"q0", "64", "64", "ARM_ND1"}, {"q8", "0", "64", "ARM_ND16"}, {"q15", "64", "64", "ARM_ND31"},
            {"q0", "0", "128", "ARM_NQ0"}, {"q15", "0", "128", "ARM_NQ15"}};
        assertEquals(Arrays.stream(cases).map(row -> row[3]).toList(), registerNames(directory, cases));
    }

    private static void assertNumbers(int machine, Object[][] rows) {
        for (Object[] row : rows) {
            var slice = new PdbContent.Register((String) row[0], (Integer) row[1], (Integer) row[2]);
            assertEquals(OptionalInt.of((Integer) row[3]), CodeViewRegisters.find(machine, slice),
                row[0] + ":" + row[1] + ":" + row[2]);
            assertEquals(OptionalInt.of((Integer) row[2]), CodeViewRegisters.bits(machine, slice));
        }
    }

    private static void assertMissing(int machine, Object[][] rows) {
        for (Object[] row : rows) {
            var slice = new PdbContent.Register((String) row[0], (Integer) row[1], (Integer) row[2]);
            assertEquals(OptionalInt.empty(), CodeViewRegisters.find(machine, slice),
                row[0] + ":" + row[1] + ":" + row[2]);
        }
    }

    /**
     * MIPS, from cvconst.h's {@code CV_M4_*}: the general purpose registers by their ABI
     * names, and each floating point register, which Ghidra places in an even and odd pair.
     */
    @Test
    void mipsRegisterTableFollowsCvconst() {
        assertNumbers(CodeViewRegisters.R4000, new Object[][] {
            {"zero", 0, 32, 10}, {"at", 0, 32, 11}, {"v0", 0, 32, 12}, {"v1", 0, 32, 13}, {"a0", 0, 32, 14},
            {"a3", 0, 32, 17}, {"t0", 0, 32, 18}, {"t7", 0, 32, 25}, {"s0", 0, 32, 26}, {"s2", 0, 32, 28},
            {"s7", 0, 32, 33}, {"t8", 0, 32, 34}, {"t9", 0, 32, 35}, {"k0", 0, 32, 36}, {"k1", 0, 32, 37},
            {"gp", 0, 32, 38}, {"sp", 0, 32, 39}, {"s8", 0, 32, 40}, {"ra", 0, 32, 41},
            {"f0_1", 0, 32, 60}, {"f0_1", 32, 32, 61}, {"f2_3", 0, 32, 62}, {"f12_13", 32, 32, 73},
            {"f30_31", 0, 32, 90}, {"f30_31", 32, 32, 91}});
        // CodeView numbers no pair of floating point registers, and lo and hi are not variables' homes.
        assertMissing(CodeViewRegisters.R4000, new Object[][] {{"f0_1", 0, 64}, {"ac0", 0, 32}, {"pc", 0, 32},
            {"zero", 0, 16}});
    }

    /** PowerPC, from cvconst.h's {@code CV_PPC_*}: r0 to r31, and f0 to f31 in the high half of vs0 to vs31. */
    @Test
    void powerPcRegisterTableFollowsCvconst() {
        assertNumbers(CodeViewRegisters.POWERPC, new Object[][] {
            {"r0", 0, 32, 1}, {"r1", 0, 32, 2}, {"r3", 0, 32, 4}, {"r31", 0, 32, 32},
            {"vs0", 64, 64, 42}, {"vs1", 64, 64, 43}, {"vs31", 64, 64, 73}});
        assertMissing(CodeViewRegisters.POWERPC, new Object[][] {{"vs0", 0, 128}, {"vs0", 0, 64}, {"vs32", 64, 64},
            {"crall", 0, 8}, {"LR", 0, 32}});
    }

    /**
     * SH4, from cvconst.h's {@code CV_SH3_*} and {@code CV_SH_*}: r0 to r13, r14 as the frame
     * pointer and r15 as the stack pointer, and fr0 to fr15, which Ghidra places in fv0, fv4,
     * fv8 and fv12 with each pair's odd register in the lower bits.
     */
    @Test
    void sh4RegisterTableFollowsCvconst() {
        assertNumbers(CodeViewRegisters.SH4, new Object[][] {
            {"r0", 0, 32, 10}, {"r1", 0, 32, 11}, {"r13", 0, 32, 23}, {"r14", 0, 32, 24}, {"r15", 0, 32, 25},
            {"fv0", 32, 32, 80}, {"fv0", 0, 32, 81}, {"fv0", 96, 32, 82}, {"fv0", 64, 32, 83},
            {"fv4", 32, 32, 84}, {"fv8", 0, 32, 89}, {"fv12", 96, 32, 94}, {"fv12", 64, 32, 95}});
        // CodeView numbers no double precision register, and none of the banked registers.
        assertMissing(CodeViewRegisters.SH4, new Object[][] {{"fv0", 0, 64}, {"fv0", 0, 128}, {"xd0", 0, 32},
            {"R0_BANK", 0, 32}, {"PR", 0, 32}});
    }

    /**
     * ARM, from cvconst.h's {@code CV_ARM_*}: r0 to r12, sp and lr, and the vector registers
     * qn, which hold d(2n) and d(2n+1), and for n below 8 s(4n) to s(4n+3).
     */
    @Test
    void arm32RegisterTableFollowsCvconst() {
        assertNumbers(CodeViewRegisters.ARMNT, new Object[][] {
            {"r0", 0, 32, 10}, {"r12", 0, 32, 22}, {"sp", 0, 32, 23}, {"lr", 0, 32, 24},
            {"q0", 0, 32, 50}, {"q0", 32, 32, 51}, {"q7", 96, 32, 81}, {"q0", 0, 64, 300}, {"q0", 64, 64, 301},
            {"q15", 64, 64, 331}, {"q0", 0, 128, 400}, {"q15", 0, 128, 415}});
        assertMissing(CodeViewRegisters.ARMNT, new Object[][] {{"pc", 0, 32}, {"cpsr", 0, 32}, {"q8", 0, 32},
            {"q15", 96, 32}, {"q0", 32, 64}, {"r0", 0, 16}});
    }

    /** No reference names the registers of a frame base on the experimental targets, so the writer rejects one. */
    @Test
    void experimentalTargetsRejectFrameBases() {
        for (int machine : EXPERIMENTAL) {
            for (var bases : new PdbContent.FrameBase[][] {{PdbContent.FrameBase.STACK_POINTER, NONE},
                    {NONE, PdbContent.FrameBase.FRAME_POINTER}}) {
                var framed = new PdbContent.Procedure("f", true, TEXT, 16, null, List.of(),
                    new PdbContent.Frame(8, 0, bases[0], bases[1]), PdbContent.Scope.EMPTY);
                var exception = assertThrows(IllegalArgumentException.class,
                    () -> PdbWriter.write(content(machine, 0x10, 0x10, 0x10, 0x10, List.of(framed))));
                assertEquals(String.format("f has a frame base, which machine 0x%04x has no register for", machine),
                    exception.getMessage());
            }
            // Without a frame base, a frame-relative location has nothing to be relative to.
            var relative = new PdbContent.Procedure("f", true, TEXT, 16, null, List.of(), frame(8),
                scope(List.of(local("x", "int", false, new PdbContent.FrameRelative(4, code(0, 16))))));
            assertThrows(IllegalArgumentException.class,
                () -> PdbWriter.write(content(machine, 0x10, 0x10, 0x10, 0x10, List.of(relative))));
            assertDoesNotThrow(() -> PdbWriter.write(sample(machine)));
        }
        for (int machine : new int[] {CodeViewRegisters.I386, CodeViewRegisters.AMD64, CodeViewRegisters.ARM64}) {
            assertTrue(CodeViewRegisters.frameBases(machine));
        }
    }
}
