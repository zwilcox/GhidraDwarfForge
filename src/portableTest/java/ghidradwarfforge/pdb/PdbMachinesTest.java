package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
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
import java.util.Map;
import java.util.OptionalInt;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * x86 and ARM64: their register tables, x86 frame data, and procedures with 32-bit
 * addresses. The references are clang 16's -O0 and -O2 builds of
 * {@code src/test/pdb/locals/locals.c} for i686 and aarch64, linked by lld 18. The
 * {@code .symbols} files beside it hold their procedures as {@link ProcedureSymbols} prints
 * them, and the {@code .fpo} files the frame data {@code llvm-pdbutil dump -fpo} prints.
 */
class PdbMachinesTest {
    private static final Path REFERENCE = Path.of("src/test/pdb/locals");
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HexFormat.of().parseHex("0f1e2d3c4b5a69788796a5b4c3d2e1f0"), 1, 0x3c2d1e0fL);
    private static final long X86_BASE = 0x400000L;
    private static final long ARM64_BASE = 0x140000000L;
    private static final PdbContent.FrameBase NONE = PdbContent.FrameBase.NONE;
    private static final PdbContent.FrameBase SP = PdbContent.FrameBase.STACK_POINTER;
    private static final PdbContent.FrameBase FP = PdbContent.FrameBase.FRAME_POINTER;

    /** Addresses in one image, by offset from the start of its text section. */
    private record Image(long base) {
        long text(long offset) {
            return base + 0x1000 + offset;
        }

        List<PdbContent.Range> code(long start, long end) {
            return List.of(new PdbContent.Range(text(start), text(end)));
        }

        PdbContent.Block block(long start, long end, PdbContent.Scope scope) {
            return new PdbContent.Block(text(start), text(end), scope);
        }

        PdbContent.Procedure procedure(String name, long start, long length, PdbContent.Frame frame,
                PdbContent.Scope scope) {
            return new PdbContent.Procedure(name, true, text(start), length, name, List.of(), frame, scope);
        }

        PdbContent.Data calls() {
            return new PdbContent.Data("calls", false, base + 0x3000, "int");
        }
    }

    private static final Image X86 = new Image(X86_BASE);
    private static final Image ARM = new Image(ARM64_BASE);

    private static PdbContent.Register register(String name, int bits) {
        return new PdbContent.Register(name, 0, bits);
    }

    private static PdbContent.Frame frame(long size, long calleeSaved, PdbContent.FrameBase locals,
            PdbContent.FrameBase parameters) {
        return new PdbContent.Frame(size, calleeSaved, locals, parameters);
    }

    private static PdbContent.Local local(String name, String type, boolean parameter, PdbContent.Location... at) {
        return new PdbContent.Local(name, type, parameter, List.of(at));
    }

    private static PdbContent.Scope scope(List<PdbContent.Local> locals, PdbContent.Block... blocks) {
        return new PdbContent.Scope(locals, List.of(), List.of(blocks));
    }

    private static PdbContent.Scope scope(List<PdbContent.Local> locals, PdbContent.Data calls,
            PdbContent.Block... blocks) {
        return new PdbContent.Scope(locals, List.of(calls), List.of(blocks));
    }

    /** A frame-relative variable on x86, over [start, end) of the text section. */
    private static PdbContent.Local x86(String name, String type, boolean parameter, int offset, long start,
            long end) {
        return local(name, type, parameter, new PdbContent.FrameRelative(offset, X86.code(start, end)));
    }

    /** A variable at an offset from ARM64's stack pointer. */
    private static PdbContent.Local arm(String name, String type, boolean parameter, int offset, long start,
            long end) {
        return local(name, type, parameter,
            new PdbContent.RegisterRelative(register("sp", 64), offset, ARM.code(start, end)));
    }

    /** clang -O0 on x86: EBP-relative variables, except a local behind a realigned stack. */
    private static List<PdbContent.Procedure> x86OptimizationZero() {
        return List.of(
            X86.procedure("scopes", 0, 139, frame(24, 0, FP, FP), scope(
                List.of(x86("count", "int", true, 8, 12, 139), x86("step", "int", true, 12, 12, 139),
                    x86("total", "int", false, -4, 12, 139)),
                X86.calls(),
                X86.block(32, 89, scope(List.of(x86("i", "int", false, -8, 32, 89)),
                    X86.block(51, 75, scope(List.of(x86("total", "int", false, -12, 51, 75)))))),
                X86.block(89, 125, scope(List.of(x86("i", "int", false, -16, 89, 125)),
                    X86.block(95, 116, scope(List.of(x86("i", "int", false, -20, 95, 116)))))))),
            X86.procedure("split", 144, 49, frame(20, 0, FP, FP), scope(List.of(
                x86("value", "pair", true, -8, 162, 193), x86("copy", "pair", false, -16, 162, 193)))),
            X86.procedure("aligned", 208, 85, frame(92, 0, SP, FP), scope(
                List.of(x86("seed", "int", true, 8, 220, 293), x86("block", "int[8]", false, -64, 220, 293)),
                X86.block(220, 270, scope(List.of(x86("i", "int", false, -68, 220, 270)))))),
            X86.procedure("entry", 304, 99, frame(28, 0, FP, FP),
                scope(List.of(x86("value", "pair", false, -8, 310, 403)))));
    }

    /**
     * clang -O2 on x86: variables relative to the virtual frame and in registers. clang
     * places {@code split}'s argument in pieces relative to {@code VFRAME}, which the content
     * has no form for, so the comparison leaves {@code split} out.
     */
    private static List<PdbContent.Procedure> x86OptimizationTwo() {
        return List.of(
            X86.procedure("scopes", 0, 71, frame(0, 12, SP, SP), scope(
                List.of(x86("count", "int", true, 4, 3, 71), x86("step", "int", true, 8, 3, 71)),
                X86.calls(),
                X86.block(30, 55, PdbContent.Scope.EMPTY),
                X86.block(55, 63, scope(List.of(local("i", "int", false,
                        new PdbContent.InRegister(register("ESI", 32), X86.code(55, 68)))),
                    X86.block(55, 63, scope(List.of(local("i", "int", false,
                        new PdbContent.InRegister(register("EDI", 32), X86.code(55, 69)))))))))),
            X86.procedure("split", 80, 14, frame(0, 0, NONE, NONE), PdbContent.Scope.EMPTY),
            X86.procedure("aligned", 96, 82, frame(60, 0, SP, FP), scope(
                List.of(x86("seed", "int", true, 8, 105, 178), x86("block", "int[8]", false, -64, 108, 178)),
                X86.block(108, 160, PdbContent.Scope.EMPTY))),
            X86.procedure("entry", 192, 55, frame(0, 8, SP, SP), PdbContent.Scope.EMPTY));
    }

    /** clang -O0 on ARM64: every variable at an offset from SP. */
    private static List<PdbContent.Procedure> armOptimizationZero() {
        return List.of(
            ARM.procedure("scopes", 0, 196, frame(32, 0, NONE, NONE), scope(
                List.of(arm("count", "int", true, 24, 12, 196), arm("step", "int", true, 28, 12, 196),
                    arm("total", "int", false, 20, 12, 196)),
                ARM.calls(),
                ARM.block(32, 120, scope(List.of(arm("i", "int", false, 16, 32, 120)),
                    ARM.block(64, 104, scope(List.of(arm("total", "int", false, 12, 64, 104)))))),
                ARM.block(120, 172, scope(List.of(arm("i", "int", false, 8, 120, 172)),
                    ARM.block(128, 156, scope(List.of(arm("i", "int", false, 4, 128, 156)))))))),
            ARM.procedure("split", 196, 48, frame(16, 0, NONE, NONE), scope(List.of(
                arm("value", "pair", true, 8, 204, 244), arm("copy", "pair", false, 0, 204, 244)))),
            ARM.procedure("aligned", 244, 132, frame(96, 0, NONE, NONE), scope(
                List.of(arm("seed", "int", true, 76, 264, 376), arm("block", "int[8]", false, 32, 264, 376)),
                ARM.block(264, 336, scope(List.of(arm("i", "int", false, 28, 264, 336)))))),
            ARM.procedure("entry", 376, 104, frame(48, 0, NONE, NONE),
                scope(List.of(arm("value", "pair", false, 24, 392, 480)))));
    }

    /** clang -O2 on ARM64: W registers, variables optimized away, and no blocks. */
    private static List<PdbContent.Procedure> armOptimizationTwo() {
        Function<Integer, PdbContent.Register> w = index -> new PdbContent.Register("x" + index, 0, 32);
        return List.of(
            ARM.procedure("scopes", 0, 72, frame(0, 0, NONE, NONE), new PdbContent.Scope(
                List.of(local("count", "int", true, new PdbContent.InRegister(w.apply(0), ARM.code(0, 64))),
                    local("step", "int", true, new PdbContent.InRegister(w.apply(1), ARM.code(0, 72))),
                    local("i", "int", false, new PdbContent.InRegister(w.apply(1), ARM.code(52, 72))),
                    local("i", "int", false, new PdbContent.InRegister(w.apply(0), ARM.code(52, 64)))),
                List.of(ARM.calls()), List.of())),
            ARM.procedure("split", 72, 12, frame(0, 0, NONE, NONE), scope(List.of(
                new PdbContent.Local("value", "pair", true, List.of(), true),
                new PdbContent.Local("copy", "pair", false, List.of(), true)))),
            ARM.procedure("aligned", 84, 100, frame(64, 0, NONE, NONE), scope(List.of(
                local("seed", "int", true, new PdbContent.InRegister(w.apply(0), ARM.code(84, 184))),
                arm("block", "int[8]", false, 0, 108, 184)))),
            ARM.procedure("entry", 184, 68, frame(32, 0, NONE, NONE), PdbContent.Scope.EMPTY));
    }

    // x86 frame data, as clang writes it: rows at each prologue instruction, and a search for
    // the return address until a frame pointer holds the CFA.

    private static final PdbContent.Register EBP = register("EBP", 32);

    private static PdbContent.FrameRow search(long address, PdbContent.SavedRegister... saved) {
        return new PdbContent.FrameRow(address, null, 0, List.of(saved), 0, null);
    }

    private static PdbContent.FrameRow framePointer(long address, PdbContent.Realignment realignment,
            PdbContent.SavedRegister... saved) {
        return new PdbContent.FrameRow(address, EBP, 8, List.of(saved), 0, realignment);
    }

    private static PdbContent.SavedRegister saved(String name, long offset) {
        return new PdbContent.SavedRegister(register(name, 32), offset);
    }

    /** push ebp; mov ebp, esp; and, for {@code aligned}, and esp, -32. */
    private static PdbContent.FrameData ebpFrame(long start, long size, long parameters, long prologue,
            boolean realigned) {
        long at = X86.text(start);
        List<PdbContent.FrameRow> rows = new ArrayList<>(List.of(search(at), search(at + 1, saved("EBP", -8)),
            framePointer(at + 3, null, saved("EBP", -8))));
        if (realigned) {
            rows.add(framePointer(at + 6, new PdbContent.Realignment(8, 32), saved("EBP", -8)));
        }
        return new PdbContent.FrameData(at, size, parameters, at + prologue, rows);
    }

    private static List<PdbContent.FrameData> x86FramesAtOptimizationZero() {
        return List.of(ebpFrame(0, 139, 8, 6, false), ebpFrame(0x90, 49, 8, 6, false),
            ebpFrame(0xd0, 85, 4, 9, true), ebpFrame(0x130, 99, 0, 6, false));
    }

    private static List<PdbContent.FrameData> x86FramesAtOptimizationTwo() {
        long scopes = X86.text(0);
        long entry = X86.text(0xc0);
        return List.of(
            new PdbContent.FrameData(scopes, 71, 8, scopes + 3, List.of(search(scopes),
                search(scopes + 1, saved("EBX", -8)), search(scopes + 2, saved("EBX", -8), saved("EDI", -12)),
                search(scopes + 3, saved("EBX", -8), saved("EDI", -12), saved("ESI", -16)))),
            new PdbContent.FrameData(X86.text(0x50), 14, 8, X86.text(0x50), List.of(search(X86.text(0x50)))),
            ebpFrame(0x60, 82, 4, 9, true),
            new PdbContent.FrameData(entry, 55, 0, entry + 2, List.of(search(entry),
                search(entry + 1, saved("EDI", -8)), search(entry + 2, saved("EDI", -8), saved("ESI", -12)))));
    }

    private static PdbContent content(int machine, Image image, long textSize, long rdataSize, long fourth,
            List<PdbContent.Procedure> procedures, List<PdbContent.FrameData> frames) {
        return content(machine, image, textSize, rdataSize, fourth, procedures, frames, PdbLocalsTest.TYPES);
    }

    private static PdbContent content(int machine, Image image, long textSize, long rdataSize, long fourth,
            List<PdbContent.Procedure> procedures, List<PdbContent.FrameData> frames, PdbTypes types) {
        List<PdbSection> sections = List.of(PdbSymbolsTest.section(".text", 0x1000, textSize, 0x60000020L),
            PdbSymbolsTest.section(".rdata", 0x2000, rdataSize, 0x40000040L),
            PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L),
            PdbSymbolsTest.section(machine == CodeViewRegisters.I386 ? ".reloc" : ".pdata", 0x4000, fourth,
                machine == CodeViewRegisters.I386 ? 0x42000040L : 0x40000040L));
        var module = new PdbContent.Module("locals.obj", "locals.obj", PdbContent.Language.C, procedures, List.of());
        return new PdbContent(IDENTITY, machine, image.base(), sections, List.of(module), List.of(), types, frames);
    }

    private static PdbContent x86(boolean optimized) {
        return optimized
            ? content(CodeViewRegisters.I386, X86, 0xf7, 0xae, 0x18, x86OptimizationTwo(), x86FramesAtOptimizationTwo())
            : content(CodeViewRegisters.I386, X86, 0x193, 0xae, 0x20, x86OptimizationZero(),
                x86FramesAtOptimizationZero());
    }

    private static PdbContent arm(boolean optimized) {
        return optimized ? content(CodeViewRegisters.ARM64, ARM, 0xfc, 0xcc, 0x10, armOptimizationTwo(), List.of())
            : content(CodeViewRegisters.ARM64, ARM, 0x1e0, 0xbc, 0x20, armOptimizationZero(), List.of());
    }

    private static Path write(Path directory, String name, PdbContent content) throws IOException {
        Path pdb = directory.resolve(name);
        Files.write(pdb, PdbWriter.write(content));
        return pdb;
    }

    /** The procedures of a {@link ProcedureSymbols} listing, by name. */
    private static String without(String symbols, String procedure) {
        return Arrays.stream(symbols.split("\n\n"))
            .filter(part -> !part.startsWith("#0 S_GPROC32 [size = 48] `" + procedure + "`"))
            .collect(Collectors.joining("\n\n"));
    }

    /**
     * Compares two {@link ProcedureSymbols} listings record by record, so that a difference
     * shows only the first record it is in.
     */
    static void assertSameProcedures(String expected, String actual) {
        List<String> want = List.of(expected.split("\n(?=#)"));
        List<String> got = List.of(actual.split("\n(?=#)"));
        for (int index = 0; index < Math.min(want.size(), got.size()); index++) {
            assertEquals(want.get(index), got.get(index), "record " + index + " of the listing");
        }
        assertEquals(want.size(), got.size(), "records");
    }

    @Test
    void x86ProceduresMatchClang(@TempDir Path directory) throws IOException, InterruptedException {
        assertSameProcedures(Files.readString(REFERENCE.resolve("locals-i686-O0.symbols")),
            ProcedureSymbols.of(write(directory, "x86-O0.pdb", x86(false)).toString()));
        assertSameProcedures(without(Files.readString(REFERENCE.resolve("locals-i686-O2.symbols")), "split"),
            without(ProcedureSymbols.of(write(directory, "x86-O2.pdb", x86(true)).toString()), "split"));
    }

    @Test
    void arm64ProceduresMatchClang(@TempDir Path directory) throws IOException, InterruptedException {
        assertSameProcedures(Files.readString(REFERENCE.resolve("locals-aarch64-O0.symbols")),
            ProcedureSymbols.of(write(directory, "arm64-O0.pdb", arm(false)).toString()));
        assertSameProcedures(Files.readString(REFERENCE.resolve("locals-aarch64-O2.symbols")),
            ProcedureSymbols.of(write(directory, "arm64-O2.pdb", arm(true)).toString()));
    }

    /** The rows of {@code llvm-pdbutil dump -fpo}'s new frame data table, without trailing spaces. */
    static String frameData(String dump) {
        int table = dump.indexOf("New FPO Data");
        assertTrue(table >= 0, PdbWriterTest.brief(dump));
        return dump.substring(table).lines().skip(2).map(String::stripTrailing).filter(line -> !line.isEmpty())
            .collect(Collectors.joining("\n")) + "\n";
    }

    @Test
    void x86FrameDataMatchesClang(@TempDir Path directory) throws IOException, InterruptedException {
        for (String level : List.of("O0", "O2")) {
            Path pdb = write(directory, "x86-" + level + ".pdb", x86(level.equals("O2")));
            assertEquals(Files.readString(REFERENCE.resolve("locals-i686-" + level + ".fpo")),
                frameData(PdbWriterTest.pdbutil("dump", "-fpo", pdb.toString())), level);
        }
    }

    @Test
    void frameDataIsSortedAndStoredInTheDbiStream() {
        List<PdbContent.FrameData> reversed = new ArrayList<>(x86FramesAtOptimizationTwo());
        java.util.Collections.reverse(reversed);
        PdbContent ordered = x86(true);
        byte[] bytes = PdbWriter.write(ordered);
        assertArrayEquals(bytes, assertDoesNotThrow(() -> PdbWriter.write(new PdbContent(IDENTITY, ordered.machine(),
            ordered.imageBase(), ordered.sections(), ordered.modules(), ordered.publics(), ordered.types(), reversed)),
            "functions in any order"));
        var msf = new MsfReader(bytes);
        byte[] dbi = msf.streams.get(PdbWriter.DBI_STREAM);
        int optional = dbi.length - 2 * DbiStream.OPTIONAL_DEBUG_STREAMS;
        int stream = (dbi[optional + 2 * DbiStream.FRAME_DATA_SLOT] & 0xff)
            | (dbi[optional + 2 * DbiStream.FRAME_DATA_SLOT + 1] & 0xff) << 8;
        assertEquals(msf.streams.size() - 1, stream, "the frame data stream comes last");
        assertEquals(12 * FrameDataRecords.RECORD_LENGTH, msf.streams.get(stream).length);
        // Without frame data, no stream is added and the slot names none.
        var plain = new MsfReader(PdbWriter.write(arm(true)));
        byte[] plainDbi = plain.streams.get(PdbWriter.DBI_STREAM);
        int plainOptional = plainDbi.length - 2 * DbiStream.OPTIONAL_DEBUG_STREAMS;
        assertEquals(0xffff, (plainDbi[plainOptional + 18] & 0xff) | (plainDbi[plainOptional + 19] & 0xff) << 8);
        // An ownership marker still comes after every other stream.
        byte[] marker = {1, 2, 3};
        var owned = new MsfReader(PdbWriter.write(ordered, () -> false, marker));
        assertEquals(msf.streams.size() + 1, owned.streams.size());
        assertArrayEquals(marker, owned.streams.get(msf.streams.size()));
        assertArrayEquals(msf.streams.get(stream), owned.streams.get(stream));
        assertArrayEquals(PdbStreams.info(IDENTITY, new NamedStreamMap().put("/LinkInfo", PdbWriter.LINK_INFO_STREAM)
            .put("/names", PdbWriter.NAMES_STREAM).put(PdbWriter.OWNERSHIP_STREAM, msf.streams.size())),
            owned.streams.get(PdbWriter.PDB_STREAM));
    }

    @Test
    void llvmPdbutilReadsX86AndArm64Pdbs(@TempDir Path directory) throws IOException, InterruptedException {
        for (boolean optimized : new boolean[] {false, true}) {
            for (PdbContent content : List.of(x86(optimized), arm(optimized))) {
                Path pdb = write(directory, "all.pdb", content);
                String all = PdbWriterTest.pdbutil("dump", "-all", pdb.toString());
                assertFalse(all.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt|unknown).*"),
                    PdbWriterTest.brief(all));
                String machine = content.machine() == CodeViewRegisters.I386 ? "x86" : "Arm64";
                assertTrue(PdbWriterTest.pdbutil("pdb2yaml", "-dbi-stream", pdb.toString())
                    .contains("MachineType:     " + machine), machine);
            }
        }
    }

    /** The register names llvm-pdbutil prints for each slice, as {@code S_DEFRANGE_REGISTER} records. */
    private static List<String> registerNames(Path directory, int machine, Image image, String[][] cases)
            throws IOException, InterruptedException {
        List<PdbContent.Local> locals = new ArrayList<>();
        for (String[] row : cases) {
            locals.add(local("v" + locals.size(), null, false, new PdbContent.InRegister(
                new PdbContent.Register(row[0], Integer.parseInt(row[1]), Integer.parseInt(row[2])),
                image.code(0, 4))));
        }
        var procedure = new PdbContent.Procedure("registers", true, image.text(0), 4, null, List.of(), null,
            scope(locals));
        String symbols = ProcedureSymbols.of(write(directory, "registers.pdb",
            content(machine, image, 0x10, 0x10, 0x10, List.of(procedure), List.of())).toString());
        Matcher matcher = Pattern.compile("register = (\\w+),").matcher(symbols);
        List<String> found = new ArrayList<>();
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        return found;
    }

    @Test
    void x86RegisterTableMatchesLlvmsNames(@TempDir Path directory) throws IOException, InterruptedException {
        String[][] cases = {
            {"EAX", "0", "32", "EAX"}, {"EAX", "0", "16", "AX"}, {"EAX", "0", "8", "AL"}, {"EAX", "8", "8", "AH"},
            {"ECX", "0", "32", "ECX"}, {"ECX", "8", "8", "CH"}, {"EDX", "0", "8", "DL"}, {"EBX", "8", "8", "BH"},
            {"EBX", "0", "16", "BX"}, {"ESP", "0", "32", "ESP"}, {"ESP", "0", "16", "SP"}, {"EBP", "0", "32", "EBP"},
            {"EBP", "0", "16", "BP"}, {"ESI", "0", "32", "ESI"}, {"ESI", "0", "16", "SI"}, {"EDI", "0", "32", "EDI"},
            {"EDI", "0", "16", "DI"}, {"ST0", "0", "80", "ST0"}, {"ST7", "0", "80", "ST7"},
            {"ZMM0", "0", "32", "XMM0"}, {"YMM7", "0", "64", "XMM7"}, {"XMM3", "0", "128", "XMM3"}};
        assertEquals(Arrays.stream(cases).map(row -> row[3]).toList(),
            registerNames(directory, CodeViewRegisters.I386, X86, cases));
    }

    @Test
    void arm64RegisterTableMatchesLlvmsNames(@TempDir Path directory) throws IOException, InterruptedException {
        String[][] cases = {
            {"x0", "0", "64", "ARM64_X0"}, {"x0", "0", "32", "ARM64_W0"}, {"x28", "0", "64", "ARM64_X28"},
            {"x28", "0", "32", "ARM64_W28"}, {"x29", "0", "64", "ARM64_FP"}, {"x29", "0", "32", "ARM64_W29"},
            {"x30", "0", "64", "ARM64_LR"}, {"x30", "0", "32", "ARM64_W30"}, {"xzr", "0", "64", "ARM64_ZR"},
            {"xzr", "0", "32", "ARM64_WZR"}, {"sp", "0", "64", "ARM64_SP"}, {"z0", "0", "128", "ARM64_Q0"},
            {"z31", "0", "128", "ARM64_Q31"}, {"z1", "0", "64", "ARM64_D1"}, {"z31", "0", "64", "ARM64_D31"},
            {"z2", "0", "32", "ARM64_S2"}, {"z31", "0", "32", "ARM64_S31"}, {"z3", "0", "16", "ARM64_H3"},
            {"z31", "0", "16", "ARM64_H31"}, {"z4", "0", "8", "ARM64_B4"}, {"z31", "0", "8", "ARM64_B31"}};
        assertEquals(Arrays.stream(cases).map(row -> row[3]).toList(),
            registerNames(directory, CodeViewRegisters.ARM64, ARM, cases));
    }

    @Test
    void registersOutsideAMachinesTableAreReported() {
        String[][] missing = {
            {"14c", "RAX", "0", "64"}, {"14c", "EAX", "16", "16"}, {"14c", "ESI", "0", "8"}, {"14c", "XMM8", "0", "128"},
            {"14c", "YMM0", "0", "256"}, {"aa64", "sp", "0", "32"}, {"aa64", "z0", "0", "256"},
            {"aa64", "x0", "8", "8"}, {"aa64", "x31", "0", "64"}, {"aa64", "X0", "0", "64"}, {"8664", "x0", "0", "64"},
            {"aa64", "EAX", "0", "32"}, {"1c4", "RAX", "0", "64"}, {"1c4", "x0", "0", "64"},
            // IA64 has no table, so no register has a number there.
            {"200", "RAX", "0", "64"}, {"200", "EAX", "0", "32"}, {"200", "x0", "0", "64"}};
        for (String[] row : missing) {
            var register = new PdbContent.Register(row[1], Integer.parseInt(row[2]), Integer.parseInt(row[3]));
            int machine = Integer.parseInt(row[0], 16);
            assertEquals(OptionalInt.empty(), CodeViewRegisters.find(machine, register), String.join(" ", row));
            assertEquals(OptionalInt.empty(), CodeViewRegisters.bits(machine, register), String.join(" ", row));
        }
        assertEquals(OptionalInt.of(128),
            CodeViewRegisters.bits(CodeViewRegisters.I386, new PdbContent.Register("ZMM2", 0, 32)));
        assertEquals(OptionalInt.of(32),
            CodeViewRegisters.bits(CodeViewRegisters.ARM64, new PdbContent.Register("x5", 0, 32)));
        assertEquals(OptionalInt.of(128),
            CodeViewRegisters.bits(CodeViewRegisters.ARM64, new PdbContent.Register("z5", 0, 128)));
    }

    @Test
    void frameDataPrograms() {
        var plain = new PdbContent.FrameRow(0, null, 0, List.of(), 0, null);
        assertEquals("$T0 .raSearch = $eip $T0 ^ = $esp $T0 4 + = ", FrameDataRecords.program(plain));
        var exact = new PdbContent.FrameRow(0, register("ESP", 32), 16, List.of(saved("ESI", -8), saved("ECX", -12)),
            0, null);
        assertEquals("$T0 $esp 12 + = $eip $T0 ^ = $esp $T0 4 + = $esi $T0 4 - ^ = $ecx $T0 8 - ^ = ",
            FrameDataRecords.program(exact));
        // A program has no name for a partial register: CX would be restored from a 4-byte slot.
        var partial = new PdbContent.FrameRow(0, register("ESP", 32), 16,
            List.of(new PdbContent.SavedRegister(register("ECX", 16), -8)), 0, null);
        assertThrows(IllegalArgumentException.class, () -> FrameDataRecords.program(partial));
        var realigned = new PdbContent.FrameRow(0, EBP, 8, List.of(saved("EBX", -12)), 0,
            new PdbContent.Realignment(16, 64));
        assertEquals("$T1 $ebp 4 + = $T0 $T1 12 - 64 @ = $eip $T1 ^ = $esp $T1 4 + = $ebx $T1 8 - ^ = ",
            FrameDataRecords.program(realigned));
    }

    @Test
    void frameDataFieldsFollowTheRows() {
        long start = X86.text(0);
        var frames = List.of(new PdbContent.FrameData(start, 0x40, 12, start + 5, List.of(search(start),
            new PdbContent.FrameRow(start + 4, EBP, 8, List.of(saved("EBP", -8), saved("ESI", -12)), 0x20, null),
            search(start + 0x30))));
        var names = new PdbStringTable();
        var records = java.nio.ByteBuffer.wrap(FrameDataRecords.encode(frames, X86_BASE, names))
            .order(java.nio.ByteOrder.LITTLE_ENDIAN);
        List<List<Long>> fields = new ArrayList<>();
        for (int at = 0; at < records.capacity(); at += FrameDataRecords.RECORD_LENGTH) {
            fields.add(List.of(records.getInt(at) & 0xffffffffL, (long) records.getInt(at + 4),
                (long) records.getInt(at + 8), (long) records.getInt(at + 12), (long) records.getInt(at + 16),
                (long) records.getShort(at + 24), (long) records.getShort(at + 26), (long) records.getInt(at + 28)));
        }
        // RVA, code size to the function's end, locals, parameters, maximum stack, prologue left,
        // saved register bytes and the function-start flag.
        assertEquals(List.of(List.of(0x1000L, 0x40L, 0L, 12L, 0L, 5L, 0L, 4L),
            List.of(0x1004L, 0x3cL, 0x20L, 12L, 0L, 1L, 8L, 0L),
            List.of(0x1030L, 0x10L, 0L, 12L, 0L, 0L, 0L, 0L)), fields);
        // Rows with the same program share a string.
        assertEquals(records.getInt(20), records.getInt(2 * FrameDataRecords.RECORD_LENGTH + 20));
    }

    private static final long START = X86.text(0);

    private static PdbContent x86Frames(PdbContent.FrameData... frames) {
        return content(CodeViewRegisters.I386, X86, 0x100, 0x10, 0x10, List.of(), List.of(frames));
    }

    private static PdbContent.FrameData function(long size, long parameters, long prologueEnd,
            PdbContent.FrameRow... rows) {
        return new PdbContent.FrameData(START, size, parameters, prologueEnd, List.of(rows));
    }

    /** An image with only a text section, long enough for a prologue past what a record holds. */
    private static PdbContent longText(PdbContent.FrameData frame) {
        return new PdbContent(IDENTITY, CodeViewRegisters.I386, X86_BASE,
            List.of(PdbSymbolsTest.section(".text", 0x1000, 0x20000, 0x60000020L)), List.of(), List.of(),
            PdbLocalsTest.TYPES, List.of(frame));
    }

    /** A function whose second row is {@code row}. */
    private static PdbContent x86Row(PdbContent.FrameRow row) {
        return x86Frames(function(0x20, 0, START, search(START), row));
    }

    private static PdbContent.FrameRow row(long offset, PdbContent.Register cfa, long cfaOffset, long localBytes,
            PdbContent.Realignment realignment) {
        return new PdbContent.FrameRow(START + offset, cfa, cfaOffset, List.of(), localBytes, realignment);
    }

    @Test
    void frameDataRejectsWhatItCannotWrite() {
        var valid = function(0x20, 4, START + 3, search(START), new PdbContent.FrameRow(START + 3, EBP, 8,
            List.of(saved("EBP", -8)), 16, new PdbContent.Realignment(8, 16)));
        x86Frames(valid);
        var aligned = new PdbContent.Realignment(8, 16);
        PdbContent.SavedRegister[] tooMany = java.util.Collections.nCopies(0x4000, saved("EBX", -8))
            .toArray(PdbContent.SavedRegister[]::new);
        List<Runnable> invalid = List.of(
            () -> content(CodeViewRegisters.ARM64, ARM, 0x100, 0x10, 0x10, List.of(), List.of(new PdbContent.FrameData(
                ARM.text(0), 0x20, 0, ARM.text(0), List.of(search(ARM.text(0)))))),
            () -> x86Frames(function(0, 0, START, search(START))),
            () -> x86Frames(function(0x200, 0, START, search(START))),
            () -> x86Frames(function(0x20, -1, START, search(START))),
            () -> x86Frames(function(0x20, 0x100000000L, START, search(START))),
            () -> x86Frames(function(0x20, 0, START + 0x21, search(START))),
            () -> x86Frames(function(0x20, 0, START - 1, search(START))),
            () -> x86Frames(function(0x20, 0, START)),
            () -> x86Frames(function(0x20, 0, START, search(START + 1))),
            () -> x86Frames(valid, new PdbContent.FrameData(START + 0x1f, 0x10, 0, START + 0x1f,
                List.of(search(START + 0x1f)))),
            () -> x86Row(search(START)),
            () -> x86Row(search(START + 0x20)),
            () -> x86Row(row(1, null, 4, 0, null)),
            () -> x86Row(row(1, null, 0, 0, aligned)),
            () -> x86Row(row(1, EBP, 3, 0, null)),
            () -> x86Row(row(1, register("RBP", 64), 8, 0, null)),
            // AL, BP and the low half of XMM0 have x86 numbers, but none can hold a 32-bit CFA.
            () -> x86Row(row(1, register("EAX", 8), 8, 0, null)),
            () -> x86Row(row(1, register("EBP", 16), 8, 0, null)),
            () -> x86Row(row(1, register("XMM0", 32), 8, 0, null)),
            () -> x86Row(search(START + 1, new PdbContent.SavedRegister(register("ECX", 16), -8))),
            () -> x86Row(search(START + 1, new PdbContent.SavedRegister(register("EAX", 8), -8))),
            () -> x86Row(search(START + 1, saved("EBX", -4))),
            () -> x86Row(search(START + 1, saved("R8", -8))),
            () -> x86Row(row(1, null, 0, -1, null)),
            () -> x86Row(row(1, EBP, 8, 0, new PdbContent.Realignment(8, 24))),
            () -> x86Row(row(1, EBP, 8, 0, new PdbContent.Realignment(3, 16))),
            () -> x86Row(row(1, EBP, 8, 0, new PdbContent.Realignment(8, 1))),
            () -> x86Row(search(START + 1, tooMany)),
            () -> longText(function(0x20000, 0, START + 0x10000, search(START))));
        for (int index = 0; index < invalid.size(); index++) {
            assertThrows(IllegalArgumentException.class, invalid.get(index)::run, "case " + index);
        }
        // Each full-width general-purpose register can be the CFA's base and can be saved.
        for (String name : List.of("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI")) {
            x86Row(new PdbContent.FrameRow(START + 1, register(name, 32), 8, List.of(saved(name, -8)), 0, null));
        }
        // A prologue of 0xffff bytes is the longest the record holds.
        longText(function(0x20000, 0, START + 0xffff, search(START)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.SavedRegister(null, -8));
    }

    /**
     * x86 variables whose one location covers the whole function, the parameter first, and
     * the variables that keep {@code S_LOCAL}: a location covering part of the function, two
     * locations, and a local covering the whole of its block. The type is {@code int (int)}.
     */
    static PdbContent.Procedure wholeX86(PdbContent.FrameBase locals) {
        PdbContent.Register esp = register("ESP", 32);
        List<PdbContent.Range> whole = X86.code(0, 0x40);
        return new PdbContent.Procedure("whole", true, X86.text(0), 0x40, "aligned", List.of(),
            frame(16, 0, locals, FP),
            scope(
            List.of(local("p", "int", true, new PdbContent.FrameRelative(8, whole)),
                local("a", "int", false, new PdbContent.FrameRelative(-4, whole)),
                local("b", "pair", false, new PdbContent.RegisterRelative(esp, 4, whole)),
                local("c", "int", false, new PdbContent.FrameRelative(-8, X86.code(0x10, 0x40))),
                local("d", "int", false, new PdbContent.FrameRelative(-12, X86.code(0, 0x20)),
                    new PdbContent.FrameRelative(-16, X86.code(0x20, 0x40)))),
            X86.block(0x10, 0x30, scope(List.of(local("e", "int", false,
                new PdbContent.RegisterRelative(esp, 12, X86.code(0x10, 0x30))))))));
    }

    /**
     * Whole-function variables of the procedure's own scope are single records, parameters
     * first, ahead of the scope's {@code S_LOCAL} records, since cdb shows no variable for a
     * single record after them.
     */
    @Test
    void wholeFunctionLocalsAreOneRecord(@TempDir Path directory) throws IOException, InterruptedException {
        PdbContent ebp = content(CodeViewRegisters.I386, X86, 0x40, 0x10, 0x10, List.of(wholeX86(FP)), List.of());
        assertEquals("""
            #0 S_GPROC32 [size = 48] `whole`
                parent = 0, end = #14, addr = 0001:0000, code size = 64
                type = `int (int)`, debug start = 0, debug end = 0, flags = none
            #1 S_FRAMEPROC [size = 32]
                size = 16, padding size = 0, offset to padding = 0
                bytes of callee saved registers = 0, exception handler addr = 0000:0000
                local fp reg = EBP, param fp reg = EBP
            #2 S_BPREL32 [size = 16] `p`
                type = `int`, offset = 8
            #3 S_BPREL32 [size = 16] `a`
                type = `int`, offset = -4
            #4 S_REGREL32 [size = 16] `b`
                type = `pair`, register = ESP, offset = 4
            #5 S_LOCAL [size = 12] `c`
                type = `int`, flags = none
            #6 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -8, range = [0001:0016,+48)
                gaps = []
            #7 S_LOCAL [size = 12] `d`
                type = `int`, flags = none
            #8 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -12, range = [0001:0000,+32)
                gaps = []
            #9 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -16, range = [0001:0032,+32)
                gaps = []
            #10 S_BLOCK32 [size = 24] ``
                parent = #0, end = #13
                code size = 32, addr = 0001:0016
            #11 S_LOCAL [size = 12] `e`
                type = `int`, flags = none
            #12 S_DEFRANGE_REGISTER_REL [size = 20]
                register = ESP, offset = 12, offset in parent = 0, has spilled udt = false
                range = [0001:0016,+32), gaps = []
            #13 S_END [size = 4]
            #14 S_END [size = 4]
            """, ProcedureSymbols.of(write(directory, "ebp.pdb", ebp).toString()));
        // Under the virtual frame, a frame-relative local keeps S_LOCAL, after the single records;
        // the parameter is still EBP-relative.
        PdbContent vframe = content(CodeViewRegisters.I386, X86, 0x40, 0x10, 0x10, List.of(wholeX86(SP)), List.of());
        assertEquals("""
            #0 S_GPROC32 [size = 48] `whole`
                parent = 0, end = #15, addr = 0001:0000, code size = 64
                type = `int (int)`, debug start = 0, debug end = 0, flags = none
            #1 S_FRAMEPROC [size = 32]
                size = 16, padding size = 0, offset to padding = 0
                bytes of callee saved registers = 0, exception handler addr = 0000:0000
                local fp reg = VFRAME, param fp reg = EBP
            #2 S_BPREL32 [size = 16] `p`
                type = `int`, offset = 8
            #3 S_REGREL32 [size = 16] `b`
                type = `pair`, register = ESP, offset = 4
            #4 S_LOCAL [size = 12] `a`
                type = `int`, flags = none
            #5 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -4, range = [0001:0000,+64)
                gaps = []
            #6 S_LOCAL [size = 12] `c`
                type = `int`, flags = none
            #7 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -8, range = [0001:0016,+48)
                gaps = []
            #8 S_LOCAL [size = 12] `d`
                type = `int`, flags = none
            #9 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -12, range = [0001:0000,+32)
                gaps = []
            #10 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = -16, range = [0001:0032,+32)
                gaps = []
            #11 S_BLOCK32 [size = 24] ``
                parent = #0, end = #14
                code size = 32, addr = 0001:0016
            #12 S_LOCAL [size = 12] `e`
                type = `int`, flags = none
            #13 S_DEFRANGE_REGISTER_REL [size = 20]
                register = ESP, offset = 12, offset in parent = 0, has spilled udt = false
                range = [0001:0016,+32), gaps = []
            #14 S_END [size = 4]
            #15 S_END [size = 4]
            """, ProcedureSymbols.of(write(directory, "vframe.pdb", vframe).toString()));
        // On x64, the image base and section layout match ARM64's.
        PdbContent x64 = content(CodeViewRegisters.AMD64, ARM, 0x40, 0x10, 0x10, List.of(wholeOnly("RSP")), List.of());
        assertEquals("""
            #0 S_GPROC32 [size = 48] `whole`
                parent = 0, end = #7, addr = 0001:0000, code size = 64
                type = `int (int, int)`, debug start = 0, debug end = 0, flags = none
            #1 S_FRAMEPROC [size = 32]
                size = 16, padding size = 0, offset to padding = 0
                bytes of callee saved registers = 0, exception handler addr = 0000:0000
                local fp reg = RBP, param fp reg = RBP
            #2 S_REGREL32 [size = 16] `p`
                type = `int`, register = RSP, offset = 16
            #3 S_REGREL32 [size = 16] `q`
                type = `int`, register = RSP, offset = 20
            #4 S_REGREL32 [size = 16] `a`
                type = `int`, register = RSP, offset = 8
            #5 S_LOCAL [size = 12] `f`
                type = `int`, flags = none
            #6 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = 12, range = [0001:0000,+64)
                gaps = []
            #7 S_END [size = 4]
            """, ProcedureSymbols.of(write(directory, "x64.pdb", x64).toString()));
        PdbContent arm = content(CodeViewRegisters.ARM64, ARM, 0x40, 0x10, 0x10, List.of(wholeOnly("sp")), List.of());
        assertEquals("""
            #0 S_GPROC32 [size = 48] `whole`
                parent = 0, end = #7, addr = 0001:0000, code size = 64
                type = `int (int, int)`, debug start = 0, debug end = 0, flags = none
            #1 S_FRAMEPROC [size = 32]
                size = 16, padding size = 0, offset to padding = 0
                bytes of callee saved registers = 0, exception handler addr = 0000:0000
                local fp reg = ARM64_NOREG, param fp reg = ARM64_NOREG
            #2 S_REGREL32 [size = 16] `p`
                type = `int`, register = ARM64_SP, offset = 16
            #3 S_REGREL32 [size = 16] `q`
                type = `int`, register = ARM64_SP, offset = 20
            #4 S_REGREL32 [size = 16] `a`
                type = `int`, register = ARM64_SP, offset = 8
            #5 S_LOCAL [size = 12] `f`
                type = `int`, flags = none
            #6 S_DEFRANGE_FRAMEPOINTER_REL [size = 16]
                offset = 12, range = [0001:0000,+64)
                gaps = []
            #7 S_END [size = 4]
            """, ProcedureSymbols.of(write(directory, "arm.pdb", arm).toString()));
    }

    /**
     * A procedure at the start of a 64-bit image, of type {@code int (int, int)}, whose
     * variables' locations cover all of it: two parameters and a local relative to the stack
     * pointer, then a local relative to the frame. The frame base is the frame pointer, so a
     * frame-relative variable would be {@code S_BPREL32} on x86; on 64-bit machines it keeps
     * {@code S_LOCAL}.
     */
    private static PdbContent.Procedure wholeOnly(String stackPointer) {
        return wholeOnly(stackPointer, "scopes", ARM.code(0, 0x40), "p", "q", "a", "f");
    }

    /**
     * {@link #wholeOnly(String)} with the given type, the ranges of {@code q}'s location,
     * and the given variables in the given order.
     */
    private static PdbContent.Procedure wholeOnly(String stackPointer, String type, List<PdbContent.Range> second,
            String... order) {
        PdbContent.Register base = register(stackPointer, 64);
        List<PdbContent.Range> whole = ARM.code(0, 0x40);
        Map<String, PdbContent.Local> variables = Map.of(
            "p", local("p", "int", true, new PdbContent.RegisterRelative(base, 16, whole)),
            "q", local("q", "int", true, new PdbContent.RegisterRelative(base, 20, second)),
            "a", local("a", "int", false, new PdbContent.RegisterRelative(base, 8, whole)),
            "f", local("f", "int", false, new PdbContent.FrameRelative(12, whole)));
        return new PdbContent.Procedure("whole", true, ARM.text(0), 0x40, type, List.of(), frame(16, 0, FP, FP),
            scope(Arrays.stream(order).map(variables::get).toList()));
    }

    private static final Pattern VARIABLE =
        Pattern.compile("^\\s*#\\d+ (S_LOCAL|S_REGREL32|S_BPREL32) \\[size = \\d+\\] `(.*)`$");

    /** The kind and name of each variable record in a {@link ProcedureSymbols} listing. */
    private static String variables(String symbols) {
        return symbols.lines().map(VARIABLE::matcher).filter(Matcher::find)
            .map(match -> match.group(1) + " " + match.group(2)).collect(Collectors.joining(", "));
    }

    /**
     * A scope gets single records only when its parameters lead its variables, are all single
     * records, and are as many as the procedure type's parameters, without a variable argument
     * list. Otherwise cdb would take a local's single record for a parameter, or ignore a
     * single record behind a parameter's {@code S_LOCAL}.
     */
    @Test
    void singleRecordsNeedEveryParameterFirstAndCounted(@TempDir Path directory)
            throws IOException, InterruptedException {
        PdbTypes types = new PdbTypes(Stream.concat(PdbLocalsTest.TYPES.types().stream(), Stream.of(
            new PdbTypes.Procedure("variadic", "int", List.of("int", "int"), true, PdbTypes.CallingConvention.CDECL)))
            .toList());
        List<PdbContent.Range> whole = ARM.code(0, 0x40);
        String ranged = "S_LOCAL p, S_LOCAL q, S_LOCAL a, S_LOCAL f";
        record Case(String name, PdbContent.Procedure procedure, String expected) {
        }
        List<Case> cases = List.of(
            new Case("counted", wholeOnly("RSP", "scopes", whole, "p", "q", "a", "f"),
                "S_REGREL32 p, S_REGREL32 q, S_REGREL32 a, S_LOCAL f"),
            new Case("no-parameters", wholeOnly("RSP", "entry", whole, "a", "f"), "S_REGREL32 a, S_LOCAL f"),
            new Case("ranged-parameter", wholeOnly("RSP", "scopes", ARM.code(0x10, 0x40), "p", "q", "a", "f"), ranged),
            new Case("local-first", wholeOnly("RSP", "scopes", whole, "a", "p", "q", "f"),
                "S_LOCAL a, S_LOCAL p, S_LOCAL q, S_LOCAL f"),
            new Case("fewer-in-the-type", wholeOnly("RSP", "aligned", whole, "p", "q", "a", "f"), ranged),
            new Case("more-in-the-type", wholeOnly("RSP", "scopes", whole, "p", "a", "f"),
                "S_LOCAL p, S_LOCAL a, S_LOCAL f"),
            new Case("no-type", wholeOnly("RSP", null, whole, "p", "q", "a", "f"), ranged),
            new Case("variadic", wholeOnly("RSP", "variadic", whole, "p", "q", "a", "f"), ranged));
        for (Case each : cases) {
            PdbContent content = content(CodeViewRegisters.AMD64, ARM, 0x40, 0x10, 0x10, List.of(each.procedure()),
                List.of(), types);
            assertEquals(each.expected(),
                variables(ProcedureSymbols.of(write(directory, each.name() + ".pdb", content).toString())), each.name());
        }
    }

    @Test
    void outputIsDeterministic() {
        for (PdbContent content : List.of(x86(false), x86(true), arm(false), arm(true))) {
            assertArrayEquals(PdbWriter.write(content), PdbWriter.write(content));
        }
    }
}
