package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.OptionalInt;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Frames, variables, locations and lexical scopes. The references are clang 16's -O0 and
 * -O2 builds of {@code src/test/pdb/locals/locals.c}, linked by lld 18; the {@code .symbols}
 * files beside it hold their procedures as {@link ProcedureSymbols} prints them.
 */
class PdbLocalsTest {
    private static final Path REFERENCE = Path.of("src/test/pdb/locals");
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("13487ed8c01b44e64c4c44205044422e"), 1, 0xd87e4813L);
    private static final long BASE = 0x140000000L;
    private static final long TEXT = BASE + 0x1000;
    private static final long DATA = BASE + 0x3000;
    private static final PdbContent.Frame NO_FRAME =
        new PdbContent.Frame(0, 0, PdbContent.FrameBase.NONE, PdbContent.FrameBase.NONE);
    private static final PdbContent.FrameBase SP = PdbContent.FrameBase.STACK_POINTER;
    private static final PdbContent.FrameBase FP = PdbContent.FrameBase.FRAME_POINTER;
    private static final PdbTypes TYPES = new PdbTypes(List.of(
        new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Base("long long", "long long", 8, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Aggregate("pair", "pair", 8, false, false, List.of(
            new PdbTypes.Member("low", "int", 0, 0, 0), new PdbTypes.Member("high", "int", 4, 0, 0))),
        new PdbTypes.Array("int[8]", 32, "int", 8),
        new PdbTypes.Procedure("scopes", "int", List.of("int", "int"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("split", "long long", List.of("pair"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("aligned", "int", List.of("int"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("entry", "int", List.of(), false, PdbTypes.CallingConvention.CDECL)));

    private static PdbContent.Register register(String name, int bits) {
        return new PdbContent.Register(name, 0, bits);
    }

    private static List<PdbContent.Range> code(long start, long end) {
        return List.of(new PdbContent.Range(TEXT + start, TEXT + end));
    }

    private static PdbContent.Local local(String name, String type, boolean parameter, PdbContent.Location... at) {
        return new PdbContent.Local(name, type, parameter, List.of(at));
    }

    private static PdbContent.Local frame(String name, String type, boolean parameter, int offset, long start,
            long end) {
        return local(name, type, parameter, new PdbContent.FrameRelative(offset, code(start, end)));
    }

    private static PdbContent.Scope scope(List<PdbContent.Local> locals, PdbContent.Block... blocks) {
        return new PdbContent.Scope(locals, List.of(), List.of(blocks));
    }

    private static PdbContent.Block block(long start, long end, PdbContent.Scope scope) {
        return new PdbContent.Block(TEXT + start, TEXT + end, scope);
    }

    private static PdbContent.Procedure procedure(String name, long start, long length, PdbContent.Frame frame,
            PdbContent.Scope scope) {
        String type = TYPES.types().stream().anyMatch(known -> known.key().equals(name)) ? name : null;
        return new PdbContent.Procedure(name, true, TEXT + start, length, type, List.of(), frame, scope);
    }

    private static final PdbContent.Data CALLS = new PdbContent.Data("calls", false, DATA, "int");

    /** clang -O0: every variable is frame-relative, except a parameter behind a realigned stack. */
    private static List<PdbContent.Procedure> optimizationZero() {
        var scopes = procedure("scopes", 0, 163, new PdbContent.Frame(32, 0, SP, SP), new PdbContent.Scope(
            List.of(frame("count", "int", true, 24, 12, 163), frame("step", "int", true, 28, 12, 163),
                frame("total", "int", false, 20, 12, 163)),
            List.of(CALLS),
            List.of(block(35, 102, scope(List.of(frame("i", "int", false, 16, 35, 102)),
                    block(57, 86, scope(List.of(frame("total", "int", false, 12, 57, 86)))))),
                block(102, 148, scope(List.of(frame("i", "int", false, 8, 102, 148)),
                    block(110, 136, scope(List.of(frame("i", "int", false, 4, 110, 136)))))))));
        var split = procedure("split", 176, 47, new PdbContent.Frame(16, 0, SP, SP),
            scope(List.of(frame("value", "pair", true, 8, 185, 223), frame("copy", "pair", false, 0, 185, 223))));
        var aligned = procedure("aligned", 224, 98, new PdbContent.Frame(88, 0, SP, FP), scope(
            List.of(local("seed", "int", true, new PdbContent.RegisterRelative(register("RSP", 64), 76, code(242, 322))),
                frame("block", "int[8]", false, 32, 242, 322)),
            block(242, 294, scope(List.of(frame("i", "int", false, 28, 242, 294))))));
        var entry = procedure("entry", 336, 89, new PdbContent.Frame(56, 0, SP, SP),
            scope(List.of(frame("value", "pair", false, 48, 340, 425))));
        return List.of(scopes, split, aligned, entry);
    }

    /** clang -O2: registers, a value split across registers, and blocks left empty by constants. */
    private static List<PdbContent.Procedure> optimizationTwo() {
        var scopes = procedure("scopes", 0, 67, NO_FRAME, new PdbContent.Scope(
            List.of(local("count", "int", true, new PdbContent.InRegister(register("RCX", 32), code(0, 67))),
                local("step", "int", true, new PdbContent.InRegister(register("RDX", 32), code(0, 67)))),
            List.of(CALLS),
            List.of(block(21, 54, PdbContent.Scope.EMPTY),
                block(54, 64, scope(List.of(local("i", "int", false,
                    new PdbContent.InRegister(register("RDX", 32), code(54, 67)))),
                    block(54, 64, scope(List.of(local("i", "int", false,
                        new PdbContent.InRegister(register("RCX", 32), code(54, 67)))))))))));
        var split = procedure("split", 80, 10, NO_FRAME, scope(List.of(
            local("value", "pair", true, new PdbContent.RegisterPiece(register("RCX", 32), 0, code(83, 90))),
            local("copy", "pair", false, new PdbContent.RegisterPiece(register("RCX", 32), 0, code(83, 90))))));
        var aligned = procedure("aligned", 96, 82, new PdbContent.Frame(56, 0, SP, FP), scope(
            List.of(local("seed", "int", true, new PdbContent.InRegister(register("RCX", 32), code(96, 141)),
                    new PdbContent.InRegister(register("RAX", 32), code(141, 178))),
                frame("block", "int[8]", false, 0, 112, 178)),
            block(112, 159, PdbContent.Scope.EMPTY)));
        var entry = procedure("entry", 192, 66, new PdbContent.Frame(40, 16, SP, SP), PdbContent.Scope.EMPTY);
        return List.of(scopes, split, aligned, entry);
    }

    private static PdbContent content(List<PdbContent.Procedure> procedures, long textSize, int machine) {
        List<PdbSection> sections = new ArrayList<>(List.of(PdbSymbolsTest.section(".text", 0x1000, textSize,
            0x60000020L)));
        if (textSize <= 0x1000) {
            sections.add(PdbSymbolsTest.section(".rdata", 0x2000, 0xd4, 0x40000040L));
            sections.add(PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L));
        }
        var module = new PdbContent.Module("locals.obj", "locals.obj", PdbContent.Language.C, procedures, List.of());
        return new PdbContent(IDENTITY, machine, BASE, sections, List.of(module), List.of(), TYPES);
    }

    private static PdbContent content(List<PdbContent.Procedure> procedures) {
        return content(procedures, 0x1a9, CodeViewRegisters.AMD64);
    }

    private static String symbols(Path directory, PdbContent content) throws IOException, InterruptedException {
        Path pdb = directory.resolve("locals.pdb");
        Files.write(pdb, PdbWriter.write(content));
        return ProcedureSymbols.of(pdb.toString());
    }

    @Test
    void frameRelativeVariablesMatchClangAtOptimizationZero(@TempDir Path directory)
            throws IOException, InterruptedException {
        String expected = Files.readString(REFERENCE.resolve("locals-O0.symbols"));
        TypeLayouts.assertSameLayouts(expected, symbols(directory, content(optimizationZero())));
    }

    @Test
    void registerVariablesMatchClangAtOptimizationTwo(@TempDir Path directory)
            throws IOException, InterruptedException {
        String expected = Files.readString(REFERENCE.resolve("locals-O2.symbols"));
        TypeLayouts.assertSameLayouts(expected, symbols(directory, content(optimizationTwo(), 0x102,
            CodeViewRegisters.AMD64)));
    }

    /**
     * The records inside clang's -O2 {@code split} and -O0 {@code aligned}, from the end of the
     * procedure record through its {@code S_END}, as lld wrote them.
     */
    private static final String CLANG_SPLIT = "1e001210000000000000000000000000000000000000000000000020100000000e003e"
        + "1106100000010076616c75650012004311120000000000000053000000010007000e003e11061000000000636f7079000012"
        + "0043111200000000000000530000000100070002000600";
    private static final String CLANG_ALIGNED = "1e001210580000000000000000000000000000000000000000000060020000000e00"
        + "3e11740000000100736565640000120045114f0100004c000000f2000000010050000e003e11091000000000626c6f636b00"
        + "0e00421120000000f20000000100500016000311940200005c03000034000000f2000000010000000a003e11740000000000"
        + "69000e0042111c000000f2000000010034000200060002000600";

    @Test
    void procedureBodiesMatchClangsBytes() {
        assertEquals(comparable(HEX.parseHex(CLANG_SPLIT), 420),
            comparable(body(PdbWriter.write(content(optimizationTwo(), 0x102, CodeViewRegisters.AMD64)), "split")));
        assertEquals(comparable(HEX.parseHex(CLANG_ALIGNED), 660),
            comparable(body(PdbWriter.write(content(optimizationZero())), "aligned")));
    }

    /** The bytes after a procedure's record through its end, with the procedure's offset. */
    private static Object[] body(byte[] pdb, String name) {
        var msf = new MsfReader(pdb);
        ByteBuffer dbi = msf.stream(PdbWriter.DBI_STREAM);
        ByteBuffer stream = msf.stream(Short.toUnsignedInt(dbi.getShort(64 + 34)));
        for (int at = 4; at < stream.limit(); at += 2 + Short.toUnsignedInt(stream.getShort(at))) {
            int kind = Short.toUnsignedInt(stream.getShort(at + 2));
            byte[] text = new byte[name.length()];
            if (kind == SymbolRecords.S_GPROC32 && at + 39 + text.length < stream.limit()) {
                stream.get(at + 39, text);
                if (new String(text, StandardCharsets.UTF_8).equals(name) && stream.get(at + 39 + text.length) == 0) {
                    int start = at + 2 + Short.toUnsignedInt(stream.getShort(at));
                    int end = stream.getInt(at + SymbolRecords.PROCEDURE_END_FIELD) + 4;
                    byte[] bytes = new byte[end - start];
                    stream.get(start, bytes);
                    return new Object[] {bytes, at};
                }
            }
        }
        throw new AssertionError(name + " not found");
    }

    private static String comparable(Object[] body) {
        return comparable((byte[]) body[0], (Integer) body[1]);
    }

    /**
     * Hex of the records with scope pointers made relative to the procedure, only the frame
     * bases kept from the frame flags, and type indices from the type stream cleared: the
     * golden symbols compare those by name.
     */
    private static String comparable(byte[] bytes, int procedure) {
        ByteBuffer records = ByteBuffer.wrap(bytes.clone()).order(ByteOrder.LITTLE_ENDIAN);
        for (int at = 0; at < records.limit(); at += 2 + Short.toUnsignedInt(records.getShort(at))) {
            switch (Short.toUnsignedInt(records.getShort(at + 2))) {
                case LocalRecords.S_FRAMEPROC -> records.putInt(at + 26, records.getInt(at + 26) & 0x3c000);
                case LocalRecords.S_LOCAL -> {
                    if (records.getInt(at + 4) >= 0x1000) {
                        records.putInt(at + 4, 0);
                    }
                }
                case LocalRecords.S_BLOCK32 -> {
                    records.putInt(at + 4, records.getInt(at + 4) - procedure);
                    records.putInt(at + 8, records.getInt(at + 8) - procedure);
                }
                default -> {
                }
            }
        }
        return HEX.formatHex(records.array());
    }

    /** One location's ranges; the two that touch become one. */
    private static PdbContent.Procedure gaps() {
        List<PdbContent.Range> ranges = List.of(new PdbContent.Range(TEXT + 0x10, TEXT + 0x20),
            new PdbContent.Range(TEXT + 0x30, TEXT + 0x38), new PdbContent.Range(TEXT + 0x38, TEXT + 0x40),
            new PdbContent.Range(TEXT + 0x48, TEXT + 0x50), new PdbContent.Range(TEXT + 0xf008, TEXT + 0xf018),
            new PdbContent.Range(TEXT + 0x10000, TEXT + 0x2e010));
        return procedure("gaps", 0, 0x30000, null, scope(List.of(
            local("value", "int", false, new PdbContent.InRegister(register("RBX", 32), ranges)),
            local("lost", "int", true),
            new PdbContent.Local("gone", "int", false, List.of(), true))));
    }

    @Test
    void gapsAndLongRangesFollowLlvm(@TempDir Path directory) throws IOException, InterruptedException {
        String symbols = symbols(directory, content(List.of(gaps()), 0x30000, CodeViewRegisters.AMD64));
        List<String> found = new ArrayList<>();
        Matcher matcher = Pattern.compile("range start = (\\S+), length = (\\d+)\\s+gaps = (\\[[^\\]]*\\])")
            .matcher(symbols);
        while (matcher.find()) {
            found.add(matcher.group(1) + " " + matcher.group(2) + " " + matcher.group(3));
        }
        // The first three ranges and their gaps fit in 0xf000 bytes; with the fourth they would
        // span 0xf008. The last range is 0x1e010 bytes, so it takes three records.
        assertEquals(List.of("0001:0016 64 [(16,16), (48,8)]", "0001:61448 16 []", "0001:65536 61440 []",
            "0001:126976 61440 []", "0001:188416 16 []"), found, PdbWriterTest.brief(symbols));
        // Only a variable known to be optimized away says so; an unavailable one just has no location.
        assertTrue(symbols.contains("`lost`\n    type = `int`, flags = param\n#")
            && symbols.contains("`gone`\n    type = `int`, flags = optimized away\n#"), PdbWriterTest.brief(symbols));
    }

    @Test
    void piecesRecordTheirOffsets(@TempDir Path directory) throws IOException, InterruptedException {
        var both = local("both", "pair", false, new PdbContent.RegisterPiece(register("RAX", 32), 0, code(0, 8)),
            new PdbContent.RegisterPiece(register("RBX", 32), 4, code(0, 8)));
        String symbols = symbols(directory, content(List.of(procedure("pieces", 0, 8, null, scope(List.of(both))))));
        assertTrue(symbols.contains("register = EAX, may have no name = true, offset in parent = 0\n")
            && symbols.contains("register = EBX, may have no name = true, offset in parent = 4\n"),
            PdbWriterTest.brief(symbols));
    }

    @Test
    void registerTableMatchesLlvmsNames(@TempDir Path directory) throws IOException, InterruptedException {
        String[][] cases = {
            {"RAX", "0", "64", "RAX"}, {"RAX", "0", "32", "EAX"}, {"RAX", "0", "16", "AX"}, {"RAX", "0", "8", "AL"},
            {"RAX", "8", "8", "AH"}, {"RBX", "8", "8", "BH"}, {"RCX", "8", "8", "CH"}, {"RDX", "0", "64", "RDX"},
            {"RSI", "0", "8", "SIL"}, {"RDI", "0", "16", "DI"}, {"RBP", "0", "64", "RBP"}, {"RSP", "0", "32", "ESP"},
            {"R8", "0", "64", "R8"}, {"R9", "0", "32", "R9D"}, {"R10", "0", "16", "R10W"}, {"R15", "0", "8", "R15B"},
            {"ST0", "0", "80", "ST0"}, {"ST7", "0", "80", "ST7"},
            {"YMM0", "0", "32", "XMM0"}, {"ZMM7", "0", "64", "XMM7"}, {"XMM8", "0", "128", "XMM8"},
            {"YMM15", "0", "64", "XMM15"}, {"YMM3", "0", "256", "AMD64_YMM3"}, {"ZMM15", "0", "256", "AMD64_YMM15"}};
        List<PdbContent.Local> locals = new ArrayList<>();
        for (String[] row : cases) {
            locals.add(local("v" + locals.size(), null, false, new PdbContent.InRegister(
                new PdbContent.Register(row[0], Integer.parseInt(row[1]), Integer.parseInt(row[2])), code(0, 4))));
        }
        String symbols = symbols(directory, content(List.of(procedure("registers", 0, 4, null, scope(locals)))));
        Matcher matcher = Pattern.compile("register = (\\w+),").matcher(symbols);
        List<String> found = new ArrayList<>();
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        List<String> expected = new ArrayList<>();
        for (String[] row : cases) {
            expected.add(row[3]);
        }
        assertEquals(expected, found, PdbWriterTest.brief(symbols));
    }

    @Test
    void contentRejectsLocationsItCannotWrite() {
        List<Supplier<PdbContent.Procedure>> rejected = List.of(
            // Frame-relative with no frame, or with no base for parameters.
            () -> procedure("f", 0, 0x10, null, scope(List.of(frame("x", "int", false, 0, 0, 4)))),
            () -> procedure("f", 0, 0x10, new PdbContent.Frame(8, 0, SP, PdbContent.FrameBase.NONE),
                scope(List.of(frame("x", "int", true, 0, 0, 4)))),
            () -> procedure("f", 0, 0x10, new PdbContent.Frame(8, 0, PdbContent.FrameBase.NONE, SP),
                scope(List.of(frame("x", "int", false, 0, 0, 4)))),
            // Registers the table doesn't have.
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
                new PdbContent.InRegister(new PdbContent.Register("RAX", 16, 16), code(0, 4)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
                new PdbContent.RegisterRelative(register("EAX", 32), 0, code(0, 4)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
                new PdbContent.RegisterPiece(new PdbContent.Register("XMM0", 64, 64), 4, code(0, 4)))))),
            // Outside the procedure, overlapping whole locations, and the same piece twice.
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
                new PdbContent.InRegister(register("RAX", 32), code(8, 0x18)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
                new PdbContent.InRegister(register("RAX", 32), code(0, 8)),
                new PdbContent.InRegister(register("RBX", 32), code(4, 12)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair", false,
                new PdbContent.RegisterPiece(register("RAX", 32), 4, code(0, 8)),
                new PdbContent.RegisterPiece(register("RBX", 32), 4, code(4, 12)))))),
            // Pieces at different offsets that share bytes 2 and 3, in either order.
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair", false,
                new PdbContent.RegisterPiece(register("RAX", 32), 0, code(0, 8)),
                new PdbContent.RegisterPiece(register("RBX", 32), 2, code(0, 8)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair", false,
                new PdbContent.RegisterPiece(register("RBX", 32), 2, code(0, 8)),
                new PdbContent.RegisterPiece(register("RAX", 32), 0, code(0, 8)))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair", false,
                new PdbContent.InRegister(register("RAX", 64), code(0, 8)),
                new PdbContent.RegisterPiece(register("RBX", 32), 4, code(4, 12)))))),
            // Blocks outside their parent, and overlapping siblings.
            () -> procedure("f", 0, 0x10, null, scope(List.of(), block(8, 0x18, PdbContent.Scope.EMPTY))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(), block(0, 8, scope(List.of(),
                block(4, 12, PdbContent.Scope.EMPTY))))),
            () -> procedure("f", 0, 0x10, null, scope(List.of(), block(0, 8, PdbContent.Scope.EMPTY),
                block(4, 12, PdbContent.Scope.EMPTY))),
            // Unknown types.
            () -> procedure("f", 0, 0x10, null, scope(List.of(local("x", "missing", false)))),
            () -> procedure("f", 0, 0x10, null, new PdbContent.Scope(List.of(),
                List.of(new PdbContent.Data("s", false, DATA, "missing")), List.of())));
        for (int index = 0; index < rejected.size(); index++) {
            PdbContent.Procedure procedure = rejected.get(index).get();
            assertThrows(IllegalArgumentException.class, () -> content(List.of(procedure)), "case " + index);
        }
        assertDoesNotThrow(() -> content(List.of(procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair",
            false, new PdbContent.RegisterPiece(register("RAX", 32), 0, code(0, 8)),
            new PdbContent.RegisterPiece(register("RBX", 32), 4, code(0, 8)))),
            block(0, 8, PdbContent.Scope.EMPTY), block(8, 0x10, PdbContent.Scope.EMPTY))))));
        // Adjacent pieces listed from the high bytes down.
        assertDoesNotThrow(() -> content(List.of(procedure("f", 0, 0x10, null, scope(List.of(local("x", "pair",
            false, new PdbContent.RegisterPiece(register("RBX", 32), 4, code(0, 8)),
            new PdbContent.RegisterPiece(register("RAX", 32), 0, code(0, 8)))))))));
        // A function static is always local, so a scope refuses a global one.
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Scope(List.of(),
            List.of(new PdbContent.Data("s", true, DATA, "int")), List.of()));
        // Machines without a register table can still have frame-relative variables.
        var registerOnX86 = procedure("f", 0, 0x10, null, scope(List.of(local("x", "int", false,
            new PdbContent.InRegister(register("RAX", 32), code(0, 4))))));
        assertThrows(IllegalArgumentException.class, () -> content(List.of(registerOnX86), 0x1a9, 0x014c));
        var frameOnX86 = procedure("f", 0, 0x10, new PdbContent.Frame(8, 0, SP, SP),
            scope(List.of(frame("x", "int", false, 0, 0, 4))));
        assertDoesNotThrow(() -> content(List.of(frameOnX86), 0x1a9, 0x014c));
    }

    @Test
    void recordsRejectInvalidValues() {
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Register("RAX", -1, 8));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Register("RAX", 0, 0));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.InRegister(register("RAX", 32), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.InRegister(null, code(0, 4)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.RegisterRelative(null, 0, code(0, 4)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.RegisterPiece(null, 0, code(0, 4)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.FrameRelative(0, List.of(
            new PdbContent.Range(TEXT + 8, TEXT + 12), new PdbContent.Range(TEXT, TEXT + 4))));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.FrameRelative(0, List.of(
            new PdbContent.Range(TEXT, TEXT + 8), new PdbContent.Range(TEXT + 4, TEXT + 12))));
        assertDoesNotThrow(() -> new PdbContent.FrameRelative(0, List.of(
            new PdbContent.Range(TEXT, TEXT + 8), new PdbContent.Range(TEXT + 8, TEXT + 12))));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent.RegisterPiece(register("RAX", 32), PdbContent.RegisterPiece.LAST_OFFSET + 1, code(0, 4)));
        assertDoesNotThrow(
            () -> new PdbContent.RegisterPiece(register("RAX", 32), PdbContent.RegisterPiece.LAST_OFFSET, code(0, 4)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.RegisterPiece(register("RAX", 32), -1,
            code(0, 4)));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Frame(-1, 0, SP, SP));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Frame(0x100000000L, 0, SP, SP));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Frame(0, -1, SP, SP));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Frame(0, 0, null, SP));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Block(TEXT + 4, TEXT + 4,
            PdbContent.Scope.EMPTY));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Block(TEXT, TEXT + 4, null));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Procedure("f", true, TEXT, 4, null,
            List.of(), null, null));
    }

    @Test
    void callersCanAskWhetherARegisterIsExpressible() {
        var eax = new PdbContent.Register("RAX", 0, 32);
        assertEquals(OptionalInt.of(17), CodeViewRegisters.find(CodeViewRegisters.AMD64, eax));
        assertEquals(17, CodeViewRegisters.number(CodeViewRegisters.AMD64, eax));
        assertEquals(OptionalInt.of(154), CodeViewRegisters.find(CodeViewRegisters.AMD64,
            new PdbContent.Register("XMM0", 0, 64)));
        assertEquals(OptionalInt.empty(), CodeViewRegisters.find(CodeViewRegisters.AMD64,
            new PdbContent.Register("XMM0", 64, 64)));
        assertEquals(OptionalInt.empty(), CodeViewRegisters.find(0x014c, eax));
        // The width of the register a slice is written as: exact for general purpose slices, the
        // whole XMM register for a scalar lane.
        String[][] widths = {{"RAX", "0", "32", "32"}, {"RAX", "8", "8", "8"}, {"R9", "0", "16", "16"},
            {"ST3", "0", "80", "80"}, {"XMM0", "0", "32", "128"}, {"YMM9", "0", "64", "128"},
            {"ZMM15", "0", "128", "128"}, {"YMM2", "0", "256", "256"}, {"ZMM2", "0", "256", "256"}};
        for (String[] row : widths) {
            var slice = new PdbContent.Register(row[0], Integer.parseInt(row[1]), Integer.parseInt(row[2]));
            assertEquals(OptionalInt.of(Integer.parseInt(row[3])), CodeViewRegisters.bits(CodeViewRegisters.AMD64,
                slice), String.join(",", row));
        }
        assertEquals(OptionalInt.empty(), CodeViewRegisters.bits(CodeViewRegisters.AMD64,
            new PdbContent.Register("XMM0", 64, 64)));
        assertEquals(OptionalInt.empty(), CodeViewRegisters.bits(0x014c, eax));
        assertThrows(IllegalArgumentException.class, () -> CodeViewRegisters.number(0x014c, eax));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Local("x", "int", false,
            List.of(new PdbContent.InRegister(eax, code(0, 4))), true));
    }

    @Test
    void outputIsDeterministic() {
        assertArrayEquals(PdbWriter.write(content(optimizationZero())), PdbWriter.write(content(optimizationZero())));
    }
}
