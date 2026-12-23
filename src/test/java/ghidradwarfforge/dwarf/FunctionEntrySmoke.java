package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.elf.FixtureTextRange;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionLines;
import ghidradwarfforge.source.SyntheticSourceFile.SourceLine;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;

/** Native-free model checks, optionally followed by an isolated real producer. */
public final class FunctionEntrySmoke {
    private FunctionEntrySmoke() {
    }

    public static void main(String[] arguments) throws Exception {
        modelBoundaries();
        declarationIndex();
        splitDeclarations();
        signatureIndex();
        upperHalfEntryRanges();
        List<FunctionSymbol> functions = functions(0x1000);
        for (int width : new int[] { 4, 8 }) {
            for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
                var ranges = Dwarf5RangeLists.build(functions, width, order);
                if (ranges.empty() || ranges.functionOffsets().size() != 2) {
                    throw new AssertionError("split body lost its ranges");
                }
                checkRanges(ranges, ranges.functionOffsets().get(functions.get(0)), width, order,
                    new long[][] { { 0x1022, 0x1028 }, { 0x1000, 0x1008 },
                        { 0x1020, 0x1022 } });
                checkRanges(ranges, ranges.functionOffsets().get(functions.get(1)), width, order,
                    new long[][] { { 0x1044, 0x1050 }, { 0x1040, 0x1044 } });
                byte[] lines = Dwarf5LineTable.build("entry.c", width, order, functions,
                    List.of(new SourceLine(3, List.of(0x1000L, 0x1020L, 0x1040L))));
                if (lines.length == 0 || functions.get(0).contains(0x1010)) {
                    throw new AssertionError("missing lines or false gap coverage");
                }
            }
        }
        require(functions.get(0).ranges().getFirst().address() == 0x1000 &&
            functions.get(1).ranges().getFirst().address() == 0x1040,
            "encoding reordered the extraction model around the function entry");
        reject(0x1010); // A hole between real ranges is not an entry.
        reject(0x1028); // Nor is the exclusive range end.
        reject(0xfff);
        if (arguments.length == 2) {
            Path input = Path.of(arguments[0]);
            Path output = Path.of(arguments[1]);
            Files.createDirectories(output.toAbsolutePath().getParent());
            ElfImage elf = ElfImage.read(input);
            // The last synthetic function spans [base + 0x80, base + 0x88).
            long base = FixtureTextRange.start(elf, 0x88);
            var result = new MinimalDwarfSidecarExporter().export(input, output,
                MinimalDwarfSidecarExporter.FunctionSymbol.of(functions(base)));
            System.out.printf("entry-producer=PASS target=%s split-entry=0x%x " +
                "middle-entry=0x%x middle-low=0x%x%n", result.target().name(),
                base + 0x22, base + 0x44, base + 0x40);
        }
        else if (arguments.length != 0) {
            throw new IllegalArgumentException(
                "usage: FunctionEntrySmoke [<input> <output>]");
        }
        System.out.println("function-entry-smoke=PASS");
    }

    private static void declarationIndex() {
        for (int count : List.of(16, 128, 512)) {
            var functions = new ArrayList<ghidradwarfforge.source.SyntheticSourceFile.FunctionLines>();
            var rows = new ArrayList<SourceLine>();
            for (int i = 0; i < count; i++) {
                long entry = 0x4000 + i * 8L;
                int start = i * 5 + 1;
                functions.add(new ghidradwarfforge.source.SyntheticSourceFile.FunctionLines("fn" + i, entry,
                    start, start + 4, true, null));
                // Rows can mention a neighboring entry and arrive out of line-number order.
                rows.add(new SourceLine(start + 3, List.of(entry + 8, entry + 1)));
                if (i % 3 != 0) {
                    rows.add(new SourceLine(start + 2, List.of(entry)));
                    rows.add(new SourceLine(start + 1, List.of(entry)));
                }
            }
            var source = new ghidradwarfforge.source.SyntheticSourceFile(new byte[0], functions, rows);
            var polls = new java.util.concurrent.atomic.AtomicInteger();
            var declarations = DwarfDeclarationIndex.declarationLines(source, () -> {
                polls.incrementAndGet();
                return false;
            });
            for (var function : functions) {
                int reference = rows.stream().filter(row -> row.line() >= function.startLine() &&
                    row.line() <= function.endLine() && row.addresses().contains(function.address()))
                    .mapToInt(SourceLine::line).min().orElse(function.startLine());
                require(declarations.get(function) == reference, "indexed declaration lost earliest owned entry row or fallback");
            }
            require(polls.get() == rows.size() + 2 * count, "declaration planning exceeded one row pass");
        }
    }

    /** A signature on several lines keeps its own line, even if the first statement has the entry address. */
    private static void splitDeclarations() {
        for (var test : java.util.Map.of("int helper\n(int n) {\n    n = 0;\n    return n;\n}", 1,
                "/* note */\nint\nhelper\n(int n) {\n    n = 0;\n}", 3,
                "int helper(int n) {\n    n = 0;\n}", 1).entrySet()) {
            String text = test.getKey();
            int statement = 1 + (int) text.substring(0, text.indexOf("n = 0")).chars().filter(c -> c == '\n').count();
            var source = SyntheticSourceFile.build("fixture", "language", List.of(
                new SyntheticSourceFile.FunctionText("first", 0x800, "void first(void) {\n    return;\n}", null,
                    List.of(new SyntheticSourceFile.RelativeLine(2, List.of(0x800L)))),
                new SyntheticSourceFile.FunctionText("helper", 0x1000, text, null,
                    List.of(new SyntheticSourceFile.RelativeLine(statement, List.of(0x1000L))))));
            var helper = source.functions().getLast();
            int line = DwarfDeclarationIndex.declarationLines(source, () -> false).get(helper);
            require(line == helper.startLine() + test.getValue() - 1, "wrong declaration line " + line + " for " + text);

            // A comment added to the first function moves the second one down.
            var annotated = ghidradwarfforge.source.AnnotatedSourceFile.compose(source, List.of(
                new ghidradwarfforge.source.AnnotatedSourceFile.Insertion("note", "note", "text", 9, 0x800L)),
                1 << 20, () -> false).source();
            int moved = DwarfDeclarationIndex.declarationLines(annotated, () -> false).get(annotated.functions().getLast());
            require(moved > line && new String(annotated.utf8(), java.nio.charset.StandardCharsets.UTF_8)
                .split("\n")[moved - 1].contains("helper"), "comment separated a declaration from its line");
        }
    }

    private static void signatureIndex() {
        var graph = new TypeGraph(List.of(new TypeGraph.VoidType("void")));
        var signature = new ProgramTypeModel.FunctionSignature("f", 0x1000, new TypeGraph.TypeRef("void"),
            List.of(), List.of(), false, false, "", "test");
        var model = new ProgramTypeModel(graph, List.of(signature), List.of());
        var functions = List.of(new FunctionSymbol("f", 0x1000, 4));
        var key = DwarfDeclarationIndex.FunctionKey.of(functions.getFirst());
        var failed = new FunctionLines("f", 0x1000, 1, 1, false, "failure");
        var omitted = new FunctionLines("f", 0x1000, 1, 1, false, null, "omitted");
        for (var row : List.of(failed, omitted)) {
            var source = new SyntheticSourceFile(new byte[0], List.of(row), List.of());
            var index = DwarfDeclarationIndex.build(functions, model, source, () -> false);
            require(index.sources().get(key).equals(row) && index.lines().isEmpty(),
                "failed and omitted functions retain disposition without a declaration row");
            require(index.signatures().containsKey(key) == (row == omitted),
                "only a decompilation failure suppresses the recovered signature");
        }
        invalid(() -> DwarfDeclarationIndex.build(functions, model,
            new SyntheticSourceFile(new byte[0], List.of(failed, omitted), List.of()), () -> false),
            "duplicate source function");
        invalid(() -> DwarfDeclarationIndex.build(functions,
            new ProgramTypeModel(graph, List.of(signature, signature), List.of()), null, () -> false),
            "duplicate function signature");
    }

    private static void modelBoundaries() {
        var body = List.of(new FunctionRange(0x1000, 8), new FunctionRange(0x1020, 8));
        for (String name : Arrays.asList(null, "", " \t")) {
            invalid(() -> new FunctionSymbol(name, 0x1000, body),
                "function name is required");
        }
        List<List<String>> badNamespaces = Arrays.asList(null,
            Arrays.asList("outer", null), List.of("outer", ""), List.of(" "));
        for (var namespace : badNamespaces) {
            invalid(() -> new FunctionSymbol("f", 0x1000, body, namespace),
                "invalid function namespace path");
        }
        invalid(() -> new FunctionSymbol("f", -1, body), "entry is outside");
        invalid(() -> new FunctionSymbol("f", 0x1000, (List<FunctionRange>) null),
            "function ranges are required");
        invalid(() -> new FunctionSymbol("f", 0x1000, List.of()),
            "function ranges are required");
        invalid(() -> new FunctionSymbol("f", 0x1000,
            List.of(body.get(1), body.get(0))), "ranges overlap or are unsorted");
        invalid(() -> new FunctionSymbol("f", 0x1000,
            List.of(body.get(0), new FunctionRange(0x1007, 8))),
            "ranges overlap or are unsorted");
        invalid(() -> new FunctionRange(-1, 1), "exclusive range end 2^64");
        invalid(() -> new FunctionRange(-1, 2), "wraps through zero");
        invalid(() -> new FunctionRange(0, 0), "empty or unbounded");
        invalid(() -> new FunctionRange(0, -1), "empty or unbounded");

        for (long base : new long[] { 0, 0x1000, 0xffff_ffffL, Long.MAX_VALUE - 7, Long.MIN_VALUE, -17 }) {
            var range = new FunctionRange(base, 16);
            require(range.endExclusive() == base + 16, "wrong exclusive end");
            for (int offset = -1; offset <= 16; offset++) {
                require(range.contains(base + offset) == (offset >= 0 && offset < 16),
                    "incorrect half-open range membership");
            }
            var ordinary = new FunctionSymbol("f", base, List.of(range));
            var interior = new FunctionSymbol("f", base + 1, List.of(range));
            require(ordinary.contiguous() && ordinary.size() == 16 && !ordinary.usesRangeList(),
                "ordinary entry changed its representation");
            require(interior.contiguous() && interior.size() == 16 && interior.usesRangeList(),
                "interior entry lost its range-list requirement");
        }

        var mutableBody = new ArrayList<>(body);
        var mutableNamespace = new ArrayList<>(List.of("outer", "inner"));
        var split = new FunctionSymbol("f", 0x1022, mutableBody, mutableNamespace);
        mutableBody.clear();
        mutableNamespace.clear();
        require(split.ranges().equals(body) && split.namespacePath().equals(List.of("outer", "inner")),
            "caller mutation changed captured function identity");
        require(split.qualifiedDisplayName().equals("outer::inner::f") &&
            !split.contiguous() && split.usesRangeList(), "split function identity changed");
        for (long address = 0xfff; address <= 0x1028; address++) {
            require(split.contains(address) == ((address >= 0x1000 && address < 0x1008) ||
                (address >= 0x1020 && address < 0x1028)), "split body invented gap coverage");
        }
        try {
            split.size();
            throw new AssertionError("discontiguous body acquired a single size");
        }
        catch (IllegalStateException expected) {
            require(expected.getMessage().contains("discontiguous function"),
                "wrong discontiguous-size diagnostic");
        }
        var adjacent = new FunctionSymbol("adjacent", 0x1008,
            List.of(new FunctionRange(0x1000, 8), new FunctionRange(0x1008, 8)));
        require(adjacent.contains(0x1008) && adjacent.usesRangeList(),
            "adjacent body ranges were rejected or lost");
        FunctionSymbol.validateDisplayNames(List.of(split,
            new FunctionSymbol("f", 0x2000, List.of(new FunctionRange(0x2000, 8)),
                List.of("outer", "inner"))));
        var delimiter = new FunctionSymbol("inner::f", 0x1000, body, List.of("outer"));
        invalid(() -> FunctionSymbol.validateDisplayNames(List.of(split, delimiter)),
            "ambiguous qualified function display");
        invalid(() -> FunctionSymbol.validateDisplayNames(List.of(delimiter, split)),
            "ambiguous qualified function display");
        System.out.println("function-model-boundaries=PASS");
    }

    private static void invalid(Runnable operation, String diagnostic) {
        try {
            operation.run();
            throw new AssertionError("accepted invalid function model: " + diagnostic);
        }
        catch (IllegalArgumentException expected) {
            require(expected.getMessage() != null && expected.getMessage().contains(diagnostic),
                "wrong function-model rejection: " + expected);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void upperHalfEntryRanges() {
        long low = 0x401000L;
        long entry = 0xffffffff81000000L;
        var function = new FunctionSymbol("split_entry", entry,
            List.of(new FunctionRange(low, 10), new FunctionRange(entry, 12)));
        for (ByteOrder order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            var ranges = Dwarf5RangeLists.build(List.of(function), Long.BYTES, order);
            checkRanges(ranges, ranges.compilationUnitOffset(), Long.BYTES, order,
                new long[][] { { low, low + 10 }, { entry, entry + 12 } });
            checkRanges(ranges, ranges.functionOffsets().get(function), Long.BYTES, order,
                new long[][] { { entry, entry + 12 }, { low, low + 10 } });
        }
        require(function.ranges().getFirst().address() == low && function.address() == entry,
            "upper-half entry or lower fragment moved during encoding");
    }

    private static void checkRanges(Dwarf5RangeLists.Result result, long listOffset,
            int width, ByteOrder order, long[][] expected) {
        var actual = RangeListScopeBoundarySmoke.decode(result.section(), listOffset, width, order);
        require(Arrays.deepEquals(expected, actual.toArray(long[][]::new)), "wrong entry/order/body interval");
    }

    private static List<FunctionSymbol> functions(long base) {
        return List.of(new FunctionSymbol("split_entry", base + 0x22,
                List.of(new FunctionRange(base, 8), new FunctionRange(base + 0x20, 8))),
            new FunctionSymbol("middle_entry", base + 0x44,
                List.of(new FunctionRange(base + 0x40, 16))),
            new FunctionSymbol("ordinary_entry", base + 0x80, 8));
    }

    private static void reject(long entry) {
        try {
            new FunctionSymbol("invalid", entry,
                List.of(new FunctionRange(0x1000, 8), new FunctionRange(0x1020, 8)));
            throw new AssertionError("accepted entry outside body: " + entry);
        }
        catch (IllegalArgumentException expected) {
            if (!expected.getMessage().contains("outside its body ranges")) {
                throw expected;
            }
        }
    }
}
