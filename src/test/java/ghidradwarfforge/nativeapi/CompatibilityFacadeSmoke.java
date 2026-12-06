package ghidradwarfforge.nativeapi;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.elf.ElfFunctionModeCue;

/**
 * The compatibility facade must accept, reject and describe exactly what the internal model does,
 * and must convert losslessly in both directions.
 */
public final class CompatibilityFacadeSmoke {
    private static final long BASE = 0x1000;
    private static int checks;

    private CompatibilityFacadeSmoke() {
    }

    public static void main(String[] arguments) {
        constants();
        ranges();
        symbols();
        targets();
        requestsAndResults();
        System.out.println("nativeapi-compatibility=PASS checks=" + checks);
    }

    private static void constants() {
        int count = 0;
        for (Field field : DwarfConstants.class.getDeclaredFields()) {
            int modifiers = field.getModifiers();
            if (!Modifier.isPublic(modifiers)) continue;
            require(Modifier.isStatic(modifiers) && Modifier.isFinal(modifiers),
                "compatibility constant is not static final: " + field.getName());
            Field internal;
            try {
                internal = ghidradwarfforge.encoding.DwarfConstants.class.getField(field.getName());
            }
            catch (NoSuchFieldException missing) {
                throw new AssertionError("compatibility constant has no internal code: " + field.getName());
            }
            require(field.getType() == internal.getType() && Objects.equals(get(field), get(internal)),
                "compatibility constant differs: " + field.getName());
            count++;
        }
        require(count > 80, "compatibility constants were dropped: " + count);
    }

    private static void ranges() {
        long[][] cases = { { BASE, 8 }, { -2, 1 }, { -1, 1 }, { -1, 2 }, { 0, 0 }, { 0, -1 }, { 0x7fffffffffffffffL, 1 } };
        for (long[] values : cases) {
            var facade = outcome(() -> new MinimalDwarfSidecarExporter.FunctionRange(values[0], values[1]));
            var model = outcome(() -> new ghidradwarfforge.model.FunctionRange(values[0], values[1]));
            same(facade, model, "range " + Arrays.toString(values));
            if (facade.value() == null) continue;
            var range = (MinimalDwarfSidecarExporter.FunctionRange) facade.value();
            var internal = (ghidradwarfforge.model.FunctionRange) model.value();
            require(range.endExclusive() == internal.endExclusive(), "range end differs");
            for (long candidate : new long[] { values[0] - 1, values[0], values[0] + values[1] - 1,
                    values[0] + values[1], 0, -1 }) {
                require(range.contains(candidate) == internal.contains(candidate), "range membership differs");
            }
            require(MinimalDwarfSidecarExporter.FunctionRange.of(internal).equals(range) &&
                range.internal().equals(internal), "range conversion is lossy");
        }
    }

    private static void symbols() {
        var first = new ghidradwarfforge.model.FunctionRange(BASE, 8);
        var second = new ghidradwarfforge.model.FunctionRange(BASE + 0x20, 8);
        var overlap = new ghidradwarfforge.model.FunctionRange(BASE + 7, 8);
        List<List<ghidradwarfforge.model.FunctionRange>> bodies = Arrays.asList(
            List.of(first), List.of(first, second), List.of(second, first), List.of(first, overlap), List.of(),
            null, Arrays.asList(first, null));
        List<List<String>> namespaces = Arrays.asList(List.of(), List.of("outer", "inner"), List.of(""),
            List.of("a::b"), Arrays.asList("outer", null), null);
        for (String name : Arrays.asList("f", "", null, "a::f")) {
            for (long address : new long[] { BASE, BASE + 0x22, BASE + 8, -1 }) {
                for (var body : bodies) {
                    for (var namespace : namespaces) {
                        symbol(name, address, body, namespace);
                    }
                }
            }
        }

        var mutableBody = new ArrayList<>(List.of(MinimalDwarfSidecarExporter.FunctionRange.of(first),
            MinimalDwarfSidecarExporter.FunctionRange.of(second)));
        var mutableNamespace = new ArrayList<>(List.of("outer", "inner"));
        var captured = new MinimalDwarfSidecarExporter.FunctionSymbol("f", BASE, mutableBody, mutableNamespace);
        var expected = List.copyOf(mutableBody);
        mutableBody.clear();
        mutableNamespace.clear();
        require(captured.ranges().equals(expected) && captured.namespacePath().equals(List.of("outer", "inner")),
            "caller mutation changed a compatibility function");

        var shorthand = new MinimalDwarfSidecarExporter.FunctionSymbol("g", BASE, 16);
        require(shorthand.equals(MinimalDwarfSidecarExporter.FunctionSymbol.of(
            new ghidradwarfforge.model.FunctionSymbol("g", BASE, 16))), "size constructor differs");

        var internals = List.of(new ghidradwarfforge.model.FunctionSymbol("f", BASE, List.of(first, second),
            List.of("outer")), new ghidradwarfforge.model.FunctionSymbol("g", BASE + 0x40, 4));
        var facades = MinimalDwarfSidecarExporter.FunctionSymbol.of(internals);
        require(MinimalDwarfSidecarExporter.FunctionSymbol.internal(facades).equals(internals),
            "function list conversion is lossy");

        var clash = List.of(new ghidradwarfforge.model.FunctionSymbol("inner::f", BASE, List.of(first), List.of("outer")),
            new ghidradwarfforge.model.FunctionSymbol("f", BASE + 0x20, List.of(second), List.of("outer", "inner")));
        for (var functions : List.of(internals, clash)) {
            same(outcome(() -> {
                MinimalDwarfSidecarExporter.FunctionSymbol.validateDisplayNames(
                    MinimalDwarfSidecarExporter.FunctionSymbol.of(functions));
                return Boolean.TRUE;
            }), outcome(() -> {
                ghidradwarfforge.model.FunctionSymbol.validateDisplayNames(functions);
                return Boolean.TRUE;
            }), "display-name validation");
        }
    }

    private static void symbol(String name, long address, List<ghidradwarfforge.model.FunctionRange> body,
            List<String> namespace) {
        List<MinimalDwarfSidecarExporter.FunctionRange> facadeBody = null;
        if (body != null) {
            facadeBody = new ArrayList<>();
            for (var range : body) facadeBody.add(range == null ? null : MinimalDwarfSidecarExporter.FunctionRange.of(range));
        }
        var ranges = facadeBody;
        var facade = outcome(() -> new MinimalDwarfSidecarExporter.FunctionSymbol(name, address, ranges, namespace));
        var model = outcome(() -> new ghidradwarfforge.model.FunctionSymbol(name, address, body, namespace));
        same(facade, model, "function " + name + "@" + Long.toHexString(address) + " " + body + " " + namespace);
        if (facade.value() == null) return;
        var symbol = (MinimalDwarfSidecarExporter.FunctionSymbol) facade.value();
        var internal = (ghidradwarfforge.model.FunctionSymbol) model.value();
        require(MinimalDwarfSidecarExporter.FunctionSymbol.of(internal).equals(symbol) &&
            symbol.internal().equals(internal), "function conversion is lossy");
        require(symbol.qualifiedDisplayName().equals(internal.qualifiedDisplayName()) &&
            symbol.contiguous() == internal.contiguous() && symbol.usesRangeList() == internal.usesRangeList(),
            "function description differs");
        same(outcome(symbol::size), outcome(internal::size), "function size");
        for (long candidate = BASE - 1; candidate <= BASE + 0x29; candidate++) {
            require(symbol.contains(candidate) == internal.contains(candidate), "function membership differs");
        }
    }

    private static void targets() {
        String[] names = { "x86_64", "i386", "", null };
        for (String name : names) {
            for (int width : new int[] { 4, 8, 2, 0 }) {
                for (boolean little : new boolean[] { true, false }) {
                    for (String processor : Arrays.asList("x86", "", null)) {
                        var facade = outcome(() -> new DwarfTarget(name, width, little, processor));
                        var model = outcome(() -> new ghidradwarfforge.elf.DwarfTarget(name, width, little, processor));
                        same(facade, model, "target " + name + "/" + width + "/" + little + "/" + processor);
                        if (facade.value() == null) continue;
                        var target = (DwarfTarget) facade.value();
                        var internal = (ghidradwarfforge.elf.DwarfTarget) model.value();
                        require(DwarfTarget.of(internal).equals(target) && target.internal().equals(internal),
                            "target conversion is lossy");
                        same(outcome(() -> target.compilerSpecCallRestriction("x86:LE:64:default", "gcc")),
                            outcome(() -> internal.compilerSpecCallRestriction("x86:LE:64:default", "gcc")),
                            "compiler-spec restriction");
                    }
                }
            }
        }
    }

    private static void requestsAndResults() {
        var function = new MinimalDwarfSidecarExporter.FunctionSymbol("f", BASE, 8);
        var functions = new ArrayList<>(List.of(function));
        var modes = new ArrayList<ElfFunctionModeCue>();
        var aliases = new ArrayList<ElfFunctionAlias>();
        java.util.function.BooleanSupplier cancelled = () -> false;
        java.util.function.Consumer<String> diagnostic = message -> { };
        var request = new MinimalDwarfSidecarExporter.ExportRequest(functions, null, null, "unit.c", cancelled,
            modes, aliases, List.of(), List.of(), null, diagnostic, null);
        functions.clear();
        var internal = request.internal();
        require(internal.functions().equals(List.of(function.internal())) && internal.sourceFileName().equals("unit.c") &&
            internal.cancelled() == cancelled && internal.diagnostic() == diagnostic &&
            internal.framePlan() == null && internal.modeCues().isEmpty() && internal.aliases().isEmpty(),
            "request conversion is lossy");
        for (var nulls : List.of("cancelled", "diagnostic")) {
            var facade = outcome(() -> new MinimalDwarfSidecarExporter.ExportRequest(List.of(function), null, null,
                "unit.c", nulls.equals("cancelled") ? null : cancelled, List.of(), List.of(), List.of(), List.of(), null,
                nulls.equals("diagnostic") ? null : diagnostic, null));
            var model = outcome(() -> new ghidradwarfforge.dwarf.ExportRequest(List.of(function.internal()), null, null,
                "unit.c", nulls.equals("cancelled") ? null : cancelled, List.of(), List.of(), List.of(), List.of(), null,
                nulls.equals("diagnostic") ? null : diagnostic, null));
            same(facade, model, "request without " + nulls);
        }

        var target = new ghidradwarfforge.elf.DwarfTarget("x86_64", 8, true, "x86");
        var result = new ghidradwarfforge.dwarf.ExportResult(target, 1, List.of(".debug_info"), "producer", null);
        var facadeResult = MinimalDwarfSidecarExporter.ExportResult.of(result);
        require(facadeResult.equals(new MinimalDwarfSidecarExporter.ExportResult(DwarfTarget.of(target), 1,
            List.of(".debug_info"), "producer", null)), "result conversion is lossy");
        checks++;
    }

    private record Outcome(Object value, Class<?> failure, String message) {
    }

    private static Outcome outcome(Supplier<Object> operation) {
        try {
            return new Outcome(operation.get(), null, null);
        }
        catch (RuntimeException failure) {
            return new Outcome(null, failure.getClass(), failure.getMessage());
        }
    }

    private static void same(Outcome facade, Outcome model, String subject) {
        require(Objects.equals(facade.failure(), model.failure()) && Objects.equals(facade.message(), model.message()),
            subject + ": compatibility facade " + describe(facade) + " but model " + describe(model));
        require((facade.value() == null) == (model.value() == null), subject + ": acceptance differs");
        checks++;
    }

    private static String describe(Outcome outcome) {
        return outcome.failure() == null ? "accepted" : "rejected " + outcome.failure().getSimpleName() + ": " +
            outcome.message();
    }

    private static Object get(Field field) {
        try {
            return field.get(null);
        }
        catch (IllegalAccessException failure) {
            throw new AssertionError(failure);
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
