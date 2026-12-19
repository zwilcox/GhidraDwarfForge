package ghidradwarfforge;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.function.Consumer;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.ClangTokenGroup;
import ghidra.app.decompiler.component.DecompilerUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import ghidra.util.SystemUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionText;
import ghidradwarfforge.source.SyntheticSourceFile.RelativeLine;

/** Decompiles the already-selected symbol functions with per-function isolation. */
public final class GhidraSyntheticSource {
    static final int DEFAULT_TIMEOUT_SECONDS = 60;
    // Ghidra 12.2's DecompileProcess.getTimeoutMs multiplies two Java ints.
    private static final int MAX_TIMEOUT_SECONDS = Integer.MAX_VALUE / 1000;

    private static final int MIN_PARALLEL_FUNCTIONS = 1000;
    private static final int MAX_DECOMPILERS = 4;

    /** Return evidence belongs to this pass; it never changes the saved program. */
    public record Decompilation(SyntheticSourceFile source,
            Map<Long, DataType> recoveredReturns,
            Map<Long, ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics) {
        public Decompilation {
            Objects.requireNonNull(source, "synthetic source");
            recoveredReturns = Map.copyOf(recoveredReturns);
            recoveredParameters = Map.copyOf(recoveredParameters);
            recoveredStatics = Map.copyOf(recoveredStatics);
        }

        public Decompilation(SyntheticSourceFile source, Map<Long, DataType> recoveredReturns,
                Map<Long, ParameterRecovery> recoveredParameters) {
            this(source, recoveredReturns, recoveredParameters, Map.of());
        }

        public Decompilation(SyntheticSourceFile source, Map<Long, DataType> recoveredReturns) {
            this(source, recoveredReturns, Map.of());
        }
    }

    public record RecoveredParameter(String name, DataType type) {
        public RecoveredParameter {
            if (name == null || name.isBlank() || type == null) {
                throw new IllegalArgumentException("recovered parameter name/type required");
            }
        }
    }

    /** Either an ordered complete recovered list, or a diagnostic without a partial list. */
    public record ParameterRecovery(List<RecoveredParameter> parameters, String omission) {
        public ParameterRecovery {
            parameters = List.copyOf(parameters);
            if (parameters.isEmpty() ? omission == null || omission.isBlank() : omission != null) {
                throw new IllegalArgumentException("parameter list or omission required exclusively");
            }
        }
    }

    @FunctionalInterface
    public interface DecompileOperation {
        DecompileResults decompile(DecompInterface decompiler, Function function,
                int timeoutSeconds, TaskMonitor monitor) throws CancelledException;
    }

    private GhidraSyntheticSource() {
    }

    static int timeoutSeconds(String option) {
        if (option == null) return DEFAULT_TIMEOUT_SECONDS;
        if (option.matches("[1-9][0-9]{0,6}")) {
            int seconds = Integer.parseInt(option);
            if (seconds <= MAX_TIMEOUT_SECONDS) return seconds;
        }
        throw new IllegalArgumentException("--decompile-timeout must be an integer from 1 to " + MAX_TIMEOUT_SECONDS);
    }

    public static SyntheticSourceFile decompile(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor)
            throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor).source();
    }

    public static Decompilation decompileDetailed(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor)
            throws CancelledException {
        return decompileObserved(program, exportedFunctions, rebaseDelta, monitor,
            GhidraParameterAllocation.UNCHANGED, message -> { }, (function, result, task) -> { }, DEFAULT_TIMEOUT_SECONDS);
    }

    /** Allows integration callers to wrap one decompilation attempt deterministically. */
    public static SyntheticSourceFile decompile(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor,
            DecompileOperation operation) throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor,
            operation).source();
    }

    public static Decompilation decompileDetailed(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor,
            DecompileOperation operation) throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor, operation,
            GhidraParameterAllocation.UNCHANGED, ignored -> { });
    }

    public static Decompilation decompileDetailed(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor,
            GhidraParameterAllocation allocation, java.util.function.Consumer<String> diagnostic)
            throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor, allocation, diagnostic,
            DEFAULT_TIMEOUT_SECONDS);
    }

    static Decompilation decompileDetailed(Program program, List<FunctionSymbol> exportedFunctions,
            long rebaseDelta, TaskMonitor monitor, GhidraParameterAllocation allocation,
            Consumer<String> diagnostic, int timeoutSeconds) throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor,
            DecompInterface::decompileFunction, allocation, diagnostic, (function, result, task) -> { }, 1, timeoutSeconds);
    }

    public static Decompilation decompileDetailed(Program program,
            List<FunctionSymbol> exportedFunctions, long rebaseDelta, TaskMonitor monitor,
            DecompileOperation operation, GhidraParameterAllocation allocation,
            java.util.function.Consumer<String> diagnostic) throws CancelledException {
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor, operation,
            allocation, diagnostic, (function, result, task) -> { }, 1, DEFAULT_TIMEOUT_SECONDS);
    }

    @FunctionalInterface
    interface ResultObserver {
        void accept(Function function, DecompileResults result, TaskMonitor monitor) throws CancelledException;
    }

    static Decompilation decompileObserved(Program program, List<FunctionSymbol> exportedFunctions,
            long rebaseDelta, TaskMonitor monitor, GhidraParameterAllocation allocation,
            Consumer<String> diagnostic, ResultObserver observer, int timeoutSeconds) throws CancelledException {
        // On small exports opening additional Ghidra decompiler processes costs more than it saves.
        int width = workerCount(exportedFunctions.size());
        return decompileDetailed(program, exportedFunctions, rebaseDelta, monitor,
            DecompInterface::decompileFunction, allocation, diagnostic, observer, width, timeoutSeconds);
    }

    static int workerCount(int selectedFunctions) {
        if (selectedFunctions < MIN_PARALLEL_FUNCTIONS) return 1;
        // HeadlessOptions records -max-cpu here. Ghidra adds one scheduling thread to that
        // limit in its general-purpose pools. Each of our workers owns a separate process.
        int limit = Integer.getInteger("cpu.core.limit", MAX_DECOMPILERS);
        int processors = Math.min(Runtime.getRuntime().availableProcessors(), SystemUtilities.getDefaultThreadPoolSize());
        return Math.clamp(Math.min(limit, processors), 1, MAX_DECOMPILERS);
    }

    static Decompilation decompileDetailed(Program program, List<FunctionSymbol> exportedFunctions,
            long rebaseDelta, TaskMonitor monitor, DecompileOperation operation, GhidraParameterAllocation allocation,
            Consumer<String> diagnostic, ResultObserver observer, int width, int timeoutSeconds) throws CancelledException {
        Objects.requireNonNull(operation, "decompile operation");
        var evidence = new SourceEvidence();
        Map<Long, FunctionSymbol> selected = new HashMap<>();
        for (FunctionSymbol symbol : exportedFunctions) {
            selected.put(symbol.address(), symbol);
        }
        try (var pool = new GhidraDecompilerPool(width, program, monitor, allocation, diagnostic, operation)) {
            FunctionIterator functions = program.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                if (!function.getEntryPoint().getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())) continue;
                long address;
                try {
                    address = GhidraImageBase.toElfAddress(function.getEntryPoint(), rebaseDelta);
                }
                catch (ArithmeticException unmappable) {
                    diagnostic.accept("Skipped source for " + function.getName() + " at " + function.getEntryPoint() +
                        ": " + unmappable.getMessage());
                    continue;
                }
                FunctionSymbol symbol = selected.remove(address);
                if (symbol == null) {
                    continue;
                }
                if (function.isThunk()) {
                    // Ghidra may substitute the destination's body when decompiling
                    // a thunk. That text is not source evidence for this memory body.
                    evidence.texts.add(FunctionText.omitted(symbol.name(), symbol.address(),
                        "curated thunk; destination decompilation is not source for this body"));
                    continue;
                }
                monitor.setMessage("Decompiling " + symbol.name());
                pool.submit(function, timeoutSeconds, (decompiler, read) ->
                    evidence.collect(function, symbol, decompiler, read, rebaseDelta, monitor, observer, timeoutSeconds));
            }
            pool.finish();
        }
        monitor.checkCancelled();
        for (FunctionSymbol missing : selected.values()) {
            evidence.texts.add(new FunctionText(missing.name(), missing.address(), null,
                "selected function was not found during the decompiler pass"));
        }
        return new Decompilation(SyntheticSourceFile.build(program.getName(),
            program.getLanguageID().toString(), evidence.texts), evidence.recoveredReturns,
            evidence.recoveredParameters, evidence.recoveredStatics);
    }

    private static final class SourceEvidence {
        final List<FunctionText> texts = new ArrayList<>();
        final Map<Long, DataType> recoveredReturns = new HashMap<>();
        final Map<Long, ParameterRecovery> recoveredParameters = new HashMap<>();
        final Map<Long, GhidraStaticRecovery.Result> recoveredStatics = new HashMap<>();

        void collect(Function function, FunctionSymbol symbol, DecompInterface decompiler, GhidraDecompilerPool.Result read,
                long rebaseDelta, TaskMonitor monitor, ResultObserver observer, int timeoutSeconds) throws CancelledException {
            try {
                DecompileResults result = read.get();
                monitor.checkCancelled();
                observer.accept(function, result, monitor);
                monitor.checkCancelled();
                if (result != null && result.decompileCompleted() &&
                        result.getDecompiledFunction() != null) {
                    String c = result.getDecompiledFunction().getC();
                    DataType recovered = result.getHighFunction() == null ? null :
                        result.getHighFunction().getFunctionPrototype().getReturnType();
                    boolean acceptReturn = GhidraTypeGraph.acceptRecoveredReturn(function,
                        recovered);
                    ParameterRecovery parameters = result.getHighFunction() == null ||
                            !GhidraTypeGraph.acceptRecoveredParameters(function) ? null :
                        recoverParameters(result.getHighFunction().getFunctionPrototype());
                    var statics = GhidraStaticRecovery.recover(result.getHighFunction(), monitor);
                    texts.add(new FunctionText(symbol.name(), symbol.address(),
                        c, null, mapTokens(result.getCCodeMarkup(), c, symbol, function.getBody(),
                            rebaseDelta)));
                    if (acceptReturn) {
                        recoveredReturns.put(symbol.address(), recovered);
                    }
                    if (parameters != null) {
                        recoveredParameters.put(symbol.address(), parameters);
                    }
                    recoveredStatics.put(symbol.address(), statics);
                }
                else {
                    String failureDiagnostic = result == null ? "no decompiler result" :
                        result.getErrorMessage();
                    if (result != null && result.isTimedOut()) {
                        failureDiagnostic = "decompilation timed out after " + timeoutSeconds + " seconds";
                    }
                    texts.add(new FunctionText(symbol.name(), symbol.address(), null,
                        failureDiagnostic == null || failureDiagnostic.isBlank()
                                ? "decompilation did not complete" : failureDiagnostic));
                    decompiler.resetDecompiler();
                }
            }
            catch (java.util.concurrent.CancellationException cancelled) {
                throw new CancelledException();
            }
            catch (RuntimeException failure) {
                texts.add(new FunctionText(symbol.name(), symbol.address(), null,
                    failure.getClass().getSimpleName() + ": " + failure.getMessage()));
                decompiler.resetDecompiler();
            }
        }
    }

    private static ParameterRecovery recoverParameters(FunctionPrototype prototype) {
        if (prototype.getNumParams() == 0) {
            return null;
        }
        if (prototype.isVarArg()) {
            return new ParameterRecovery(List.of(), "inferred variadic signature is outside the supported recovery policy");
        }
        List<RecoveredParameter> parameters = new ArrayList<>();
        java.util.Set<String> names = new java.util.HashSet<>();
        for (int index = 0; index < prototype.getNumParams(); index++) {
            var parameter = prototype.getParam(index);
            if (parameter == null || parameter.isThisPointer() || parameter.isHiddenReturn()) {
                return new ParameterRecovery(List.of(), "missing or implicit parameter at position " + index);
            }
            String name = parameter.getName();
            if (name == null || name.isBlank() || !names.add(name) ||
                    !supportedParameterType(parameter.getDataType())) {
                return new ParameterRecovery(List.of(), "unresolved type or ambiguous name at position " + index);
            }
            parameters.add(new RecoveredParameter(name, parameter.getDataType()));
        }
        return new ParameterRecovery(parameters, null);
    }

    static boolean supportedParameterType(DataType type) {
        return type != null && !Undefined.isUndefined(type) &&
            (type instanceof AbstractIntegerDataType || type instanceof AbstractFloatDataType ||
                type instanceof BooleanDataType || type instanceof Pointer) && type.getLength() > 0;
    }

    static List<RelativeLine> mapTokens(ClangTokenGroup markup, String c,
            FunctionSymbol function, AddressSetView body, long rebaseDelta) {
        if (markup == null) {
            return List.of();
        }
        Map<Integer, List<Long>> lines = new TreeMap<>();
        int cLineCount = c.split("\\n", -1).length;
        for (ClangLine clangLine : DecompilerUtils.toLines(markup)) {
            int line = clangLine.getLineNumber();
            if (line < 1 || line > cLineCount) {
                continue;
            }
            for (ClangToken token : clangLine.getAllTokens()) {
                String text = token.getText();
                if (text == null || text.isBlank() ||
                        token.getSyntaxType() == ClangToken.COMMENT_COLOR) {
                    continue;
                }
                Address evidence = token.getPcodeOp() == null ? token.getMinAddress()
                        : token.getPcodeOp().getSeqnum().getTarget();
                if (evidence == null || !evidence.isMemoryAddress() || !body.contains(evidence)) {
                    continue;
                }
                long address = GhidraImageBase.toElfAddress(evidence, rebaseDelta);
                if (function.contains(address)) {
                    lines.computeIfAbsent(line, ignored -> new ArrayList<>()).add(address);
                }
            }
        }
        return lines.entrySet().stream()
            .map(entry -> new RelativeLine(entry.getKey(), entry.getValue())).toList();
    }
}
