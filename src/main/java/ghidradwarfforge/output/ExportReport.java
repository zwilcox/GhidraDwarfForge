package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.UncheckedIOException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.BooleanSupplier;

import com.google.gson.stream.JsonWriter;

import ghidradwarfforge.GhidraFunctionSymbols.SkipReason;
import ghidradwarfforge.GhidraFunctionSymbols.SkippedFunction;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.elf.DwarfTarget;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.FunctionStaticPolicy;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph.OpaqueType;

/** Deterministic JSON summary for one export attempt. */
public final class ExportReport {
    public static final int SCHEMA_VERSION = 3;
    public static final int COVERAGE_SCHEMA_VERSION = 4;
    static final String OMITTED_SOURCE = "OMITTED_SOURCE";
    private static final int SHORT_LIST = 4096;

    /** PARTIAL is a completed export in which a function failed or was left out, or that needs cleanup. */
    public enum Status {
        SUCCESS, PARTIAL, CANCELLED, FATAL
    }

    public enum ValidationStatus {
        NOT_RUN
    }

    public record TargetInfo(String architecture, int addressBits, String byteOrder) {
        public TargetInfo {
            requireText(architecture, "target architecture");
            requireText(byteOrder, "target byte order");
            if (addressBits != 32 && addressBits != 64) {
                throw new IllegalArgumentException("target address size must be 32 or 64 bits");
            }
        }
    }

    public record Artifacts(String inputPath, String inputSha256, String outputPath,
            String outputSha256, String sourcePath, String sourceSha256) {
        public Artifacts {
            requireText(inputPath, "input path");
            requireHash(inputSha256, "input SHA-256");
            requireText(outputPath, "output path");
            requireHash(outputSha256, "output SHA-256");
            requireText(sourcePath, "source path");
            requireHash(sourceSha256, "source SHA-256");
        }
    }

    public record Counts(int functionsExported, int functionsDecompiled,
            int functionsFailed, int functionsSkipped, int functionSignatures,
            int parameters, int localVariables, int globalVariables, int functionStaticVariables,
            int canonicalTypes,
            int defensibleVariableLocations, int omittedLocationRanges,
            int mappedSourceLines, int unsupportedConstructs, int diagnostics) {
        public Counts {
            if (functionsExported < 0 || functionsDecompiled < 0 || functionsFailed < 0 ||
                    functionsSkipped < 0 || functionSignatures < 0 || parameters < 0 ||
                    localVariables < 0 || globalVariables < 0 || functionStaticVariables < 0 ||
                    canonicalTypes < 0 ||
                    defensibleVariableLocations < 0 || omittedLocationRanges < 0 ||
                    mappedSourceLines < 0 || unsupportedConstructs < 0 || diagnostics < 0) {
                throw new IllegalArgumentException("export counts must be nonnegative");
            }
        }
    }

    public record FunctionFailure(String name, long address, String diagnostic) {
        public FunctionFailure {
            requireText(name, "failed function name");
            requireText(diagnostic, "failed function diagnostic");
        }
    }

    public record SkippedFunctionInfo(String name, String reason) {
        public SkippedFunctionInfo {
            requireText(name, "skipped function name");
            requireText(reason, "skipped function reason");
        }
    }

    public record OmittedLocation(String function, String variable, String kind,
            long startAddress, long endAddress, String reason, String diagnostic) {
        public OmittedLocation {
            requireText(function, "omitted-location function");
            requireText(variable, "omitted-location variable");
            requireText(kind, "omitted-location variable kind");
            requireText(reason, "omitted-location reason");
            requireText(diagnostic, "omitted-location diagnostic");
            if (Long.compareUnsigned(endAddress, startAddress) <= 0) {
                throw new IllegalArgumentException("invalid omitted-location range");
            }
        }
    }

    public record UnsupportedConstruct(String kind, String name, String diagnostic) {
        public UnsupportedConstruct {
            requireText(kind, "unsupported construct kind");
            requireText(name, "unsupported construct name");
            requireText(diagnostic, "unsupported construct diagnostic");
        }
    }

    public record Failure(String type, String message) {
        public Failure {
            requireText(type, "failure type");
            requireText(message, "failure message");
        }
    }

    private final Status status;
    private final TargetInfo target;
    private final Artifacts artifacts;
    private final Counts counts;
    private final List<String> sections;
    private final List<FunctionFailure> failedFunctions;
    private final List<SkippedFunctionInfo> skippedFunctions;
    private final List<OmittedLocation> omittedLocations;
    private final List<UnsupportedConstruct> unsupportedConstructs;
    private final List<String> diagnostics;
    private final ValidationStatus validationStatus;
    private final String producer;
    private final Failure failure;

    private ExportReport(Status status, TargetInfo target, Artifacts artifacts, Counts counts,
            List<String> sections, List<FunctionFailure> failedFunctions,
            List<SkippedFunctionInfo> skippedFunctions,
            List<OmittedLocation> omittedLocations,
            List<UnsupportedConstruct> unsupportedConstructs, List<String> diagnostics,
            ValidationStatus validationStatus, String producer, Failure failure) {
        this.status = status;
        this.target = target;
        this.artifacts = artifacts;
        this.counts = counts;
        this.sections = List.copyOf(sections);
        this.failedFunctions = List.copyOf(failedFunctions);
        this.skippedFunctions = List.copyOf(skippedFunctions);
        this.omittedLocations = List.copyOf(omittedLocations);
        this.unsupportedConstructs = List.copyOf(unsupportedConstructs);
        this.diagnostics = List.copyOf(diagnostics);
        this.validationStatus = validationStatus;
        this.producer = producer;
        this.failure = failure;
    }

    public static ExportReport completed(DwarfTarget target, String producer,
            Path input, String inputSha256, Path output, String outputSha256,
            Path sourcePath, String sourceSha256, int functionCount,
            List<String> sectionNames, SyntheticSourceFile source,
            ProgramTypeModel typeModel, List<SkippedFunction> skipped,
            List<String> diagnosticMessages) {
        if (target == null || source == null || typeModel == null) {
            throw new IllegalArgumentException("completed export report requires its models");
        }
        List<FunctionFailure> failures = source.functions().stream()
            .filter(function -> function.failureDiagnostic() != null)
            .map(function -> new FunctionFailure(function.name(), function.address(),
                function.failureDiagnostic()))
            .sorted(Comparator.comparing(FunctionFailure::address, Long::compareUnsigned)
                .thenComparing(FunctionFailure::name))
            .toList();
        List<SkippedFunctionInfo> skippedFunctions = skipped.stream()
            .map(function -> new SkippedFunctionInfo(function.name(), function.reason().name()))
            .sorted(Comparator.comparing(SkippedFunctionInfo::name)
                .thenComparing(SkippedFunctionInfo::reason))
            .toList();
        List<OmittedLocation> omitted = new ArrayList<>();
        typeModel.variableStorage().variables().forEach(variable ->
            variable.locations().forEach(location -> {
                if (location.storage() instanceof UnavailableStorage unavailable) {
                    omitted.add(new OmittedLocation(variable.functionName(), variable.name(),
                        variable.kind().name(), location.start(), location.end(),
                        unavailable.reason().name(), unavailable.diagnostic()));
                }
            }));
        omitted.sort(Comparator.comparing(OmittedLocation::function)
            .thenComparing(OmittedLocation::kind)
            .thenComparing(OmittedLocation::variable)
            .thenComparing(OmittedLocation::startAddress, Long::compareUnsigned)
            .thenComparing(OmittedLocation::endAddress, Long::compareUnsigned)
            .thenComparing(OmittedLocation::reason));
        List<UnsupportedConstruct> unsupported = java.util.stream.Stream.concat(
            typeModel.types().nodes().stream()
                .filter(OpaqueType.class::isInstance).map(OpaqueType.class::cast)
                .map(type -> new UnsupportedConstruct("OPAQUE_TYPE", type.name(), type.diagnostic())),
            source.functions().stream().filter(function -> function.omissionDiagnostic() != null)
                .map(function -> new UnsupportedConstruct(OMITTED_SOURCE, function.name(),
                    function.omissionDiagnostic())))
            .sorted(Comparator.comparing(UnsupportedConstruct::kind)
                .thenComparing(UnsupportedConstruct::name)
                .thenComparing(UnsupportedConstruct::diagnostic))
            .toList();
        var functionStatics = FunctionStaticPolicy.select(typeModel, source);
        List<String> diagnostics = java.util.stream.Stream.concat(diagnosticMessages.stream(),
            functionStatics.diagnostics().stream()).distinct().sorted().toList();
        int decompiled = Math.toIntExact(source.functions().stream()
            .filter(SyntheticSourceFile.FunctionLines::decompiled).count());
        int parameters = typeModel.functions().stream()
            .mapToInt(function -> function.parameters().size()).sum();
        int locals = typeModel.functions().stream()
            .mapToInt(function -> function.locals().size()).sum();
        int defensibleLocations = Math.toIntExact(typeModel.variableStorage().variables()
            .stream().filter(variable -> variable.hasDefensibleLocation()).count());
        Counts reportCounts = new Counts(functionCount, decompiled, failures.size(),
            skippedFunctions.size(), typeModel.functions().size(), parameters, locals,
            typeModel.globals().size(), functionStatics.exported().size(),
            typeModel.types().nodes().size(), defensibleLocations,
            omitted.size(), source.mappedLines().size(), unsupported.size(), diagnostics.size());
        Status reportStatus = incomplete(failures, skippedFunctions, unsupported) ? Status.PARTIAL : Status.SUCCESS;
        return new ExportReport(reportStatus,
            new TargetInfo(target.name(), target.addressBytes() * 8,
                target.littleEndian() ? "LITTLE_ENDIAN" : "BIG_ENDIAN"),
            new Artifacts(normalize(input), inputSha256, normalize(output), outputSha256,
                normalize(sourcePath), sourceSha256), reportCounts,
            sectionNames.stream().distinct().sorted().toList(), failures, skippedFunctions,
            omitted, unsupported, diagnostics, ValidationStatus.NOT_RUN,
            requireText(producer, "DWARF producer"), null);
    }

    /** Whether a function failed or was left out. Everything else in the report is only counted. */
    static boolean incomplete(List<FunctionFailure> failures, List<SkippedFunctionInfo> skipped,
            List<UnsupportedConstruct> unsupported) {
        return !failures.isEmpty() || skipped.stream().anyMatch(function -> !SkipReason.routine(function.reason())) ||
            unsupported.stream().anyMatch(construct -> construct.kind().equals(OMITTED_SOURCE));
    }

    public static ExportReport terminal(Status status, Throwable throwable) {
        String message = throwable.getMessage();
        if (message == null || message.isBlank()) {
            message = throwable.getClass().getName();
        }
        return terminal(status, new Failure(throwable.getClass().getName(), message));
    }

    private static ExportReport terminal(Status status, Failure failure) {
        if (status != Status.CANCELLED && status != Status.FATAL) {
            throw new IllegalArgumentException("terminal report status must be CANCELLED or FATAL");
        }
        return new ExportReport(status, null, null, null, List.of(), List.of(), List.of(),
            List.of(), List.of(), List.of(), ValidationStatus.NOT_RUN, null, failure);
    }

    /** Keep the launcher's terminal report readable even when the exception message is unsuitable for JSON. */
    public String toTerminalJson() throws IOException {
        if (failure == null) throw new IllegalStateException("terminal report needs an export failure");
        return withReadableFailure(ReportJsonReader.DEFAULT_LIMITS).toJsonWithCoverage(null, () -> false);
    }

    private ExportReport withReadableFailure(ReportJsonReader.Limits limits) {
        String message = failure.message();
        int limit = limits.stringUnits();
        boolean truncated = message.length() > limit;
        int end = truncated ? limit - 1 : message.length();
        if (truncated && Character.isHighSurrogate(message.charAt(end - 1)) && Character.isLowSurrogate(message.charAt(end))) {
            end--;
        }
        var safe = new StringBuilder(end + (truncated ? 1 : 0));
        for (int index = 0; index < end; index++) {
            char unit = message.charAt(index);
            if (Character.isHighSurrogate(unit) && index + 1 < end && Character.isLowSurrogate(message.charAt(index + 1))) {
                safe.append(unit).append(message.charAt(++index));
            }
            else safe.append(Character.isSurrogate(unit) ? '\ufffd' : unit);
        }
        if (truncated) safe.append('\u2026');
        return terminal(status, new Failure(failure.type(), safe.toString()));
    }

    /** Keep completed artifact claims when cleanup or presentation reports a warning. The result is always PARTIAL. */
    public ExportReport withPublicationWarning(String warning) {
        requireText(warning, "publication warning");
        if (counts == null) {
            throw new IllegalStateException("publication warning requires completed artifact claims");
        }
        List<String> messages = new ArrayList<>(diagnostics);
        if (!messages.contains(warning)) messages.add(warning);
        messages.sort(Comparator.naturalOrder());
        Counts updated = new Counts(counts.functionsExported(), counts.functionsDecompiled(),
            counts.functionsFailed(), counts.functionsSkipped(), counts.functionSignatures(), counts.parameters(),
            counts.localVariables(), counts.globalVariables(), counts.functionStaticVariables(), counts.canonicalTypes(),
            counts.defensibleVariableLocations(), counts.omittedLocationRanges(), counts.mappedSourceLines(),
            counts.unsupportedConstructs(), messages.size());
        return new ExportReport(Status.PARTIAL, target, artifacts, updated, sections, failedFunctions,
            skippedFunctions, omittedLocations, unsupportedConstructs, messages, validationStatus, producer, failure);
    }

    public Status status() {
        return status;
    }

    public Counts counts() {
        return counts;
    }

    /**
     * Write the coverage-bearing report. The basic report omits the coverage field.
     * Full reader preflight finishes before returning publishable text; callers
     * must invoke this during staging, before replacing the final artifact pair.
     * Coverage remains informational and validation status remains NOT_RUN.
     */
    public String toJsonWithCoverage(CoverageReportClaims coverage, BooleanSupplier cancelled) throws IOException {
        return toJsonWithCoverage(coverage, cancelled, ReportJsonReader.DEFAULT_LIMITS);
    }

    String toJsonWithCoverage(CoverageReportClaims coverage, BooleanSupplier cancelled,
            ReportJsonReader.Limits limits) throws IOException {
        return toJsonWithCoverage(coverage, Integer.MAX_VALUE, cancelled, limits);
    }

    /** Report text that passed its reader. A null omittedDetail means the report is complete. */
    public record Prepared(String json, String omittedDetail) { }

    /**
     * Write the complete report, or a shorter one if the complete report is over a reader limit.
     * The debug files are good in both cases, so the size of their description must not discard them.
     * A failed export has no coverage. Its report keeps the readable part of the failure message.
     */
    public Prepared prepare(CoverageReportClaims coverage, BooleanSupplier cancelled) throws IOException {
        return prepare(coverage, cancelled, ReportJsonReader.DEFAULT_LIMITS);
    }

    Prepared prepare(CoverageReportClaims coverage, BooleanSupplier cancelled, ReportJsonReader.Limits limits)
            throws IOException {
        if (failure != null) {
            ExportReport readable = withReadableFailure(limits);
            return new Prepared(readable.toJsonWithCoverage(coverage, cancelled, limits), readable.failure.equals(failure) ? null :
                "The JSON report has only the readable part of the failure message.");
        }
        String reason;
        try {
            return new Prepared(toJsonWithCoverage(coverage, cancelled, limits), null);
        }
        catch (ReportJsonReader.LimitException tooLarge) {
            reason = tooLarge.getMessage();
        }
        // With very many functions, the lists of omissions and messages can pass a limit on their own.
        for (int entries : new int[] {Integer.MAX_VALUE, SHORT_LIST}) {
            try {
                return totalsOnly(coverage, entries, reason, cancelled, limits);
            }
            catch (ReportJsonReader.LimitException tooLarge) {
                // Shorten the lists next.
            }
        }
        return totalsOnly(coverage, 0, reason, cancelled, limits);
    }

    private Prepared totalsOnly(CoverageReportClaims coverage, int entries, String reason, BooleanSupplier cancelled,
            ReportJsonReader.Limits limits) throws IOException {
        String omitted = "The JSON report has coverage totals only. Coverage for each function would make it too large to read (" +
            reason + ")." + (entries == Integer.MAX_VALUE ? "" :
                " Its lists stop at " + entries + " entries, and its counts are complete.");
        return new Prepared(toJsonWithCoverage(coverage.totalsOnly(omitted), entries, cancelled, limits), omitted);
    }

    private String toJsonWithCoverage(CoverageReportClaims coverage, int entries, BooleanSupplier cancelled,
            ReportJsonReader.Limits limits) throws IOException {
        ReportJsonReader.checkCancelled(cancelled);
        boolean terminal = status == Status.FATAL || status == Status.CANCELLED;
        if (terminal != (coverage == null)) {
            throw new IllegalArgumentException("completed report needs coverage; terminal report must omit its claims");
        }
        var output = new CoverageReportJson.BoundedWriter(limits.bytes(), cancelled);
        try (var json = new JsonWriter(output)) {
            writeJson(json, COVERAGE_SCHEMA_VERSION, coverage, entries, cancelled);
        }
        String text = output.result();
        ReportJsonReader.checkCancelled(cancelled);
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        try {
            ExportReportClaims.readWithCoverage(Path.of("unopened-report-preflight"), cancelled,
                ignored -> new ByteArrayInputStream(bytes), limits);
        }
        catch (ExportReportClaims.TerminalReportException expected) {
            if (!terminal || expected.status() != status) throw expected;
        }
        ReportJsonReader.checkCancelled(cancelled);
        return text;
    }

    private void writeJson(JsonWriter json, int version, CoverageReportClaims coverage, int entries,
            BooleanSupplier cancelled) throws IOException {
        json.setSerializeNulls(true);
        json.beginObject();
        json.name("schemaVersion").value(version);
        String release = ReleaseVersion.installedNumber();
        if (release != null) json.name("releaseVersion").value(release);
        json.name("status").value(status.name());
        json.name("target");
        if (target == null) json.nullValue();
        else {
            json.beginObject();
            json.name("architecture").value(target.architecture());
            json.name("addressBits").value(target.addressBits());
            json.name("byteOrder").value(target.byteOrder());
            json.endObject();
        }
        json.name("artifacts");
        if (artifacts == null) json.nullValue();
        else {
            json.beginObject();
            json.name("inputPath").value(artifacts.inputPath());
            json.name("inputSha256").value(artifacts.inputSha256());
            json.name("outputPath").value(artifacts.outputPath());
            json.name("outputSha256").value(artifacts.outputSha256());
            json.name("sourcePath").value(artifacts.sourcePath());
            json.name("sourceSha256").value(artifacts.sourceSha256());
            json.endObject();
        }
        json.name("counts");
        if (counts == null) json.nullValue();
        else {
            json.beginObject();
            json.name("functionsExported").value(counts.functionsExported());
            json.name("functionsDecompiled").value(counts.functionsDecompiled());
            json.name("functionsFailed").value(counts.functionsFailed());
            json.name("functionsSkipped").value(counts.functionsSkipped());
            json.name("functionSignatures").value(counts.functionSignatures());
            json.name("parameters").value(counts.parameters());
            json.name("localVariables").value(counts.localVariables());
            json.name("globalVariables").value(counts.globalVariables());
            json.name("functionStaticVariables").value(counts.functionStaticVariables());
            json.name("canonicalTypes").value(counts.canonicalTypes());
            json.name("defensibleVariableLocations").value(counts.defensibleVariableLocations());
            json.name("omittedLocationRanges").value(counts.omittedLocationRanges());
            json.name("mappedSourceLines").value(counts.mappedSourceLines());
            json.name("unsupportedConstructs").value(counts.unsupportedConstructs());
            json.name("diagnostics").value(counts.diagnostics());
            json.endObject();
        }
        json.name("sections");
        strings(json, sections, cancelled);
        json.name("failedFunctions");
        objects(json, first(failedFunctions, entries), cancelled, function -> {
            json.name("name").value(function.name());
            json.name("address").value(hex(function.address()));
            json.name("diagnostic").value(function.diagnostic());
        });
        json.name("skippedFunctions");
        objects(json, first(skippedFunctions, entries), cancelled, function -> {
            json.name("name").value(function.name());
            json.name("reason").value(function.reason());
        });
        json.name("omittedLocations");
        objects(json, first(omittedLocations, entries), cancelled, location -> {
            json.name("function").value(location.function());
            json.name("variable").value(location.variable());
            json.name("kind").value(location.kind());
            json.name("startAddress").value(hex(location.startAddress()));
            json.name("endAddress").value(hex(location.endAddress()));
            json.name("reason").value(location.reason());
            json.name("diagnostic").value(location.diagnostic());
        });
        json.name("unsupportedConstructs");
        objects(json, first(unsupportedConstructs, entries), cancelled, construct -> {
            json.name("kind").value(construct.kind());
            json.name("name").value(construct.name());
            json.name("diagnostic").value(construct.diagnostic());
        });
        json.name("diagnostics");
        strings(json, first(diagnostics, entries), cancelled);
        json.name("validation").beginObject().name("status").value(validationStatus.name()).endObject();
        json.name("producer").value(producer);
        json.name("failure");
        if (failure == null) json.nullValue();
        else json.beginObject().name("type").value(failure.type()).name("message").value(failure.message()).endObject();
        if (version == COVERAGE_SCHEMA_VERSION) {
            json.name("coverage");
            if (coverage == null) json.nullValue();
            else CoverageReportJson.writeTo(json, coverage, cancelled);
        }
        json.endObject();
    }

    private static <T> List<T> first(List<T> values, int entries) {
        return values.subList(0, Math.min(values.size(), entries));
    }

    private static void strings(JsonWriter json, List<String> values, BooleanSupplier cancelled) throws IOException {
        json.beginArray();
        for (String value : values) {
            ReportJsonReader.checkCancelled(cancelled);
            json.value(value);
        }
        json.endArray();
    }

    private static <T> void objects(JsonWriter json, List<T> values, BooleanSupplier cancelled,
            JsonObjectWriter<T> writer) throws IOException {
        json.beginArray();
        for (T value : values) {
            ReportJsonReader.checkCancelled(cancelled);
            json.beginObject();
            writer.write(value);
            json.endObject();
        }
        json.endArray();
    }

    @FunctionalInterface
    private interface JsonObjectWriter<T> { void write(T value) throws IOException; }

    public String toJson() {
        var output = new ByteArrayOutputStream(1024);
        // Even a failure message containing invalid UTF-16 must be printable as UTF-8.
        var encoder = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPLACE)
            .replaceWith("\ufffd".getBytes(StandardCharsets.UTF_8));
        try (var json = new JsonWriter(new OutputStreamWriter(output, encoder))) {
            writeJson(json, SCHEMA_VERSION, null, Integer.MAX_VALUE, () -> false);
        }
        catch (IOException failure) {
            throw new UncheckedIOException(failure);
        }
        return output.toString(StandardCharsets.UTF_8);
    }

    private static String hex(long value) {
        return "0x" + Long.toHexString(value);
    }

    private static String normalize(Path path) {
        // Reporting must not reinterpret traversal or require files to remain
        // accessible after export. Production supplies already-resolved paths.
        return path.toAbsolutePath().toString();
    }

    private static String requireText(String value, String description) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(description + " is required");
        }
        return value;
    }

    private static void requireHash(String value, String description) {
        if (value == null || !value.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException(description + " is invalid");
        }
    }
}
