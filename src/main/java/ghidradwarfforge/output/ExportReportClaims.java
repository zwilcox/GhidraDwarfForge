package ghidradwarfforge.output;

import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.GhidraFunctionSymbols.SkipReason;

/**
 * Immutable claims from one current-shape completed export report. These are
 * reported strings/counts, not verified files, ELF identity, validation results,
 * an atomic snapshot, or attachment readiness. Only the supplied report is
 * opened. Artifact paths and hashes retain their exporting-host spelling;
 * referenced artifacts are never opened, resolved, normalized or compared.
 *
 * Schemas 1 and 2 retain historical native producer metadata. Schemas 3 and 4
 * identify the DWARF producer directly. All four require the
 * functionStaticVariables count. Older schema-one shapes are unsupported;
 * version/field presence cannot attest exporter version or count semantics.
 * The lightweight read methods validate and discard inventories. Their five explicit cardinalities
 * and SUCCESS/PARTIAL status rule are checked without inferring relationships
 * between independently supplied legacy function, type, or variable counts.
 * Earlier releases also reported PARTIAL when an export had only counted a routine
 * omission, so that status is accepted whenever any inventory has an entry.
 * Each coverage-bearing schema validates its required coverage payload, even in
 * lightweight reads. Only readWithCoverage retains that payload in its result;
 * basic reports omit coverage. Coverage is informational. When it has totals only, the
 * report was too large to keep in full, and an inventory may stop before its count.
 *
 * Reader resource limits, not writer/JSON format constraints: 64 MiB input
 * (plus at most one byte to detect overflow), 65536 UTF-16 units per string,
 * nesting eight, one million legacy values, five million coverage values,
 * six million total values, and 250000 elements per array. Schema one retains
 * its one-million-value limit. Coverage counters are shared across all nested
 * decoders and cannot be reused for legacy fields. Strings
 * are bounded before Gson can grow an unbounded token. Cancellation is checked
 * before opening, around reads, per character/value and after EOF; it cannot
 * interrupt a blocked filesystem read. The owned stream always closes.
 * The opt-in detailed methods retain the five diagnostic inventories with
 * additional limits of 16384 total entries and 1048576 UTF-16 string units.
 * They preserve order/text without assigning severity, and return no partial
 * inventory on failure. Retention does not upgrade PARTIAL or NOT_RUN.
 */
public record ExportReportClaims(int schemaVersion, ExportReport.Status status,
        ExportReport.TargetInfo target, ExportReport.Artifacts artifacts,
        ExportReport.Counts counts, ExportReport.ValidationStatus validationStatus,
        String producer) {
    private static final int CURRENT_SCHEMA = ExportReport.COVERAGE_SCHEMA_VERSION;

    public static boolean hasCoverage(int schemaVersion) {
        return schemaVersion == 2 || schemaVersion == CURRENT_SCHEMA;
    }

    /** Reported inventory values in input order, without classification or normalization. */
    public record Inventories(List<ExportReport.FunctionFailure> failedFunctions,
            List<ExportReport.SkippedFunctionInfo> skippedFunctions,
            List<ExportReport.OmittedLocation> omittedLocations,
            List<ExportReport.UnsupportedConstruct> unsupportedConstructs,
            List<String> diagnostics) {
        public Inventories {
            failedFunctions = List.copyOf(failedFunctions);
            skippedFunctions = List.copyOf(skippedFunctions);
            omittedLocations = List.copyOf(omittedLocations);
            unsupportedConstructs = List.copyOf(unsupportedConstructs);
            diagnostics = List.copyOf(diagnostics);
        }

        void requireConsistentWith(ExportReportClaims claims) {
            Objects.requireNonNull(claims, "claims");
            var counts = claims.counts();
            if (counts.functionsFailed() != failedFunctions.size() ||
                    counts.functionsSkipped() != skippedFunctions.size() ||
                    counts.omittedLocationRanges() != omittedLocations.size() ||
                    counts.unsupportedConstructs() != unsupportedConstructs.size() ||
                    counts.diagnostics() != diagnostics.size()) {
                throw new IllegalArgumentException("detailed inventories disagree with reported counts");
            }
            if (!claims.statusAgrees(ExportReport.incomplete(failedFunctions, skippedFunctions, unsupportedConstructs))) {
                throw new IllegalArgumentException("detailed inventories disagree with reported status");
            }
        }
    }

    private boolean statusAgrees(boolean incomplete) {
        return status == ExportReport.Status.PARTIAL ? inventoryTotal() != 0 : !incomplete;
    }

    /** Claims and inventories from the same complete parse, not a validation receipt. */
    public record Detailed(ExportReportClaims claims, Inventories inventories) {
        public Detailed {
            Objects.requireNonNull(inventories, "inventories").requireConsistentWith(claims);
        }
    }

    /** Reported coverage from the same complete parse; null means the basic report omitted coverage. */
    public record WithCoverage(ExportReportClaims claims, CoverageReportClaims coverage) {
        public WithCoverage {
            Objects.requireNonNull(claims, "claims");
            if (hasCoverage(claims.schemaVersion()) != (coverage != null)) {
                throw new IllegalArgumentException("coverage availability differs from report schema");
            }
        }
    }

    static final RetentionLimits DEFAULT_RETENTION = new RetentionLimits(16384, 1048576);

    /** Reader-only bounds; numeric address fields are not retained string units. */
    record RetentionLimits(int entries, int stringUnits) {
        RetentionLimits {
            if (entries < 0 || stringUnits < 0) {
                throw new IllegalArgumentException("negative detailed retention limit");
            }
        }
    }

    public ExportReportClaims {
        if ((schemaVersion < 1 || schemaVersion > CURRENT_SCHEMA) ||
                (status != ExportReport.Status.SUCCESS && status != ExportReport.Status.PARTIAL)) {
            throw new IllegalArgumentException("completed current-schema report claims are required");
        }
        Objects.requireNonNull(target, "target");
        Objects.requireNonNull(artifacts, "artifacts");
        Objects.requireNonNull(counts, "counts");
        Objects.requireNonNull(validationStatus, "validationStatus");
        if (producer == null || producer.isBlank()) {
            throw new IllegalArgumentException("reported DWARF producer is required");
        }
    }

    private long inventoryTotal() {
        return (long) counts.functionsFailed() + counts.functionsSkipped() + counts.omittedLocationRanges() +
            counts.unsupportedConstructs() + counts.diagnostics();
    }

    /** A structurally valid terminal report contains no completed artifact claims. */
    public static final class TerminalReportException extends IOException {
        private static final long serialVersionUID = 1L;
        private final ExportReport.Status status;

        private TerminalReportException(ExportReport.Status status) {
            super("terminal " + status + " report has no completed artifact claims");
            this.status = status;
        }

        public ExportReport.Status status() {
            return status;
        }
    }

    /** A version or historical shape is outside this reader's explicit contract. */
    public static final class UnsupportedReportShapeException extends IOException {
        private static final long serialVersionUID = 1L;

        private UnsupportedReportShapeException(String message) {
            super(message);
        }
    }

    @FunctionalInterface
    interface InputOpener {
        InputStream open(Path path) throws IOException;
    }

    public static ExportReportClaims read(Path report) throws IOException {
        return read(report, () -> false);
    }

    public static ExportReportClaims read(Path report, BooleanSupplier cancelled) throws IOException {
        return read(report, cancelled, Files::newInputStream, ReportJsonReader.DEFAULT_LIMITS);
    }

    public static Detailed readDetailed(Path report) throws IOException {
        return readDetailed(report, () -> false);
    }

    public static Detailed readDetailed(Path report, BooleanSupplier cancelled) throws IOException {
        return readDetailed(report, cancelled, Files::newInputStream,
            ReportJsonReader.DEFAULT_LIMITS, DEFAULT_RETENTION);
    }

    public static WithCoverage readWithCoverage(Path report, BooleanSupplier cancelled) throws IOException {
        return readWithCoverage(report, cancelled, Files::newInputStream, ReportJsonReader.DEFAULT_LIMITS);
    }

    static WithCoverage readWithCoverage(Path report, BooleanSupplier cancelled, InputOpener opener,
            ReportJsonReader.Limits limits) throws IOException {
        return parse(report, cancelled, opener, limits, null);
    }

    static Detailed readDetailed(Path report, BooleanSupplier cancelled, InputOpener opener,
            ReportJsonReader.Limits limits, RetentionLimits retentionLimits) throws IOException {
        Retention retained = new Retention(Objects.requireNonNull(retentionLimits, "retentionLimits"));
        ExportReportClaims claims = parse(report, cancelled, opener, limits, retained).claims();
        // Nothing escapes until the complete strict parse AND owned stream close.
        ReportJsonReader.checkCancelled(cancelled);
        if (retained.entries != claims.inventoryTotal()) {
            throw new IOException("report inventories stop before their counts");
        }
        Detailed detailed = new Detailed(claims, retained.inventories());
        ReportJsonReader.checkCancelled(cancelled);
        return detailed;
    }

    /** Test seam: this method owns a successfully opened input; no artifact is accessed. */
    static ExportReportClaims read(Path report, BooleanSupplier cancelled, InputOpener opener,
            ReportJsonReader.Limits limits) throws IOException {
        return parse(report, cancelled, opener, limits, null).claims();
    }

    private static WithCoverage parse(Path report, BooleanSupplier cancelled, InputOpener opener,
            ReportJsonReader.Limits limits, Retention retained) throws IOException {
        Objects.requireNonNull(report, "report");
        Objects.requireNonNull(cancelled, "cancelled");
        Objects.requireNonNull(opener, "opener");
        Objects.requireNonNull(limits, "limits");
        ReportJsonReader.checkCancelled(cancelled);
        WithCoverage result;
        try (JsonReader json = new JsonReader(new ReportJsonReader(
                Objects.requireNonNull(opener.open(report), "opened report"), cancelled, limits))) {
            json.setStrictness(Strictness.LEGACY_STRICT);
            result = new Parser(json, cancelled, limits, retained).read();
        }
        ReportJsonReader.checkCancelled(cancelled);
        return result;
    }

    private static final class Retention {
        private final RetentionLimits limits;
        private int entries;
        private int stringUnits;
        private final List<ExportReport.FunctionFailure> failed = new ArrayList<>();
        private final List<ExportReport.SkippedFunctionInfo> skipped = new ArrayList<>();
        private final List<ExportReport.OmittedLocation> omitted = new ArrayList<>();
        private final List<ExportReport.UnsupportedConstruct> unsupported = new ArrayList<>();
        private final List<String> diagnostics = new ArrayList<>();

        Retention(RetentionLimits limits) {
            this.limits = limits;
        }

        void reserve(String... strings) throws IOException {
            if (entries == limits.entries()) {
                throw new IOException("detailed report inventory exceeds entry limit " + limits.entries());
            }
            long additional = 0;
            for (String text : strings) { additional += text.length(); }
            if (additional > (long) limits.stringUnits() - stringUnits) {
                throw new IOException("detailed report inventory exceeds UTF-16 string-unit limit " + limits.stringUnits());
            }
            entries++;
            stringUnits += (int) additional;
        }

        Inventories inventories() {
            return new Inventories(failed, skipped, omitted, unsupported, diagnostics);
        }
    }

    private static final class Parser extends ReportValueReader {
        private static final Set<String> ROOT_FIELDS = Set.of("schemaVersion", "status", "target",
            "artifacts", "counts", "sections", "failedFunctions", "skippedFunctions",
            "omittedLocations", "unsupportedConstructs", "diagnostics", "validation", "failure");
        private static final List<String> COUNT_FIELDS = List.of("functionsExported", "functionsDecompiled",
            "functionsFailed", "functionsSkipped", "functionSignatures", "parameters", "localVariables",
            "globalVariables", "functionStaticVariables", "canonicalTypes", "defensibleVariableLocations",
            "omittedLocationRanges", "mappedSourceLines", "unsupportedConstructs", "diagnostics");
        private static final Set<String> ARTIFACT_FIELDS = Set.of("inputPath", "inputSha256",
            "outputPath", "outputSha256", "sourcePath", "sourceSha256");

        private final Retention retained;
        private int schema;
        private ExportReport.Status status;
        private ExportReport.TargetInfo target;
        private ExportReport.Artifacts artifacts;
        private ExportReport.Counts counts;
        private String producer;
        private boolean failure;
        private int sections;
        private int failed;
        private boolean leftOut;
        private int skipped;
        private int omitted;
        private int unsupported;
        private int diagnostics;
        private CoverageReportClaims coverage;

        private Parser(JsonReader json, BooleanSupplier cancelled, ReportJsonReader.Limits limits,
                Retention retained) {
            super(json, cancelled, limits);
            this.retained = retained;
        }

        private WithCoverage read() throws IOException {
            Set<String> present = object("report", ROOT_FIELDS, Set.of("coverage", "native", "producer", "releaseVersion"), name -> {
                switch (name) {
                    case "schemaVersion" -> {
                        schema = integer();
                        if (schema < 1 || schema > CURRENT_SCHEMA) {
                            throw new UnsupportedReportShapeException("unsupported report schema version " + schema);
                        }
                    }
                    case "status" -> {
                        String text = text(true);
                        try {
                            status = ExportReport.Status.valueOf(text);
                        }
                        catch (IllegalArgumentException invalid) {
                            throw invalid("unknown report status");
                        }
                    }
                    case "target" -> target = nullable(this::target);
                    case "artifacts" -> artifacts = nullable(this::artifacts);
                    case "counts" -> counts = nullable(this::counts);
                    case "coverage" -> coverage = nullable(() -> CoverageReportClaims.read(this));
                    case "sections" -> sections = array(() -> text(false));
                    case "failedFunctions" -> failed = array(this::failedFunction);
                    case "skippedFunctions" -> skipped = array(this::skippedFunction);
                    case "omittedLocations" -> omitted = array(this::omittedLocation);
                    case "unsupportedConstructs" -> unsupported = array(this::unsupportedConstruct);
                    case "diagnostics" -> diagnostics = array(this::diagnostic);
                    case "validation" -> object("validation", Set.of("status"), ignored -> {
                        if (!text(true).equals("NOT_RUN")) {
                            throw invalid("report validation status must remain NOT_RUN");
                        }
                    });
                    case "producer" -> producer = nullable(() -> text(true));
                    case "releaseVersion" -> {
                        if (!ReleaseVersion.valid(text(true))) throw invalid("invalid release version");
                    }
                    case "native" -> object("native", Set.of("libdwarfVersion"),
                        ignored -> producer = nullable(() -> text(true)));
                    case "failure" -> failure = nullable(() -> {
                        textObject("failure", Set.of("type", "message"));
                        return Boolean.TRUE;
                    }) != null;
                    default -> throw new AssertionError("unhandled known report field");
                }
            });
            if (!hasCoverage(schema) && present.contains("coverage")) {
                throw invalid("basic report cannot contain coverage");
            }
            if (hasCoverage(schema) && !present.contains("coverage")) {
                throw new UnsupportedReportShapeException("report schema requires its coverage field");
            }
            boolean legacy = schema <= 2;
            if (present.contains("native") != legacy || present.contains("producer") == legacy) {
                throw invalid("producer field differs from report schema " + schema);
            }
            if (json.peek() != JsonToken.END_DOCUMENT) {
                throw invalid("trailing content after report");
            }
            ReportJsonReader.checkCancelled(cancelled);
            if (status == ExportReport.Status.CANCELLED || status == ExportReport.Status.FATAL) {
                if (target != null || artifacts != null || counts != null || producer != null ||
                        !failure || sections != 0 || failed != 0 || skipped != 0 || omitted != 0 ||
                        unsupported != 0 || diagnostics != 0 || coverage != null) {
                    throw invalid("terminal report has inconsistent fields or inventories");
                }
                throw new TerminalReportException(status);
            }
            if (target == null || artifacts == null || counts == null || producer == null || failure) {
                throw invalid("completed report requires target, artifacts, counts, producer and null failure");
            }
            if (hasCoverage(schema) && coverage == null) {
                throw invalid("completed report requires coverage claims");
            }
            if (coverage != null && coverage.summary().functions() != counts.functionsExported()) {
                throw invalid("coverage function population differs from exported count");
            }
            boolean shortened = coverage != null && coverage.coverage() == null;
            if (disagree(counts.functionsFailed(), failed, shortened) || disagree(counts.functionsSkipped(), skipped, shortened) ||
                    disagree(counts.omittedLocationRanges(), omitted, shortened) ||
                    disagree(counts.unsupportedConstructs(), unsupported, shortened) ||
                    disagree(counts.diagnostics(), diagnostics, shortened)) {
                throw invalid("reported counts disagree with report inventories");
            }
            var claims = new ExportReportClaims(schema, status, target, artifacts, counts,
                ExportReport.ValidationStatus.NOT_RUN, producer);
            if (!claims.statusAgrees(counts.functionsFailed() != 0 || leftOut)) {
                throw invalid("SUCCESS/PARTIAL status disagrees with report inventories");
            }
            return new WithCoverage(claims, coverage);
        }

        /** Only a shortened report may list fewer entries than it counts. */
        private static boolean disagree(int counted, int listed, boolean shortened) {
            return shortened ? listed > counted : listed != counted;
        }

        private ExportReport.TargetInfo target() throws IOException {
            String[] strings = new String[2];
            int[] bits = new int[1];
            object("target", Set.of("architecture", "addressBits", "byteOrder"), name -> {
                switch (name) {
                    case "architecture" -> strings[0] = text(true);
                    case "addressBits" -> bits[0] = integer();
                    case "byteOrder" -> strings[1] = text(true);
                    default -> throw new AssertionError();
                }
            });
            if ((bits[0] != 32 && bits[0] != 64) ||
                    (!strings[1].equals("LITTLE_ENDIAN") && !strings[1].equals("BIG_ENDIAN"))) {
                throw invalid("unsupported reported address size or byte order");
            }
            return new ExportReport.TargetInfo(strings[0], bits[0], strings[1]);
        }

        private ExportReport.Artifacts artifacts() throws IOException {
            java.util.Map<String, String> fields = new java.util.HashMap<>();
            object("artifacts", ARTIFACT_FIELDS, name -> {
                String value = text(true);
                if (name.endsWith("Sha256") && !value.matches("[0-9a-fA-F]{64}")) {
                    throw invalid("invalid reported SHA-256 spelling");
                }
                fields.put(name, value);
            });
            return new ExportReport.Artifacts(fields.get("inputPath"), fields.get("inputSha256"),
                fields.get("outputPath"), fields.get("outputSha256"), fields.get("sourcePath"),
                fields.get("sourceSha256"));
        }

        private ExportReport.Counts counts() throws IOException {
            int[] count = new int[COUNT_FIELDS.size()];
            object("counts", Set.copyOf(COUNT_FIELDS), name -> count[COUNT_FIELDS.indexOf(name)] = integer());
            return new ExportReport.Counts(count[0], count[1], count[2], count[3], count[4],
                count[5], count[6], count[7], count[8], count[9], count[10], count[11], count[12],
                count[13], count[14]);
        }

        private void failedFunction() throws IOException {
            String[] fields = retained == null ? null : new String[2];
            long[] at = new long[1];
            object("failed function", Set.of("name", "address", "diagnostic"), name -> {
                if (name.equals("address")) {
                    at[0] = address(); // Any long's unsigned hex spelling is writer-valid here.
                }
                else {
                    String value = text(true);
                    if (fields != null) { fields[name.equals("name") ? 0 : 1] = value; }
                }
            });
            if (retained != null) {
                retained.reserve(fields);
                retained.failed.add(new ExportReport.FunctionFailure(fields[0], at[0], fields[1]));
            }
        }

        private void skippedFunction() throws IOException {
            String[] fields = retained == null ? null : new String[2];
            object("skipped function", Set.of("name", "reason"), name -> {
                String value = text(true);
                leftOut |= name.equals("reason") && !SkipReason.routine(value);
                if (fields != null) { fields[name.equals("name") ? 0 : 1] = value; }
            });
            if (retained != null) {
                retained.reserve(fields);
                retained.skipped.add(new ExportReport.SkippedFunctionInfo(fields[0], fields[1]));
            }
        }

        private void unsupportedConstruct() throws IOException {
            String[] fields = retained == null ? null : new String[3];
            object("unsupported construct", Set.of("kind", "name", "diagnostic"), name -> {
                String value = text(true);
                leftOut |= name.equals("kind") && value.equals(ExportReport.OMITTED_SOURCE);
                if (fields != null) {
                    fields[switch (name) { case "kind" -> 0; case "name" -> 1; default -> 2; }] = value;
                }
            });
            if (retained != null) {
                retained.reserve(fields);
                retained.unsupported.add(new ExportReport.UnsupportedConstruct(fields[0], fields[1], fields[2]));
            }
        }

        private void diagnostic() throws IOException {
            String value = text(false);
            if (retained != null) {
                retained.reserve(value);
                retained.diagnostics.add(value);
            }
        }

        private void omittedLocation() throws IOException {
            long[] bounds = new long[2];
            String[] fields = retained == null ? null : new String[5];
            object("omitted location", Set.of("function", "variable", "kind", "startAddress",
                "endAddress", "reason", "diagnostic"), name -> {
                    switch (name) {
                        case "startAddress" -> bounds[0] = address();
                        case "endAddress" -> bounds[1] = address();
                        default -> {
                            String value = text(true);
                            if (fields != null) {
                                fields[switch (name) {
                                    case "function" -> 0;
                                    case "variable" -> 1;
                                    case "kind" -> 2;
                                    case "reason" -> 3;
                                    default -> 4;
                                }] = value;
                            }
                        }
                    }
                });
            if (Long.compareUnsigned(bounds[1], bounds[0]) <= 0) {
                throw invalid("invalid omitted-location range");
            }
            if (retained != null) {
                retained.reserve(fields);
                retained.omitted.add(new ExportReport.OmittedLocation(fields[0], fields[1], fields[2],
                    bounds[0], bounds[1], fields[3], fields[4]));
            }
        }

        @Override
        protected IOException missingFields(String description, Set<String> missing) {
            if (description.equals("counts") && missing.equals(Set.of("functionStaticVariables"))) {
                return new UnsupportedReportShapeException(
                    "unsupported historical schema-one report shape: counts.functionStaticVariables is required");
            }
            return super.missingFields(description, missing);
        }
    }
}
