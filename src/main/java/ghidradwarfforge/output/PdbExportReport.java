package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonSerializer;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import ghidradwarfforge.GhidraFunctionSymbols.SkippedFunction;
import ghidradwarfforge.export.ExportInventory.Omission;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PdbLocationInventory;
import ghidradwarfforge.pe.PeTarget;
import ghidradwarfforge.pe.PeWriterContext;
import ghidradwarfforge.source.SyntheticSourceFile;

/** A completed PE/PDB generation. ELF installation and coverage readers do not accept this schema. */
public record PdbExportReport(int schemaVersion, String format, String status, String producer,
        String architecture, int addressBits, int machine, String identitySource, String guidWire,
        long age, long signature, int functionsExported, int globalsExported, int publicNamesExported,
        List<Omission> omissions, String validation, ExportReport.Artifacts artifacts, PdbLocationInventory locations,
        String targetScope, PdbSourceCoverage sourceCoverage, ModuleLanguage moduleLanguage) {
    private static final int LOCATION_SCHEMA = 7;
    private static final int EXPERIMENTAL_SCHEMA = 8;
    private static final int SOURCE_SCHEMA = 9;
    private static final String STATIC_ONLY = "Experimental target. Static validation only. This target has not been live-tested.";
    private static final int MAX_OMISSION_DETAILS = 4096;
    private static final long MAX_OMISSION_DETAIL_BYTES = 8L * 1024 * 1024;
    private static final Set<String> NAMES_ONLY_FIELDS = Set.of("type", "signature", "parameter", "local", "function static");
    private static final Map<String, Set<String>> GROUPED_OMISSION_FIELDS = Map.of(
        "NO_NAMED_VARIABLE_RECORD", Set.of("local", "function static"),
        "NO_LOCATION_RECORD", Set.of("parameter location"));
    private static final Gson JSON = new GsonBuilder()
        .registerTypeAdapter(Omission.class, (JsonSerializer<Omission>) (row, type, context) -> omissionJson(row))
        .create();

    private static JsonObject omissionJson(Omission row) {
        var object = new JsonObject();
        String name = row.name();
        int limit = ReportJsonReader.DEFAULT_LIMITS.stringUnits();
        if (name.length() <= limit) {
            object.addProperty("name", name);
        }
        else {
            // Preserve the complete spelling within the report reader's per-string budget.
            var parts = new JsonArray();
            int start = 0;
            while (start < name.length()) {
                int end = start + Math.min(name.length() - start, limit);
                if (end < name.length() && Character.isHighSurrogate(name.charAt(end - 1))) end--;
                parts.add(name.substring(start, end));
                start = end;
            }
            object.add("name", parts);
        }
        row.ownerAddress().ifPresent(value -> object.addProperty("ownerAddress", "0x" + Long.toHexString(value)));
        object.addProperty("field", row.field());
        object.addProperty("reason", row.reason());
        object.addProperty("detail", row.detail());
        return object;
    }

    public static PdbExportReport completed(PdbBackend.Result result, PeWriterContext context,
            ExportReport.Artifacts artifacts) {
        return completed(result, context, artifacts, null, false, null);
    }

    public static PdbExportReport completed(PdbBackend.Result result, PeWriterContext context,
            ExportReport.Artifacts artifacts, SyntheticSourceFile source, List<SkippedFunction> skipped,
            BooleanSupplier cancelled) {
        var coverage = PdbSourceCoverage.from(source, skipped, result.lineRecords(), cancelled);
        var basis = result.languageBasis();
        boolean incomplete = coverage.failed() != 0 || coverage.omitted() != 0 ||
            skipped.stream().anyMatch(function -> !function.reason().routine());
        return completed(result, context, artifacts, coverage, incomplete, new ModuleLanguage(basis.language(), basis));
    }

    private static PdbExportReport completed(PdbBackend.Result result, PeWriterContext context,
            ExportReport.Artifacts artifacts, PdbSourceCoverage coverage, boolean incomplete, ModuleLanguage language) {
        var identity = context.identity();
        boolean experimental = PeTarget.isExperimentalStatic(context.machine());
        int schema = coverage != null ? SOURCE_SCHEMA : experimental ? EXPERIMENTAL_SCHEMA : LOCATION_SCHEMA;
        return new PdbExportReport(schema, result.format().name(), incomplete ? "PARTIAL" : "SUCCESS",
            result.producer(), result.target().name(), result.target().addressBytes() * Byte.SIZE,
            context.machine(), result.identitySource(),
            HexFormat.of().formatHex(identity.guidWireBytes()), identity.age(), identity.signature(),
            result.functionCount(), result.inventory().globals(), result.publicNamesExported(), result.inventory().omissions(),
            "NOT_RUN", artifacts, result.locations(), experimental ? STATIC_ONLY : null, coverage, language);
    }

    public record ModuleLanguage(PdbContent.Language language, PdbBackend.ModuleLanguageBasis basis) { }

    /** A terminal JSON report and the detailed omissions that continue in its transcript. */
    public record Prepared(String json, List<PdbLocationInventory.Omission> additionalLocationOmissions) {
        public Prepared {
            additionalLocationOmissions = List.copyOf(additionalLocationOmissions);
        }

        /** A kept log lists every location that the report only counts. Otherwise show their number. */
        public void writeAdditionalLocations(boolean keepsLog, Consumer<String> output) {
            if (keepsLog) writeAdditionalLocations(output);
            else if (!additionalLocationOmissions.isEmpty()) {
                output.accept("GhidraDwarfForge: " + additionalLocationOmissions.size() +
                    " more omitted PE locations are counted in the report but not listed. " +
                    "To list them, run the headless launcher with --log (-Log in PowerShell).");
            }
        }

        public void writeAdditionalLocations(Consumer<String> output) {
            for (var row : additionalLocationOmissions) {
                output.accept("GhidraDwarfForge PE location omission: " + JSON.toJson(row));
            }
        }
    }

    public String checkedJson(BooleanSupplier cancelled) throws IOException {
        return prepare(cancelled).json();
    }

    /** Read back the terminal report while both files are staged. */
    public Prepared prepare(BooleanSupplier cancelled) throws IOException {
        var report = boundedOmissions(cancelled);
        String release = ReleaseVersion.installedNumber();
        if (release != null) report.addProperty("releaseVersion", release);
        var additional = new ArrayList<PdbLocationInventory.Omission>();
        report.add("locations", boundedLocations(cancelled, additional));
        var output = new CoverageReportJson.BoundedWriter(ReportJsonReader.DEFAULT_LIMITS.bytes(), cancelled);
        try (var writer = JSON.newJsonWriter(output)) {
            JSON.toJson(report, writer);
        }
        String text = output.result();
        validate(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), cancelled);
        return new Prepared(text, additional);
    }

    private JsonObject boundedOmissions(BooleanSupplier cancelled) {
        var namesOnly = new TreeMap<String, Integer>();
        var byReason = new TreeMap<String, Map<String, Integer>>();
        var details = new ArrayList<Omission>();
        long bytes = 0;
        int additionalDetails = 0;
        int stringLimit = ReportJsonReader.DEFAULT_LIMITS.stringUnits();
        for (var row : omissions) {
            ReportJsonReader.checkCancelled(cancelled);
            if (row.reason().equals("NAMES_ONLY_PDB") && NAMES_ONLY_FIELDS.contains(row.field())) {
                namesOnly.merge(row.field(), 1, Integer::sum);
                continue;
            }
            var groupedFields = GROUPED_OMISSION_FIELDS.get(row.reason());
            if (groupedFields != null && groupedFields.contains(row.field())) {
                byReason.computeIfAbsent(row.reason(), ignored -> new TreeMap<>()).merge(row.field(), 1, Integer::sum);
                continue;
            }
            // Six bytes per UTF-16 unit covers JSON escaping. Reserve record and fragment overhead too.
            long units = (long) row.name().length() + row.field().length() + row.reason().length() + row.detail().length();
            long size = 6 * units + 256 + 4L * (row.name().length() / (stringLimit - 1) + 1);
            int metadataUnits = Math.max(row.field().length(), Math.max(row.reason().length(), row.detail().length()));
            if (details.size() >= MAX_OMISSION_DETAILS || size > MAX_OMISSION_DETAIL_BYTES - bytes || metadataUnits > stringLimit) {
                additionalDetails++;
                continue;
            }
            details.add(row);
            bytes += size;
        }
        var report = new PdbExportReport(schemaVersion, format, status, producer, architecture, addressBits,
            machine, identitySource, guidWire, age, signature, functionsExported,
            globalsExported, publicNamesExported, details, validation, artifacts, PdbLocationInventory.EMPTY,
            targetScope, sourceCoverage, moduleLanguage);
        var encoded = JSON.toJsonTree(report).getAsJsonObject();
        if (!namesOnly.isEmpty() || !byReason.isEmpty() || additionalDetails != 0) {
            var summary = new JsonObject();
            summary.add("namesOnly", JSON.toJsonTree(namesOnly));
            if (!byReason.isEmpty()) summary.add("byReason", JSON.toJsonTree(byReason));
            summary.addProperty("additionalDetailRows", additionalDetails);
            encoded.add("omissionSummary", summary);
        }
        return encoded;
    }

    private JsonObject boundedLocations(BooleanSupplier cancelled, List<PdbLocationInventory.Omission> additional) {
        var details = new ArrayList<PdbLocationInventory.Omission>();
        var byReason = new TreeMap<String, Integer>();
        int stringLimit = ReportJsonReader.DEFAULT_LIMITS.stringUnits();
        long bytes = 0;
        for (var row : locations.omissions()) {
            ReportJsonReader.checkCancelled(cancelled);
            var fields = List.of(row.function(), row.ownerAddress(), row.block(), row.variable(), row.kind(),
                row.start(), row.end(), row.reason(), row.detail(), row.evidence());
            long size = 256 + 6L * fields.stream().mapToLong(String::length).sum();
            if (details.size() == MAX_OMISSION_DETAILS || bytes + size > MAX_OMISSION_DETAIL_BYTES ||
                    fields.stream().anyMatch(field -> field.length() > stringLimit)) {
                additional.add(row);
                byReason.merge(row.reason(), 1, Integer::sum);
                continue;
            }
            details.add(row);
            bytes += size;
        }
        var result = new JsonObject();
        result.addProperty("emitted", locations.emitted());
        result.addProperty("lowered", locations.lowered());
        result.addProperty("unavailable", locations.unavailable());
        result.add("omissions", JSON.toJsonTree(details));
        if (!byReason.isEmpty()) {
            var summarized = new JsonArray();
            for (var entry : byReason.entrySet()) {
                var group = new JsonObject();
                group.addProperty("reason", entry.getKey());
                group.addProperty("count", entry.getValue());
                summarized.add(group);
            }
            result.add("summarizedOmissions", summarized);
        }
        return result;
    }

    static void validate(Path path, BooleanSupplier cancelled) throws IOException {
        validate(Files.newInputStream(path), cancelled);
    }

    static void validate(InputStream input, BooleanSupplier cancelled) throws IOException {
        var limits = ReportJsonReader.DEFAULT_LIMITS;
        try (var json = new JsonReader(new ReportJsonReader(input, cancelled, limits))) {
            json.setStrictness(Strictness.STRICT);
            new Parser(json, cancelled, limits).read();
        }
    }

    private static final class Parser extends ReportValueReader {
        private int schemaVersion;
        private int machine;
        private int addressBits;
        private String architecture;
        private String status;
        private boolean partialSource;
        private boolean skippedFunctions;
        private int functionsExported;
        private int lineRecords;

        Parser(JsonReader json, BooleanSupplier cancelled, ReportJsonReader.Limits limits) {
            super(json, cancelled, limits);
        }

        void read() throws IOException {
            var counts = Set.of("globalsExported", "publicNamesExported");
            var fields = object("PE/PDB report", Set.of("schemaVersion", "format", "status", "producer", "architecture",
                "addressBits", "machine", "identitySource", "guidWire", "age", "signature", "functionsExported",
                "validation", "artifacts"), Set.of("omissions", "globalsExported", "publicNamesExported", "locations",
                "targetScope", "omissionSummary", "sourceCoverage", "moduleLanguage", "releaseVersion"), field -> {
                switch (field) {
                    case "schemaVersion" -> {
                        schemaVersion = integer();
                        require(schemaVersion >= 5 && schemaVersion <= SOURCE_SCHEMA, field);
                    }
                    case "targetScope" -> require(text(true).equals(STATIC_ONLY), field);
                    case "format" -> require(text(true).equals("PE_PDB"), field);
                    case "status" -> status = text(true);
                    case "producer" -> text(true);
                    case "architecture" -> architecture = text(true);
                    case "addressBits" -> addressBits = integer();
                    case "releaseVersion" -> require(ReleaseVersion.valid(text(true)), field);
                    case "machine" -> {
                        machine = integer();
                        require(machine > 0 && machine <= 0xffff, field);
                    }
                    case "identitySource" -> require(Set.of("RSDS", "NB10", "IMAGE_SHA256").contains(text(true)), field);
                    case "guidWire" -> require(text(true).matches("[0-9a-f]{32}"), field);
                    case "age", "signature" -> {
                        value(JsonToken.NUMBER);
                        String number = json.nextString();
                        require(number.matches("0|[1-9][0-9]{0,9}") && Long.parseLong(number) <= 0xffff_ffffL, field);
                    }
                    case "functionsExported" -> functionsExported = integer();
                    case "globalsExported", "publicNamesExported" -> require(integer() >= 0, field);
                    case "sourceCoverage" -> partialSource = sourceCoverage();
                    case "moduleLanguage" -> moduleLanguage();
                    case "locations" -> locations();
                    case "omissions" -> array(this::symbolOmission);
                    case "omissionSummary" -> object("PE omission summary", Set.of("namesOnly", "additionalDetailRows"),
                        Set.of("byReason"), key -> {
                            switch (key) {
                                case "namesOnly" -> object("names-only omission counts", Set.of(), NAMES_ONLY_FIELDS,
                                    name -> require(integer() > 0, name));
                                case "byReason" -> object("omission reasons", Set.of(), GROUPED_OMISSION_FIELDS.keySet(), reason ->
                                    object("omitted fields", Set.of(), GROUPED_OMISSION_FIELDS.get(reason),
                                        name -> require(integer() > 0, name)));
                                default -> require(integer() >= 0, key);
                            }
                        });
                    case "validation" -> require(text(true).equals("NOT_RUN"), field);
                    case "artifacts" -> object("PE artifacts", Set.of("inputPath", "inputSha256", "outputPath",
                        "outputSha256", "sourcePath", "sourceSha256"), key -> {
                            String data = text(true);
                            if (key.endsWith("Sha256")) require(data.matches("[0-9a-f]{64}"), key);
                        });
                    default -> throw invalid("unknown PE/PDB field");
                }
            });
            PeTarget target;
            try {
                target = PeTarget.forMachine(machine);
            }
            catch (IllegalArgumentException unsupported) {
                throw invalid(unsupported.getMessage());
            }
            require(architecture.equals(target.name()), "architecture disagrees with machine");
            require(addressBits == target.addressBytes() * Byte.SIZE, "addressBits disagrees with machine");
            require((schemaVersion >= LOCATION_SCHEMA) == fields.contains("locations"), "location inventory");
            boolean hasScope = fields.contains("targetScope");
            require((schemaVersion == EXPERIMENTAL_SCHEMA ||
                schemaVersion >= SOURCE_SCHEMA && PeTarget.isExperimentalStatic(machine)) == hasScope, "experimental scope");
            if (hasScope) require(PeTarget.isExperimentalStatic(machine), "experimental machine");
            boolean sourceSchema = schemaVersion >= SOURCE_SCHEMA;
            require(sourceSchema == fields.contains("sourceCoverage") && sourceSchema == fields.contains("moduleLanguage"),
                "source and module language evidence");
            // Earlier releases reported SUCCESS when a function with code was skipped.
            require(status.equals("PARTIAL") ? partialSource || skippedFunctions : status.equals("SUCCESS") && !partialSource,
                "status disagrees with source coverage");
            require(lineRecords == 0 || functionsExported != 0, "line records without an exported function");
            require(schemaVersion >= 6 ? fields.containsAll(counts) :
                java.util.Collections.disjoint(fields, counts), "symbol inventory");
            require(schemaVersion >= 6 || !(fields.contains("omissions") || fields.contains("omissionSummary")), "symbol omissions");
            if (json.peek() != JsonToken.END_DOCUMENT) throw invalid("trailing PE/PDB report data");
        }

        private boolean sourceCoverage() throws IOException {
            class Counts { int failed, omitted, skipped, totalDetails, additional; String state; }
            var counts = new Counts();
            var kinds = new TreeMap<String, Integer>();
            object("PE source coverage", Set.of("decompiled", "failed", "omitted", "skipped", "lineRecords",
                    "state", "details", "additionalDetails"), field -> {
                switch (field) {
                    case "failed" -> counts.failed = integer();
                    case "omitted" -> counts.omitted = integer();
                    case "skipped" -> counts.skipped = integer();
                    case "lineRecords" -> lineRecords = integer();
                    case "additionalDetails" -> counts.additional = integer();
                    case "state" -> counts.state = text(true);
                    case "details" -> counts.totalDetails = array(() -> object("PE source diagnostic",
                        Set.of("kind", "function", "reason"), item -> {
                            String value = text(true);
                            if (item.equals("kind")) {
                                require(Set.of("FAILED", "OMITTED", "SKIPPED").contains(value), "source diagnostic kind");
                                kinds.merge(value, 1, Integer::sum);
                            }
                            else require(value.codePointCount(0, value.length()) <= PdbSourceCoverage.MAX_TEXT_CODE_POINTS,
                                "source diagnostic text exceeds its limit");
                        }));
                    default -> integer();
                }
            });
            boolean hasFailures = counts.failed != 0 || counts.omitted != 0;
            skippedFunctions = counts.skipped != 0;
            require(counts.state.equals(PdbSourceCoverage.state(lineRecords, hasFailures || counts.skipped != 0).name()),
                "source coverage state disagrees with counts");
            require(counts.totalDetails <= PdbSourceCoverage.MAX_DETAILS &&
                    kinds.getOrDefault("FAILED", 0) <= counts.failed && kinds.getOrDefault("OMITTED", 0) <= counts.omitted &&
                    kinds.getOrDefault("SKIPPED", 0) <= counts.skipped &&
                    (long) counts.totalDetails + counts.additional == (long) counts.failed + counts.omitted + counts.skipped,
                "source diagnostic counts disagree with coverage");
            return hasFailures;
        }

        private void moduleLanguage() throws IOException {
            var values = new TreeMap<String, String>();
            object("PE module language", Set.of("language", "basis"), field -> values.put(field, text(true)));
            require(java.util.Arrays.stream(PdbBackend.ModuleLanguageBasis.values()).anyMatch(basis ->
                basis.name().equals(values.get("basis")) && basis.language().name().equals(values.get("language"))),
                "module language disagrees with its basis");
        }

        private void locations() throws IOException {
            class Totals { int emitted, lowered, unavailable, rows; long summarized; }
            var totals = new Totals();
            var summarizedReasons = new java.util.HashSet<String>();
            object("PE variable locations", Set.of("emitted", "lowered", "unavailable", "omissions"),
                Set.of("summarizedOmissions"), field -> {
                switch (field) {
                    case "emitted" -> totals.emitted = integer();
                    case "lowered" -> totals.lowered = integer();
                    case "unavailable" -> totals.unavailable = integer();
                    case "omissions" -> totals.rows = array(this::locationOmission);
                    case "summarizedOmissions" -> array(() ->
                        object("PE summarized location omission", Set.of("reason", "count"), entry -> {
                            if (entry.equals("reason")) require(summarizedReasons.add(text(true)), "repeated summary reason");
                            else {
                                int count = integer();
                                require(count > 0, "summary omission count");
                                totals.summarized += count;
                            }
                        }));
                }
            });
            require(totals.lowered >= 0 && totals.lowered <= totals.emitted &&
                    totals.unavailable == totals.rows + totals.summarized,
                "variable location counts");
        }

        private void locationOmission() throws IOException {
            long[] bounds = new long[2];
            object("PE variable location omission", Set.of("function", "ownerAddress", "block", "variable", "kind",
                "start", "end", "reason", "detail", "evidence"), field -> {
                switch (field) {
                    case "ownerAddress" -> address();
                    case "start" -> bounds[0] = address();
                    case "end" -> bounds[1] = address();
                    case "kind" -> require(Set.of("local", "parameter").contains(text(true)), field);
                    case "block" -> text(false);
                    default -> text(true);
                }
            });
            require(Long.compareUnsigned(bounds[0], bounds[1]) < 0, "variable location interval");
        }

        private void symbolOmission() throws IOException {
            object("omitted PE symbol", Set.of("name", "field", "reason", "detail"), Set.of("ownerAddress"), key -> {
                if (key.equals("ownerAddress")) address();
                else if (key.equals("name") && json.peek() == JsonToken.BEGIN_ARRAY) {
                    class Name { long units; boolean nonblank; }
                    var name = new Name();
                    array(() -> {
                        String part = text(false);
                        require(!part.isEmpty(), "empty symbol name fragment");
                        name.units += part.length();
                        name.nonblank |= !part.isBlank();
                    });
                    require(name.units > limits.stringUnits() && name.nonblank, "fragmented symbol name");
                }
                else text(true);
            });
        }

        private void require(boolean accepted, String field) throws IOException {
            if (!accepted) throw invalid("invalid PE/PDB " + field);
        }
    }
}
