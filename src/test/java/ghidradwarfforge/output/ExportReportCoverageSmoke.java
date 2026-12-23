package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** Schema migration must preserve old receipts and validate coverage in every reader path. */
public final class ExportReportCoverageSmoke {
    private static final Path UNOPENED = Path.of("unopened/report.json");
    private static final ReportJsonReader.Limits LIMITS = ReportJsonReader.DEFAULT_LIMITS;
    private static int rejected;
    private record ReadResult(ExportReportClaims claims, CoverageReportClaims coverage) { }

    public static void main(String[] args) throws Exception {
        require(LIMITS.values() == 1_000_000 && LIMITS.coverageValues() == 5_000_000 && LIMITS.totalValues() == 6_000_000 &&
            LIMITS.bytes() == 64L * 1024 * 1024 && LIMITS.depth() == 8 && LIMITS.stringUnits() == 65536 && LIMITS.arrayItems() == 250000,
            "explicit bounded schema-two policy changed");
        var profile = new CoverageReportJson.Profile("x86:LE:64:default", "gcc");
        var evidence = CoverageReportClaimsSmoke.knownFixture();
        var coverageClaims = new CoverageReportClaims(profile, evidence);
        String payload = CoverageReportJson.write(evidence, profile, () -> false);
        for (boolean partial : List.of(false, true)) {
            String legacy = ExportReportClaimsFixtures.completed(partial).toJson();
            var old = read(legacy, 2, LIMITS, () -> false);
            require(old.coverage() == null && old.claims().schemaVersion() == 3, "legacy coverage must be unavailable");
            require(legacy.equals(ExportReportClaimsFixtures.completed(partial).toJson()), "legacy writer bytes changed");
            var report = JsonParser.parseString(legacy).getAsJsonObject();
            report.addProperty("schemaVersion", 4);
            report.getAsJsonObject("counts").addProperty("functionsExported", 1);
            report.add("coverage", JsonParser.parseString(payload));
            String text = report.toString();
            var writer = ExportReportClaimsFixtures.completed(partial, 1);
            try { writer.toJsonWithCoverage(null, () -> false); throw new AssertionError("completed writer accepted absent coverage"); }
            catch (IllegalArgumentException expected) { rejected++; }
            String written = writer.toJsonWithCoverage(coverageClaims, () -> false);
            require(JsonParser.parseString(written).equals(report), "versioned writer changed base fields or coverage");
            require(written.equals(writer.toJsonWithCoverage(coverageClaims, () -> false)), "nondeterministic schema two");
            var claims = read(text, 2, LIMITS, () -> false);
            for (int schema : List.of(1, 2)) {
                var historical = report.deepCopy();
                historical.addProperty("schemaVersion", schema);
                var nativeProducer = new com.google.gson.JsonObject();
                nativeProducer.addProperty("libdwarfVersion", "2.3.2");
                historical.remove("producer");
                historical.add("native", nativeProducer);
                if (schema == 1) historical.remove("coverage");
                var retained = read(historical.toString(), 2, LIMITS, () -> false);
                require(retained.claims().producer().equals("2.3.2") &&
                    (retained.coverage() != null) == (schema == 2), "historical producer or coverage changed");
                historical.add("producer", report.get("producer"));
                rejectAll(historical.toString(), LIMITS);
                historical.remove("native");
                rejectAll(historical.toString(), LIMITS);
            }
            require(claims.claims().schemaVersion() == 4 && claims.coverage().profile().equals(profile) &&
                claims.coverage().coverage().equals(evidence), "schema two dropped claims");
            for (int mode = 0; mode < 3; mode++) {
                require(read(text, mode, LIMITS, () -> false).claims().equals(claims.claims()), "reader paths disagree");
                require(read(reverse(report).toString(), mode, LIMITS, () -> false).claims().equals(claims.claims()), "field-order dependence");
            }
            int values = values(report);
            int bytes = text.getBytes(StandardCharsets.UTF_8).length;
            int coverageValues = values(report.get("coverage"));
            int legacyValues = values - coverageValues;
            var scoped = new ReportJsonReader.Limits(bytes, 65536, 8, legacyValues, 250000, coverageValues, values);
            read(text, 2, scoped, () -> false);
            read(reverse(report).toString(), 2, scoped, () -> false);
            rejectAll(text, new ReportJsonReader.Limits(bytes, 65536, 8, legacyValues - 1, 250000, coverageValues + 1, values));
            rejectAll(text, new ReportJsonReader.Limits(bytes, 65536, 8, legacyValues + 1, 250000, coverageValues - 1, values));
            int oldValues = values(JsonParser.parseString(legacy));
            rejectAll(legacy, new ReportJsonReader.Limits(bytes, 65536, 8, oldValues - 1, 250000, coverageValues, values));
            read(text, 2, limits(bytes, values, 8), () -> false);
            rejectAll(text, limits(bytes - 1, values, 8));
            rejectAll(text, limits(bytes, values - 1, 8));
            rejectAll(text, limits(bytes, values, 4));
            for (var budget : List.of(limits(written.getBytes(StandardCharsets.UTF_8).length - 1, values, 8),
                    limits(LIMITS.bytes(), values - 1, 8), limits(LIMITS.bytes(), values, 4))) {
                try { writer.toJsonWithCoverage(coverageClaims, () -> false, budget); throw new AssertionError("writer skipped complete document preflight"); }
                catch (IOException expected) { rejected++; }
            }
            try { ExportReportClaimsFixtures.completed(partial).toJsonWithCoverage(coverageClaims, () -> false); throw new AssertionError("writer accepted different function populations"); }
            catch (IOException expected) { rejected++; }
            var bad = report.deepCopy();
            bad.remove("coverage");
            rejectAll(bad.toString(), LIMITS);
            bad = report.deepCopy();
            bad.add("coverage", JsonNull.INSTANCE);
            rejectAll(bad.toString(), LIMITS);
            bad = report.deepCopy();
            bad.addProperty("schemaVersion", 3);
            rejectAll(bad.toString(), LIMITS);
            bad.add("coverage", JsonNull.INSTANCE);
            rejectAll(bad.toString(), LIMITS);
            for (int unsupported : List.of(0, 5)) {
                bad = report.deepCopy();
                bad.addProperty("schemaVersion", unsupported);
                rejectAll(bad.toString(), LIMITS);
            }
            bad = report.deepCopy();
            bad.remove("producer");
            rejectAll(bad.toString(), LIMITS);
            bad = report.deepCopy();
            bad.getAsJsonObject("counts").addProperty("functionsExported", 2);
            rejectAll(bad.toString(), LIMITS);
            bad = report.deepCopy();
            bad.getAsJsonObject("coverage").getAsJsonObject("summary").getAsJsonObject("source")
                .addProperty("anchoredInstructions", "0");
            rejectAll(bad.toString(), LIMITS);
            bad = report.deepCopy();
            bad.getAsJsonObject("counts").remove("functionStaticVariables");
            rejectAll(bad.toString(), LIMITS);
            rejectAll(text.replace("\"coverage\":", "\"coverage\":null,\"coverage\":"), LIMITS);
            rejectAll(text.replace("\"coverage\":", "\"cove\\u0072age\":null,\"coverage\":"), LIMITS);
            rejectAll(text + "{}", LIMITS);
            // A structurally coherent alteration is still just a claim, never verification authority.
            bad = report.deepCopy();
            bad.getAsJsonObject("coverage").getAsJsonArray("functions").get(0).getAsJsonObject()
                .getAsJsonObject("source").getAsJsonArray("anchoredStarts").set(0, new com.google.gson.JsonPrimitive("0x64"));
            var changed = read(bad.toString(), 2, LIMITS, () -> false);
            require(changed.claims().equals(claims.claims()) && !changed.coverage().equals(claims.coverage()),
                "coverage changed independent artifact claims");
            require(changed.claims().validationStatus() == ExportReport.ValidationStatus.NOT_RUN, "invented validation");
            AtomicInteger checks = new AtomicInteger();
            read(text, 2, LIMITS, () -> { checks.incrementAndGet(); return false; });
            int total = checks.get();
            for (int sample = 1; sample <= 64; sample++) {
                int stop = Math.max(1, (int) ((long) total * sample / 64));
                checks.set(0);
                try { read(text, 2, LIMITS, () -> checks.incrementAndGet() >= stop); throw new AssertionError("cancellation ignored"); }
                catch (CancellationException expected) { }
            }
            checks.set(0);
            writer.toJsonWithCoverage(coverageClaims, () -> { checks.incrementAndGet(); return false; });
            int writerTotal = checks.get();
            for (int sample = 1; sample <= 64; sample++) {
                int stop = Math.max(1, (int) ((long) writerTotal * sample / 64));
                checks.set(0);
                try { writer.toJsonWithCoverage(coverageClaims, () -> checks.incrementAndGet() >= stop); throw new AssertionError("writer cancellation ignored"); }
                catch (CancellationException expected) { }
            }
        }
        for (var status : List.of(ExportReport.Status.CANCELLED, ExportReport.Status.FATAL)) {
            try { ExportReportClaimsFixtures.terminal(status).toJsonWithCoverage(coverageClaims, () -> false);
                throw new AssertionError("terminal writer retained completed coverage claims"); }
            catch (IllegalArgumentException expected) { rejected++; }
            var terminal = JsonParser.parseString(ExportReportClaimsFixtures.terminal(status).toJson()).getAsJsonObject();
            terminal.addProperty("schemaVersion", 4);
            terminal.add("coverage", JsonNull.INSTANCE);
            require(JsonParser.parseString(ExportReportClaimsFixtures.terminal(status).toJsonWithCoverage(null, () -> false)).equals(terminal),
                "terminal writer changed claims");
            for (int mode = 0; mode < 3; mode++) {
                try { read(terminal.toString(), mode, LIMITS, () -> false); throw new AssertionError("terminal returned claims"); }
                catch (ExportReportClaims.TerminalReportException expected) { require(expected.status() == status, "terminal status changed"); }
            }
            terminal.add("coverage", JsonParser.parseString(payload));
            rejectAll(terminal.toString(), LIMITS);
        }
        bindingControls(payload);
        totalsOnly(coverageClaims);
        terminalReports(coverageClaims);
        System.out.println("export-report-coverage=PASS rejected=" + rejected + " sampled-cancellations=256");
    }

    /** A report over a reader limit gets shorter. It must not stop the export that it describes. */
    private static void totalsOnly(CoverageReportClaims claims) throws Exception {
        for (boolean partial : List.of(false, true)) {
            var report = ExportReportClaimsFixtures.completed(partial, 1);
            String complete = report.toJsonWithCoverage(claims, () -> false);
            require(report.prepare(claims, () -> false).equals(new ExportReport.Prepared(complete, null)), "small report was shortened");
            var document = JsonParser.parseString(complete).getAsJsonObject();
            int bytes = complete.getBytes(StandardCharsets.UTF_8).length;
            int all = values(document);
            int coverage = values(document.get("coverage"));
            // Every limit that a large program can reach shortens the report.
            for (var limits : List.of(limits(bytes - 1, all, 8), limits(bytes, all - 1, 8),
                    new ReportJsonReader.Limits(bytes, 65536, 8, all, 250000, coverage - 1, all))) {
                var prepared = prepare(report, claims, limits);
                var written = JsonParser.parseString(prepared.json()).getAsJsonObject();
                var totals = written.getAsJsonObject("coverage");
                require(totals.keySet().equals(java.util.Set.of("definitionVersion", "addressModel", "profile", "summary", "omittedDetail")) &&
                    totals.get("definitionVersion").getAsInt() == 3 &&
                    totals.get("summary").equals(document.getAsJsonObject("coverage").get("summary")), "short report changed the totals");
                require(totals.get("omittedDetail").getAsString().equals(prepared.omittedDetail()) &&
                    prepared.omittedDetail().matches(".*(budget|limit) [0-9]+\\)\\."), "short report hides its reason");
                for (String field : document.keySet()) {
                    if (!field.equals("coverage")) require(written.get(field).equals(document.get(field)), "short report changed " + field);
                }
                for (int mode = 0; mode < 3; mode++) {
                    var read = read(prepared.json(), mode, limits, () -> false);
                    require(read.claims().counts().equals(report.counts()) && read.claims().status() == report.status(), "short report lost its counts");
                    if (mode == 2) {
                        require(read.coverage().equals(claims.totalsOnly(prepared.omittedDetail())), "short report lost its totals");
                    }
                }
            }
        }
        // With many functions, the lists can be too large even without their coverage.
        var lists = manyMessages(5000);
        int totals = values(JsonParser.parseString(CoverageReportJson.write(claims.totalsOnly("reason"), () -> false)));
        for (var expected : java.util.Map.of(5000, 5000, 4999, 4096, 4095, 0).entrySet()) {
            int entries = expected.getValue();
            var limits = new ReportJsonReader.Limits(LIMITS.bytes(), 65536, 8, 1_000_000, expected.getKey(), totals, 6_000_000);
            var prepared = prepare(lists, claims, limits);
            var written = JsonParser.parseString(prepared.json()).getAsJsonObject();
            require(written.getAsJsonArray("diagnostics").size() == entries &&
                written.getAsJsonObject("counts").get("diagnostics").getAsInt() == 5000, "expected " + entries + " messages");
            require(prepared.omittedDetail().contains("lists stop at " + entries + " entries") == (entries != 5000), "report hides its shorter lists");
            require(read(prepared.json(), 0, limits, () -> false).claims().counts().diagnostics() == 5000, "reader lost the complete count");
        }
        // Only its size may shorten a report. A wrong or cancelled one still fails.
        try { ExportReportClaimsFixtures.completed(true).prepare(claims, () -> false); throw new AssertionError("shortened a report about other functions"); }
        catch (IOException expected) { require(expected.getMessage().contains("function population"), "wrong failure: " + expected); }
        try { lists.prepare(claims, () -> true); throw new AssertionError("ignored cancellation"); }
        catch (CancellationException expected) { }
        rejectWrongTotals(claims);
    }

    private static ExportReport.Prepared prepare(ExportReport report, CoverageReportClaims claims, ReportJsonReader.Limits limits) {
        try { return report.prepare(claims, () -> false, limits); }
        catch (IOException stopped) { throw new AssertionError("report size stopped the export", stopped); }
    }

    private static ExportReport manyMessages(int count) {
        var report = ExportReportClaimsFixtures.completed(false, 1);
        for (int index = 0; index < count; index++) report = report.withPublicationWarning("message " + index);
        return report;
    }

    private static void rejectWrongTotals(CoverageReportClaims claims) throws Exception {
        var report = ExportReportClaimsFixtures.completed(true, 1);
        int bytes = report.toJsonWithCoverage(claims, () -> false).getBytes(StandardCharsets.UTF_8).length;
        String text = prepare(report, claims, new ReportJsonReader.Limits(bytes - 1, 65536, 8, 1_000_000, 250000)).json();
        read(text, 0, LIMITS, () -> false);
        var changes = new java.util.LinkedHashMap<String, java.util.function.Consumer<JsonObject>>();
        changes.put("no reason", value -> value.getAsJsonObject("coverage").remove("omittedDetail"));
        changes.put("blank reason", value -> value.getAsJsonObject("coverage").addProperty("omittedDetail", " "));
        changes.put("rows", value -> value.getAsJsonObject("coverage").add("functions", new JsonArray()));
        changes.put("complete version", value -> value.getAsJsonObject("coverage").addProperty("definitionVersion", 2));
        changes.put("function total", value -> value.getAsJsonObject("coverage").getAsJsonObject("summary").addProperty("functions", "2"));
        changes.put("source total", value -> value.getAsJsonObject("coverage").getAsJsonObject("summary").getAsJsonObject("source").addProperty("functions", "2"));
        changes.put("signature total", value -> value.getAsJsonObject("coverage").getAsJsonObject("summary").addProperty("unknownSignatureFunctions", "2"));
        changes.put("unknown globals", value -> {
            value.getAsJsonObject("coverage").getAsJsonObject("summary").addProperty("recoveredGlobalsKnown", "NO");
            value.getAsJsonObject("coverage").getAsJsonObject("summary").addProperty("recoveredGlobals", "1");
        });
        changes.put("longer list", value -> value.getAsJsonArray("diagnostics").add("uncounted"));
        changes.put("status", value -> value.addProperty("status", "SUCCESS"));
        for (var change : changes.entrySet()) {
            var changed = JsonParser.parseString(text).getAsJsonObject();
            change.getValue().accept(changed);
            rejectTotals(changed, change.getKey());
        }
        variableTotals(text);
        relatedTotals(text);
        // A list may be shorter than its count here. The detailed reader needs every entry.
        var shorter = JsonParser.parseString(text).getAsJsonObject();
        shorter.getAsJsonArray("diagnostics").remove(0);
        read(shorter.toString(), 0, LIMITS, () -> false);
        read(text, 1, LIMITS, () -> false);
        try { read(shorter.toString(), 1, LIMITS, () -> false); throw new AssertionError("detailed reader returned part of a list"); }
        catch (IOException expected) { require(expected.getMessage().contains("stop before their counts"), "wrong failure: " + expected); }
        var complete = JsonParser.parseString(report.toJsonWithCoverage(claims, () -> false)).getAsJsonObject();
        complete.getAsJsonArray("diagnostics").remove(0);
        rejectAll(complete.toString(), LIMITS);
    }

    /** The three kinds of variables must add up to the total, also when their address bytes pass 63 bits. */
    private static void variableTotals(String text) {
        var none = variables(0, 0, 0, 0, 0L, 0L);
        var parameters = variables(3, 2, 1, 3, 9L, 4L);
        var locals = variables(5, 4, 3, 2, 20L, 8L);
        var statics = variables(2, 2, 2, 1, 1L, 1L);
        acceptTotals(withVariables(text, variables(10, 8, 6, 6, 30L, 13L), parameters, locals, statics));
        for (var wrong : List.of(none, variables(11, 8, 6, 6, 30L, 13L), variables(10, 7, 6, 6, 30L, 13L), variables(10, 8, 5, 6, 30L, 13L),
                variables(10, 8, 6, 5, 30L, 13L), variables(10, 8, 6, 6, 31L, 13L), variables(10, 8, 6, 6, 30L, 12L),
                variables(10, 8, 6, 6, null, null))) {
            rejectTotals(withVariables(text, wrong, parameters, locals, statics), "variable total " + wrong);
        }
        rejectTotals(withVariables(text, variables(1, 1, 1, 1, 4L, 4L), none, none, none), "variable without a kind");

        var most = variables(1, 1, 1, 1, Long.MAX_VALUE - 1, 0L);
        var one = variables(1, 1, 1, 1, 1L, 1L);
        var full = variables(2, 2, 2, 2, Long.MAX_VALUE, 1L);
        var over = variables(2, 2, 2, 2, null, null);
        acceptTotals(withVariables(text, full, most, one, none));
        rejectTotals(withVariables(text, over, most, one, none), "overflow of a sum that fits");
        var tooMany = variables(1, 1, 1, 1, Long.MAX_VALUE, 1L);
        acceptTotals(withVariables(text, over, tooMany, one, none));
        rejectTotals(withVariables(text, full, tooMany, one, none), "sum past 63 bits");
        var unknown = variables(1, 1, 1, 1, null, null);
        for (var kinds : List.of(List.of(unknown, one, none), List.of(one, unknown, none), List.of(one, none, unknown))) {
            acceptTotals(withVariables(text, over, kinds.get(0), kinds.get(1), kinds.get(2)));
            rejectTotals(withVariables(text, variables(2, 2, 2, 2, 1L, 1L), kinds.get(0), kinds.get(1), kinds.get(2)), "sum of an unknown extent");
        }
        var huge = variables(Long.MAX_VALUE, 0, 0, Long.MAX_VALUE, 0L, 0L);
        rejectTotals(withVariables(text, huge, huge, variables(1, 0, 0, 1, 0L, 0L), none), "count past 63 bits");
    }

    /** Totals from different parts of the summary describe the same functions. */
    private static void relatedTotals(String text) {
        var none = variables(0, 0, 0, 0, 0L, 0L);
        var hidden = variables(1, 1, 0, 0, 0L, 0L);
        acceptTotals(withVariables(text, hidden, none, hidden, none));
        rejectTotals(withVariables(text, hidden, hidden, none, none), "parameter without a scope");

        var source = JsonParser.parseString(text).getAsJsonObject();
        var counts = summary(source).getAsJsonObject("source");
        counts.addProperty("unavailableTokenFunctions", "1");
        rejectTotals(source, "anchor without tokens");
        counts.addProperty("anchoredInstructions", "0");
        acceptTotals(source);
        counts.addProperty("unavailableInstructionFunctions", "1");
        rejectTotals(source, "instruction without a listing");
        counts.addProperty("decodedInstructions", "0");
        counts.addProperty("lineVisibleInstructions", "0");
        acceptTotals(source);

        var types = JsonParser.parseString(text).getAsJsonObject();
        summary(types).addProperty("unknownSignatureFunctions", "1");
        rejectTotals(types, "type without a signature");
        for (String name : summary(types).getAsJsonObject("functionTypes").keySet()) summary(types).getAsJsonObject("functionTypes").addProperty(name, "0");
        acceptTotals(types);
        var recoveredOnly = variables(1, 0, 0, 0, 0L, 0L);
        rejectTotals(withVariables(types.toString(), recoveredOnly, none, recoveredOnly, none), "variable without a signature");
        summary(types).addProperty("unknownSignatureFunctions", "0");
        rejectTotals(types, "signature without a return type");
        for (String name : List.of("recoveredRoots", "recoveredNodes", "notEmittedNodes")) summary(types).getAsJsonObject("functionTypes").addProperty(name, "1");
        acceptTotals(withVariables(types.toString(), recoveredOnly, none, recoveredOnly, none));
        rejectTotals(withVariables(types.toString(), hidden, none, hidden, none), "emitted variable without an emitted signature");
    }

    private static JsonObject summary(JsonObject report) { return report.getAsJsonObject("coverage").getAsJsonObject("summary"); }

    /** Null bytes mean that their sum is too large to report. */
    private static JsonObject variables(long recovered, long emitted, long located, long known, Long bytes, Long covered) {
        var totals = new JsonObject();
        totals.addProperty("recoveredVariables", Long.toString(recovered));
        totals.addProperty("emittedVariables", Long.toString(emitted));
        totals.addProperty("variablesWithLocation", Long.toString(located));
        totals.addProperty("knownScopeVariables", Long.toString(known));
        totals.addProperty("unknownScopeVariables", Long.toString(recovered - known));
        totals.addProperty("knownScopeBytes", bytes == null ? null : bytes.toString());
        totals.addProperty("coveredScopeBytes", covered == null ? null : covered.toString());
        totals.addProperty("extentUnavailableReason", bytes == null ? "OVERFLOW" : "");
        return totals;
    }

    private static JsonObject withVariables(String text, JsonObject total, JsonObject parameters, JsonObject locals, JsonObject statics) {
        var report = JsonParser.parseString(text).getAsJsonObject();
        summary(report).add("variables", total);
        var kinds = summary(report).getAsJsonObject("variablesByKind");
        kinds.add("PARAMETER", parameters);
        kinds.add("LOCAL", locals);
        kinds.add("FUNCTION_STATIC", statics);
        return report;
    }

    private static void acceptTotals(JsonObject report) {
        for (int mode = 0; mode < 3; mode++) {
            try { read(report.toString(), mode, LIMITS, () -> false); }
            catch (IOException refused) { throw new AssertionError("refused consistent totals " + summary(report), refused); }
        }
    }

    private static void rejectTotals(JsonObject report, String description) {
        for (int mode = 0; mode < 3; mode++) {
            try { read(report.toString(), mode, LIMITS, () -> false); throw new AssertionError("accepted totals with a wrong " + description); }
            catch (IOException expected) { rejected++; }
        }
    }

    /** A failed export has no coverage to leave out. Its message must still reach the caller. */
    private static void terminalReports(CoverageReportClaims claims) throws Exception {
        int limit = LIMITS.stringUnits();
        for (var status : List.of(ExportReport.Status.CANCELLED, ExportReport.Status.FATAL)) {
            for (String message : List.of("x".repeat(limit), "x".repeat(limit + 1), "unpaired \ud800")) {
                var report = ExportReport.terminal(status, new IllegalStateException(message));
                boolean complete = message.length() == limit;
                ExportReport.Prepared prepared;
                try { prepared = report.prepare(null, () -> false); }
                catch (IOException | RuntimeException lost) { throw new AssertionError("lost a failure message of " + message.length() + " characters", lost); }
                require(prepared.json().equals(report.toTerminalJson()), "prepared terminal report differs from the launcher's");
                require((prepared.omittedDetail() == null) == complete, "report hides whether its failure message is complete");
                require(!complete || prepared.json().equals(report.toJsonWithCoverage(null, () -> false)), "complete failure message changed");
                for (int mode = 0; mode < 3; mode++) {
                    try { read(prepared.json(), mode, LIMITS, () -> false); throw new AssertionError("terminal returned claims"); }
                    catch (ExportReportClaims.TerminalReportException expected) { require(expected.status() == status, "terminal status changed"); }
                }
                try { report.prepare(null, () -> true); throw new AssertionError("ignored cancellation"); }
                catch (CancellationException expected) { }
            }
            try { ExportReportClaimsFixtures.terminal(status).prepare(claims, () -> false); throw new AssertionError("terminal report kept coverage"); }
            catch (IllegalArgumentException expected) { rejected++; }
        }
    }

    private static void bindingControls(String payload) throws Exception {
        Path directory = Files.createTempDirectory("forge-coverage-binding-");
        try {
            var pair = ExportArtifactHashBindingFixtures.create(directory, true);
            var legacy = ExportArtifactHashBinding.observe(pair.report(), pair.original(), pair.sidecar(), pair.source());
            var document = ExportArtifactHashBindingFixtures.report(pair);
            document.addProperty("schemaVersion", 4);
            document.getAsJsonObject("counts").addProperty("functionsExported", 1);
            document.add("coverage", JsonParser.parseString(payload));
            Files.writeString(pair.report(), document.toString(), StandardCharsets.UTF_8);
            var before = pair.all().stream().map(path -> {
                try { return ExportArtifactHashBindingFixtures.hash(path); }
                catch (Exception failure) { throw new AssertionError(failure); }
            }).toList();
            var observed = ExportArtifactHashBinding.observeDetailed(pair.report(), pair.original(), pair.sidecar(), pair.source());
            require(observed.binding().original().equals(legacy.original()) && observed.binding().sidecar().equals(legacy.sidecar()) &&
                observed.binding().source().equals(legacy.source()), "coverage altered selected-byte observations");
            require(observed.binding().claims().status() == ExportReport.Status.PARTIAL &&
                observed.binding().claims().validationStatus() == ExportReport.ValidationStatus.NOT_RUN, "coverage upgraded attachment authority");
            for (int i = 0; i < pair.all().size(); i++) {
                require(ExportArtifactHashBindingFixtures.hash(pair.all().get(i)).equals(before.get(i)), "reader modified files");
            }
            Files.writeString(pair.sidecar(), "changed sidecar", StandardCharsets.UTF_8);
            var changed = ExportArtifactHashBinding.observe(pair.report(), pair.original(), pair.sidecar(), pair.source());
            require(changed.sidecar().agreement() == ExportArtifactHashBinding.Agreement.DIFFERENT_REPORTED_SHA256,
                "coverage concealed changed artifact bytes");
            document.getAsJsonObject("coverage").getAsJsonObject("summary").addProperty("functions", "99");
            Files.writeString(pair.report(), document.toString(), StandardCharsets.UTF_8);
            Files.delete(pair.original());
            try {
                ExportArtifactHashBinding.observe(pair.report(), pair.original(), pair.sidecar(), pair.source());
                throw new AssertionError("binding accepted invalid coverage");
            }
            catch (java.nio.file.NoSuchFileException wrongOrder) { throw new AssertionError("artifact inspected before complete report validation", wrongOrder); }
            catch (IOException expected) { rejected++; }
        }
        finally {
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    /** Modes exercise lightweight, diagnostic-retaining, and coverage-retaining paths. */
    private static ReadResult read(String text, int mode, ReportJsonReader.Limits limits,
            BooleanSupplier cancelled) throws IOException {
        var input = new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)) {
            private boolean closed;
            @Override public void close() throws IOException { closed = true; super.close(); }
        };
        try {
            if (mode == 2) {
                var result = ExportReportClaims.readWithCoverage(UNOPENED, cancelled, path -> input, limits);
                return new ReadResult(result.claims(), result.coverage());
            }
            var claims = mode == 0 ? ExportReportClaims.read(UNOPENED, cancelled, path -> input, limits) :
                ExportReportClaims.readDetailed(UNOPENED, cancelled, path -> input, limits, ExportReportClaims.DEFAULT_RETENTION).claims();
            return new ReadResult(claims, null);
        }
        finally { require(input.closed, "owned report stream leaked"); }
    }

    private static void rejectAll(String text, ReportJsonReader.Limits limits) throws IOException {
        for (int mode = 0; mode < 3; mode++) {
            try { read(text, mode, limits, () -> false); throw new AssertionError("accepted malformed schema two"); }
            catch (ExportReportClaims.TerminalReportException wrong) { throw new AssertionError("malformed terminal reported as valid", wrong); }
            catch (IOException expected) { rejected++; }
        }
    }

    private static ReportJsonReader.Limits limits(long bytes, int values, int depth) {
        return new ReportJsonReader.Limits(bytes, 65536, depth, values, 250000);
    }

    private static int values(JsonElement value) {
        int total = 1;
        if (value.isJsonObject()) for (var entry : value.getAsJsonObject().entrySet()) total += values(entry.getValue());
        if (value.isJsonArray()) for (var entry : value.getAsJsonArray()) total += values(entry);
        return total;
    }

    private static JsonElement reverse(JsonElement value) {
        if (value.isJsonObject()) {
            var result = new JsonObject();
            var keys = new ArrayList<>(value.getAsJsonObject().keySet());
            java.util.Collections.reverse(keys);
            for (String key : keys) result.add(key, reverse(value.getAsJsonObject().get(key)));
            return result;
        }
        if (value.isJsonArray()) {
            var result = new JsonArray();
            for (var entry : value.getAsJsonArray()) result.add(reverse(entry));
            return result;
        }
        return value.deepCopy();
    }

    private static void require(boolean value, String message) { if (!value) throw new AssertionError(message); }
}
