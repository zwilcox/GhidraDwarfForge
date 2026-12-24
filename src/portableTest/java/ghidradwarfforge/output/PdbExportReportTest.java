package ghidradwarfforge.output;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CancellationException;

import com.google.gson.JsonArray;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import ghidradwarfforge.GhidraFunctionSymbols.SkipReason;
import ghidradwarfforge.GhidraFunctionSymbols.SkippedFunction;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PdbLocationInventory;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeWriterContext;
import ghidradwarfforge.source.InstructionLine;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionText;
import ghidradwarfforge.source.SyntheticSourceFile.RelativeLine;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class PdbExportReportTest {
    @TempDir Path temp;

    private PdbExportReport report() {
        return report(0x8664);
    }

    private PdbExportReport report(List<ExportInventory.Omission> omissions) {
        return report(0x8664, omissions);
    }

    private PdbExportReport report(int machine) {
        return report(machine, List.of());
    }

    private PdbExportReport report(List<ExportInventory.Omission> omissions, PdbLocationInventory locations) {
        return report(0x8664, omissions, locations);
    }

    private PdbExportReport report(int machine, List<ExportInventory.Omission> omissions) {
        return report(machine, omissions, PdbLocationInventory.EMPTY);
    }

    private PdbExportReport report(int machine, List<ExportInventory.Omission> omissions, PdbLocationInventory locations) {
        var description = ghidradwarfforge.pe.PeTarget.forMachine(machine);
        var target = new ExportModel.Target(description.name(), description.addressBytes(), true,
            description.ghidraProcessor(), OptionalLong.of(0), "fixture");
        byte[] guid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, guid, 0xffffffffL, 0x80000001L, new byte[0]);
        var context = new PeWriterContext(machine, 0, id, List.of(), "m", "m.obj", List.of());
        var artifacts = new ExportReport.Artifacts("m.exe", "0".repeat(64), "m.pdb", "1".repeat(64),
            "m.pdb.c", "2".repeat(64));
        return PdbExportReport.completed(new PdbBackend.Result(target, id.source().name(),
            new ExportInventory(4, 7, 0, 0, 0, omissions), 9, locations), context, artifacts);
    }

    @Test
    void preservesOmissionNamesAndUnsignedAddressesAtTheLauncherBoundary() throws Exception {
        String name = "x".repeat(65535) + "🌐end";
        var rows = List.of(
            new ExportInventory.Omission(name, OptionalLong.of(-1L), "public name", "CODEVIEW_NAME_TOO_LONG", "Record limit"),
            new ExportInventory.Omission("unknown", OptionalLong.empty(), "global", "DECLARATION_ONLY", "No address"));
        String text = assertDoesNotThrow(() -> report(rows).checkedJson(() -> false));
        var json = JsonParser.parseString(text).getAsJsonObject();
        var omitted = json.getAsJsonArray("omissions");
        assertEquals(2, omitted.size());
        var first = omitted.get(0).getAsJsonObject();
        var parts = first.getAsJsonArray("name");
        assertEquals(2, parts.size());
        assertEquals(name, parts.get(0).getAsString() + parts.get(1).getAsString());
        assertEquals("0xffffffffffffffff", first.get("ownerAddress").getAsString());
        assertEquals("public name", first.get("field").getAsString());
        assertEquals("CODEVIEW_NAME_TOO_LONG", first.get("reason").getAsString());
        assertEquals("Record limit", first.get("detail").getAsString());
        var declaration = omitted.get(1).getAsJsonObject();
        assertEquals("unknown", declaration.get("name").getAsString());
        assertFalse(declaration.has("ownerAddress"));
        Path path = temp.resolve("omissions.json");
        Files.writeString(path, json.toString());
        assertEquals(0, terminalStatus(path));
        first.addProperty("ownerAddress", "-1");
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        first.remove("ownerAddress");
        first.remove("detail");
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
    }

    private int terminalStatus(Path file) {
        var messages = new PrintWriter(new StringWriter());
        return CoverageReportTool.run(new String[]{"--report", file.toString(), "--terminal-status"}, messages,
            messages, () -> false);
    }

    private PdbExportReport writeSourceReport(String outputName, List<FunctionText> texts, ExportModel.Language language,
            List<SkippedFunction> skips) throws IOException {
        var source = SyntheticSourceFile.build("fixture", "x64", texts);
        var functions = texts.stream().map(text -> new FunctionSymbol(text.name(), text.address(), 8)).toList();
        var header = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(8, 128).putInt(12, 0x1000).putInt(36, 0x60000020);
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 1, 2, new byte[0]);
        var file = new PeWriterContext.SourceFile("fixture.pdb.c", "fixture.pdb.c", FileDigests.newSha256().digest(source.utf8()));
        var context = new PeWriterContext(0x8664, 0, id, List.of(new PeImage.Section(1, header.array())),
            "fixture", "fixture.obj", List.of(file));
        var target = ghidradwarfforge.pe.PeTarget.forMachine(context.machine());
        var description = new ExportModel.Target(target.name(), target.addressBytes(), true,
            target.ghidraProcessor(), OptionalLong.of(0), "Windows PE COFF machine 0x8664");
        var request = new ExportRequest(functions, source, null, file.recordedName(), null, List.of(),
            InstructionLine.fromTokens(source, functions, address -> 1, () -> false));
        var model = new ExportModel(description, "x86:LE:64:default", "windows", language, request);
        var output = Files.createFile(temp.resolve(outputName));
        var result = new PdbBackend(context).write(model, output, new ExportControl(() -> false, ignored -> { }));
        assertTrue(Files.size(output) > 0);
        var artifacts = new ExportReport.Artifacts("fixture.exe", "0".repeat(64), output.toString(), "1".repeat(64),
            file.recordedName(), "2".repeat(64));
        return PdbExportReport.completed(result, context, artifacts, source, skips, () -> false);
    }

    @Test
    void recordsTotalDecompilerFailureWhilePreservingProcedureRecords() throws IOException {
        var report = writeSourceReport("failed.pdb", List.of(new FunctionText("missing", 0x1000, null, "timeout")),
            ExportModel.Language.C, List.of());
        assertEquals("PARTIAL", report.status());
        assertEquals(1, report.functionsExported());
        String json = report.checkedJson(() -> false);
        var fields = JsonParser.parseString(json).getAsJsonObject();
        assertEquals(9, fields.get("schemaVersion").getAsInt());
        var coverage = fields.getAsJsonObject("sourceCoverage");
        assertEquals("NONE", coverage.get("state").getAsString());
        assertEquals(0, coverage.get("decompiled").getAsInt());
        assertEquals(1, coverage.get("failed").getAsInt());
        assertEquals(0, coverage.get("lineRecords").getAsInt());
        assertEquals("timeout", coverage.getAsJsonArray("details").get(0).getAsJsonObject().get("reason").getAsString());
        Path path = Files.writeString(temp.resolve("failed.json"), json);
        assertEquals(0, terminalStatus(path));
        fields.addProperty("status", "SUCCESS");
        Files.writeString(path, fields.toString());
        assertEquals(1, terminalStatus(path));
    }

    @Test
    void reportsPartialOnlyWhenAFunctionFailedOrWasLeftOut() throws IOException {
        var texts = List.of(new FunctionText("entry", 0x1000, "int entry() {\n  return 1;\n}", null,
            List.of(new RelativeLine(2, List.of(0x1001L)))));
        var routine = List.of(SkipReason.EXTERNAL_IMPORT, SkipReason.THUNK, SkipReason.BODYLESS);
        Path path = temp.resolve("status.json");
        for (var reason : SkipReason.values()) {
            var report = writeSourceReport(reason + ".pdb", texts, ExportModel.Language.CXX,
                List.of(new SkippedFunction("other", reason)));
            assertEquals(routine.contains(reason) ? "SUCCESS" : "PARTIAL", report.status(), reason.name());
            String json = assertDoesNotThrow(() -> report.checkedJson(() -> false), reason.name());
            var fields = JsonParser.parseString(json).getAsJsonObject();
            // Earlier releases wrote SUCCESS for every skipped function.
            for (String status : List.of("SUCCESS", "PARTIAL", "FINISHED")) {
                fields.addProperty("status", status);
                Files.writeString(path, fields.toString());
                assertEquals(status.equals("FINISHED") ? 1 : 0, terminalStatus(path), reason + " " + status);
            }
        }
        var complete = writeSourceReport("complete.pdb", texts, ExportModel.Language.CXX, List.of());
        assertEquals("SUCCESS", complete.status());
        var fields = JsonParser.parseString(complete.checkedJson(() -> false)).getAsJsonObject();
        fields.addProperty("status", "PARTIAL");
        Files.writeString(path, fields.toString());
        assertEquals(1, terminalStatus(path));
    }

    @Test
    void rejectsLineRecordsWithoutAnExportedFunction() throws IOException {
        var report = writeSourceReport("lines.pdb", List.of(new FunctionText("entry", 0x1000, "int entry() {\n  return 1;\n}", null,
            List.of(new RelativeLine(2, List.of(0x1001L))))), ExportModel.Language.CXX, List.of());
        var fields = JsonParser.parseString(report.checkedJson(() -> false)).getAsJsonObject();
        var coverage = fields.getAsJsonObject("sourceCoverage");
        assertEquals(1, coverage.get("lineRecords").getAsInt());
        Path path = temp.resolve("lines.json");
        for (boolean functionsLast : List.of(false, true)) {
            if (functionsLast) fields.remove("functionsExported");
            for (int functions : List.of(1, 0)) {
                fields.addProperty("functionsExported", functions);
                Files.writeString(path, fields.toString());
                assertEquals(functions == 0 ? 1 : 0, terminalStatus(path), functions + " functions, last=" + functionsLast);
            }
        }
        coverage.addProperty("lineRecords", 0);
        coverage.addProperty("state", "NONE");
        Files.writeString(path, fields.toString());
        assertEquals(0, terminalStatus(path));
    }

    @Test
    void recordsMixedSourceDispositionsAndTheLanguageUsedToWriteTheModule() throws IOException {
        var report = writeSourceReport("mixed.pdb", List.of(
            new FunctionText("entry", 0x1000, "int entry() {\n  return 1;\n}", null,
                List.of(new RelativeLine(2, List.of(0x1001L)))),
            new FunctionText("missing", 0x1010, null, "timeout"),
            FunctionText.omitted("declaration", 0x1020, "source intentionally omitted")), ExportModel.Language.CXX,
            List.of(new SkippedFunction("thunk", SkipReason.THUNK)));
        var fields = JsonParser.parseString(report.checkedJson(() -> false)).getAsJsonObject();
        var coverage = fields.getAsJsonObject("sourceCoverage");
        for (String field : List.of("decompiled", "failed", "omitted", "skipped", "lineRecords")) {
            assertEquals(1, coverage.get(field).getAsInt(), field);
        }
        assertEquals("PARTIAL", coverage.get("state").getAsString());
        assertEquals(List.of("FAILED", "OMITTED", "SKIPPED"), coverage.getAsJsonArray("details").asList().stream()
            .map(value -> value.getAsJsonObject().get("kind").getAsString()).toList());
        var language = fields.getAsJsonObject("moduleLanguage");
        assertEquals("CXX", language.get("language").getAsString());
        assertEquals("MODEL_CXX", language.get("basis").getAsString());
        Path path = Files.writeString(temp.resolve("mixed.json"), fields.toString());
        assertEquals(0, terminalStatus(path));
        language.addProperty("basis", "SYNTHETIC_C");
        Files.writeString(path, fields.toString());
        assertEquals(1, terminalStatus(path));
        language.addProperty("basis", "MODEL_CXX");
        coverage.addProperty("additionalDetails", 1);
        Files.writeString(path, fields.toString());
        assertEquals(1, terminalStatus(path));
    }

    @Test
    void validatesSourceEvidenceFieldsAndPerKindCountsInTerminalReports() throws IOException {
        var report = writeSourceReport("diagnostics.pdb", List.of(
            new FunctionText("missing", 0x1000, null, "timed out"),
            FunctionText.omitted("declaration", 0x1010, "source intentionally omitted")), ExportModel.Language.C,
            List.of(new SkippedFunction("thunk", SkipReason.THUNK)));
        var valid = JsonParser.parseString(report.checkedJson(() -> false)).getAsJsonObject();
        Path output = Files.writeString(temp.resolve("diagnostics.json"), valid.toString());
        assertEquals(0, terminalStatus(output));

        for (String field : List.of("sourceCoverage", "moduleLanguage")) {
            var incomplete = valid.deepCopy();
            incomplete.remove(field);
            Files.writeString(output, incomplete.toString());
            assertEquals(1, terminalStatus(output), field);
        }
        for (String kind : List.of("FAILED", "OMITTED", "SKIPPED", "UNKNOWN")) {
            var wrongKind = valid.deepCopy();
            var details = wrongKind.getAsJsonObject("sourceCoverage").getAsJsonArray("details");
            var changed = details.get(kind.equals("FAILED") ? 1 : 0).getAsJsonObject();
            changed.addProperty("kind", kind);
            Files.writeString(output, wrongKind.toString());
            assertEquals(1, terminalStatus(output), kind);
        }
        var details = valid.getAsJsonObject("sourceCoverage").getAsJsonArray("details");
        details.get(0).getAsJsonObject().addProperty("reason", "x".repeat(PdbSourceCoverage.MAX_TEXT_CODE_POINTS + 1));
        Files.writeString(output, valid.toString());
        assertEquals(1, terminalStatus(output));
    }

    @Test
    void keepsCountsWhenSourceReasonsExceedTheReportDetailBudget() {
        var source = SyntheticSourceFile.build("fixture", "x86",
            List.of(new FunctionText("missing", 0x1000, null, "𐐀".repeat(400))));
        var skipped = java.util.Collections.nCopies(130, new SkippedFunction("thunk", SkipReason.THUNK));
        var coverage = PdbSourceCoverage.from(source, skipped, 0, () -> false);
        assertEquals(131, coverage.failed() + coverage.skipped());
        assertEquals(128, coverage.details().size());
        assertEquals(3, coverage.additionalDetails());
        assertEquals("𐐀".repeat(256), coverage.details().getFirst().reason());
    }

    @Test
    void namesTheFourStaticOnlyProfilesAndPreservesOlderReports() throws Exception {
        Path path = temp.resolve("scope.json");
        for (int machine : List.of(0x1c4, 0x166, 0x1f0, 0x1a6)) {
            var report = JsonParser.parseString(report(machine).checkedJson(() -> false)).getAsJsonObject();
            assertEquals(8, report.get("schemaVersion").getAsInt());
            assertEquals("Experimental target. Static validation only. This target has not been live-tested.",
                report.get("targetScope").getAsString());
            Files.writeString(path, report.toString());
            assertEquals(0, terminalStatus(path));
            String staticScope = report.get("targetScope").getAsString();
            report.addProperty("targetScope", "Live-tested");
            Files.writeString(path, report.toString());
            assertEquals(1, terminalStatus(path));
            report.addProperty("targetScope", staticScope);
            report.addProperty("machine", 0x8664);
            String architecture = report.get("architecture").getAsString();
            int addressBits = report.get("addressBits").getAsInt();
            report.addProperty("architecture", "x86_64");
            report.addProperty("addressBits", 64);
            Files.writeString(path, report.toString());
            assertEquals(1, terminalStatus(path));
            report.addProperty("machine", machine);
            report.addProperty("architecture", architecture);
            report.addProperty("addressBits", addressBits);
            report.remove("targetScope");
            Files.writeString(path, report.toString());
            assertEquals(1, terminalStatus(path));
            report.addProperty("schemaVersion", 7);
            Files.writeString(path, report.toString());
            assertEquals(0, terminalStatus(path));
        }
        for (int machine : List.of(0x14c, 0x8664, 0xaa64)) {
            var report = JsonParser.parseString(report(machine).checkedJson(() -> false)).getAsJsonObject();
            assertEquals(7, report.get("schemaVersion").getAsInt());
            assertFalse(report.has("targetScope"));
        }
    }

    @Test
    void summarizesLargeVariableOmissionInventoryAndKeepsActionableDetails() throws Exception {
        var address = OptionalLong.of(0x140001000L);
        var local = new ExportInventory.Omission("saved", address,
            "local", "NO_NAMED_VARIABLE_RECORD", "The PDB has no local symbol");
        var parameter = new ExportInventory.Omission("argument", address,
            "parameter location", "NO_LOCATION_RECORD", "The parameter has no value location");
        var functionStatic = new ExportInventory.Omission("staticValue", address,
            "function static", "NO_NAMED_VARIABLE_RECORD", "The PDB has no static symbol");
        var rows = new java.util.ArrayList<>(java.util.Collections.nCopies(120_000, local));
        rows.addAll(java.util.Collections.nCopies(100_000, parameter));
        rows.add(functionStatic);
        rows.add(new ExportInventory.Omission("arg", OptionalLong.of(0x140001000L),
            "parameter", "NAMES_ONLY_PDB", "The names-only PDB has no type or local records"));
        rows.add(new ExportInventory.Omission("outside", OptionalLong.of(-1L),
            "public name", "UNMAPPED_PUBLIC_ADDRESS", "Outside the original PE"));
        var json = JsonParser.parseString(report(rows).checkedJson(() -> false)).getAsJsonObject();
        var summary = json.getAsJsonObject("omissionSummary");
        assertNotNull(summary, "Missing the omission summary");
        var namesOnly = summary.getAsJsonObject("namesOnly");
        assertNotNull(namesOnly, "Missing the names-only counts");
        assertEquals(new JsonPrimitive(1), namesOnly.get("parameter"));
        var byReason = summary.getAsJsonObject("byReason");
        assertNotNull(byReason, "Missing the grouped variable counts");
        var noVariable = byReason.getAsJsonObject("NO_NAMED_VARIABLE_RECORD");
        var noLocation = byReason.getAsJsonObject("NO_LOCATION_RECORD");
        assertEquals(120_000, noVariable.get("local").getAsInt());
        assertEquals(1, noVariable.get("function static").getAsInt());
        assertEquals(100_000, noLocation.get("parameter location").getAsInt());
        assertEquals(new JsonPrimitive(0), summary.get("additionalDetailRows"));
        assertEquals(1, json.getAsJsonArray("omissions").size());
        assertEquals("outside", json.getAsJsonArray("omissions").get(0).getAsJsonObject().get("name").getAsString());
        var path = temp.resolve("large.json");
        Files.writeString(path, json.toString());
        assertEquals(0, terminalStatus(path));
        summary.addProperty("additionalDetailRows", -1);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        summary.addProperty("additionalDetailRows", 0);
        namesOnly.addProperty("parameter", -1);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        namesOnly.addProperty("parameter", 1);
        noLocation.addProperty("parameter location", 0);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        noLocation.addProperty("parameter location", 100_000);
        noLocation.addProperty("local", 1);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));

        var groupedOnly = JsonParser.parseString(report(List.of(parameter)).checkedJson(() -> false)).getAsJsonObject();
        assertEquals(1, groupedOnly.getAsJsonObject("omissionSummary").getAsJsonObject("byReason")
            .getAsJsonObject("NO_LOCATION_RECORD").get("parameter location").getAsInt());
        assertEquals(0, groupedOnly.getAsJsonArray("omissions").size());
    }

    @Test
    void retainsUngroupedFieldsAndRejectsInvalidSummaryCounts() throws Exception {
        var detailed = new ExportInventory.Omission("outside", OptionalLong.empty(),
            "global", "NO_LOCATION_RECORD", "No global address");
        var grouped = new ExportInventory.Omission("unnamed", OptionalLong.empty(),
            "parameter", "NAMES_ONLY_PDB", "No PDB parameter");
        var json = JsonParser.parseString(report(List.of(detailed, grouped)).checkedJson(() -> false)).getAsJsonObject();
        assertEquals("outside", json.getAsJsonArray("omissions").get(0).getAsJsonObject().get("name").getAsString());
        var summary = json.getAsJsonObject("omissionSummary");
        var counts = summary.getAsJsonObject("namesOnly");
        assertEquals(1, counts.get("parameter").getAsInt());
        Path path = temp.resolve("invalid-counts.json");
        Files.writeString(path, json.toString());
        assertEquals(0, terminalStatus(path));
        counts.addProperty("parameter", 0);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        counts.addProperty("parameter", 1);
        summary.addProperty("additionalDetailRows", -1);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
    }

    @Test
    void boundsDetailedOmissionsAndCountsRowsOutsideTheBudget() throws Exception {
        var omission = new ExportInventory.Omission("unmapped", OptionalLong.of(1), "public name",
            "UNMAPPED_PUBLIC_ADDRESS", "Outside the original PE");
        var bounded = JsonParser.parseString(report(java.util.Collections.nCopies(5_000, omission))
            .checkedJson(() -> false)).getAsJsonObject();
        assertEquals(4096, bounded.getAsJsonArray("omissions").size());
        assertEquals(904, bounded.getAsJsonObject("omissionSummary").get("additionalDetailRows").getAsInt());

        var longName = new ExportInventory.Omission("symbol" + "\u2028".repeat(65_000), OptionalLong.of(1), "public name",
            "CODEVIEW_NAME_TOO_LONG", "Record limit");
        // This input exceeds the detail budget while fitting the reader's whole-document budget.
        int wideRows = 40;
        String reportText = report(java.util.Collections.nCopies(wideRows, longName)).checkedJson(() -> false);
        var wide = JsonParser.parseString(reportText).getAsJsonObject();
        int retained = wide.getAsJsonArray("omissions").size();
        assertTrue(retained > 0 && retained < wideRows, "Encoded detail rows exceeded the byte budget");
        assertEquals(wideRows - retained, wide.getAsJsonObject("omissionSummary").get("additionalDetailRows").getAsInt());
        assertTrue(reportText.getBytes(java.nio.charset.StandardCharsets.UTF_8).length < 9 * 1024 * 1024);

        var oversizedDetail = new ExportInventory.Omission("wide", OptionalLong.empty(), "local", "NAMES_ONLY_PDB",
            "d".repeat(ReportJsonReader.DEFAULT_LIMITS.stringUnits() + 1));
        var externalField = new ExportInventory.Omission("unknown", OptionalLong.empty(), "external", "NAMES_ONLY_PDB",
            oversizedDetail.detail());
        var unknown = JsonParser.parseString(report(List.of(externalField)).checkedJson(() -> false)).getAsJsonObject();
        assertEquals(0, unknown.getAsJsonArray("omissions").size());
        assertEquals(1, unknown.getAsJsonObject("omissionSummary").get("additionalDetailRows").getAsInt());
    }

    @Test
    void boundsLargeLocationInventoriesAndPreservesTotalsByReason() throws Exception {
        var unmapped = new PdbLocationInventory.Omission("function", "0x10", "", "variable", "local", "0x10", "0x14",
            "UNMAPPED_REGISTER", "No CodeView mapping", "saved analyst register");
        var unproven = new PdbLocationInventory.Omission("function", "0x10", "", "argument", "parameter", "0x14", "0x18",
            "UNPROVEN_STACK_BASE", "No proven frame coordinate", "instruction evidence");
        var omissions = new java.util.ArrayList<>(java.util.Collections.nCopies(100_000, unmapped));
        omissions.addAll(java.util.Collections.nCopies(4, unproven));
        var inventory = new PdbLocationInventory(7, 2, omissions.size(), omissions);
        var prepared = assertDoesNotThrow(() -> report(List.of(), inventory).prepare(() -> false));
        var json = JsonParser.parseString(prepared.json()).getAsJsonObject();
        var locations = json.getAsJsonObject("locations");
        assertEquals(7, locations.get("emitted").getAsInt());
        assertEquals(2, locations.get("lowered").getAsInt());
        assertEquals(100_004, locations.get("unavailable").getAsInt());
        assertEquals(4096, locations.getAsJsonArray("omissions").size());
        var summarized = locations.getAsJsonArray("summarizedOmissions");
        assertEquals(2, summarized.size());
        assertEquals("UNMAPPED_REGISTER", summarized.get(0).getAsJsonObject().get("reason").getAsString());
        assertEquals(95_904, summarized.get(0).getAsJsonObject().get("count").getAsInt());
        assertEquals("UNPROVEN_STACK_BASE", summarized.get(1).getAsJsonObject().get("reason").getAsString());
        var second = summarized.get(1).getAsJsonObject();
        assertEquals(4, second.get("count").getAsInt());
        assertEquals(omissions.size() - 4096, prepared.additionalLocationOmissions().size());
        assertTrue(omissions.subList(4096, omissions.size()).equals(prepared.additionalLocationOmissions()),
            "The transcript must preserve each omitted interval in its original order");
        var path = temp.resolve("large-locations.json");
        Files.writeString(path, json.toString());
        assertEquals(0, terminalStatus(path));
        second.addProperty("count", 3);
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
        second.addProperty("count", 4);
        second.addProperty("reason", "UNMAPPED_REGISTER");
        Files.writeString(path, json.toString());
        assertEquals(1, terminalStatus(path));
    }

    @Test
    void listsLocationsBeyondTheReportOnlyInAKeptLog() throws Exception {
        var omission = new PdbLocationInventory.Omission("function", "0x10", "", "variable", "local", "0x10", "0x14",
            "UNMAPPED_REGISTER", "No CodeView mapping", "saved analyst register");
        var inventory = new PdbLocationInventory(0, 0, 5000, java.util.Collections.nCopies(5000, omission));
        var prepared = report(List.of(), inventory).prepare(() -> false);
        var lines = new java.util.ArrayList<String>();
        prepared.writeAdditionalLocations(false, lines::add);
        assertEquals(1, lines.size());
        assertTrue(lines.getFirst().contains(" 904 more ") && lines.getFirst().contains("--log"), lines.getFirst());
        lines.clear();
        prepared.writeAdditionalLocations(true, lines::add);
        assertEquals(904, lines.size());
        report().prepare(() -> false).writeAdditionalLocations(false, line -> fail(line));
    }

    @Test
    void preservesEveryFieldOfAnOmissionBeyondTheReportStringLimit() throws Exception {
        String longName = "🌐".repeat(32_769);
        var location = new PdbLocationInventory.Omission("function", "0x10", "body", longName, "local", "0x10", "0x14",
            "CODEVIEW_NAME_TOO_LONG", "The original name exceeds the record budget", "saved declaration");
        var inventory = new PdbLocationInventory(0, 0, 1, List.of(location));
        var prepared = assertDoesNotThrow(() -> report(List.of(), inventory).prepare(() -> false));
        var terminal = JsonParser.parseString(prepared.json()).getAsJsonObject().getAsJsonObject("locations");
        assertEquals(1, terminal.get("unavailable").getAsInt());
        assertEquals(0, terminal.getAsJsonArray("omissions").size());
        var transcript = new java.util.ArrayList<String>();
        prepared.writeAdditionalLocations(transcript::add);
        assertEquals(1, transcript.size());
        String marker = "GhidraDwarfForge PE location omission: ";
        assertTrue(transcript.getFirst().startsWith(marker));
        var decoded = new com.google.gson.Gson().fromJson(transcript.getFirst().substring(marker.length()), PdbLocationInventory.Omission.class);
        assertTrue(location.equals(decoded), "The transcript must preserve the entire oversized name and its location evidence");
    }

    @Test
    void acceptsReorderedPeReportsAtTheOrdinaryLauncherBoundary() throws Exception {
        var output = temp.resolve("report.json");
        var json = JsonParser.parseString(report().checkedJson(() -> false)).getAsJsonObject();
        assertEquals(4, json.get("functionsExported").getAsInt());
        assertEquals(7, json.get("globalsExported").getAsInt());
        assertEquals(9, json.get("publicNamesExported").getAsInt());
        assertEquals(0xffffffffL, json.get("signature").getAsLong());
        assertEquals(0x80000001L, json.get("age").getAsLong());
        assertEquals("0102030405060708090a0b0c0d0e0f10", json.get("guidWire").getAsString());
        var schema = json.remove("schemaVersion");
        json.add("schemaVersion", schema);
        Files.writeString(output, json.toString());
        assertEquals(0, terminalStatus(output));
        assertThrows(IOException.class, () -> ExportReportClaims.read(output));
        assertThrows(CancellationException.class, () -> PdbExportReport.validate(output, () -> true));
    }

    @Test
    void readsOlderReportsAndRequiresTheInventoryOfEachSchema() throws Exception {
        var output = temp.resolve("inventory.json");
        for (int version : List.of(5, 6, 7)) {
            for (int mask = 0; mask < 8; mask++) {
                var json = JsonParser.parseString(report().checkedJson(() -> false)).getAsJsonObject();
                json.addProperty("schemaVersion", version);
                json.remove("omissions");
                if ((mask & 1) == 0) json.remove("globalsExported");
                if ((mask & 2) == 0) json.remove("publicNamesExported");
                if ((mask & 4) == 0) json.remove("locations");
                Files.writeString(output, json.toString());
                int required = switch (version) { case 5 -> 0; case 6 -> 3; default -> 7; };
                assertEquals(mask == required ? 0 : 1, terminalStatus(output), json.toString());
            }
        }
    }

    @Test
    void validatesLocationCountsReasonsAndUnsignedIntervalsRegardlessOfFieldOrder() throws Exception {
        var output = temp.resolve("locations.json");
        var json = JsonParser.parseString(report().checkedJson(() -> false)).getAsJsonObject();
        var rows = json.getAsJsonObject("locations");
        rows.addProperty("unavailable", 1);
        var sample = new com.google.gson.JsonObject();
        sample.addProperty("function", "recovered");
        sample.addProperty("ownerAddress", "0xffffffffffffe000");
        sample.addProperty("block", "");
        sample.addProperty("variable", "local");
        sample.addProperty("kind", "local");
        sample.addProperty("start", "0xffffffffffffe010");
        sample.addProperty("end", "0xffffffffffffe020");
        sample.addProperty("reason", "UNMAPPED_REGISTER");
        sample.addProperty("detail", "No CodeView register for the slice");
        sample.addProperty("evidence", "analyst fixture");
        rows.getAsJsonArray("omissions").add(sample);
        Files.writeString(output, json.toString());
        assertEquals(0, terminalStatus(output));
        for (String key : List.of("function", "variable", "evidence", "reason", "start", "end", "kind")) {
            var original = sample.remove(key);
            Files.writeString(output,json.toString());
            assertEquals(1,terminalStatus(output),key);
            sample.add(key,original);
        }
        rows.addProperty("lowered",1);
        Files.writeString(output,json.toString());
        assertEquals(1,terminalStatus(output));
        rows.addProperty("emitted",1);
        sample.add("end", sample.get("start"));
        Files.writeString(output,json.toString());
        assertEquals(1,terminalStatus(output));
        sample.addProperty("end","0xffffffffffffe020");
        rows.addProperty("unavailable",0);
        Files.writeString(output,json.toString());
        assertEquals(1,terminalStatus(output));
    }

    @Test
    void rejectsIncompleteFragmentsAndOmissionsInTheLegacySchema() throws Exception {
        var output = temp.resolve("fragments.json");
        int limit = ReportJsonReader.DEFAULT_LIMITS.stringUnits();
        var omitted = new ExportInventory.Omission("z".repeat(limit + 1), OptionalLong.empty(),
            "global", "DECLARATION_ONLY", "No address");
        var json = JsonParser.parseString(report(List.of(omitted)).checkedJson(() -> false)).getAsJsonObject();
        var row = json.getAsJsonArray("omissions").get(0).getAsJsonObject();
        assertEquals(2, row.getAsJsonArray("name").size());
        for (List<String> invalid : List.of(List.of("", "symbol"), List.of("short", "name"),
                List.of(" ".repeat(limit), " "))) {
            var parts = new JsonArray();
            invalid.forEach(parts::add);
            row.add("name", parts);
            Files.writeString(output, json.toString());
            assertEquals(1, terminalStatus(output));
        }
        row.addProperty("name", "global");
        json.addProperty("schemaVersion", 5);
        json.remove("locations");
        json.remove("globalsExported");
        json.remove("publicNamesExported");
        Files.writeString(output, json.toString());
        assertEquals(1, terminalStatus(output));
    }

    @Test
    void terminalStatusRejectsAContradictoryPeTarget() throws Exception {
        Path output = temp.resolve("target.json");
        String valid = report().checkedJson(() -> false);
        var reversed = new com.google.gson.JsonObject();
        for (var entry : JsonParser.parseString(valid).getAsJsonObject().entrySet().stream().toList().reversed()) {
            reversed.add(entry.getKey(), entry.getValue());
        }
        Files.writeString(output, reversed.toString());
        assertEquals(0, terminalStatus(output));

        reversed.addProperty("addressBits", 32);
        Files.writeString(output, reversed.toString());
        assertEquals(1, terminalStatus(output));

        var machine = JsonParser.parseString(valid).getAsJsonObject();
        machine.addProperty("machine", 0xaa64);
        Files.writeString(output, machine.toString());
        assertEquals(1, terminalStatus(output));

        var architecture = JsonParser.parseString(valid).getAsJsonObject();
        architecture.addProperty("architecture", "aarch64");
        Files.writeString(output, architecture.toString());
        assertEquals(1, terminalStatus(output));
    }

    @Test
    void terminalStatusRejectsAnUnsupportedPeMachine() throws Exception {
        var json = JsonParser.parseString(report().checkedJson(() -> false)).getAsJsonObject();
        json.addProperty("machine", 0x0200);
        Path output = temp.resolve("unsupported-machine.json");
        Files.writeString(output, json.toString());
        var rejected = assertThrows(IOException.class, () -> PdbExportReport.validate(output, () -> false));
        assertTrue(rejected.getMessage().contains("Unsupported PE COFF machine 0x0200"), rejected::getMessage);
        for (boolean schemaLast : List.of(false, true)) {
            if (schemaLast) json.add("schemaVersion", json.remove("schemaVersion"));
            Files.writeString(output, json.toString());
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            assertEquals(1, CoverageReportTool.run(new String[]{"--report", output.toString(), "--terminal-status"},
                new PrintWriter(stdout), new PrintWriter(stderr), () -> false));
            assertEquals("", stdout.toString());
            assertTrue(stderr.toString().contains("Coverage report error: ELF: "), stderr::toString);
            assertTrue(stderr.toString().contains("Coverage report error: PE: "), stderr::toString);
            assertTrue(stderr.toString().contains("Unsupported PE COFF machine 0x0200"), stderr::toString);
        }
    }

    @Test
    void rejectsAmbiguousOrIncompleteArtifactEvidenceAndOutOfRangeWireFields() throws Exception {
        var output = temp.resolve("report.json");
        String valid = report().checkedJson(() -> false);
        for (String[] mutation : List.of(
                new String[]{"\"PE_PDB\"", "\"ELF_DWARF\""},
                new String[]{"\"schemaVersion\":7", "\"schemaVersion\":8"},
                new String[]{"\"machine\":34404", "\"machine\":65536"},
                new String[]{"\"addressBits\":64", "\"addressBits\":16"},
                new String[]{"\"functionsExported\":4", "\"functionsExported\":-1"},
                new String[]{"4294967295", "4294967296"},
                new String[]{"2147483649", "\"2147483649\""},
                new String[]{"\"RSDS\"", "\"invented\""},
                new String[]{"\"SUCCESS\"", "\"FATAL\""},
                new String[]{"\"NOT_RUN\"", "\"PASS\""},
                new String[]{"0102030405060708090a0b0c0d0e0f10", "0102"},
                new String[]{"\"sourcePath\":\"m.pdb.c\",", ""},
                new String[]{"1".repeat(64), "1".repeat(63)},
                new String[]{"\"age\":2147483649", "\"age\":2147483649,\"age\":1"})) {
            String corrupt = valid.replace(mutation[0], mutation[1]);
            assertNotEquals(valid, corrupt);
            Files.writeString(output, corrupt);
            assertThrows(IOException.class, () -> PdbExportReport.validate(output, () -> false));
            assertEquals(1, terminalStatus(output));
        }
    }
}
