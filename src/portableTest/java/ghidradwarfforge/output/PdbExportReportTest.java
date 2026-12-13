package ghidradwarfforge.output;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CancellationException;

import com.google.gson.JsonParser;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PeWriterContext;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class PdbExportReportTest {
    @TempDir Path temp;

    private PdbExportReport report() {
        var target = new ExportModel.Target("x86_64", 8, true, "x86", OptionalLong.of(0), "fixture");
        byte[] guid = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        var id = new PeImage.Identity(PeImage.IdentitySource.RSDS, guid, 0xffffffffL, 0x80000001L, new byte[0]);
        var context = new PeWriterContext(0x8664, 0, id, List.of(), "m", "m.obj", List.of());
        var artifacts = new ExportReport.Artifacts("m.exe", "0".repeat(64), "m.pdb", "1".repeat(64),
            "m.pdb.c", "2".repeat(64));
        return PdbExportReport.completed(new PdbBackend.Result(target, id.source().name(),
            new ghidradwarfforge.export.ExportInventory(4, 7, 0, 0, 0, List.of()), 9), context, artifacts);
    }

    private int terminalStatus(Path file) {
        var messages = new PrintWriter(new StringWriter());
        return CoverageReportTool.run(new String[]{"--report", file.toString(), "--terminal-status"}, messages,
            messages, () -> false);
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
