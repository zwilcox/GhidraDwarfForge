package ghidradwarfforge.output;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.Set;
import java.util.function.BooleanSupplier;

import com.google.gson.Gson;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PdbLocationInventory;
import ghidradwarfforge.pe.PeWriterContext;

/** A completed PE/PDB generation. ELF installation and coverage readers do not accept this schema. */
public record PdbExportReport(int schemaVersion, String format, String status, String producer,
        String architecture, int addressBits, int machine, String identitySource, String guidWire,
        long age, long signature, int functionsExported, int globalsExported, int publicNamesExported,
        String validation, ExportReport.Artifacts artifacts, PdbLocationInventory locations) {
    private static final int SCHEMA = 7;
    private static final Gson JSON = new Gson();

    public static PdbExportReport completed(PdbBackend.Result result, PeWriterContext context,
            ExportReport.Artifacts artifacts) {
        var identity = context.identity();
        return new PdbExportReport(SCHEMA, result.format().name(), "SUCCESS", result.producer(), result.target().name(),
            result.target().addressBytes() * Byte.SIZE, context.machine(), result.identitySource(),
            HexFormat.of().formatHex(identity.guidWireBytes()), identity.age(), identity.signature(),
            result.functionCount(), result.inventory().globals(), result.publicNamesExported(), "NOT_RUN", artifacts, result.locations());
    }

    /** Read back the exact report while both files are staged. */
    public String checkedJson(BooleanSupplier cancelled) throws IOException {
        String text = JSON.toJson(this);
        validate(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)), cancelled);
        return text;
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

        Parser(JsonReader json, BooleanSupplier cancelled, ReportJsonReader.Limits limits) {
            super(json, cancelled, limits);
        }

        void read() throws IOException {
            var counts = Set.of("globalsExported", "publicNamesExported");
            var fields = object("PE/PDB report", Set.of("schemaVersion", "format", "status", "producer", "architecture",
                "addressBits", "machine", "identitySource", "guidWire", "age", "signature", "functionsExported",
                "validation", "artifacts"), Set.of("globalsExported", "publicNamesExported", "locations"), field -> {
                switch (field) {
                    case "schemaVersion" -> {
                        schemaVersion = integer();
                        require(schemaVersion >= 5 && schemaVersion <= SCHEMA, field);
                    }
                    case "format" -> require(text(true).equals("PE_PDB"), field);
                    case "status" -> require(text(true).equals("SUCCESS"), field);
                    case "producer", "architecture" -> text(true);
                    case "addressBits" -> require(Set.of(32, 64).contains(integer()), field);
                    case "machine" -> {
                        int machine = integer();
                        require(machine > 0 && machine <= 0xffff, field);
                    }
                    case "identitySource" -> require(Set.of("RSDS", "NB10", "IMAGE_SHA256").contains(text(true)), field);
                    case "guidWire" -> require(text(true).matches("[0-9a-f]{32}"), field);
                    case "age", "signature" -> {
                        value(JsonToken.NUMBER);
                        String number = json.nextString();
                        require(number.matches("0|[1-9][0-9]{0,9}") && Long.parseLong(number) <= 0xffff_ffffL, field);
                    }
                    case "functionsExported", "globalsExported", "publicNamesExported" -> require(integer() >= 0, field);
                    case "locations" -> locations();
                    case "validation" -> require(text(true).equals("NOT_RUN"), field);
                    case "artifacts" -> object("PE artifacts", Set.of("inputPath", "inputSha256", "outputPath",
                        "outputSha256", "sourcePath", "sourceSha256"), key -> {
                            String data = text(true);
                            if (key.endsWith("Sha256")) require(data.matches("[0-9a-f]{64}"), key);
                        });
                    default -> throw invalid("unknown PE/PDB field");
                }
            });
            require((schemaVersion == SCHEMA) == fields.contains("locations"), "location inventory");
            require(schemaVersion >= 6 ? fields.containsAll(counts) :
                java.util.Collections.disjoint(fields, counts), "symbol inventory");
            if (json.peek() != JsonToken.END_DOCUMENT) throw invalid("trailing PE/PDB report data");
        }

        private void locations() throws IOException {
            class Totals { int emitted, lowered, unavailable, rows; }
            var totals = new Totals();
            object("PE variable locations", Set.of("emitted", "lowered", "unavailable", "omissions"), field -> {
                switch (field) {
                    case "emitted" -> totals.emitted = integer();
                    case "lowered" -> totals.lowered = integer();
                    case "unavailable" -> totals.unavailable = integer();
                    case "omissions" -> totals.rows = array(this::locationOmission);
                }
            });
            require(totals.lowered >= 0 && totals.lowered <= totals.emitted && totals.unavailable == totals.rows,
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

        private void require(boolean accepted, String field) throws IOException {
            if (!accepted) throw invalid("invalid PE/PDB " + field);
        }
    }
}
