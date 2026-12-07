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
import ghidradwarfforge.pe.PeWriterContext;

/** A completed PE/PDB generation. ELF installation and coverage readers do not accept this schema. */
public record PdbExportReport(int schemaVersion, String format, String status, String producer,
        String architecture, int addressBits, int machine, String identitySource, String guidWire,
        long age, long signature, int functionsExported, int globalsExported, int publicNamesExported,
        String validation, ExportReport.Artifacts artifacts) {
    private static final int SCHEMA = 6;
    private static final Gson JSON = new Gson();

    public static PdbExportReport completed(PdbBackend.Result result, PeWriterContext context,
            ExportReport.Artifacts artifacts) {
        var identity = context.identity();
        return new PdbExportReport(SCHEMA, result.format().name(), "SUCCESS", result.producer(), result.target().name(),
            result.target().addressBytes() * Byte.SIZE, context.machine(), result.identitySource(),
            HexFormat.of().formatHex(identity.guidWireBytes()), identity.age(), identity.signature(),
            result.functionCount(), result.inventory().globals(), result.publicNamesExported(), "NOT_RUN", artifacts);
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
                "validation", "artifacts"), counts, field -> {
                switch (field) {
                    case "schemaVersion" -> {
                        schemaVersion = integer();
                        require(schemaVersion == 5 || schemaVersion == SCHEMA, field);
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
                    case "validation" -> require(text(true).equals("NOT_RUN"), field);
                    case "artifacts" -> object("PE artifacts", Set.of("inputPath", "inputSha256", "outputPath",
                        "outputSha256", "sourcePath", "sourceSha256"), key -> {
                            String data = text(true);
                            if (key.endsWith("Sha256")) require(data.matches("[0-9a-f]{64}"), key);
                        });
                    default -> throw invalid("unknown PE/PDB field");
                }
            });
            require(schemaVersion == SCHEMA ? fields.containsAll(counts) :
                java.util.Collections.disjoint(fields, counts), "symbol inventory");
            if (json.peek() != JsonToken.END_DOCUMENT) throw invalid("trailing PE/PDB report data");
        }

        private void require(boolean accepted, String field) throws IOException {
            if (!accepted) throw invalid("invalid PE/PDB " + field);
        }
    }
}
