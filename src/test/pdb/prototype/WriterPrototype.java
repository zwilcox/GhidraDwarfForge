import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbSection;
import ghidradwarfforge.pdb.PdbWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * Writes a PDB with the Java writer from a description of the prototype fixture, so the
 * hosted debugger can load the writer's own output. Each input line is a record kind and
 * space-separated fields; a name, which may contain spaces, comes last.
 *
 * <pre>
 * identity GUID-HEX AGE SIGNATURE
 * machine NUMBER
 * base HEX
 * section HEADER-HEX RVA EXTENT
 * module LANGUAGE NAME
 * procedure GLOBAL ADDRESS-HEX LENGTH NAME
 * data GLOBAL ADDRESS-HEX TYPE NAME
 * public FUNCTION ADDRESS-HEX NAME
 * </pre>
 */
public final class WriterPrototype {
    private WriterPrototype() {
    }

    public static void main(String[] arguments) throws IOException {
        if (arguments.length != 2) {
            throw new IllegalArgumentException("usage: WriterPrototype INPUT OUTPUT");
        }
        HexFormat hex = HexFormat.of();
        PdbIdentity identity = null;
        int machine = -1;
        long base = 0;
        List<PdbSection> sections = new ArrayList<>();
        List<PdbContent.Public> publics = new ArrayList<>();
        List<PdbContent.Module> modules = new ArrayList<>();
        String moduleName = null;
        PdbContent.Language language = null;
        List<PdbContent.Procedure> procedures = new ArrayList<>();
        List<PdbContent.Data> data = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(arguments[0]), StandardCharsets.UTF_8)) {
            if (line.isBlank()) {
                continue;
            }
            String[] fields = line.split(" ", 5);
            switch (fields[0]) {
                case "identity" -> identity = new PdbIdentity(hex.parseHex(fields[1]), Long.parseLong(fields[2]),
                    Long.parseLong(fields[3]));
                case "machine" -> machine = Integer.parseInt(fields[1]);
                case "base" -> base = Long.parseUnsignedLong(fields[1], 16);
                case "section" -> sections.add(new PdbSection(hex.parseHex(fields[1]), Long.parseLong(fields[2]),
                    Long.parseLong(fields[3])));
                case "module" -> {
                    if (moduleName != null) {
                        modules.add(new PdbContent.Module(moduleName, moduleName, language, procedures, data));
                        procedures = new ArrayList<>();
                        data = new ArrayList<>();
                    }
                    String[] parts = line.split(" ", 3);
                    language = PdbContent.Language.valueOf(parts[1]);
                    moduleName = parts[2];
                }
                case "procedure" -> procedures.add(new PdbContent.Procedure(fields[4], "1".equals(fields[1]),
                    Long.parseUnsignedLong(fields[2], 16), Long.parseLong(fields[3]), 0));
                case "data" -> data.add(new PdbContent.Data(fields[4], "1".equals(fields[1]),
                    Long.parseUnsignedLong(fields[2], 16), Integer.parseInt(fields[3])));
                case "public" -> {
                    String[] parts = line.split(" ", 4);
                    publics.add(new PdbContent.Public(parts[3], Long.parseUnsignedLong(parts[2], 16),
                        "1".equals(parts[1])));
                }
                default -> throw new IllegalArgumentException("unknown record: " + line);
            }
        }
        if (moduleName != null) {
            modules.add(new PdbContent.Module(moduleName, moduleName, language, procedures, data));
        }
        Files.write(Path.of(arguments[1]),
            PdbWriter.write(new PdbContent(identity, machine, base, sections, modules, publics)));
    }
}
