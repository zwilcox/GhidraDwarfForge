import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbSection;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.pdb.PdbWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Writes a PDB with the Java writer from a description of the prototype fixture, so the
 * hosted debugger can load the writer's own output. Each input line is a record kind and
 * space-separated fields; a name, which may contain spaces, comes last. The types are
 * {@code fixture.c}'s, and procedures and variables named there get theirs.
 *
 * <pre>
 * identity GUID-HEX AGE SIGNATURE
 * machine NUMBER
 * base HEX
 * section HEADER-HEX RVA EXTENT
 * module LANGUAGE NAME
 * procedure GLOBAL ADDRESS-HEX LENGTH NAME
 * data GLOBAL ADDRESS-HEX NAME
 * public FUNCTION ADDRESS-HEX NAME
 * file CHECKSUM-KIND CHECKSUM-HEX NAME
 * line NUMBER START-HEX END-HEX FILE
 * frame SIZE CALLEE-SAVED-BYTES LOCALS-BASE PARAMETERS-BASE
 * local PARAMETER TYPE NAME
 * framerel OFFSET START-HEX END-HEX
 * regrel REGISTER BITS OFFSET START-HEX END-HEX [START-HEX END-HEX]...
 * </pre>
 *
 * <p>A frame and variables belong to the procedure before them, and a location to the
 * variable before it. With a third argument, {@code indirect}, the types and symbols are
 * {@code indirect.c}'s, for {@code indirect_probe.py}.
 */
public final class WriterPrototype {
    /** The types of {@code fixture.c} that the debugger checks; both targets have 8-byte pointers. */
    private static final PdbTypes FIXTURE_TYPES = new PdbTypes(List.of(
        new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Pointer("point*", 8, PdbTypes.PointerKind.POINTER, "point"),
        new PdbTypes.Aggregate("point", "point", 16, false, false, List.of(new PdbTypes.Member("x", "int", 0),
            new PdbTypes.Member("y", "int", 4), new PdbTypes.Member("next", "point*", 8))),
        new PdbTypes.Procedure("scale", "int", List.of("point*", "int"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("entry", "int", List.of(), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Enum("color", "color", 4, true, false, List.of(new PdbTypes.Enumerator("RED", 0),
            new PdbTypes.Enumerator("GREEN", 5), new PdbTypes.Enumerator("BLUE", 6)))));
    /** The type key of each fixture symbol. */
    private static final Map<String, String> FIXTURE_SYMBOLS = Map.of("scale", "scale", "entry", "entry",
        "global_counter", "int");
    /** The types of {@code indirect.c}: struct pair passed by value. */
    private static final PdbTypes PROBE_TYPES = new PdbTypes(List.of(
        new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Base("long long", "long long", 8, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Aggregate("pair", "pair", 16, false, false, List.of(new PdbTypes.Member("first", "long long", 0),
            new PdbTypes.Member("second", "long long", 8))),
        new PdbTypes.Procedure("by pair", "int", List.of("pair", "int"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("touch", "int", List.of("int"), false, PdbTypes.CallingConvention.CDECL),
        new PdbTypes.Procedure("entry", "int", List.of(), false, PdbTypes.CallingConvention.CDECL)));
    /** The type key of each {@code indirect.c} symbol. */
    private static final Map<String, String> PROBE_SYMBOLS = Map.of("by_register", "by pair", "by_spill", "by pair",
        "touch", "touch", "entry", "entry", "sink", "int");
    private static Map<String, String> symbols = FIXTURE_SYMBOLS;

    private WriterPrototype() {
    }

    /** A procedure whose frame and variables are still being read. */
    private static final class Pending {
        final String name;
        final boolean global;
        final long address;
        final long length;
        PdbContent.Frame frame;
        final List<String[]> locals = new ArrayList<>();
        final List<List<PdbContent.Location>> locations = new ArrayList<>();

        Pending(String name, boolean global, long address, long length) {
            this.name = name;
            this.global = global;
            this.address = address;
            this.length = length;
        }

        PdbContent.Procedure build() {
            List<PdbContent.Local> variables = new ArrayList<>();
            for (int index = 0; index < locals.size(); index++) {
                String[] local = locals.get(index);
                variables.add(new PdbContent.Local(local[2], local[1], "1".equals(local[0]), locations.get(index)));
            }
            return new PdbContent.Procedure(name, global, address, length, symbols.get(name), List.of(),
                frame, new PdbContent.Scope(variables, List.of(), List.of()));
        }
    }

    public static void main(String[] arguments) throws IOException {
        if (arguments.length != 2 && !(arguments.length == 3 && "indirect".equals(arguments[2]))) {
            throw new IllegalArgumentException("usage: WriterPrototype INPUT OUTPUT [indirect]");
        }
        boolean probe = arguments.length == 3;
        symbols = probe ? PROBE_SYMBOLS : FIXTURE_SYMBOLS;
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
        Pending pending = null;
        List<PdbContent.Data> data = new ArrayList<>();
        List<PdbContent.SourceFile> files = new ArrayList<>();
        List<PdbContent.Line> lines = new ArrayList<>();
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
                    if (pending != null) {
                        procedures.add(pending.build());
                        pending = null;
                    }
                    if (moduleName != null) {
                        modules.add(new PdbContent.Module(moduleName, moduleName, language, procedures, data, files,
                            lines));
                        procedures = new ArrayList<>();
                        data = new ArrayList<>();
                        files = new ArrayList<>();
                        lines = new ArrayList<>();
                    }
                    String[] parts = line.split(" ", 3);
                    language = PdbContent.Language.valueOf(parts[1]);
                    moduleName = parts[2];
                }
                case "procedure" -> {
                    if (pending != null) {
                        procedures.add(pending.build());
                    }
                    pending = new Pending(fields[4], "1".equals(fields[1]), Long.parseUnsignedLong(fields[2], 16),
                        Long.parseLong(fields[3]));
                }
                case "frame" -> pending.frame = new PdbContent.Frame(Long.parseLong(fields[1]),
                    Long.parseLong(fields[2]), PdbContent.FrameBase.valueOf(fields[3]),
                    PdbContent.FrameBase.valueOf(fields[4]));
                case "local" -> {
                    pending.locals.add(line.substring("local ".length()).split(" ", 3));
                    pending.locations.add(new ArrayList<>());
                }
                case "framerel" -> pending.locations.get(pending.locations.size() - 1).add(
                    new PdbContent.FrameRelative(Integer.parseInt(fields[1]), List.of(new PdbContent.Range(
                        Long.parseUnsignedLong(fields[2], 16), Long.parseUnsignedLong(fields[3], 16)))));
                case "regrel" -> {
                    String[] regrel = line.split(" ");
                    List<PdbContent.Range> ranges = new ArrayList<>();
                    for (int at = 4; at + 1 < regrel.length; at += 2) {
                        ranges.add(new PdbContent.Range(Long.parseUnsignedLong(regrel[at], 16),
                            Long.parseUnsignedLong(regrel[at + 1], 16)));
                    }
                    pending.locations.get(pending.locations.size() - 1).add(new PdbContent.RegisterRelative(
                        new PdbContent.Register(regrel[1], 0, Integer.parseInt(regrel[2])), Integer.parseInt(regrel[3]),
                        ranges));
                }
                case "data" -> {
                    String[] parts = line.split(" ", 4);
                    data.add(new PdbContent.Data(parts[3], "1".equals(parts[1]), Long.parseUnsignedLong(parts[2], 16),
                        symbols.get(parts[3])));
                }
                case "public" -> {
                    String[] parts = line.split(" ", 4);
                    publics.add(new PdbContent.Public(parts[3], Long.parseUnsignedLong(parts[2], 16),
                        "1".equals(parts[1])));
                }
                case "file" -> {
                    String[] parts = line.split(" ", 4);
                    files.add(new PdbContent.SourceFile(parts[3], PdbContent.ChecksumKind.valueOf(parts[1]),
                        hex.parseHex(parts[2])));
                }
                case "line" -> lines.add(new PdbContent.Line(fields[4], Integer.parseInt(fields[1]),
                    Long.parseUnsignedLong(fields[2], 16), Long.parseUnsignedLong(fields[3], 16)));
                default -> throw new IllegalArgumentException("unknown record: " + line);
            }
        }
        if (pending != null) {
            procedures.add(pending.build());
        }
        if (moduleName != null) {
            modules.add(new PdbContent.Module(moduleName, moduleName, language, procedures, data, files, lines));
        }
        Files.write(Path.of(arguments[1]),
            PdbWriter.write(new PdbContent(identity, machine, base, sections, modules, publics,
                probe ? PROBE_TYPES : FIXTURE_TYPES)));
    }
}
