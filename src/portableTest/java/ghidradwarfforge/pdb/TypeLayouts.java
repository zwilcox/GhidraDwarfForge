package ghidradwarfforge.pdb;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Describes the layouts in llvm-pdbutil's type and global dumps in a form that does not
 * depend on type indices or record order, so PDBs from different writers can be compared.
 *
 * <p>Each named structure, union and enum definition becomes one line: its size, then each
 * member's name, byte offset (or absolute bit offset and width for a bit field) and type.
 * Base types are written as their CodeView codes, {@code t74} for {@code int}, and a pointer
 * to a base type as {@code *t74}. Enumerator values are reduced to the enum's width. A
 * definition hashed by name or unique name ends with its hash bucket; a scoped definition
 * without a unique name is hashed by its bytes, which hold type indices, so it does not.
 * More than {@value #LISTED} members are summarized by their count and a SHA-256 prefix.
 */
final class TypeLayouts {
    static final int LISTED = 64;
    private static final Pattern HEADER = Pattern.compile(
        "^\\s+0x([0-9A-F]+) \\| (LF_\\w+) \\[size = \\d+(?:, hash = 0x([0-9A-F]+))?\\](?: `(.*)`)?$");
    private static final Pattern MEMBER = Pattern.compile(
        "- LF_MEMBER \\[name = `(.*?)`, Type = 0x([0-9A-F]+).*?, offset = (\\d+), attrs = \\w+\\]");
    private static final Pattern ENUMERATE = Pattern.compile("- LF_ENUMERATE \\[(.*?) = (-?\\d+)\\]");
    private static final Pattern CONTINUATION = Pattern.compile("- LF_INDEX continuation = 0x([0-9A-F]+)");
    /**
     * An argument list row: a type index, annotated with the type's name when it is a
     * primitive, as in {@code 0x0074 (int): `int`}; or {@code <no type>}, which ends a
     * variadic list.
     */
    private static final Pattern ARGUMENT = Pattern.compile("^(?:0x([0-9A-F]+)(?: \\([^)]*\\))?|<no type>): `.*`$");
    private static final Pattern UDT = Pattern.compile("S_UDT \\[size = \\d+\\] `(.*?)`\\s+original type = 0x([0-9A-F]+)");

    private record Record(String kind, String name, String hash, String text) {
        boolean scoped() {
            return field(text, "options:(.*)").contains("scoped");
        }

        String uniqueName() {
            Matcher matcher = Pattern.compile("^unique name: `(.*)`$", Pattern.MULTILINE).matcher(text);
            return matcher.find() ? matcher.group(1) : null;
        }
    }

    private final Map<Integer, Record> records = new HashMap<>();

    TypeLayouts(String types) {
        Integer index = null;
        String kind = null;
        String name = null;
        String hash = null;
        var text = new StringBuilder();
        for (String line : (types + "\n  0xFFFFFFF | LF_END [size = 0]").split("\n")) {
            Matcher header = HEADER.matcher(line);
            if (header.matches()) {
                if (index != null) {
                    records.put(index, new Record(kind, name, hash, text.toString()));
                }
                index = (int) Long.parseLong(header.group(1), 16);
                kind = header.group(2);
                hash = header.group(3);
                name = header.group(4);
                text.setLength(0);
            } else if (index != null) {
                text.append(line.strip()).append('\n');
            }
        }
    }

    /** Every named definition, by kind and name, with its layout. */
    Map<String, String> definitions() {
        Map<String, String> result = new TreeMap<>();
        for (Record record : records.values()) {
            boolean aggregate = record.kind.equals("LF_STRUCTURE") || record.kind.equals("LF_UNION");
            if ((aggregate || record.kind.equals("LF_ENUM")) && !record.text.contains("forward ref")) {
                String key = describeName(record);
                String layout = aggregate ? aggregate(record) : enumeration(record);
                boolean byName = !record.scoped() || record.uniqueName() != null;
                if (byName && record.hash != null) {
                    layout += " #" + record.hash;
                }
                if (result.put(key, layout) != null) {
                    throw new AssertionError("two definitions of " + key);
                }
            }
        }
        return result;
    }

    /** Every {@code S_UDT} in a global symbol dump, by name, with the type it names. */
    Map<String, String> udts(String globals) {
        Map<String, String> result = new TreeMap<>();
        Matcher matcher = UDT.matcher(globals);
        while (matcher.find()) {
            // Same-named types are listed in sorted order, whatever order the globals hash gives.
            result.merge(matcher.group(1), describe(Integer.parseInt(matcher.group(2), 16)),
                (a, b) -> String.join(" | ", new TreeSet<>(List.of((a + " | " + b).split(" \\| ")))));
        }
        return result;
    }

    private String aggregate(Record record) {
        List<String> members = new ArrayList<>();
        for (String line : fieldList(field(record.text, "field list: 0x([0-9A-F]+)"))) {
            Matcher member = MEMBER.matcher(line);
            if (!member.find()) {
                continue;
            }
            int type = Integer.parseInt(member.group(2), 16);
            long offset = Long.parseLong(member.group(3));
            Record bitfield = records.get(type);
            if (bitfield != null && bitfield.kind.equals("LF_BITFIELD")) {
                long position = Long.parseLong(field(bitfield.text, "bit offset = (\\d+)"));
                String width = field(bitfield.text, "# bits = (\\d+)");
                int base = Integer.parseInt(field(bitfield.text, "type = 0x([0-9A-F]+)"), 16);
                members.add(member.group(1) + "@bit" + (8 * offset + position) + ":" + width + " " + describe(base));
            } else {
                members.add(member.group(1) + "@" + offset + " " + describe(type));
            }
        }
        String scoped = record.scoped() ? " scoped" : "";
        return field(record.text, "sizeof (\\d+)") + scoped + " " + list(members, "; ");
    }

    private String enumeration(Record record) {
        int underlying = Integer.parseInt(field(record.text, "underlying type: 0x([0-9A-F]+)"), 16);
        int bits = 8 * switch (underlying & 0xFF) {
            case 0x10, 0x20, 0x30, 0x70 -> 1;
            case 0x11, 0x21 -> 2;
            case 0x13, 0x23 -> 8;
            default -> 4;
        };
        BigInteger modulus = BigInteger.ONE.shiftLeft(bits);
        List<String> values = new ArrayList<>();
        for (String line : fieldList(field(record.text, "field list: 0x([0-9A-F]+)"))) {
            Matcher value = ENUMERATE.matcher(line);
            if (value.find()) {
                values.add(value.group(1) + "=" + new BigInteger(value.group(2)).mod(modulus));
            }
        }
        String scoped = record.scoped() ? " scoped" : "";
        return describe(underlying) + scoped + " " + list(values, ", ");
    }

    private static String list(List<String> items, String separator) {
        String joined = String.join(separator, items);
        if (items.size() <= LISTED) {
            return "{" + joined + "}";
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(joined.getBytes(StandardCharsets.UTF_8));
            return "{" + items.size() + " members, sha256 " + HexFormat.of().formatHex(digest, 0, 8) + "}";
        } catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
    }

    /** The member lines of a field list, following continuation records. */
    private List<String> fieldList(String index) {
        List<String> lines = new ArrayList<>();
        int next = Integer.parseInt(index, 16);
        while (next != 0) {
            Record list = records.get(next);
            next = 0;
            for (String line : list.text.split("\n")) {
                Matcher continuation = CONTINUATION.matcher(line);
                if (continuation.find()) {
                    next = Integer.parseInt(continuation.group(1), 16);
                } else {
                    lines.add(line);
                }
            }
        }
        return lines;
    }

    String describe(int index) {
        if (index < 0x1000) {
            int mode = (index >> 8) & 0xF;
            return (mode == 0 ? "" : "*") + String.format("t%02x", index & 0xFF);
        }
        Record record = records.get(index);
        return switch (record.kind) {
            case "LF_STRUCTURE", "LF_UNION", "LF_ENUM" -> describeName(record);
            case "LF_POINTER" -> {
                String mode = field(record.text, "mode = (\\w+)");
                String options = field(record.text, "opts = ([^,]+)");
                String prefix = mode.equals("pointer") ? "*" : mode.equals("lvalue") || mode.equals("ref") ? "&" : "&&";
                yield prefix + (options.equals("None") ? "" : "(" + options.strip() + ")") + " "
                    + describe(Integer.parseInt(field(record.text, "referent = 0x([0-9A-F]+)"), 16));
            }
            case "LF_MODIFIER" -> field(record.text, "modifiers = (.*)").replace(" |", "") + " "
                + describe(Integer.parseInt(field(record.text, "referent = 0x([0-9A-F]+)"), 16));
            case "LF_ARRAY" -> "[" + field(record.text, "size: (\\d+)") + "]"
                + describe(Integer.parseInt(field(record.text, "element type: 0x([0-9A-F]+)"), 16));
            case "LF_PROCEDURE" -> {
                List<String> arguments = new ArrayList<>();
                Record list = records.get(Integer.parseInt(field(record.text, "param list = 0x([0-9A-F]+)"), 16));
                // An empty list has no rows.
                for (String line : list.text.lines().filter(line -> !line.isBlank()).toList()) {
                    Matcher argument = ARGUMENT.matcher(line);
                    if (!argument.matches()) {
                        throw new AssertionError("unknown argument row: " + line);
                    }
                    arguments.add(argument.group(1) == null ? "..." : describe(Integer.parseInt(argument.group(1), 16)));
                }
                yield "fn(" + String.join(", ", arguments) + ") " + field(record.text, "calling conv = (\\w+)") + " -> "
                    + describe(Integer.parseInt(field(record.text, "return type = 0x([0-9A-F]+)"), 16));
            }
            default -> record.kind;
        };
    }

    private static String describeName(Record record) {
        String unique = record.uniqueName();
        return switch (record.kind) {
            case "LF_UNION" -> "union ";
            case "LF_ENUM" -> "enum ";
            default -> "struct ";
        } + record.name + (unique == null ? "" : " [" + unique + "]");
    }

    private static String field(String text, String pattern) {
        Matcher matcher = Pattern.compile(pattern).matcher(text);
        if (!matcher.find()) {
            throw new AssertionError("no " + pattern + " in " + text);
        }
        return matcher.group(1);
    }

    /** The layouts and global {@code S_UDT} names of a PDB file, one per line. */
    static String layoutsOf(String pdb) throws IOException, InterruptedException {
        var layouts = new TypeLayouts(PdbWriterTest.pdbutil("dump", "-types", "-type-extras", pdb));
        var lines = new StringBuilder();
        layouts.definitions().forEach((name, layout) -> lines.append(name).append(" = ").append(layout).append('\n'));
        layouts.udts(PdbWriterTest.pdbutil("dump", "-globals", pdb))
            .forEach((name, type) -> lines.append("udt ").append(name).append(" = ").append(type).append('\n'));
        return lines.toString();
    }

    /**
     * Fails unless two layout listings are equal, naming only the first few lines that differ
     * so a failure stays short.
     */
    static void assertSameLayouts(String expected, String actual) {
        assertSameLayouts(List.of(expected.split("\n")), List.of(actual.split("\n")));
    }

    static void assertSameLayouts(List<String> expected, List<String> actual) {
        if (expected.equals(actual)) {
            return;
        }
        List<String> missing = expected.stream().filter(line -> !actual.contains(line)).limit(3).map(TypeLayouts::clip)
            .toList();
        List<String> unexpected = actual.stream().filter(line -> !expected.contains(line)).limit(3)
            .map(TypeLayouts::clip).toList();
        throw new AssertionError("layouts differ (" + expected.size() + " expected lines, " + actual.size()
            + " actual); missing " + missing + "; unexpected " + unexpected);
    }

    /** Fails unless a listing has a line containing a fragment, showing the lines for the same name. */
    static void assertListed(String layouts, String fragment) {
        if (layouts.contains(fragment)) {
            return;
        }
        String name = fragment.split(" = ")[0];
        List<String> similar = layouts.lines().filter(line -> line.startsWith(name)).limit(3).map(TypeLayouts::clip)
            .toList();
        throw new AssertionError("no layout contains '" + clip(fragment) + "'; lines for the name: " + similar);
    }

    private static String clip(String line) {
        return line.length() <= 160 ? line : line.substring(0, 160) + "...";
    }

    /** Prints the layouts of a PDB, to regenerate the references under {@code src/test/pdb/types}. */
    public static void main(String[] arguments) throws Exception {
        System.out.print(layoutsOf(arguments[0]));
    }
}
