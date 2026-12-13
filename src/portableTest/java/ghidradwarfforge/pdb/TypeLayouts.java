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
 *
 * <p>In C++ mode, a class line also holds the record's member count, its options and its
 * virtual function table's shape, and lists every field: bases, virtual bases, the table
 * pointer, data members with their access, static members, methods with their types and
 * attributes, overloads and nested types. A member function type is described with its
 * class, its {@code this} type and adjustment and its options, and a pointer with its
 * width, such as {@code ptr64}. That mode reads the record
 * bytes from {@code -type-data}, for the counts and shapes llvm-pdbutil doesn't print.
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
    /** A field list item: its kind and the rest of its text, continuation lines included. */
    private static final Pattern ITEM = Pattern.compile("^- (LF_\\w+|Method)\\s*(.*)$");
    private static final Pattern FUNCTION_ID = Pattern.compile("LF_(M?)FUNC_ID \\[size = \\d+\\]\\s+name = (.*?), "
        + "type = 0x([0-9A-F]+), (?:class type = 0x([0-9A-F]+)|parent scope = .*)");

    private record Record(String kind, String name, String hash, String text, byte[] bytes) {
        boolean scoped() {
            return field(text, "options:(.*)").contains("scoped");
        }

        String uniqueName() {
            Matcher matcher = Pattern.compile("^unique name: `(.*)`$", Pattern.MULTILINE).matcher(text);
            return matcher.find() ? matcher.group(1) : null;
        }
    }

    private final Map<Integer, Record> records = new HashMap<>();
    private final boolean cxx;

    TypeLayouts(String types) {
        this(types, false);
    }

    /**
     * Reads a type dump; {@code cxx} selects C++ mode, whose dump has {@code -type-data}. Each
     * record's bytes are the last byte block in it, which llvm-pdbutil prints for the whole
     * record after those of its fields.
     */
    TypeLayouts(String types, boolean cxx) {
        this.cxx = cxx;
        Integer index = null;
        String kind = null;
        String name = null;
        String hash = null;
        var text = new StringBuilder();
        var block = new StringBuilder();
        String bytes = null;
        boolean inBytes = false;
        for (String line : (types + "\n  0xFFFFFFF | LF_END [size = 0]").split("\n")) {
            Matcher header = HEADER.matcher(line);
            if (header.matches()) {
                if (index != null) {
                    records.put(index, new Record(kind, name, hash, text.toString(),
                        bytes == null ? null : HexFormat.of().parseHex(bytes)));
                }
                index = (int) Long.parseLong(header.group(1), 16);
                kind = header.group(2);
                hash = header.group(3);
                name = header.group(4);
                text.setLength(0);
                bytes = null;
            } else if (line.strip().equals("Bytes (")) {
                inBytes = true;
                block.setLength(0);
            } else if (inBytes) {
                if (line.strip().equals(")")) {
                    inBytes = false;
                    bytes = block.toString();
                } else {
                    // An offset, then hex groups, then the bytes as text between bars.
                    for (String group : line.strip().split("\\s+")) {
                        if (group.startsWith("|")) {
                            break;
                        }
                        if (!group.endsWith(":")) {
                            block.append(group);
                        }
                    }
                }
            } else if (index != null) {
                text.append(line.strip()).append('\n');
            }
        }
    }

    /** Every named definition, by kind and name, with its layout. */
    Map<String, String> definitions() {
        Map<String, String> result = new TreeMap<>();
        for (Record record : records.values()) {
            boolean aggregate = record.kind.equals("LF_STRUCTURE") || record.kind.equals("LF_CLASS")
                || record.kind.equals("LF_UNION");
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
        if (cxx) {
            return cxxAggregate(record);
        }
        List<String> members = new ArrayList<>();
        for (String line : fieldList(field(record.text, "field list: 0x([0-9A-F]+)"))) {
            String member = dataMember(line);
            if (member != null) {
                members.add(member);
            }
        }
        String scoped = record.scoped() ? " scoped" : "";
        return field(record.text, "sizeof (\\d+)") + scoped + " " + list(members, "; ");
    }

    /** A data member's name, offset or bits and type, or null if the line is not a data member. */
    private String dataMember(String line) {
        Matcher member = MEMBER.matcher(line);
        if (!member.find()) {
            return null;
        }
        int type = Integer.parseInt(member.group(2), 16);
        long offset = Long.parseLong(member.group(3));
        Record bitfield = records.get(type);
        if (bitfield != null && bitfield.kind.equals("LF_BITFIELD")) {
            long position = Long.parseLong(field(bitfield.text, "bit offset = (\\d+)"));
            String width = field(bitfield.text, "# bits = (\\d+)");
            int base = Integer.parseInt(field(bitfield.text, "type = 0x([0-9A-F]+)"), 16);
            return member.group(1) + "@bit" + (8 * offset + position) + ":" + width + " " + describe(base);
        }
        return member.group(1) + "@" + offset + " " + describe(type);
    }

    private String cxxAggregate(Record record) {
        String fieldList = field(record.text, "field list: (0x[0-9A-F]+|<no type>)");
        List<String> items = new ArrayList<>();
        if (fieldList.startsWith("0x")) {
            for (String item : items(fieldList(fieldList.substring(2)))) {
                items.add(cxxItem(item));
            }
        }
        String vtable = field(record.text, "vtable: (0x[0-9A-F]+|<no type>)");
        return field(record.text, "sizeof (\\d+)") + " count " + u16(record.bytes, 4) + " options "
            + field(record.text, "options: (.*), sizeof") + " vtable "
            + (vtable.startsWith("0x") ? describe(Integer.parseInt(vtable.substring(2), 16)) : "none") + " "
            + list(items, "; ");
    }

    /** Joins each field list item with its continuation lines. */
    private static List<String> items(List<String> lines) {
        List<String> items = new ArrayList<>();
        for (String line : lines) {
            if (line.isBlank()) {
                continue;
            }
            if (line.startsWith("- ") || items.isEmpty()) {
                items.add(line);
            } else {
                items.set(items.size() - 1, items.get(items.size() - 1) + " " + line);
            }
        }
        return items;
    }

    private String cxxItem(String item) {
        Matcher kind = ITEM.matcher(item);
        if (!kind.matches()) {
            throw new AssertionError("unknown field: " + item);
        }
        String rest = kind.group(2);
        return switch (kind.group(1)) {
            case "LF_MEMBER" -> dataMember(item) + " " + field(rest, "attrs = (\\w+)");
            case "LF_BCLASS" -> "base " + describe(index(rest, "type")) + "@" + field(rest, "offset = (\\d+)") + " "
                + field(rest, "attrs = (\\w+)");
            case "LF_VBCLASS", "LF_IVBCLASS" -> (kind.group(1).equals("LF_IVBCLASS") ? "indirect " : "")
                + "virtual base " + describe(index(rest, "base")) + " vbptr " + describe(index(rest, "vbptr")) + "@"
                + field(rest, "vbptr offset = (\\d+)") + " index " + field(rest, "vtable index = (\\d+)") + " "
                + field(rest, "attrs = (\\w+)");
            case "LF_VFUNCTAB" -> "table pointer " + describe(index(rest, "type"));
            case "LF_STMEMBER" -> "static " + field(rest, "name = `(.*?)`") + " " + describe(index(rest, "type")) + " "
                + field(rest, "attrs = (\\w+)");
            case "LF_ONEMETHOD" -> "method " + field(rest, "name = `(.*?)`") + " " + method(rest);
            case "LF_METHOD" -> {
                List<String> overloads = new ArrayList<>();
                for (String line : items(List.of(records.get(index(rest, "overload list")).text.split("\n")))) {
                    overloads.add(method(line));
                }
                yield "methods " + field(rest, "name = `(.*?)`") + " " + field(rest, "# overloads = (\\d+)") + " "
                    + list(overloads, ", ");
            }
            case "LF_NESTTYPE" -> "nested " + field(rest, "name = `(.*?)`") + " " + describe(index(rest, "parent"));
            default -> throw new AssertionError("unknown field: " + item);
        };
    }

    private String method(String text) {
        return describe(index(text, "type")) + " vftable " + field(text, "vftable offset = (-?\\d+)") + " "
            + field(text, "attrs = ([\\w ]+)").strip();
    }

    private static int index(String text, String name) {
        return Integer.parseInt(field(text, "\\b" + name + " = 0x([0-9A-F]+)"), 16);
    }

    private static int u16(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF) | (bytes[offset + 1] & 0xFF) << 8;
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
        String options = cxx ? " options " + field(record.text, "options: (.*)") : "";
        return describe(underlying) + scoped + options + " " + list(values, ", ");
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
            case "LF_STRUCTURE", "LF_CLASS", "LF_UNION", "LF_ENUM" -> describeName(record);
            case "LF_POINTER" -> {
                String mode = field(record.text, "mode = (\\w+)");
                String options = field(record.text, "opts = ([^,]+)");
                String prefix = mode.equals("pointer") ? "*" : mode.equals("lvalue") || mode.equals("ref") ? "&" : "&&";
                // C++ mode also names the pointer's width, which C references predate.
                String width = cxx ? field(record.text, "kind = (\\w+)") + " " : "";
                yield prefix + (options.equals("None") ? "" : "(" + options.strip() + ")") + " " + width
                    + describe(Integer.parseInt(field(record.text, "referent = 0x([0-9A-F]+)"), 16));
            }
            case "LF_MODIFIER" -> field(record.text, "modifiers = (.*)").replace(" |", "") + " "
                + describe(Integer.parseInt(field(record.text, "referent = 0x([0-9A-F]+)"), 16));
            case "LF_ARRAY" -> "[" + field(record.text, "size: (\\d+)") + "]"
                + describe(Integer.parseInt(field(record.text, "element type: 0x([0-9A-F]+)"), 16));
            case "LF_PROCEDURE" -> "fn(" + arguments(record) + ") " + field(record.text, "calling conv = (\\w+)")
                + " -> " + describe(Integer.parseInt(field(record.text, "return type = 0x([0-9A-F]+)"), 16));
            case "LF_MFUNCTION" -> {
                String self = field(record.text, "this type = (0x[0-9A-F]+|<no type>)");
                yield "member of " + describe(index(record.text, "class type")) + " fn(" + arguments(record) + ") "
                    + field(record.text, "calling conv = (\\w+)") + " -> " + describe(index(record.text, "return type"))
                    + " this " + (self.startsWith("0x") ? describe(Integer.parseInt(self.substring(2), 16)) : "none")
                    + " adjust " + field(record.text, "this adjust = (\\d+)") + " options "
                    + field(record.text, "options = (.*)");
            }
            case "LF_VTSHAPE" -> {
                int slots = u16(record.bytes, 4);
                yield "shape " + slots + " "
                    + HexFormat.of().formatHex(record.bytes, 6, 6 + (slots + 1) / 2);
            }
            default -> record.kind;
        };
    }

    /** The argument types of a procedure or member function type. */
    private String arguments(Record record) {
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
        return String.join(", ", arguments);
    }

    private static String describeName(Record record) {
        String unique = record.uniqueName();
        return switch (record.kind) {
            case "LF_UNION" -> "union ";
            case "LF_ENUM" -> "enum ";
            case "LF_CLASS" -> "class ";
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
     * The C++ layouts and global {@code S_UDT} names of a PDB file, one per line, then its
     * function ids: each one's name, its class for a member function, and its type.
     */
    static String cxxLayoutsOf(String pdb) throws IOException, InterruptedException {
        var layouts = new TypeLayouts(PdbWriterTest.pdbutil("dump", "-types", "-type-extras", "-type-data", pdb), true);
        var lines = new StringBuilder();
        layouts.definitions().forEach((name, layout) -> lines.append(name).append(" = ").append(layout).append('\n'));
        layouts.udts(PdbWriterTest.pdbutil("dump", "-globals", pdb))
            .forEach((name, type) -> lines.append("udt ").append(name).append(" = ").append(type).append('\n'));
        layouts.functionIds(PdbWriterTest.pdbutil("dump", "-ids", pdb))
            .forEach(id -> lines.append("id ").append(id).append('\n'));
        return lines.toString();
    }

    /** Every function id in an IPI dump, sorted, with its type from this dump's types. */
    List<String> functionIds(String ids) {
        List<String> result = new ArrayList<>();
        Matcher id = FUNCTION_ID.matcher(ids);
        while (id.find()) {
            String owner = id.group(4) == null ? "" : describe(Integer.parseInt(id.group(4), 16)) + " :: ";
            result.add((id.group(1).isEmpty() ? "function " : "member ") + owner + id.group(2) + " = "
                + describe(Integer.parseInt(id.group(3), 16)));
        }
        result.sort(null);
        return result;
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

    /**
     * Prints the layouts of a PDB, to regenerate the references under {@code src/test/pdb/types};
     * with {@code --cxx} first, its C++ layouts, for {@code src/test/pdb/classes}.
     */
    public static void main(String[] arguments) throws Exception {
        if (arguments[0].equals("--cxx")) {
            System.out.print(cxxLayoutsOf(arguments[1]));
        } else {
            System.out.print(layoutsOf(arguments[0]));
        }
    }
}
