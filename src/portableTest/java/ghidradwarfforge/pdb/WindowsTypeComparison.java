package ghidradwarfforge.pdb;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

public final class WindowsTypeComparison {
    private static final List<String> DEFINITIONS = List.of("struct Chain", "struct Pair", "struct Triple",
        "struct Small", "struct Flags", "union Word", "enum Color", "union OddUnion", "struct FloatBox");
    private static final List<String> FUNCTIONS = List.of("entry", "score", "mixed", "transform",
        "aggregate_arguments", "variadic_probe", "copy_odd", "box_float");

    // These C interfaces have global names. clang also puts its C++ decorated type names in the compiler PDB.
    private static String withoutLinkageNames(String layout) {
        return layout.replaceAll(" \\[\\.\\?A[^\\]]+\\]", "");
    }

    private static Map<String, String> read(Path dump, Path modules, String prefix) throws Exception {
        var layouts = new TypeLayouts(Files.readString(dump));
        var result = new TreeMap<String, String>();
        for (var definition : layouts.definitions().entrySet()) {
            String key = withoutLinkageNames(definition.getKey());
            if (DEFINITIONS.contains(key)) {
                if (result.put(key, withoutLinkageNames(definition.getValue())) != null) {
                    throw new AssertionError("Ambiguous definition of " + key);
                }
            }
        }
        for (String key : DEFINITIONS) {
            if (!result.containsKey(key)) throw new AssertionError("Missing " + key + " in " + dump);
        }
        var procedures = Pattern.compile("(?m)^\\s*- Kind:\\s+S_[GL]PROC32\\s*$(.*?)(?=^\\s*- Kind:|\\z)", Pattern.DOTALL);
        var name = Pattern.compile("(?m)^\\s*DisplayName:\\s+(\\S+)\\s*$");
        var type = Pattern.compile("(?m)^\\s*FunctionType:\\s+(\\d+)\\s*$");
        var record = procedures.matcher(Files.readString(modules));
        while (record.find()) {
            var symbol = name.matcher(record.group(1));
            var index = type.matcher(record.group(1));
            if (!symbol.find() || !index.find()) throw new AssertionError("Incomplete procedure " + record.group());
            String found = symbol.group(1);
            if (!found.startsWith(prefix)) continue;
            String key = found.substring(prefix.length());
            if (!FUNCTIONS.contains(key)) continue;
            int functionType = Integer.parseInt(index.group(1));
            if (functionType < 0x1000 || result.put(key, withoutLinkageNames(layouts.describe(functionType))) != null) {
                throw new AssertionError("Missing or duplicate signature for " + found);
            }
        }
        for (String key : FUNCTIONS) {
            if (!result.containsKey(key)) throw new AssertionError("Missing " + key + " in " + modules);
        }
        return result;
    }

    public static void main(String[] arguments) throws Exception {
        var ref = read(Path.of(arguments[0]), Path.of(arguments[1]), "");
        var generated = read(Path.of(arguments[2]), Path.of(arguments[3]), "curated_");
        var failures = new ArrayList<String>();
        for (var entry : ref.entrySet()) {
            String actual = generated.get(entry.getKey());
            System.out.println(entry.getKey() + " = " + actual);
            if (!entry.getValue().equals(actual)) failures.add(entry.getKey() + " expected " + entry.getValue() + " got " + actual);
        }
        if (!failures.isEmpty()) throw new AssertionError(String.join("\n", failures));
        System.out.println("Eight prototypes and nine named type definitions match the compiler reference");
    }
}
