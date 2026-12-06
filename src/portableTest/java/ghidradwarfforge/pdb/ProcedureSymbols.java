package ghidradwarfforge.pdb;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The records inside each procedure of a PDB's first module, as {@code llvm-pdbutil dump
 * -symbols} prints them, in a form that two PDBs of the same program share:
 * <ul>
 * <li>records are numbered from 0 within their procedure, and scope pointers name the
 *     record they point to as {@code #n};</li>
 * <li>type indices become the type names llvm-pdbutil prints;</li>
 * <li>{@code S_FRAMEPROC}'s compiler flags are dropped, keeping its frame bases;</li>
 * <li>{@code S_CONSTANT} records are dropped, because the writer has none.</li>
 * </ul>
 *
 * <p>{@code main} prints this for a PDB, which is how the {@code .symbols} files beside
 * {@code src/test/pdb/locals/locals.c} were made.
 */
final class ProcedureSymbols {
    private static final Pattern RECORD = Pattern.compile("^\\s*(\\d+) \\| (\\w+) (.*)$");
    private static final Pattern POINTERS = Pattern.compile("parent = (\\d+), end = (\\d+)");
    private static final Pattern TYPE = Pattern.compile("type ?= ?`?0x[0-9A-F]+ \\((.*?)\\)`?(,|$)");

    private record Record(long offset, String kind, String header, List<String> lines) {
    }

    private ProcedureSymbols() {
    }

    static String of(String pdb) throws IOException, InterruptedException {
        return normalize(PdbWriterTest.pdbutil("dump", "-symbols", "-modi=0", pdb));
    }

    static String normalize(String dump) {
        List<Record> records = new ArrayList<>();
        for (String line : dump.lines().toList()) {
            Matcher record = RECORD.matcher(line);
            if (record.matches()) {
                records.add(new Record(Long.parseLong(record.group(1)), record.group(2), record.group(3),
                    new ArrayList<>()));
            } else if (!records.isEmpty() && !line.isBlank() && line.startsWith("  ")) {
                records.get(records.size() - 1).lines().add(line.trim());
            }
        }
        List<String> output = new ArrayList<>();
        for (int first = 0; first < records.size(); first++) {
            Record procedure = records.get(first);
            if (!procedure.kind().equals("S_GPROC32") && !procedure.kind().equals("S_LPROC32")) {
                continue;
            }
            Matcher pointers = POINTERS.matcher(procedure.lines().get(0));
            if (!pointers.find()) {
                throw new AssertionError("no end for " + procedure.header());
            }
            long end = Long.parseLong(pointers.group(2));
            List<Record> inside = new ArrayList<>();
            int last = first;
            for (; last < records.size() && records.get(last).offset() <= end; last++) {
                if (!records.get(last).kind().equals("S_CONSTANT")) {
                    inside.add(records.get(last));
                }
            }
            Map<Long, Integer> numbers = new HashMap<>();
            inside.forEach(record -> numbers.put(record.offset(), numbers.size()));
            for (Record record : inside) {
                output.add("#" + numbers.get(record.offset()) + " " + record.kind() + " " + record.header());
                String previous = "";
                for (String line : record.lines()) {
                    if (line.startsWith("flags =") && previous.contains("local fp reg")) {
                        continue;
                    }
                    previous = line;
                    Matcher scope = POINTERS.matcher(line);
                    if (scope.find()) {
                        long parent = Long.parseLong(scope.group(1));
                        line = scope.replaceFirst("parent = " + (parent == 0 ? "0" : "#" + numbers.get(parent))
                            + ", end = #" + numbers.get(Long.parseLong(scope.group(2))));
                    }
                    output.add("    " + TYPE.matcher(line).replaceAll(
                        match -> "type = `" + Matcher.quoteReplacement(match.group(1)) + "`" + match.group(2)));
                }
            }
            output.add("");
            first = last - 1;
        }
        return String.join("\n", output).strip() + "\n";
    }

    public static void main(String[] arguments) throws Exception {
        System.out.print(of(arguments[0]));
    }
}
