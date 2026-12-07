package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * A module's C13 line information, in the order lld writes it: a {@code DEBUG_S_LINES}
 * subsection for each run of lines with no gap between them inside one procedure range, then
 * one {@code DEBUG_S_FILECHKSMS} subsection for the module's files. A subsection's code size
 * ends its last line, so an address in a gap, or outside every run, has no line.
 */
final class LineRecords {
    static final int DEBUG_S_LINES = 0xf2;
    static final int DEBUG_S_FILECHKSMS = 0xf4;
    /** The header of a lines subsection: offset, section, flags and code size. */
    static final int LINES_HEADER = 12;
    /** The header of a block of lines from one file: checksum offset, line count and block size. */
    static final int BLOCK_HEADER = 12;
    static final int LINE_ENTRY = 8;

    /** One line entry: code from {@code start} up to {@code end} implements line {@code number}. */
    record Entry(String file, int number, long start, long end) {
    }

    /** Line entries with no gap between them, inside one procedure range. */
    record Run(SectionTable.Location location, long start, long end, List<Entry> entries) {
    }

    private LineRecords() {
    }

    /**
     * The module's runs in address order, joining contiguous lines with the same file and
     * number into one entry. Lines and procedure ranges are each sorted once and then walked
     * together, so the work grows with their number, not with its square.
     *
     * @param check called once for each line, so a caller can stop a large module part way
     * @throws IllegalArgumentException if two procedure ranges of the module overlap, or a line
     *     names a file the module doesn't list, lies outside every procedure range of the
     *     module, or shares an address with another line
     */
    static List<Run> runs(PdbContent.Module module, SectionTable table, Runnable check) {
        Set<String> files = module.files().stream().map(PdbContent.SourceFile::name).collect(Collectors.toSet());
        List<PdbContent.Range> ranges = ranges(module);
        List<PdbContent.Line> lines = new ArrayList<>(module.lines());
        lines.sort(Comparator.comparing(PdbContent.Line::start, Long::compareUnsigned));

        List<Run> runs = new ArrayList<>();
        List<Entry> entries = new ArrayList<>();
        int range = -1;
        int runRange = -1;
        PdbContent.Line previous = null;
        for (PdbContent.Line line : lines) {
            check.run();
            if (!files.contains(line.file())) {
                throw new IllegalArgumentException("line " + line.number() + " is in " + line.file()
                    + ", which is not one of the files of " + module.name());
            }
            if (previous != null && Long.compareUnsigned(line.start(), previous.end()) < 0) {
                throw new IllegalArgumentException(String.format("lines %d and %d overlap at 0x%s", previous.number(),
                    line.number(), Long.toUnsignedString(line.start(), 16)));
            }
            // The last range starting at or before the line is the only one that can hold it.
            while (range + 1 < ranges.size() && Long.compareUnsigned(ranges.get(range + 1).start(), line.start()) <= 0) {
                range++;
            }
            if (range < 0 || Long.compareUnsigned(line.end(), ranges.get(range).end()) > 0) {
                throw new IllegalArgumentException(String.format("line %d at 0x%s is outside the functions of %s",
                    line.number(), Long.toUnsignedString(line.start(), 16), module.name()));
            }
            if (previous == null || range != runRange || line.start() != previous.end()) {
                finish(runs, entries, table);
                entries = new ArrayList<>();
                runRange = range;
            }
            Entry last = entries.isEmpty() ? null : entries.get(entries.size() - 1);
            if (last != null && last.file().equals(line.file()) && last.number() == line.number()) {
                entries.set(entries.size() - 1, new Entry(last.file(), last.number(), last.start(), line.end()));
            } else {
                entries.add(new Entry(line.file(), line.number(), line.start(), line.end()));
            }
            previous = line;
        }
        finish(runs, entries, table);
        return runs;
    }

    /** A procedure range and the name of its procedure. */
    private record Owned(PdbContent.Range range, String procedure) {
    }

    /**
     * The ranges of the module's procedures in address order.
     *
     * @throws IllegalArgumentException if two of them overlap
     */
    static List<PdbContent.Range> ranges(PdbContent.Module module) {
        List<Owned> owned = new ArrayList<>();
        for (PdbContent.Procedure procedure : module.procedures()) {
            procedure.ranges().forEach(range -> owned.add(new Owned(range, procedure.name())));
        }
        owned.sort(Comparator.comparing((Owned entry) -> entry.range().start(), Long::compareUnsigned));
        for (int index = 1; index < owned.size(); index++) {
            Owned before = owned.get(index - 1);
            Owned after = owned.get(index);
            if (Long.compareUnsigned(after.range().start(), before.range().end()) < 0) {
                throw new IllegalArgumentException(String.format("the ranges of %s and %s overlap at 0x%s",
                    before.procedure(), after.procedure(), Long.toUnsignedString(after.range().start(), 16)));
            }
        }
        return owned.stream().map(Owned::range).toList();
    }

    private static void finish(List<Run> runs, List<Entry> entries, SectionTable table) {
        if (entries.isEmpty()) {
            return;
        }
        long start = entries.get(0).start();
        long end = entries.get(entries.size() - 1).end();
        runs.add(new Run(table.locate(start, end - start), start, end, List.copyOf(entries)));
    }

    /**
     * The module's line and file checksum subsections, adding each file's name to
     * {@code names}. A module with no files has none.
     *
     * @param check called once for each line and each run, so a caller can stop a large module
     *     part way
     */
    static byte[] encode(PdbContent.Module module, SectionTable table, PdbStringTable names, Runnable check) {
        var output = new LittleEndianOutput();
        if (module.files().isEmpty()) {
            return output.toByteArray();
        }
        var checksums = new LittleEndianOutput();
        Map<String, Integer> offsets = new HashMap<>();
        for (PdbContent.SourceFile file : module.files()) {
            offsets.put(file.name(), checksums.size());
            byte[] digest = file.checksum();
            checksums.u32(names.add(file.name())).u8(digest.length).u8(file.kind().code).bytes(digest);
            while (checksums.size() % 4 != 0) {
                checksums.u8(0);
            }
        }
        for (Run run : runs(module, table, check)) {
            check.run();
            var lines = new LittleEndianOutput().u32(run.location().offset()).u16(run.location().section()).u16(0)
                .u32(run.end() - run.start());
            List<Entry> entries = run.entries();
            for (int first = 0; first < entries.size();) {
                String file = entries.get(first).file();
                int last = first;
                while (last < entries.size() && entries.get(last).file().equals(file)) {
                    last++;
                }
                lines.u32(offsets.get(file)).u32(last - first).u32(BLOCK_HEADER + LINE_ENTRY * (last - first));
                // Like clang, the entries don't set the statement flag.
                for (Entry entry : entries.subList(first, last)) {
                    lines.u32(entry.start() - run.start()).u32(entry.number());
                }
                first = last;
            }
            subsection(output, DEBUG_S_LINES, lines.toByteArray());
        }
        subsection(output, DEBUG_S_FILECHKSMS, checksums.toByteArray());
        return output.toByteArray();
    }

    /** Every subsection's data is a whole number of 32-bit words, so none needs padding. */
    private static void subsection(LittleEndianOutput output, int kind, byte[] data) {
        output.u32(kind).u32(data.length).bytes(data);
    }
}
