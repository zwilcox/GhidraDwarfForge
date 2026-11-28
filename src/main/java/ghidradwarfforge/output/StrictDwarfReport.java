package ghidradwarfforge.output;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** Checks the complete versioned report from the independent ELF/DWARF reader. */
final class StrictDwarfReport {
    private static final int OUTPUT_LIMIT = 32 * 1024 * 1024;
    private static final List<String> COUNTERS = List.of("units", "entries", "attributes", "references",
        "ranges", "line_rows", "locations", "expressions", "frames", "frame_alignment");
    private static final String NUMBER = "(0|[1-9][0-9]{0,18})";
    private static final Pattern SUMMARY = Pattern.compile("forge-dwarf-check 1 " +
        COUNTERS.stream().map(key -> key + "=" + NUMBER).collect(Collectors.joining(" ")));
    private static final Pattern FRAME = Pattern.compile("frame_alignment section=\\.eh_frame kind=(?:cie|fde) " +
        "offset=" + NUMBER + " size=" + NUMBER + " address_size=(4|8)");

    record Analysis(long units, long entries, List<String> frameDiagnostics) {
        Analysis { frameDiagnostics = List.copyOf(frameDiagnostics); }
    }

    private StrictDwarfReport() { }

    static Analysis inspect(String text, boolean original) throws IOException {
        require(text != null && !text.isEmpty() && text.length() <= OUTPUT_LIMIT, "empty or oversized strict report");
        var lines = text.lines().iterator();
        var frames = new ArrayList<String>();
        long previousEnd = 0;
        while (lines.hasNext()) {
            String line = lines.next();
            if (!lines.hasNext()) {
                var summary = SUMMARY.matcher(line);
                require(summary.matches(), "missing complete strict checker summary");
                var counts = new HashMap<String, Long>();
                for (int i = 0; i < COUNTERS.size(); i++) counts.put(COUNTERS.get(i), number(summary.group(i + 1)));
                long units = counts.get("units");
                long entries = counts.get("entries");
                require(entries >= units && (original || units > 0), "absent or inconsistent compilation units");
                require(counts.get("references") <= counts.get("attributes") &&
                    counts.get("locations") <= counts.get("expressions") &&
                    counts.get("frame_alignment") == frames.size() && counts.get("frames") >= frames.size(),
                    "inconsistent strict checker counts");
                if (units == 0) {
                    for (String key : COUNTERS.subList(1, COUNTERS.size() - 2)) {
                        require(counts.get(key) == 0, "unitless original reports compilation-unit data");
                    }
                }
                return new Analysis(units, entries, frames);
            }
            var frame = FRAME.matcher(line);
            require(frame.matches() && frames.size() < 65536, "unknown or excessive frame diagnostic");
            long offset = number(frame.group(1));
            long size = number(frame.group(2));
            long width = number(frame.group(3));
            require(offset >= previousEnd && size >= 8 && size <= Long.MAX_VALUE - offset &&
                size % width != 0, "invalid or overlapping frame alignment diagnostic");
            previousEnd = offset + size;
            frames.add(line);
        }
        throw new IOException("missing strict checker summary");
    }

    private static long number(String text) throws IOException {
        try { return Long.parseLong(text); }
        catch (NumberFormatException invalid) { throw new IOException("checker counter overflow", invalid); }
    }

    private static void require(boolean condition, String message) throws IOException {
        if (!condition) throw new IOException(message);
    }
}
