package ghidradwarfforge.output;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public final class StrictDwarfReportSmoke {
    private static final String SUMMARY = "forge-dwarf-check 1 units=1 entries=2 attributes=3 references=1 " +
        "ranges=2 line_rows=3 locations=1 expressions=1 frames=2 frame_alignment=0";
    private static final String FRAME = "frame_alignment section=.eh_frame kind=fde offset=20 size=12 address_size=8";

    public static void main(String[] args) throws Exception {
        var clean = StrictDwarfReport.inspect(SUMMARY + "\n", false);
        if (clean.units() != 1 || clean.entries() != 2 || !clean.frameDiagnostics().isEmpty()) {
            throw new AssertionError("incorrect clean summary");
        }
        String record = FRAME + "\r\n" + SUMMARY.replace("frame_alignment=0", "frame_alignment=1") + "\r\n";
        if (!StrictDwarfReport.inspect(record, false).frameDiagnostics().equals(List.of(FRAME))) {
            throw new AssertionError("missing frame record");
        }
        String empty = SUMMARY.replaceAll("=[1-3]", "=0");
        StrictDwarfReport.inspect(empty, true);
        reject(empty, false);
        reject(empty.replace("line_rows=0", "line_rows=1"), true);
        for (String invalid : List.of("", " ", SUMMARY + "\ntrailing", SUMMARY + "\n" + SUMMARY,
                SUMMARY.replace("units=1", "units=0"), SUMMARY.replace("entries=2", "entries=0"),
                SUMMARY.replace("attributes=3", "attributes=3 attributes=3"), SUMMARY.replace("attributes=3", ""),
                SUMMARY.replace("references=1", "references=4"), SUMMARY.replace("expressions=1", "expressions=0"),
                SUMMARY.replace("frames=2", "frames=9223372036854775808"), SUMMARY.replace("units=1", "units=01"),
                FRAME + "\n" + SUMMARY, record.replace("size=12", "size=16"), record.replace("frames=2", "frames=0"),
                record.replace("size=12", "size=4"), record.replace("offset=20", "offset=9223372036854775800"),
                record.replace("address_size=8", "address_size=3"), record.replace("fde", "other"),
                FRAME + "\n" + record.replace("frame_alignment=1", "frame_alignment=2"))) {
            reject(invalid, false);
        }
        for (String arg : args) {
            var observed = StrictDwarfReport.inspect(Files.readString(Path.of(arg)), false);
            System.out.println("verified compilation units=" + observed.units() + " entries=" + observed.entries());
        }
        System.out.println("strict-report=PASS");
    }

    private static void reject(String text, boolean original) throws Exception {
        try { StrictDwarfReport.inspect(text, original); }
        catch (IOException expected) { return; }
        throw new AssertionError("accepted malformed strict report: " + text);
    }
}
