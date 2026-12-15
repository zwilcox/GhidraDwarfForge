package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** The entries of the one unit in sections a test wrote, with the attributes each one has. */
public final class DieListing {
    /** An entry other than a null one: its depth below the unit, its tag and its attributes. */
    public record Entry(int depth, int tag, Set<Integer> attributes) {
    }

    private DieListing() {
    }

    public static List<Entry> entries(Map<String, byte[]> sections, ByteOrder order) throws IOException {
        var info = new DwarfInput(".debug_info", sections.get(".debug_info"), order);
        var abbreviations = new DwarfAbbreviations(new DwarfInput(".debug_abbrev", sections.get(".debug_abbrev"), order));
        var result = new ArrayList<Entry>();
        DwarfDieReader.read(DwarfUnitHeader.read(info, false), abbreviations, (offset, depth, tag, values) -> {
            if (tag != 0) result.add(new Entry(depth, tag, Set.copyOf(values.keySet())));
        });
        return result;
    }
}
