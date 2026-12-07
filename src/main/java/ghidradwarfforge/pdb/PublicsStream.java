package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * The publics stream: a 28-byte header, the name hash of the public symbols, and the
 * address map, which lists their record offsets by section, offset and then name.
 */
final class PublicsStream {
    /** A public symbol's name, location and record offset in the symbol record stream. */
    record Entry(String name, SectionTable.Location location, long offset) {
    }

    private PublicsStream() {
    }

    static byte[] encode(List<Entry> entries) {
        byte[] hash = GlobalSymbolHash.encode(
            entries.stream().map(entry -> new GlobalSymbolHash.Entry(entry.name(), entry.offset())).toList());
        var output = new LittleEndianOutput().u32(hash.length).u32(4L * entries.size()).u32(0).u32(0).u16(0).u16(0)
            .u32(0).u32(0).bytes(hash);
        entries.stream()
            .sorted(Comparator.<Entry>comparingInt(entry -> entry.location().section())
                .thenComparingLong(entry -> entry.location().offset())
                .thenComparing(entry -> entry.name().getBytes(StandardCharsets.UTF_8), Arrays::compareUnsigned)
                .thenComparingLong(Entry::offset))
            .forEach(entry -> output.u32(entry.offset()));
        return output.toByteArray();
    }
}
