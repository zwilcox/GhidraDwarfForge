package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A PDB string table: the {@code /names} stream, and the DBI stream's edit-and-continue
 * substream. Offset 0 is the empty string. Strings keep the order they were first added,
 * and the hash table places them in that order.
 */
final class PdbStringTable {
    static final long SIGNATURE = 0xeffeeffeL;
    static final int HASH_VERSION = 1;

    private final Map<String, Integer> offsets = new LinkedHashMap<>();
    private int size = 1;

    /** Returns the string's offset, adding it if it is new. */
    int add(String value) {
        if (value.isEmpty() || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("invalid string table entry: " + value);
        }
        Integer known = offsets.get(value);
        if (known != null) {
            return known;
        }
        int offset = size;
        offsets.put(value, offset);
        size += value.getBytes(StandardCharsets.UTF_8).length + 1;
        return offset;
    }

    byte[] encode() {
        var output = new LittleEndianOutput();
        output.u32(SIGNATURE).u32(HASH_VERSION).u32(size).u8(0);
        offsets.keySet().forEach(output::cString);
        // There are always more buckets than strings, so every probe sequence reaches a free bucket.
        int[] buckets = new int[bucketCount(offsets.size())];
        for (var entry : offsets.entrySet()) {
            int hash = PdbHash.stringV1(entry.getKey().getBytes(StandardCharsets.UTF_8));
            int probe = 0;
            int slot = Integer.remainderUnsigned(hash, buckets.length);
            while (buckets[slot] != 0) {
                probe++;
                slot = Integer.remainderUnsigned(hash + probe, buckets.length);
            }
            buckets[slot] = entry.getValue();
        }
        output.u32(buckets.length);
        for (int bucket : buckets) {
            output.u32(bucket);
        }
        return output.u32(offsets.size()).toByteArray();
    }

    /** The reference implementation's growth rule: grow by half plus one past three-quarters load. */
    static int bucketCount(int strings) {
        int buckets = 1;
        for (int count = 1; count <= strings; count++) {
            if (buckets * 3 / 4 < count) {
                buckets = buckets * 3 / 2 + 1;
            }
        }
        return buckets;
    }
}
