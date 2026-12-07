package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The PDB info stream's map from stream names such as {@code /names} to stream numbers.
 *
 * <p>The map is a serialized open-addressing hash table. Its capacity starts at one and
 * grows the way the reference implementation's does, re-inserting the present entries in
 * bucket order, so the same names in the same order give the same bytes as lld.
 */
final class NamedStreamMap {
    private record Entry(String name, int offset, int stream) {
    }

    private final List<Entry> entries = new ArrayList<>();
    private int namesSize;

    /** Adds a name, in the order the names are to appear in the string buffer. */
    NamedStreamMap put(String name, int stream) {
        if (name.isEmpty() || name.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("invalid stream name: " + name);
        }
        if (stream < 0 || stream > 0xfffe) {
            throw new IllegalArgumentException("stream number out of range: " + stream);
        }
        if (entries.stream().anyMatch(entry -> entry.name().equals(name))) {
            throw new IllegalArgumentException("duplicate stream name: " + name);
        }
        entries.add(new Entry(name, namesSize, stream));
        namesSize += name.getBytes(StandardCharsets.UTF_8).length + 1;
        return this;
    }

    void encode(LittleEndianOutput output) {
        output.u32(namesSize);
        entries.forEach(entry -> output.cString(entry.name()));
        Entry[] buckets = new Entry[1];
        int size = 0;
        for (Entry entry : entries) {
            insert(buckets, entry);
            size++;
            if (size >= maxLoad(buckets.length)) {
                buckets = rehash(buckets, maxLoad(buckets.length) * 2);
            }
        }
        output.u32(size).u32(buckets.length);
        writeBitVector(output, buckets);
        output.u32(0);
        for (Entry bucket : buckets) {
            if (bucket != null) {
                output.u32(bucket.offset()).u32(bucket.stream());
            }
        }
    }

    /** Growth keeps the size below the capacity, so a free bucket always exists. */
    private static void insert(Entry[] buckets, Entry entry) {
        int bucket = Integer.remainderUnsigned(hash(entry.name()), buckets.length);
        while (buckets[bucket] != null) {
            bucket = (bucket + 1) % buckets.length;
        }
        buckets[bucket] = entry;
    }

    private static Entry[] rehash(Entry[] old, int capacity) {
        Entry[] grown = new Entry[capacity];
        for (Entry entry : old) {
            if (entry != null) {
                insert(grown, entry);
            }
        }
        return grown;
    }

    /** The reference implementation keeps the low 16 bits of the string hash. */
    private static int hash(String name) {
        return PdbHash.stringV1(name.getBytes(StandardCharsets.UTF_8)) & 0xffff;
    }

    private static int maxLoad(int capacity) {
        return capacity * 2 / 3 + 1;
    }

    /** Writes the present-bucket bit vector: a word count, then only the words up to the last set bit. */
    private static void writeBitVector(LittleEndianOutput output, Entry[] buckets) {
        int last = -1;
        for (int bucket = 0; bucket < buckets.length; bucket++) {
            if (buckets[bucket] != null) {
                last = bucket;
            }
        }
        int[] words = new int[(last + 32) / 32];
        for (int bucket = 0; bucket <= last; bucket++) {
            if (buckets[bucket] != null) {
                words[bucket / 32] |= 1 << (bucket % 32);
            }
        }
        output.u32(words.length);
        Arrays.stream(words).forEach(output::u32);
    }
}
