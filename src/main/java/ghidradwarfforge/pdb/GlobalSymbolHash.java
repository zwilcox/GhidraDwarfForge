package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * The hash table shared by the globals and publics streams. It maps a symbol name to the
 * offsets of its records in the symbol record stream.
 *
 * <p>Names fall into 4096 buckets by the PDB string hash. The reference reader searches a
 * bucket in order and stops at the first record whose name compares above the one it wants.
 * Its comparison puts shorter names first, then compares two ASCII names without case and
 * any other pair byte by byte. {@link #order} arranges each bucket for that search.
 */
final class GlobalSymbolHash {
    static final long VERSION = 0xf12f091aL;
    static final int BUCKETS = 4096;
    /** The reference implementation stores bucket starts in units of its 12-byte in-memory record. */
    static final int BUCKET_START_UNIT = 12;

    record Entry(String name, long offset) {
        byte[] bytes() {
            return name.getBytes(StandardCharsets.UTF_8);
        }
    }

    private GlobalSymbolHash() {
    }

    static byte[] encode(List<Entry> entries) {
        List<List<Entry>> buckets = new ArrayList<>();
        for (int bucket = 0; bucket < BUCKETS; bucket++) {
            buckets.add(new ArrayList<>());
        }
        for (Entry entry : entries) {
            buckets.get(Integer.remainderUnsigned(PdbHash.stringV1(entry.bytes()), BUCKETS)).add(entry);
        }
        var records = new LittleEndianOutput();
        int[] bitmap = new int[(BUCKETS + 32) / 32];
        List<Integer> starts = new ArrayList<>();
        int count = 0;
        for (int bucket = 0; bucket < BUCKETS; bucket++) {
            List<Entry> chain = buckets.get(bucket);
            if (chain.isEmpty()) {
                continue;
            }
            bitmap[bucket / 32] |= 1 << (bucket % 32);
            starts.add(count * BUCKET_START_UNIT);
            for (Entry entry : order(chain)) {
                records.u32(entry.offset() + 1).u32(1);
                count++;
            }
        }
        // Like the reference writer, a table with no records has no bucket bitmap either.
        long bucketBytes = starts.isEmpty() ? 0 : 4L * (bitmap.length + starts.size());
        var output = new LittleEndianOutput().u32(0xffffffffL).u32(VERSION).u32(records.size()).u32(bucketBytes)
            .bytes(records.toByteArray());
        if (bucketBytes > 0) {
            for (int word : bitmap) {
                output.u32(word);
            }
            starts.forEach(output::u32);
        }
        return output.toByteArray();
    }

    /**
     * Orders one bucket for the reference search. Records are sorted by the reference comparison
     * and then by record offset, as LLVM sorts a bucket, with one difference: ASCII names that
     * differ only in case go in byte order. The search returns the first of those either way.
     *
     * <p>Between ASCII names and other names of one length the comparison isn't transitive. For
     * example {@code azkkvkbo} sorts before {@code Bjscwfzj} without case, {@code Bjscwfzj}
     * before {@code Zépjvvz} by bytes, and {@code Zépjvvz} before {@code azkkvkbo}. In every order
     * of those three the search stops before one of them. So ASCII names keep their sorted order,
     * other names keep theirs, and each other name goes right after the last ASCII name that
     * compares below it. The search then finds every ASCII name. It misses another name only when
     * that name and two ASCII names form such a cycle.
     */
    static List<Entry> order(List<Entry> bucket) {
        Comparator<Entry> sorted = Comparator.comparing(Entry::bytes, GlobalSymbolHash::compareNames)
            .thenComparing(Entry::bytes, Arrays::compareUnsigned).thenComparingLong(Entry::offset);
        List<Entry> ascii = new ArrayList<>();
        List<Entry> other = new ArrayList<>();
        for (Entry entry : bucket) {
            (isAscii(entry.bytes()) ? ascii : other).add(entry);
        }
        ascii.sort(sorted);
        other.sort(sorted);
        if (other.isEmpty()) return ascii;
        if (ascii.isEmpty()) return other;
        // An ASCII name and another name compare by length and then by bytes. Taking the ASCII
        // names in that order, those below each other name, in turn, form a growing prefix.
        List<Integer> byBytes = new ArrayList<>();
        for (int index = 0; index < ascii.size(); index++) {
            byBytes.add(index);
        }
        byBytes.sort(Comparator.<Integer>comparingInt(index -> ascii.get(index).bytes().length)
            .thenComparing(index -> ascii.get(index).bytes(), Arrays::compareUnsigned));
        List<Entry> ordered = new ArrayList<>(bucket.size());
        int below = 0;
        int last = -1;
        int next = 0;
        for (Entry entry : other) {
            byte[] name = entry.bytes();
            while (below < byBytes.size() && compareNames(ascii.get(byBytes.get(below)).bytes(), name) < 0) {
                last = Math.max(last, byBytes.get(below++));
            }
            while (next <= last) {
                ordered.add(ascii.get(next++));
            }
            ordered.add(entry);
        }
        ordered.addAll(ascii.subList(next, ascii.size()));
        return ordered;
    }

    static int compareNames(byte[] left, byte[] right) {
        if (left.length != right.length) {
            return Integer.compare(left.length, right.length);
        }
        boolean ascii = isAscii(left) && isAscii(right);
        for (int index = 0; index < left.length; index++) {
            int a = left[index] & 0xff;
            int b = right[index] & 0xff;
            if (ascii) {
                a = Character.toLowerCase(a);
                b = Character.toLowerCase(b);
            }
            if (a != b) {
                return Integer.compare(a, b);
            }
        }
        return 0;
    }

    private static boolean isAscii(byte[] bytes) {
        for (byte value : bytes) {
            if (value < 0) {
                return false;
            }
        }
        return true;
    }
}
