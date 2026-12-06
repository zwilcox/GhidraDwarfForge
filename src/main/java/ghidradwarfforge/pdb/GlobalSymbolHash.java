package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * The hash table shared by the globals and publics streams. It maps a symbol name to the
 * offsets of its records in the symbol record stream.
 *
 * <p>Names fall into 4096 buckets by the PDB string hash. Within a bucket, records are
 * ordered as the reference implementation searches them: shorter names first, then ASCII
 * names compared without case (other names byte by byte), then by record offset.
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
            chain.sort(Comparator.comparing(Entry::bytes, GlobalSymbolHash::compareNames)
                .thenComparingLong(Entry::offset));
            bitmap[bucket / 32] |= 1 << (bucket % 32);
            starts.add(count * BUCKET_START_UNIT);
            for (Entry entry : chain) {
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
