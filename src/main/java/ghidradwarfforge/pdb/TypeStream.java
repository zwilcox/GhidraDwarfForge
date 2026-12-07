package ghidradwarfforge.pdb;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * A TPI or IPI stream and its hash stream.
 *
 * <p>The hash stream holds one bucket per record, then an index of (type index, offset)
 * pairs: one for the first record and one for each record that crosses an 8 KB boundary of
 * the record data. Records are hashed as LLVM's {@code hashTypeRecord} does: a structure,
 * union or enum definition by its name, or by its unique name when it is scoped; a forward
 * reference, an anonymous type with a unique name and every other record by its bytes.
 */
final class TypeStream {
    static final int INDEX_INTERVAL = 8 * 1024;

    /** The type stream, and its hash stream, or null when there are no records. */
    record Encoded(byte[] stream, byte[] hashes) {
    }

    private TypeStream() {
    }

    static Encoded encode(List<byte[]> records, int hashStream) {
        if (records.isEmpty()) {
            return new Encoded(PdbStreams.emptyTypes(), null);
        }
        var buckets = new LittleEndianOutput();
        var offsets = new LittleEndianOutput();
        var data = new LittleEndianOutput();
        int index = TypeTable.FIRST_INDEX;
        for (byte[] record : records) {
            long before = data.size();
            if (before == 0 || (before + record.length) / INDEX_INTERVAL > before / INDEX_INTERVAL) {
                offsets.u32(index).u32(before);
            }
            buckets.u32(Integer.remainderUnsigned(hash(record), PdbStreams.TYPE_HASH_BUCKETS));
            data.bytes(record);
            index++;
        }
        int bucketBytes = buckets.size();
        int offsetBytes = offsets.size();
        var stream = new LittleEndianOutput().u32(PdbStreams.TYPE_STREAM_VERSION_V80)
            .u32(PdbStreams.TYPE_STREAM_HEADER_SIZE).u32(TypeTable.FIRST_INDEX).u32(index).u32(data.size())
            .u16(hashStream).u16(PdbStreams.NO_STREAM).u32(4).u32(PdbStreams.TYPE_HASH_BUCKETS)
            .u32(0).u32(bucketBytes).u32(bucketBytes).u32(offsetBytes).u32(bucketBytes + offsetBytes).u32(0)
            .bytes(data.toByteArray());
        return new Encoded(stream.toByteArray(), buckets.bytes(offsets.toByteArray()).toByteArray());
    }

    static int hash(byte[] record) {
        int kind = u16(record, 2);
        int nameAt = switch (kind) {
            case TypeRecords.LF_CLASS, TypeRecords.LF_STRUCTURE, TypeRecords.LF_INTERFACE -> afterNumeric(record, 20);
            case TypeRecords.LF_UNION -> afterNumeric(record, 12);
            case TypeRecords.LF_ENUM -> 16;
            default -> -1;
        };
        if (nameAt < 0) {
            return PdbHash.bufferV8(record);
        }
        int properties = u16(record, 6);
        boolean forward = (properties & TypeRecords.PROPERTY_FORWARD_REFERENCE) != 0;
        boolean scoped = (properties & TypeRecords.PROPERTY_SCOPED) != 0;
        boolean hasUniqueName = (properties & TypeRecords.PROPERTY_UNIQUE_NAME) != 0;
        byte[] name = cString(record, nameAt);
        boolean anonymous = hasUniqueName && anonymous(new String(name, StandardCharsets.UTF_8));
        if (!forward && !scoped && !anonymous) {
            return PdbHash.stringV1(name);
        }
        if (!forward && hasUniqueName && !anonymous) {
            return PdbHash.stringV1(cString(record, nameAt + name.length + 1));
        }
        return PdbHash.bufferV8(record);
    }

    /** The names LLVM treats as anonymous when the record also has a unique name. */
    private static boolean anonymous(String name) {
        return name.equals("<unnamed-tag>") || name.equals("__unnamed") || name.endsWith("::<unnamed-tag>")
            || name.endsWith("::__unnamed");
    }

    private static byte[] cString(byte[] record, int at) {
        int end = at;
        while (record[end] != 0) {
            end++;
        }
        return Arrays.copyOfRange(record, at, end);
    }

    private static int afterNumeric(byte[] record, int at) {
        int leaf = u16(record, at);
        if (leaf < 0x8000) {
            return at + 2;
        }
        return at + 2 + switch (leaf) {
            case TypeRecords.LF_CHAR -> 1;
            case TypeRecords.LF_SHORT, TypeRecords.LF_USHORT -> 2;
            case TypeRecords.LF_LONG, TypeRecords.LF_ULONG -> 4;
            case TypeRecords.LF_QUADWORD, TypeRecords.LF_UQUADWORD -> 8;
            default -> throw new IllegalArgumentException(String.format("unknown numeric leaf 0x%x", leaf));
        };
    }

    private static int u16(byte[] bytes, int at) {
        return (bytes[at] & 0xff) | (bytes[at + 1] & 0xff) << 8;
    }
}
