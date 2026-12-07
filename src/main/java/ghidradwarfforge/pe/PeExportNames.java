package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Local name/ordinal/function triples wholly described by the original PE export directory. */
public final class PeExportNames {
    public record Entry(String name, long rva) { }

    private PeExportNames() { }

    static List<Entry> decode(ByteBuffer bytes, long directoryRva, BooleanSupplier cancelled) throws IOException {
        long functions = Integer.toUnsignedLong(bytes.getInt(20));
        long names = Integer.toUnsignedLong(bytes.getInt(24));
        if (names == 0) return List.of();
        if (names > 262144 || functions > 262144) throw new IOException("Original PE named export limit");
        int functionTable = index(bytes, directoryRva, 28, 4 * functions);
        int nameTable = index(bytes, directoryRva, 32, 4 * names);
        int ordinals = index(bytes, directoryRva, 36, 2 * names);
        var result = new ArrayList<Entry>();
        int remaining = 16 * 1024 * 1024;
        for (int i = 0; i < names; i++) {
            if (cancelled.getAsBoolean()) throw new CancellationException("PE export name read cancelled");
            int ordinal = Short.toUnsignedInt(bytes.getShort(ordinals + 2 * i));
            if (ordinal >= functions) throw new IOException("Name ordinal outside original PE export address table");
            long rva = Integer.toUnsignedLong(bytes.getInt(functionTable + 4 * ordinal));
            if (rva == 0 || (rva >= directoryRva && rva - directoryRva < bytes.limit())) continue;
            int start = index(bytes, directoryRva, nameTable + 4 * i, 1);
            int end = start;
            while (end < bytes.limit() && end - start <= 4096 && bytes.get(end) != 0) end++;
            int length = end - start;
            if (end == bytes.limit() || length > 4096 || (remaining -= length + 1) < 0) {
                throw new IOException("Unterminated or oversized original PE export names");
            }
            boolean ascii = length > 0;
            for (int j = start; j < end && ascii; j++) ascii = bytes.get(j) >= 0x20 && bytes.get(j) < 0x7f;
            if (ascii) result.add(new Entry(StandardCharsets.US_ASCII.decode(bytes.slice(start, length)).toString(), rva));
        }
        return List.copyOf(result);
    }

    private static int index(ByteBuffer bytes, long directoryRva, int field, long length) throws IOException {
        long offset = Integer.toUnsignedLong(bytes.getInt(field)) - directoryRva;
        if (offset < 0 || offset > bytes.limit() - length) throw new IOException("Export table outside original PE directory");
        return (int) offset;
    }
}
