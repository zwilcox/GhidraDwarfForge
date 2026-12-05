package ghidradwarfforge.dwarf;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

/** Decode the emitted list bytes without consulting the emission plan or the writer. */
public final class LocationListReader {
    public record Entry(int opcode, long start, long end, byte[] expression) { }

    private LocationListReader() { }

    public static List<Entry> read(ByteBuffer input, int width) {
        var entries = new ArrayList<Entry>();
        Long base = null;
        while (input.hasRemaining()) {
            int opcode = Byte.toUnsignedInt(input.get());
            if (opcode == 0) return entries;
            if (opcode == 6) {
                base = address(input, width);
                continue;
            }
            long start;
            long end;
            switch (opcode) {
                case 4 -> {
                    if (base == null) throw new AssertionError("missing explicit location base");
                    start = base + uleb(input);
                    end = base + uleb(input);
                }
                case 7, 8 -> {
                    start = address(input, width);
                    end = opcode == 7 ? address(input, width) : start + uleb(input);
                }
                default -> throw new AssertionError("unrecognized location opcode " + opcode);
            }
            if (Long.compareUnsigned(start, end) >= 0) throw new AssertionError("invalid location bounds");
            int length = Math.toIntExact(uleb(input));
            if (length < 0 || length > input.remaining()) throw new AssertionError("invalid expression length");
            byte[] expression = new byte[length];
            input.get(expression);
            entries.add(new Entry(opcode, start, end, expression));
        }
        throw new AssertionError("missing location-list terminator");
    }

    private static long address(ByteBuffer input, int width) {
        if (width == 4) return Integer.toUnsignedLong(input.getInt());
        if (width == 8) return input.getLong();
        throw new AssertionError("unexpected address width");
    }

    private static long uleb(ByteBuffer input) {
        long value = 0;
        for (int shift = 0; shift <= 63; shift += 7) {
            int octet = Byte.toUnsignedInt(input.get());
            if (shift == 63 && octet > 1) throw new AssertionError("location operand exceeds 64 bits");
            value |= (long)(octet & 127) << shift;
            if (octet < 128) return value;
        }
        throw new AssertionError("unterminated location operand");
    }
}
