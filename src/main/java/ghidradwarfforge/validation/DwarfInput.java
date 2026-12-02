package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteOrder;

/** A bounded cursor into one DWARF section. Offsets remain section-relative in nested records. */
final class DwarfInput {
    record Contribution(int start, int offsetWidth, DwarfInput body) { }

    private final String section;
    private final byte[] data;
    private final ByteOrder order;
    private final int start;
    private final int end;
    private int at;

    DwarfInput(String section, byte[] data, ByteOrder order) {
        this(section, data, order, 0, data.length);
    }

    private DwarfInput(String section, byte[] data, ByteOrder order, int at, int end) {
        this.section = section;
        this.data = data;
        this.order = order;
        this.start = at;
        this.at = at;
        this.end = end;
    }

    int position() { return at; }
    int remaining() { return end - at; }
    int end() { return end; }

    DwarfInput at(long offset) throws IOException {
        require(offset >= start && offset <= end, "offset outside section or contribution");
        return new DwarfInput(section, data, order, (int)offset, end);
    }

    boolean string() throws IOException {
        int begin = at;
        while (u8() != 0) {
            // DWARF permits arbitrary non-NUL bytes in a string.
        }
        return at - begin > 1;
    }

    int code() throws IOException {
        long value = leb(false);
        require(value >= 0 && value <= Integer.MAX_VALUE, "DWARF code exceeds supported domain");
        return (int)value;
    }

    void require(boolean condition, String message) throws IOException {
        if (!condition) throw new IOException(section + " at 0x" + Integer.toHexString(at) + ": " + message);
    }

    /** Advance the parent past the record and constrain a separate reader to the record itself. */
    DwarfInput take(long length) throws IOException {
        require(length >= 0 && length <= remaining(), "record exceeds available bytes (unexpected end of record)");
        int start = at;
        at += (int)length;
        return new DwarfInput(section, data, order, start, at);
    }

    void skip(long length) throws IOException {
        require(length >= 0 && length <= remaining(), "truncated operand");
        at += (int)length;
    }

    int u8() throws IOException {
        require(at < end, "unexpected end of record");
        return Byte.toUnsignedInt(data[at++]);
    }

    long integer(int width) throws IOException {
        require(width >= 1 && width <= 8 && width <= remaining(), "invalid integer width or unexpected end of record");
        long result = 0;
        for (int i = 0; i < width; i++) {
            int offset = order == ByteOrder.LITTLE_ENDIAN ? width - i - 1 : i;
            result = (result << 8) | Byte.toUnsignedInt(data[at + offset]);
        }
        at += width;
        return result;
    }

    Contribution contribution() throws IOException {
        int start = at;
        long length = integer(4);
        int offsetWidth = 4;
        if (length == 0xffff_ffffL) {
            offsetWidth = 8;
            length = integer(8);
        }
        else require(length < 0xffff_fff0L, "reserved initial length");
        return new Contribution(start, offsetWidth, take(length));
    }

    long leb(boolean signed) throws IOException {
        long result = 0;
        for (int shift = 0; shift <= 63; shift += 7) {
            int octet = u8();
            int payload = octet & 0x7f;
            if (shift == 63) {
                require((octet & 0x80) == 0 && (payload == 0 || payload == (signed ? 127 : 1)), "LEB128 overflow");
            }
            result |= (long)payload << shift;
            if ((octet & 0x80) == 0) {
                if (signed && shift < 63 && (payload & 0x40) != 0) result |= -1L << (shift + 7);
                return result;
            }
        }
        throw new AssertionError("unterminated LEB128 escaped its bounds");
    }
}
