package ghidradwarfforge.dwarf;

import static ghidradwarfforge.encoding.Leb128.writeSleb;
import static ghidradwarfforge.encoding.Leb128.writeUlebBits;

import java.io.ByteArrayOutputStream;
import java.nio.ByteOrder;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/** DWARF32 section offsets are independent of the target address width. */
final class DwarfOutput extends ByteArrayOutputStream {
    private final int addressBytes;
    private final ByteOrder order;

    DwarfOutput(int addressBytes, ByteOrder order) {
        if (addressBytes != 4 && addressBytes != 8) {
            throw new IllegalArgumentException("target address size must be 4 or 8");
        }
        this.addressBytes = addressBytes;
        this.order = Objects.requireNonNull(order);
    }

    void address(long bits) {
        fixed(bits, addressBytes);
    }

    void offset(long offset) {
        fixed(offset, 4);
    }

    void fixed(long bits, int width) {
        writeFixed(this, bits, width, order);
    }

    static void writeFixed(ByteArrayOutputStream out, long bits, int width, ByteOrder order) {
        if (width != 1 && width != 2 && width != 4 && width != 8) {
            throw new IllegalArgumentException("unsupported fixed-width operand");
        }
        if (width != 8 && bits >>> (width * 8) != 0) {
            throw new IllegalArgumentException("value does not fit in " + width + " bytes");
        }
        for (int index = 0; index < width; index++) {
            int significance = order == ByteOrder.LITTLE_ENDIAN ? index : width - index - 1;
            out.write((int) (bits >>> (significance * 8)));
        }
    }

    void uleb(long bits) {
        writeUlebBits(this, bits);
    }

    static void writeUleb(ByteArrayOutputStream out, long value) {
        if (value < 0) throw new IllegalArgumentException("negative ULEB128 value");
        writeUlebBits(out, value);
    }

    void sleb(long value) {
        writeSleb(this, value);
    }

    static byte[] stringBytes(String value) {
        if (value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("embedded NUL in DWARF string");
        }
        try {
            var encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        }
        catch (CharacterCodingException error) {
            throw new IllegalArgumentException("invalid Unicode in DWARF string", error);
        }
    }
}
