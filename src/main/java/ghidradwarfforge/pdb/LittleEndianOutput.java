package ghidradwarfforge.pdb;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** A growable little-endian byte buffer for PDB stream encoders. */
final class LittleEndianOutput {
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

    LittleEndianOutput u8(int value) {
        bytes.write(value);
        return this;
    }

    LittleEndianOutput u16(int value) {
        return u8(value).u8(value >>> 8);
    }

    LittleEndianOutput u32(long value) {
        return u16((int) value).u16((int) (value >>> 16));
    }

    LittleEndianOutput bytes(byte[] value) {
        bytes.writeBytes(value);
        return this;
    }

    /** Writes the UTF-8 bytes of a string followed by a NUL. */
    LittleEndianOutput cString(String value) {
        return bytes(value.getBytes(StandardCharsets.UTF_8)).u8(0);
    }

    int size() {
        return bytes.size();
    }

    byte[] toByteArray() {
        return bytes.toByteArray();
    }
}
