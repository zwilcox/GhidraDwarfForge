package ghidradwarfforge.encoding;

import java.io.ByteArrayOutputStream;

/** Canonical base-128 integer encodings used in DWARF sections and expressions. */
public final class Leb128 {
    private Leb128() { }

    /** Interpret all 64 input bits as an unsigned value. */
    public static void writeUlebBits(ByteArrayOutputStream out, long bits) {
        do {
            int chunk = (int) (bits & 0x7f);
            bits >>>= 7;
            out.write(bits == 0 ? chunk : chunk | 0x80);
        } while (bits != 0);
    }

    public static void writeSleb(ByteArrayOutputStream out, long value) {
        while (true) {
            int chunk = (int) (value & 0x7f);
            value >>= 7;
            boolean sign = (chunk & 0x40) != 0;
            if ((value == 0 && !sign) || (value == -1 && sign)) {
                out.write(chunk);
                return;
            }
            out.write(chunk | 0x80);
        }
    }
}
