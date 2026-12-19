package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;

/** RISC-V linkers compose consecutive relocations to encode differences between labels. */
final class RiscvDwarfDifferences {
    private static final int SET_ULEB128 = 60;
    static final int SUB_ULEB128 = 61;

    private long offset;
    private int expectedSubtract;
    private int symbolSection;
    private long minuend;

    /** The width of the field a difference relocation composes, or 0 for any other type. */
    static int width(ByteBuffer bytes, long at, int type) throws IOException {
        return switch (type) {
            case 33, 37, 52, 53, 54 -> 1;
            case 34, 38, 55 -> 2;
            case 35, 39, 56 -> 4;
            case 36, 40 -> 8;
            case SET_ULEB128, SUB_ULEB128 -> ulebWidth(bytes, at);
            default -> 0;
        };
    }

    // A linker rewrites a ULEB128 field in place and keeps the assembler's encoded length.
    private static int ulebWidth(ByteBuffer bytes, long at) throws IOException {
        for (long end = at; at >= 0 && end < bytes.limit() && end - at < 10; end++) {
            if ((bytes.get((int)end) & 0x80) == 0) return (int)(end - at + 1);
        }
        throw new IOException("RISC-V ULEB128 relocation field is unterminated, overlong or outside section");
    }

    void checkNext(long nextOffset, int type) throws IOException {
        if (expectedSubtract != 0 && (nextOffset != offset || type != expectedSubtract)) {
            throw new IOException("missing matching RISC-V difference relocation");
        }
    }

    void finish() throws IOException {
        if (expectedSubtract != 0) throw new IOException("missing matching RISC-V difference relocation");
    }

    boolean apply(ByteBuffer bytes, int at, int width, int type, int section, long operand) throws IOException {
        if (section == 0) throw new IOException("RISC-V difference requires defined section symbols");
        if (expectedSubtract == 0) {
            expectedSubtract = switch (type) {
                case 33, 34, 35, 36 -> type + 4; // ADD8/16/32/64 followed by SUB of the same width
                case 53 -> 52;                  // SET6 followed by SUB6
                case 54, 55, 56 -> type - 17;   // SET8/16/32 followed by SUB of the same width
                case SET_ULEB128 -> SUB_ULEB128;
                default -> throw new IOException("RISC-V subtraction without an initial relocation");
            };
            offset = at;
            symbolSection = section;
            minuend = operand;
            if (type >= 33 && type <= 36) {
                minuend += switch (width) {
                    case 1 -> bytes.get(at);
                    case 2 -> bytes.getShort(at);
                    case 4 -> bytes.getInt(at);
                    default -> bytes.getLong(at);
                };
            }
            return false;
        }
        if (section != symbolSection) throw new IOException("RISC-V difference spans unlinked sections");
        long value = minuend - operand;
        expectedSubtract = 0;
        if (type == SUB_ULEB128) {
            if (width < 10 && value >>> (7 * width) != 0) throw new IOException("RISC-V ULEB128 difference exceeds its field");
            for (int index = 0; index < width; index++) {
                int continuation = index + 1 < width ? 0x80 : 0;
                bytes.put(at + index, (byte)(continuation | (value >>> (7 * index)) & 0x7f));
            }
            return true;
        }
        if (type == 52) value = (bytes.get(at) & 0xc0) | (value & 0x3f);
        switch (width) {
            case 1 -> bytes.put(at, (byte)value);
            case 2 -> bytes.putShort(at, (short)value);
            case 4 -> bytes.putInt(at, (int)value);
            default -> bytes.putLong(at, value);
        }
        return true;
    }
}
