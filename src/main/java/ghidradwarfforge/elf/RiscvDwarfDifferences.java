package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;

/** RISC-V linkers compose consecutive relocations to encode differences between labels. */
final class RiscvDwarfDifferences {
    private long offset;
    private int expectedSubtract;
    private int symbolSection;
    private long minuend;

    static int width(int type) {
        return switch (type) {
            case 33, 37, 52, 53, 54 -> 1;
            case 34, 38, 55 -> 2;
            case 35, 39, 56 -> 4;
            case 36, 40 -> 8;
            default -> 0;
        };
    }

    void checkNext(long nextOffset, int type) throws IOException {
        if (expectedSubtract != 0 && (nextOffset != offset || type != expectedSubtract)) {
            throw new IOException("missing matching RISC-V difference relocation");
        }
    }

    void finish() throws IOException {
        if (expectedSubtract != 0) throw new IOException("missing matching RISC-V difference relocation");
    }

    boolean apply(ByteBuffer bytes, int at, int type, int section, long operand) throws IOException {
        if (section == 0) throw new IOException("RISC-V difference requires defined section symbols");
        if (expectedSubtract == 0) {
            expectedSubtract = switch (type) {
                case 33, 34, 35, 36 -> type + 4; // ADD8/16/32/64 followed by SUB of the same width
                case 53 -> 52;                  // SET6 followed by SUB6
                case 54, 55, 56 -> type - 17;   // SET8/16/32 followed by SUB of the same width
                default -> throw new IOException("RISC-V subtraction without an initial relocation");
            };
            offset = at;
            symbolSection = section;
            minuend = operand;
            if (type >= 33 && type <= 36) {
                minuend += switch (width(type)) {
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
        if (type == 52) value = (bytes.get(at) & 0xc0) | (value & 0x3f);
        switch (width(type)) {
            case 1 -> bytes.put(at, (byte)value);
            case 2 -> bytes.putShort(at, (short)value);
            case 4 -> bytes.putInt(at, (int)value);
            default -> bytes.putLong(at, value);
        }
        expectedSubtract = 0;
        return true;
    }
}
