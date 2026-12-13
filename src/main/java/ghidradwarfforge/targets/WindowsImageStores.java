package ghidradwarfforge.targets;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

/** Static image-relative destinations of integer stores on the Windows x64 and ARM64 ABIs. */
final class WindowsImageStores {
    record Store(long rva, int width) { }

    private WindowsImageStores() { }

    /** MOV [RIP + disp32], r32/r64. Segment overrides and address-size overrides change the address. */
    static Store x64(long instructionRva, byte[] bytes) {
        if (bytes.length != 6 && bytes.length != 7) return null;
        int opcode = bytes.length - 6;
        int rex = opcode == 0 ? 0 : Byte.toUnsignedInt(bytes[0]);
        if (opcode == 1 && (rex & 0xf0) != 0x40) return null;
        if (bytes[opcode] != (byte) 0x89 || (bytes[opcode + 1] & 0xc7) != 0x05) return null;
        int displacement = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt(opcode + 2);
        return checked(instructionRva + bytes.length + displacement, (rex & 8) == 0 ? 4 : 8);
    }

    /**
     * Track page definitions along one checked fall-through path. The caller resets at path joins,
     * gaps in the original bytes and control transfers. Unsupported opcodes discard all page facts.
     */
    static final class Arm64Pages {
        private final Map<Integer, Long> pages = new HashMap<>();

        void clear() {
            pages.clear();
        }

        Store step(long instructionRva, int word) {
            int operand = word & 31;
            if ((word & 0x9f000000) == 0x90000000) { // ADRP Xd, signed 21-bit page delta
                int immediate = ((word >>> 5) & 0x7ffff) << 2 | ((word >>> 29) & 3);
                int signed = immediate << 11 >> 11;
                if (operand != 31) pages.put(operand, (instructionRva & ~4095L) + ((long) signed << 12));
                return null;
            }
            int opcode = word & 0xffc00000;
            if (opcode == 0xb9400000 || opcode == 0xf9400000) { // LDR Wt/Xt, unsigned offset, no writeback
                pages.remove(operand);
                return null;
            }
            if (opcode == 0xb9000000 || opcode == 0xf9000000) { // STR Wt/Xt, unsigned offset, no writeback
                Long page = pages.get((word >>> 5) & 31);
                if (page == null) return null;
                int width = opcode == 0xf9000000 ? 8 : 4;
                return checked(page + ((word >>> 10) & 4095) * width, width);
            }
            clear();
            return null;
        }
    }

    private static Store checked(long rva, int width) {
        return rva < 0 || rva > 0x1_0000_0000L - width ? null : new Store(rva, width);
    }
}
