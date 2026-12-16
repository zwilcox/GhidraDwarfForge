package ghidradwarfforge.targets;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashSet;

/** Fixed-stack unwind operations that can describe a CodeView procedure frame. */
record WindowsAmd64UnwindInfo(int prologueBytes, long allocatedBytes, long pushedBytes) {
    long stackDepth() {
        return allocatedBytes + pushedBytes;
    }

    static WindowsAmd64UnwindInfo read(ByteBuffer record) {
        var bytes = record.slice().order(ByteOrder.LITTLE_ENDIAN);
        if (bytes.remaining() < 4 || bytes.get() != 1) return null;
        int prologueBytes = Byte.toUnsignedInt(bytes.get());
        int count = Byte.toUnsignedInt(bytes.get());
        // Omit chained and handler records and frames that use a dedicated frame register.
        if (bytes.get() != 0 || prologueBytes == 0 || count == 0 ||
                bytes.remaining() != (count + (count & 1)) * 2) return null;
        int previous = prologueBytes;
        long allocated = 0;
        long pushed = 0;
        int registers = 0;
        int xmm = 0;
        var xmmSlots = new HashSet<Long>();
        for (int slot = 0; slot < count; slot++) {
            int offset = Byte.toUnsignedInt(bytes.get());
            int instruction = Byte.toUnsignedInt(bytes.get());
            int info = instruction >>> 4;
            if (offset > previous || offset == 0) return null;
            previous = offset;
            switch (instruction & 0xf) {
                case 0 -> { // UWOP_PUSH_NONVOL
                    if (!nonvolatile(info) || (registers & (1 << info)) != 0) return null;
                    registers |= 1 << info;
                    pushed += 8;
                }
                case 1 -> { // UWOP_ALLOC_LARGE
                    if (info == 0 && slot + 1 < count) {
                        long allocation = 8L * Short.toUnsignedInt(bytes.getShort());
                        if (allocation == 0) return null;
                        allocated += allocation;
                        slot++;
                    }
                    else if (info == 1 && slot + 2 < count) {
                        long allocation = Integer.toUnsignedLong(bytes.getInt());
                        if (allocation == 0 || (allocation & 7) != 0) return null;
                        allocated += allocation;
                        slot += 2;
                    }
                    else return null;
                }
                case 2 -> allocated += info * 8L + 8; // UWOP_ALLOC_SMALL
                case 8, 9 -> { // UWOP_SAVE_XMM128[_FAR], inside the allocated frame
                    int extra = (instruction & 0xf) - 7;
                    if (info < 6 || (xmm & (1 << info)) != 0 || slot + extra >= count) return null;
                    xmm |= 1 << info;
                    long location = extra == 1 ? 16L * Short.toUnsignedInt(bytes.getShort())
                        : Integer.toUnsignedLong(bytes.getInt());
                    if ((location & 15) != 0 || !xmmSlots.add(location)) return null;
                    slot += extra;
                }
                // Integer saves by explicit store can target the caller's home area.
                // Without a witnessed CodeView frame convention for these, retain direct locations.
                default -> { return null; }
            }
        }
        if (allocated + pushed == 0 || allocated + pushed > Integer.MAX_VALUE) return null;
        for (long slot : xmmSlots) {
            if (slot + 16 > allocated) return null;
        }
        return new WindowsAmd64UnwindInfo(prologueBytes, allocated, pushed);
    }

    private static boolean nonvolatile(int register) {
        return register == 3 || register == 5 || register == 6 || register == 7 || register >= 12;
    }
}
