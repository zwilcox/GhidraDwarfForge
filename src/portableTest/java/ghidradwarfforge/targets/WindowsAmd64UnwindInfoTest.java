package ghidradwarfforge.targets;

import java.nio.ByteBuffer;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class WindowsAmd64UnwindInfoTest {
    @Test
    void keepsTheClangFrameFieldsSeparateFromThePhysicalStackDepth() {
        // clang CodeView: frame 40, saved 16. The actual stack pointer has moved by 56.
        var pushed = read(6, 6, 0x42, 2, 0x70, 1, 0x60);
        assertEquals(new WindowsAmd64UnwindInfo(6, 40, 16), pushed);
        assertEquals(56, pushed.stackDepth());
        // A frame whose seven pushes exceed its local area is valid.
        var many = read(13, 13, 0x32, 9, 0xe0, 7, 0xd0, 5, 0xc0, 4, 0x70, 3, 0x60, 2, 0x50, 1, 0x30);
        assertEquals(new WindowsAmd64UnwindInfo(13, 32, 56), many);
        assertEquals(88, many.stackDepth());
        // SIMD registers written into the allocation do not add to the pushed byte count.
        var xmm = read(25, 25, 0x98, 4, 0, 20, 0x88, 3, 0, 15, 0x78, 2, 0, 10, 0x68, 1, 0, 4, 0xc2);
        assertEquals(new WindowsAmd64UnwindInfo(25, 104, 0), xmm);
        assertEquals(104, xmm.stackDepth());
    }

    @Test
    void decodesBothLargeAllocationWidthsAndTheFarSimdSave() {
        assertEquals(new WindowsAmd64UnwindInfo(7, 320, 0), read(7, 7, 0x01, 40, 0));
        assertEquals(new WindowsAmd64UnwindInfo(7, 0x120000, 0), read(7, 7, 0x11, 0, 0, 0x12, 0));
        assertEquals(new WindowsAmd64UnwindInfo(7, 104, 0),
            read(7, 7, 0x69, 32, 0, 0, 0, 4, 0xc2));
        assertEquals(new WindowsAmd64UnwindInfo(1, 0, 8), read(1, 1, 0x30));
    }

    @Test
    void rejectsMissingOrUncorroboratedUnwindInformation() {
        assertNull(WindowsAmd64UnwindInfo.read(bytes(1, 4, 1)));
        assertNull(WindowsAmd64UnwindInfo.read(bytes(2, 4, 1, 0, 4, 0x42, 0, 0)));
        assertNull(WindowsAmd64UnwindInfo.read(bytes(0x21, 4, 1, 0, 4, 0x42, 0, 0)));
        assertNull(WindowsAmd64UnwindInfo.read(bytes(1, 4, 1, 5, 4, 0x42, 0, 0)));
        assertNull(WindowsAmd64UnwindInfo.read(bytes(1, 4, 2, 0, 4, 0x42)));
        assertNull(read(4, 5, 0x42));
        assertNull(read(4, 2, 0x42, 3, 0x30));
        assertNull(read(4, 4, 0x01));
        assertNull(read(4, 4, 0x11, 13, 0, 0, 0));
        assertNull(read(4, 4, 0x01, 0, 0));
        assertNull(read(4, 4, 0x30, 2, 0x30));
        assertNull(read(4, 4, 0x00));
        assertNull(read(4, 4, 0x34, 8, 0, 1, 0x42));
        assertNull(read(4, 4, 0x35, 64, 0, 0, 0, 1, 0x42));
        assertNull(read(4, 4, 0x68, 9, 0, 1, 0xc2));
        assertNull(read(4, 4, 0x69, 17, 0, 0, 0, 1, 0xc2));
        assertNull(read(4, 4, 0x68, 1, 0, 3, 0x78, 1, 0, 1, 0xc2));
    }

    @Test
    void rejectsIncompleteProloguesAndUnsupportedFrameEvidence() {
        assertNull(read(0, 0, 0x42));
        assertNull(read(4));
        assertNull(read(4, 0, 0x42));
        assertNull(read(4, 4, 0x11, 0, 0, 0, 0));
        assertNull(read(4, 4, 0x11, 1, 0));
        assertNull(read(4, 4, 0x11, 0, 0, 0, 0x80));
        assertNull(read(4, 4, 0x58, 1, 0, 1, 0xc2));
        assertNull(read(4, 4, 0x68, 1, 0, 3, 0x68, 2, 0, 1, 0xc2));
        assertNull(read(4, 4, 0x69, 16, 0));
        assertNull(read(4, 4, 0x68, 0, 0));
    }

    private static WindowsAmd64UnwindInfo read(int prologue, int... codes) {
        int count = codes.length / 2;
        var record = ByteBuffer.allocate(4 + (count + (count & 1)) * 2);
        record.put((byte) 1).put((byte) prologue).put((byte) count).put((byte) 0);
        for (var code : codes) record.put((byte) code);
        record.rewind();
        return WindowsAmd64UnwindInfo.read(record);
    }

    private static ByteBuffer bytes(int... values) {
        var record = ByteBuffer.allocate(values.length);
        for (var value : values) record.put((byte) value);
        return record.rewind();
    }
}
