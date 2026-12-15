package ghidradwarfforge.validation;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;

/**
 * The export check's FDE overlap test within the heap its task allows. A million adjacent one-byte FDEs in .text
 * make a 24 MB .debug_frame. The check must accept them, then find one overlap, without exhausting the heap.
 */
public final class DwarfFrameMemorySmoke {
    private static final int FDES = 1_000_000;
    private static final long TEXT = 0x10000;
    private static final int CIE_BYTES = 16;
    private static final int FDE_BYTES = 24;

    private DwarfFrameMemorySmoke() { }

    public static void main(String[] args) throws IOException {
        var code = new DwarfAddressSpace(8, List.of(new DwarfAddressSpace.Section(TEXT, FDES, true)));
        byte[] section = debugFrame();
        var result = verify(section, code);
        require(result.count() == FDES + 1L, "counted " + result.count() + " frame records");
        // Move the middle FDE onto its predecessor's byte.
        int middle = FDES / 2;
        long shared = TEXT + middle - 1;
        ByteBuffer.wrap(section).order(ByteOrder.LITTLE_ENDIAN).putLong(CIE_BYTES + middle * FDE_BYTES + 8, shared);
        try {
            verify(section, code);
            throw new AssertionError("accepted overlapping FDEs");
        }
        catch (IOException expected) {
            String reason = "overlapping FDE ranges in .debug_frame at 0x" + Long.toHexString(shared);
            require(reason.equals(expected.getMessage()), "unexpected diagnostic: " + expected.getMessage());
        }
        System.out.println("java-dwarf-frame-memory=PASS fdes=" + FDES + " heap=" +
            (Runtime.getRuntime().maxMemory() >> 20) + "MiB");
    }

    private static DwarfFrames.Result verify(byte[] section, DwarfAddressSpace code) throws IOException {
        return DwarfFrames.verify(Map.of(".debug_frame", new DwarfInput(".debug_frame", section, ByteOrder.LITTLE_ENDIAN)),
            Map.of(), 8, 62, false, code);
    }

    /** A version 1 CIE padded to sixteen bytes, then adjacent one-byte FDEs across .text. */
    private static byte[] debugFrame() {
        var bytes = ByteBuffer.allocate(CIE_BYTES + FDES * FDE_BYTES).order(ByteOrder.LITTLE_ENDIAN);
        bytes.putInt(12).putInt(0xffff_ffff).put((byte) 1).put((byte) 0).put((byte) 1).put((byte) 0x78)
            .put((byte) 16).putShort((short) 0).put((byte) 0);
        for (int index = 0; index < FDES; index++) {
            bytes.putInt(20).putInt(0).putLong(TEXT + index).putLong(1);
        }
        return bytes.array();
    }

    private static void require(boolean condition, String failure) {
        if (!condition) throw new AssertionError(failure);
    }
}
