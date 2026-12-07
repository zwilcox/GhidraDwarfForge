package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CancellationException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PeExportNamesTest {
    private static ByteBuffer directory() {
        var b = ByteBuffer.allocate(160).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(20, 3).putInt(24, 3).putInt(28, 0x2030).putInt(32, 0x2040).putInt(36, 0x2050);
        b.putInt(0x30, 0x4000).putInt(0x34, 0x2070).putInt(0x38, 0x4100);
        b.putInt(0x40, 0x2060).putInt(0x44, 0x2078).putInt(0x48, 0x2080);
        b.putShort(0x50, (short) 2).putShort(0x52, (short) 0).putShort(0x54, (short) 1);
        b.put(0x60, "?one@Ns@@".getBytes(StandardCharsets.US_ASCII));
        b.put(0x78, "two".getBytes(StandardCharsets.US_ASCII));
        b.put(0x80, "other".getBytes(StandardCharsets.US_ASCII));
        return b;
    }

    @Test
    void namesFollowTheirOrdinalsAndForwardersHaveNoLocalAddress() throws Exception {
        assertEquals(List.of(new PeExportNames.Entry("?one@Ns@@", 0x4100), new PeExportNames.Entry("two", 0x4000)),
            PeExportNames.decode(directory(), 0x2000, () -> false));
        assertThrows(CancellationException.class, () -> PeExportNames.decode(directory(), 0x2000, () -> true));
    }

    @Test
    void invalidTableBoundsOrdinalsAndNameTerminatorsAreRejected() {
        assertThrows(IOException.class, () -> PeExportNames.decode(directory().putInt(32, 0x1fff), 0x2000, () -> false));
        assertThrows(IOException.class, () -> PeExportNames.decode(directory().putInt(28, 0x2098), 0x2000, () -> false));
        assertThrows(IOException.class, () -> PeExportNames.decode(directory().putShort(0x50, (short) 3), 0x2000, () -> false));
        var incomplete = directory().putInt(0x40, 0x209f).put(159, (byte) 'X');
        assertThrows(IOException.class, () -> PeExportNames.decode(incomplete, 0x2000, () -> false));
    }
}
