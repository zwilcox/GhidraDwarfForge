package ghidradwarfforge.pe;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The original PE fields and file-backed bytes that the Microsoft class and image-store evidence reads. */
class PeImageEvidenceTest {
    private static final int PE = 0x80;
    private static final int OPT = PE + 24;
    private static final int DIRECTORIES = OPT + 112;
    private static final int SECTIONS = OPT + 240;
    private static final int EXPORTS = 0x300; // RVA 0x1100 in .rdata

    @TempDir Path tmp;

    private static ByteBuffer withExports() {
        var b = PeImageTest.fixture(true, true);
        b.putInt(DIRECTORIES, 0x1100).putInt(DIRECTORIES + 4, 0x50);
        b.putInt(EXPORTS + 20, 1).putInt(EXPORTS + 24, 1).putInt(EXPORTS + 28, 0x1130).putInt(EXPORTS + 32, 0x1134)
            .putInt(EXPORTS + 36, 0x1138);
        b.putInt(EXPORTS + 0x30, 0x2010).putInt(EXPORTS + 0x34, 0x1140);
        b.put(EXPORTS + 0x40, "?f@@YAXXZ".getBytes(StandardCharsets.US_ASCII));
        return b;
    }

    private Path save(ByteBuffer fixture) throws IOException {
        return Files.write(tmp.resolve("sample.exe"), fixture.array());
    }

    private PeImage read(ByteBuffer fixture) throws IOException {
        return PeImage.read(save(fixture), () -> false);
    }

    @Test
    void readsTheSubsystemSectionWritabilityAndRelocationDirectory() throws Exception {
        var image = read(PeImageTest.fixture(true, true));
        assertFalse(image.usesWindowsUserSubsystem());
        assertFalse(image.sections().getFirst().isWritable());
        assertEquals(new PeImage.BaseRelocations(0, 0, false), image.baseRelocations());
        for (int subsystem : new int[] { 2, 3 }) {
            assertTrue(read(PeImageTest.fixture(true, true).putShort(OPT + 68, (short) subsystem)).usesWindowsUserSubsystem());
        }
        assertFalse(read(PeImageTest.fixture(true, true).putShort(OPT + 68, (short) 1)).usesWindowsUserSubsystem());
        var writable = PeImageTest.fixture(true, true).putInt(SECTIONS + 36, 0xc0000040);
        assertTrue(read(writable).sections().getFirst().isWritable());

        var relocated = PeImageTest.fixture(true, true).putInt(DIRECTORIES + 40, 0x1150).putInt(DIRECTORIES + 44, 0x10);
        relocated.putShort(PE + 22, (short) (relocated.getShort(PE + 22) | 1));
        assertEquals(new PeImage.BaseRelocations(0x1150, 0x10, true), read(relocated).baseRelocations());
        // Five directories end before the relocation entry, which then reads as absent.
        var fewer = PeImageTest.fixture(true, true).putInt(DIRECTORIES - 4, 5).putInt(DIRECTORIES + 40, 0x1150)
            .putInt(DIRECTORIES + 44, 0x10);
        assertEquals(new PeImage.BaseRelocations(0, 0, false), read(fewer).baseRelocations());
    }

    @Test
    void readsOnlyCompleteFileBackedIntervalsInsideTheImage() throws Exception {
        var path = save(PeImageTest.fixture(true, true));
        var image = PeImage.read(path, () -> false);
        try (var channel = FileChannel.open(path)) {
            assertEquals(0x53445352, image.readImageBytes(channel, 0x1078, 4).getInt(0));
            for (long[] interval : new long[][] { { -1, 4 }, { 0x1078, 0 }, { 0x3000, 1 }, { 0x2fff, 2 } }) {
                assertThrows(IOException.class, () -> image.readImageBytes(channel, interval[0], (int) interval[1]));
            }
        }
    }

    @Test
    void readsNamedExportsOnlyFromACompleteExportDirectory() throws Exception {
        var path = save(withExports());
        try (var channel = FileChannel.open(path)) {
            assertEquals(List.of(new PeExportNames.Entry("?f@@YAXXZ", 0x2010)),
                PeImage.read(path, () -> false).namedExports(channel, () -> false));
        }
        var none = save(PeImageTest.fixture(true, true));
        try (var channel = FileChannel.open(none)) {
            assertEquals(List.of(), PeImage.read(none, () -> false).namedExports(channel, () -> false));
        }
        for (long[] directory : new long[][] { { 0, 0x50 }, { 0x1100, 39 }, { 0x1100, 16 * 1024 * 1024 + 1 } }) {
            var damaged = save(withExports().putInt(DIRECTORIES, (int) directory[0]).putInt(DIRECTORIES + 4, (int) directory[1]));
            var image = PeImage.read(damaged, () -> false);
            try (var channel = FileChannel.open(damaged)) {
                assertThrows(IOException.class, () -> image.namedExports(channel, () -> false));
            }
        }
    }
}
