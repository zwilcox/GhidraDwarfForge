package ghidradwarfforge.targets;

import ghidradwarfforge.pe.PeImage;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

final class WindowsI386InputTest {
    @TempDir Path directory;
    private static final int OPTIONAL = 0x98;
    private static final int DIRECTORY = OPTIONAL + 96 + 5 * 8;
    private static final long BASE = 0x400000;

    private static ByteBuffer fixture() {
        var pe = ByteBuffer.allocate(0x800).order(ByteOrder.LITTLE_ENDIAN);
        pe.putShort(0, (short) 0x5a4d).putInt(60, 0x80).putInt(0x80, 0x4550)
            .putShort(0x84, (short) 0x14c).putShort(0x86, (short) 3).putShort(0x94, (short) 224);
        pe.putShort(OPTIONAL, (short) 0x10b).putInt(OPTIONAL + 28, (int) BASE)
            .putInt(OPTIONAL + 56, 0x4000).putInt(OPTIONAL + 60, 0x200).putInt(OPTIONAL + 92, 16);
        pe.putInt(DIRECTORY, 0x3000).putInt(DIRECTORY + 4, 12);
        for (int section = 0; section < 3; section++) {
            int header = OPTIONAL + 224 + section * 40;
            pe.putInt(header + 8, 0x180).putInt(header + 12, (section + 1) * 0x1000)
                .putInt(header + 16, 0x100).putInt(header + 20, (section + 1) * 0x200)
                .putInt(header + 36, section == 0 ? 0x60000020 : section == 1 ? 0xc0000040 : 0x40000040);
        }
        pe.put(0x210, (byte) 0xa3).putInt(0x211, (int) BASE + 0x2000);
        pe.putInt(0x600, 0x1000).putInt(0x604, 12).putShort(0x608, (short) 0x3011);
        return pe;
    }

    private interface Check { void run(WindowsI386Input input) throws IOException; }

    private void check(ByteBuffer fixture, Check check) throws IOException {
        check(fixture, () -> false, check);
    }

    private void check(ByteBuffer fixture, BooleanSupplier cancelled, Check check) throws IOException {
        Path file = Files.createTempFile(directory, "original", ".exe");
        Files.write(file, fixture.array());
        var image = PeImage.read(file, () -> false);
        try (var channel = FileChannel.open(file)) {
            check.run(new WindowsI386Input(image, channel, cancelled));
        }
        finally {
            assertArrayEquals(fixture.array(), Files.readAllBytes(file));
        }
    }

    @Test
    void acceptsOnlyTheLoaderAdjustedAbsoluteWordAndOriginalInstructionBytes() throws IOException {
        check(fixture(), input -> {
            var original = HexFormat.of().parseHex("a300204000");
            assertEquals(BASE + 0x2000, assertDoesNotThrow(() -> input.verify(BASE + 0x1010, original, 0)));
            var rebased = HexFormat.of().parseHex("a300205000");
            assertEquals(BASE + 0x102000, assertDoesNotThrow(() -> input.verify(BASE + 0x1010, rebased, 0x100000)));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1010, original, 0x100000));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1010,
                HexFormat.of().parseHex("a100204000"), 0));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1012, new byte[]{0x20}, 0));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x2000, new byte[]{0}, 0));
            assertThrows(IOException.class, () -> input.verify(BASE + 0x1110, new byte[]{0}, 0));
        });
    }

    @Test
    void rejectsAmbiguousOrAbsentRelocationsAndWritesIntoCode() throws IOException {
        var missing = fixture().putLong(DIRECTORY, 0);
        check(missing, input -> assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1010,
            HexFormat.of().parseHex("a300204000"), 0)));
        var fixed = fixture().putLong(DIRECTORY, 0).putShort(0x96, (short) 1);
        check(fixed, input -> assertEquals(BASE + 0x2000, input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300204000"), 0)));
        assertThrows(IllegalArgumentException.class, () -> check(fixture().putShort(0x60a, (short) 0x3012), input -> {}));
        assertThrows(IllegalArgumentException.class, () -> check(fixture().putShort(0x608, (short) 0xa011), input -> {}));
        assertThrows(IllegalArgumentException.class, () -> check(fixture().putInt(0x604, 32), input -> {}));
        check(fixture().putInt(0x211, (int) BASE + 0x1000), input ->
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300104000"), 0)));
    }

    @Test
    void rejectsIncompleteOrOutOfBoundsRelocationsBeforeDecodingInstructions() {
        for (var invalid : new ByteBuffer[] {
                fixture().putShort(0x96, (short) 1),
                fixture().putInt(DIRECTORY, 0),
                fixture().putInt(DIRECTORY + 4, 0),
                fixture().putInt(DIRECTORY + 4, 0x1000001),
                fixture().putInt(DIRECTORY + 4, 16),
                fixture().putInt(0x600, 0x1001),
                fixture().putInt(0x604, 4),
                fixture().putInt(0x604, 10),
                fixture().putInt(0x600, 0x4000) }) {
            assertThrows(IllegalArgumentException.class, () -> check(invalid,
                input -> fail("Malformed metadata must fail before instruction verification")));
        }
        assertThrows(IOException.class, () -> check(fixture().putInt(DIRECTORY, 0x4000),
            input -> fail("Out-of-image metadata must fail before instruction verification")));
        assertThrows(CancellationException.class, () -> check(fixture(), () -> true,
            input -> fail("Cancellation must stop relocation scanning")));
    }

    @Test
    void checksOnlyDeclaredRelocationsAndCompleteInstructions() throws IOException {
        var fixed = fixture().putInt(OPTIONAL + 92, 5).putShort(0x96, (short) 1);
        check(fixed, input -> assertEquals(BASE + 0x2000,
            input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300204000"), 0)));
        check(fixture().put(0x220, (byte) 0x90), input -> {
            assertEquals(-1, input.verify(BASE + 0x1020, new byte[] { (byte) 0x90 }, 0x100000));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1020, new byte[0], 0));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x1020, new byte[16], 0));
            assertThrows(IllegalArgumentException.class, () -> input.verify(BASE + 0x4000, new byte[] { 0 }, 0));
        });
        var overlapping = fixture().putShort(0x608, (short) 0x300e).putShort(0x60a, (short) 0x3012);
        for (var ambiguous : new ByteBuffer[] { overlapping, fixture().putShort(0x608, (short) 0x3010) }) {
            check(ambiguous, input -> assertThrows(IllegalArgumentException.class, () ->
                input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300204000"), 0)));
        }
    }

    @Test
    void distinguishesReadOnlyDataFromWritableAndUnmappedOperands() throws IOException {
        check(fixture().put(0x210, (byte) 0xa1).putInt(0x211, (int) BASE + 0x3000), input ->
            assertEquals(BASE + 0x3000, input.verify(BASE + 0x1010, HexFormat.of().parseHex("a100304000"), 0)));
        check(fixture().putInt(0x211, (int) BASE + 0x3000), input ->
            assertThrows(IllegalArgumentException.class, () ->
                input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300304000"), 0)));
        check(fixture().putInt(0x211, (int) BASE + 0x4000), input ->
            assertThrows(IllegalArgumentException.class, () ->
                input.verify(BASE + 0x1010, HexFormat.of().parseHex("a300404000"), 0)));
    }

    @Test
    void rejectsIncompleteIntervalsInOriginalImageCoordinates() throws IOException {
        var original = fixture().array();
        Path file = directory.resolve("bounded.exe");
        Files.write(file, original);
        var image = PeImage.read(file, () -> false);
        try (var channel = FileChannel.open(file)) {
            assertArrayEquals(HexFormat.of().parseHex("a300204000"), image.readImageBytes(channel, 0x1010, 5).array());
            assertEquals("PE byte interval is outside the original image", assertThrows(IOException.class,
                () -> image.readImageBytes(channel, -1, 1)).getMessage());
            assertEquals("PE byte interval is outside the original image", assertThrows(IOException.class,
                () -> image.readImageBytes(channel, 0x1010, 0)).getMessage());
            assertEquals("PE byte interval is outside the original image", assertThrows(IOException.class,
                () -> image.readImageBytes(channel, 0x3fff, 2)).getMessage());
        }
        assertArrayEquals(original, Files.readAllBytes(file));
    }
}
