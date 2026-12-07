package ghidradwarfforge.pe;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.Consumer;

import ghidradwarfforge.output.FileDigests;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PeImageTest {
    private static final int PE = 0x80;
    private static final int OPT = PE + 24;
    private static final int DIRECTORY = OPT + 96 + 6 * 8;
    private static final int TABLE = OPT + 224;
    private static final int DEBUG = 0x200;
    private static final int PAYLOAD = 0x278;
    private static final byte[] GUID = HexFormat.of().parseHex("443322116655887799aabbccddeeff00");
    private static final byte[] PATH = "C:\\build\\renamed.pdb".getBytes(StandardCharsets.US_ASCII);

    @TempDir Path tmp;

    static ByteBuffer fixture(boolean wide, boolean rsds) {
        ByteBuffer b = ByteBuffer.allocate(0x500).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(0, (short) 0x5a4d).putInt(60, PE).putInt(PE, 0x4550);
        int optionalSize = wide ? 240 : 224;
        b.putShort(PE + 4, (short) (wide ? 0x8664 : 0x014c)).putShort(PE + 6, (short) 2);
        b.putInt(PE + 8, 0xbeefcafe).putShort(PE + 20, (short) optionalSize);
        b.putShort(OPT, (short) (wide ? 0x20b : 0x10b));
        if (wide) b.putLong(OPT + 24, 0x140000000L);
        else b.putInt(OPT + 28, 0xc0000000);
        int dirs = wide ? 112 : 96;
        b.putInt(OPT + 32, 0x1000).putInt(OPT + 36, 0x200);
        b.putInt(OPT + 56, 0x3000).putInt(OPT + 60, 0x200).putInt(OPT + dirs - 4, 16);
        b.putInt(OPT + dirs + 6 * 8, 0x1000).putInt(OPT + dirs + 6 * 8 + 4, 28);
        int table = OPT + optionalSize;
        b.put(table, ".rdata".getBytes(StandardCharsets.US_ASCII));
        b.putInt(table + 8, 0x160).putInt(table + 12, 0x1000).putInt(table + 16, 0x200);
        b.putInt(table + 20, 0x200).putInt(table + 36, 0x40000040);
        b.put(table + 40, ".bss".getBytes(StandardCharsets.US_ASCII));
        b.putInt(table + 48, 0x100).putInt(table + 52, 0x2000);
        b.putInt(DEBUG + 12, 2).putInt(DEBUG + 16, (rsds ? 24 : 16) + PATH.length + 1);
        b.putInt(DEBUG + 20, 0x1078).putInt(DEBUG + 24, PAYLOAD);
        if (rsds) {
            b.putInt(PAYLOAD, 0x53445352).put(PAYLOAD + 4, GUID);
            b.putInt(PAYLOAD + 20, 0x80000000).put(PAYLOAD + 24, PATH);
        }
        else {
            b.putInt(PAYLOAD, 0x3031424e).putInt(PAYLOAD + 8, 0xfeedcafe);
            b.putInt(PAYLOAD + 12, 0x80000001).put(PAYLOAD + 16, PATH);
        }
        return b;
    }

    private Path save(ByteBuffer fixture) throws IOException {
        return Files.write(tmp.resolve("sample.exe"), fixture.array());
    }

    private PeImage read(ByteBuffer fixture) throws IOException {
        return PeImage.read(save(fixture), () -> false);
    }

    @Test
    void readsPe32AndPe32PlusWithBothPdbFormatsWithoutChangingInput() throws Exception {
        for (boolean wide : new boolean[]{false, true}) {
            for (boolean rsds : new boolean[]{false, true}) {
                ByteBuffer b = fixture(wide, rsds);
                byte[] before = b.array().clone();
                Path input = save(b);
                PeImage pe = assertDoesNotThrow(() -> PeImage.read(input, () -> false),
                    "PE headers with unsigned CodeView fields must be readable");
                assertArrayEquals(before, Files.readAllBytes(input));
                assertEquals(wide, pe.is64Bit());
                assertEquals(wide ? 0x8664 : 0x014c, pe.machine());
                assertEquals(wide ? 0x140000000L : 0xc0000000L, pe.preferredImageBase());
                assertEquals(0x3000, pe.imageSize());
                assertEquals(2, pe.sections().size());
                PeImage.Section section = pe.sections().get(0);
                assertEquals(1, section.number());
                assertEquals(0x1000, section.rva());
                assertEquals(0x160, section.virtualExtent());
                assertEquals(0x200, section.rawSize());
                assertEquals(0x200, section.rawOffset());
                assertEquals(2, pe.sections().get(1).number());
                int table = OPT + (wide ? 240 : 224);
                byte[] originalHeader = Arrays.copyOfRange(before, table, table + 40);
                section.headerBytes()[0] = 0;
                assertArrayEquals(originalHeader, section.headerBytes());
                var id = pe.identity();
                assertEquals(rsds ? PeImage.IdentitySource.RSDS : PeImage.IdentitySource.NB10, id.source());
                assertEquals(rsds ? 0x80000000L : 0x80000001L, id.age());
                assertEquals(rsds ? 0xbeefcafeL : 0xfeedcafeL, id.signature());
                byte[] expectedGuid = rsds ? GUID : Arrays.copyOf(MessageDigest.getInstance("SHA-256").digest(before), 16);
                id.guidWireBytes()[0] ^= 1;
                id.recordedPathBytes()[0] ^= 1;
                assertArrayEquals(expectedGuid, id.guidWireBytes());
                assertArrayEquals(PATH, id.recordedPathBytes());
            }
        }
    }

    @Test
    void derivesUnmatchedIdentityFromTheEntireFile() throws Exception {
        ByteBuffer b = fixture(false, true);
        b.putLong(DIRECTORY, 0L);
        for (int n = 0; n < 2; n++) {
            b.put(0x4ff, (byte) n);
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(b.array());
            var id = read(b).identity();
            assertEquals(PeImage.IdentitySource.IMAGE_SHA256, id.source());
            assertArrayEquals(Arrays.copyOf(hash, 16), id.guidWireBytes());
            assertEquals(Integer.toUnsignedLong(ByteBuffer.wrap(hash).order(ByteOrder.LITTLE_ENDIAN).getInt(16)),
                id.signature());
            assertEquals(1, id.age());
            assertArrayEquals(new byte[0], id.recordedPathBytes());
        }
        b.putInt(OPT + 92, 6);
        b.putInt(DIRECTORY, -1);
        assertEquals(PeImage.IdentitySource.IMAGE_SHA256, read(b).identity().source());
        b.putInt(OPT + 92, 16).putInt(DIRECTORY, 0x1000).putInt(DIRECTORY + 4, 28);
        b.putInt(DEBUG + 12, 16); // IMAGE_DEBUG_TYPE_REPRO alone has no PDB identity.
        assertEquals(PeImage.IdentitySource.IMAGE_SHA256, read(b).identity().source());
    }

    @Test
    void readsFileOnlyAndHeaderBackedDebugData() throws Exception {
        var b = fixture(false, true);
        System.arraycopy(b.array(), PAYLOAD, b.array(), 0x410, b.getInt(DEBUG + 16));
        b.putInt(DEBUG + 20, 0).putInt(DEBUG + 24, 0x410);
        assertArrayEquals(GUID, read(b).identity().guidWireBytes());
        int headerLocation = 0x1d0;
        System.arraycopy(b.array(), DEBUG, b.array(), headerLocation, 28);
        b.putInt(DIRECTORY, headerLocation);
        assertArrayEquals(PATH, read(b).identity().recordedPathBytes());
    }

    @Test
    void resolvesRvaOnlyDebugDataAfterAnEmptySection() throws Exception {
        var b = fixture(false, true);
        byte[] fileBacked = Arrays.copyOfRange(b.array(), TABLE, TABLE + 40);
        b.put(TABLE, new byte[40]).put(TABLE + 40, fileBacked);
        b.putInt(DEBUG + 24, 0);
        var image = read(b);
        assertEquals(0, image.sections().getFirst().virtualExtent());
        assertEquals(2, image.sections().get(1).number());
        assertArrayEquals(GUID, image.identity().guidWireBytes());
    }

    @Test
    void duplicateRecordsMustAgreeOnIdentityAndPath() throws Exception {
        var b = fixture(false, true);
        b.putInt(DIRECTORY + 4, 56);
        System.arraycopy(b.array(), DEBUG, b.array(), DEBUG + 28, 28);
        assertArrayEquals(GUID, read(b).identity().guidWireBytes());
        System.arraycopy(b.array(), PAYLOAD, b.array(), 0x300, b.getInt(DEBUG + 16));
        b.putInt(DEBUG + 28 + 20, 0x1100).putInt(DEBUG + 28 + 24, 0x300);
        for (int offset : new int[]{4, 20, 24}) {
            byte v = b.get(0x300 + offset);
            b.put(0x300 + offset, (byte) (v ^ 1));
            assertThrows(IOException.class, () -> read(b));
            b.put(0x300 + offset, v);
        }
    }

    @Test
    void rejectsMixedCodeViewKindsAndDifferentNb10Signatures() throws Exception {
        for (boolean mixedKinds : new boolean[]{false, true}) {
            var b = fixture(false, mixedKinds);
            var legacy = fixture(false, false);
            int size = legacy.getInt(DEBUG + 16);
            b.putInt(DIRECTORY + 4, 56);
            b.putInt(DEBUG + 28 + 12, 2).putInt(DEBUG + 28 + 16, size);
            b.putInt(DEBUG + 28 + 20, 0x1100).putInt(DEBUG + 28 + 24, 0x300);
            b.put(0x300, legacy.array(), PAYLOAD, size).putInt(0x300 + 8, 0xabcdef10);
            var error = assertThrows(IOException.class, () -> read(b));
            assertEquals("Conflicting PE CodeView records", error.getMessage());
        }
    }

    @Test
    void truncationFailsWithAnInputDiagnosticAtEachHeaderBoundary() throws Exception {
        ByteBuffer original = fixture(false, true);
        for (int size : new int[]{0, 1, 63, PE + 3, OPT - 1, TABLE - 1, TABLE + 79, DEBUG + 27, PAYLOAD}) {
            Path input = Files.write(tmp.resolve("short.exe"), Arrays.copyOf(original.array(), size));
            assertThrows(IOException.class, () -> PeImage.read(input, () -> false));
        }
    }

    @Test
    void preservesCodeViewIdentityWhenOnlyTheTerminatingNulFollowsTheHeader() throws Exception {
        for (boolean rsds : new boolean[]{true, false}) {
            var b = fixture(true, rsds);
            int start = rsds ? 24 : 16;
            b.putInt(DEBUG + 16, start + 1).put(PAYLOAD + start, (byte) 0);
            var id = assertDoesNotThrow(() -> read(b)).identity();
            assertEquals(rsds ? PeImage.IdentitySource.RSDS : PeImage.IdentitySource.NB10, id.source());
            assertEquals(rsds ? 0x80000000L : 0x80000001L, id.age());
            assertEquals(rsds ? 0xbeefcafeL : 0xfeedcafeL, id.signature());
            if (rsds) assertArrayEquals(GUID, id.guidWireBytes());
            assertArrayEquals(new byte[0], id.recordedPathBytes());
            b.putInt(DEBUG + 16, start);
            assertThrows(IOException.class, () -> read(b));
        }
    }

    private void rejects(Consumer<ByteBuffer> change) {
        var b = fixture(false, true);
        change.accept(b);
        assertThrows(IOException.class, () -> read(b));
    }

    @Test
    void rejectsDamagedHeadersAndInvalidOrAmbiguousMetadataExtents() {
        rejects(b -> b.put(0, (byte) 0));
        rejects(b -> b.putInt(60, 0xfffffff0));
        rejects(b -> b.putInt(60, 16));
        rejects(b -> b.putInt(PE, 0));
        rejects(b -> b.putShort(PE + 20, (short) 1));
        rejects(b -> b.putShort(PE + 20, (short) 90));
        rejects(b -> b.putShort(OPT, (short) 0x107));
        rejects(b -> b.putInt(OPT + 92, 17));
        rejects(b -> b.putInt(OPT + 60, TABLE + 79));
        rejects(b -> b.putInt(OPT + 28, 0xfffff000));
        rejects(b -> b.putInt(TABLE + 52, 0x1000));
        rejects(b -> b.putInt(TABLE + 12, 0x100));
        rejects(b -> b.putInt(TABLE + 12, 0xfffff000));
        rejects(b -> b.putInt(TABLE + 20, 0x401));
        rejects(b -> b.putInt(DIRECTORY + 4, 29));
        rejects(b -> b.putInt(DIRECTORY, 0));
        rejects(b -> b.putInt(DIRECTORY, 0x2000)); // .bss has no file bytes.
        rejects(b -> b.putInt(DIRECTORY, 0x1150)); // Extends into raw alignment padding.
        rejects(b -> b.putInt(DEBUG + 24, PAYLOAD + 1));
        rejects(b -> b.putInt(DEBUG + 20, 0).putInt(DEBUG + 24, 0x4ff));
        rejects(b -> b.putInt(DEBUG + 16, 3));
        rejects(b -> b.putInt(DEBUG + 16, 21));
        rejects(b -> b.putInt(PAYLOAD, 0));
        rejects(b -> b.putInt(DEBUG + 16, 24 + PATH.length));
        rejects(b -> b.putInt(DEBUG + 16, 24));
    }

    @Test
    void rejectsInconsistentHeaderAndDirectoryBounds() {
        rejects(b -> b.putShort(PE + 6, (short) 97));
        rejects(b -> b.putInt(OPT + 56, 0));
        rejects(b -> b.putInt(OPT + 60, 0x501));
        rejects(b -> b.putInt(TABLE + 20, 0x1ff));
        rejects(b -> b.putInt(DIRECTORY + 4, 0));
        rejects(b -> b.putInt(DIRECTORY + 4, 28 * 65_537));
        rejects(b -> b.putInt(DEBUG + 20, 0).putInt(DEBUG + 24, 0));
    }

    @Test
    void rejectsAnExplicitlyTerminatedNb10NamePastThePathLimit() throws Exception {
        var b = ByteBuffer.allocate(0x12000).order(ByteOrder.LITTLE_ENDIAN);
        b.put(0, fixture(false, false).array());
        b.putInt(OPT + 56, 0x20000);
        b.putInt(TABLE + 8, 0x11000).putInt(TABLE + 16, 0x11000);
        b.putInt(TABLE + 48, 0);
        Arrays.fill(b.array(), PAYLOAD + 16, PAYLOAD + 16 + 65_537, (byte) 'a');
        b.putInt(DEBUG + 16, 16 + 65_537 + 1);
        var error = assertThrows(IOException.class, () -> read(b));
        assertEquals("Unterminated or oversized CodeView PDB path", error.getMessage());
    }

    @Test
    void publicPeFieldValuesRequireCompleteIdentityAndOriginalSectionHeaders() {
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Section(0, new byte[40]));
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Section(97, new byte[40]));
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Section(1, null));
        var kind = PeImage.IdentitySource.RSDS;
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(null, GUID, 0, 1, PATH));
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(kind, null, 0, 1, PATH));
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(kind, new byte[15], 0, 1, PATH));
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(kind, GUID, 0, 1, null));
    }

    @Test
    void readsLastAddressAtTargetWidthAndHonorsCancellationAndFileIdentity() throws Exception {
        var wide = fixture(true, true);
        wide.putLong(OPT + 24, -0x3000L);
        assertEquals(-0x3000L, read(wide).preferredImageBase());
        wide.putLong(OPT + 24, -0x2fffL);
        assertThrows(IOException.class, () -> read(wide));
        var b = fixture(false, true);
        b.putInt(TABLE + 8, 0);
        assertEquals(0x200, read(b).sections().get(0).virtualExtent());
        Path path = save(b);
        var observed = FileDigests.observe(path, () -> false);
        assertThrows(CancellationException.class, () -> PeImage.readObserved(observed, () -> true));
        Files.write(path, new byte[]{0});
        assertThrows(IOException.class, () -> PeImage.readObserved(observed, () -> false));
    }
}
