package ghidradwarfforge.pe;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidradwarfforge.AddressNormalizer;

/** Checks CodeView memory addresses against the original section table, including rebased programs. */
final class PeSectionMappingTest {
    @TempDir Path tmp;

    private PeImage read(ByteBuffer image) throws Exception {
        Path path = Files.write(tmp.resolve("sections.exe"), image.array());
        return PeImage.read(path, () -> false);
    }

    @Test
    void mapsRebasedPreferredAddressesAndRequiresTheWholeInterval() throws Exception {
        for (boolean wide : new boolean[] {false, true}) {
            PeImage pe = read(PeImageTest.fixture(wide, true));
            long preferred = pe.preferredImageBase();
            long ghidraBase = wide ? 0x180000000L : 0x00400000L;
            long delta = AddressNormalizer.rebaseDelta(ghidraBase, preferred);
            long address = AddressNormalizer.toPreferredAddress(ghidraBase + 0x1020, delta, wide ? 64 : 32);
            assertEquals(preferred + 0x1020, address);
            assertEquals(Optional.of(new PeImage.SectionAddress(1, 0x20)), pe.locate(address, 0x140));
            assertTrue(pe.locate(address, 0x141).isEmpty());
            assertTrue(pe.locate(address, 0).isEmpty());
            assertTrue(pe.locate(address, Long.MAX_VALUE).isEmpty());
            assertTrue(pe.locate(ghidraBase + 0x1020, 1).isEmpty());
            assertTrue(pe.locate(preferred + 0x80, 1).isEmpty()); // headers
            assertTrue(pe.locate(preferred + 0x1160, 1).isEmpty()); // file alignment padding
            assertTrue(pe.locate(preferred + 0x1800, 1).isEmpty()); // gap
            assertEquals(Optional.of(new PeImage.SectionAddress(2, 0xff)), pe.locate(preferred + 0x20ff, 1));
            assertTrue(pe.locate(preferred + 0x2100, 1).isEmpty()); // end of virtual zero-fill
            assertTrue(pe.locate(preferred - 1, 1).isEmpty());
        }
    }

    @Test
    void preservesCoffOrderAndUnsignedAddressesAtTheTopOfTheAddressSpace() throws Exception {
        ByteBuffer image = PeImageTest.fixture(true, true);
        int optional = image.getInt(60) + 24;
        int table = optional + 240;
        long base = -0x3000L;
        image.putLong(optional + 24, base);
        // The zero-fill section precedes the debug directory in COFF order and ends at the final address.
        byte[] first = new byte[40];
        byte[] second = new byte[40];
        image.get(table, first).get(table + 40, second);
        image.put(table, second).put(table + 40, first).putInt(table + 8, 0x1000);
        PeImage pe = read(image);
        assertEquals(Optional.of(new PeImage.SectionAddress(1, 0xfff)), pe.locate(-1L, 1));
        assertEquals(Optional.of(new PeImage.SectionAddress(1, 0)), pe.locate(base + 0x2000, 0x1000));
        assertEquals(Optional.of(new PeImage.SectionAddress(2, 0x20)), pe.locate(base + 0x1020, 1));
        assertTrue(pe.locate(-1L, 2).isEmpty());
        assertTrue(pe.locate(0L, 1).isEmpty());
    }
}
