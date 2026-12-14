package ghidradwarfforge.targets;

import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class WindowsImageStoresTest {
    private static WindowsImageStores.Store mov(long pc, String bytes) {
        return WindowsImageStores.x64(pc, HexFormat.of().parseHex(bytes));
    }

    @Test
    void readsTheTwoOriginalMsvcX64StoresAndSignedDisplacements() {
        assertEquals(new WindowsImageStores.Store(0x4148, 8), mov(0x100e, "48890533310000"));
        assertEquals(new WindowsImageStores.Store(0x4140, 4), mov(0x1019, "890521310000"));
        assertEquals(new WindowsImageStores.Store(0x1000, 8), mov(0x2000, "4c8905f9efffff"));
        assertNull(mov(0x2000, "65890500000000"));
        assertNull(mov(0x2000, "67890500000000"));
        assertNull(mov(0x2000, "48890100000000"));
        assertNull(mov(0xfffffff8L, "48890500000000"));
        assertNull(mov(0x2000, "8905000000"));
        assertNull(mov(0x2000, "4889050000000090"));
        // RIP + 7 - 24 is one byte below the image base. RIP + 7 - 23 is the base itself.
        assertNull(mov(0x10, "488905e8ffffff"));
        assertEquals(new WindowsImageStores.Store(0, 8), mov(0x10, "488905e9ffffff"));
    }

    @Test
    void omitsAnArm64StoreBelowTheImageBase() {
        var pages = new WindowsImageStores.Arm64Pages();
        pages.step(0x1000, 0xb0ffffe9); // ADRP X9, -3 pages
        assertNull(pages.step(0x1004, 0xf900a528));
    }

    @Test
    void readsBothOriginalMsvcArm64StoresAcrossAnIndependentLoad() {
        var pages = new WindowsImageStores.Arm64Pages();
        assertNull(pages.step(0x100c, 0xf0000009));
        assertNull(pages.step(0x1010, 0xf94007e8));
        assertEquals(new WindowsImageStores.Store(0x4148, 8), pages.step(0x1014, 0xf900a528));
        assertNull(pages.step(0x1018, 0xf0000009));
        assertNull(pages.step(0x101c, 0xb94003e8));
        assertEquals(new WindowsImageStores.Store(0x4140, 4), pages.step(0x1020, 0xb9014128));
        pages.step(0x4000, 0xb0ffffe9); // ADRP X9, -3 pages
        assertEquals(new WindowsImageStores.Store(0x1148, 8), pages.step(0x4004, 0xf900a528));
    }

    @Test
    void omitsUnknownPagesAndDropsAClobberedBaseOrAnAlternatePath() {
        var pages = new WindowsImageStores.Arm64Pages();
        assertNull(pages.step(0x1014, 0xf900a528));
        pages.step(0x100c, 0xf0000009);
        pages.step(0x1010, 0xb94003e9); // writing W9 clears X9
        assertNull(pages.step(0x1014, 0xf900a528));
        pages.step(0x100c, 0xf0000009);
        pages.step(0x1010, 0xd63f0100); // BLR X8
        assertNull(pages.step(0x1014, 0xf900a528));
        pages.step(0x100c, 0xf0000009);
        pages.clear();
        assertNull(pages.step(0x1014, 0xf900a528));
        pages.step(0x100c, 0xf000001f); // ADRP XZR cannot define SP
        assertNull(pages.step(0x1014, 0xf900a7e8));
    }
}
