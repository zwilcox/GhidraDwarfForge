package ghidradwarfforge.elf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Only the ABI evidence tells apart ELF targets that differ in e_flags or OSABI. */
class DwarfTargetBindingTest {
    private static final int AARCH64 = 183;

    @TempDir
    Path directory;

    @Test
    void abiEvidenceSeparatesImagesWithTheSameLayout() throws Exception {
        var plain = image("plain", 0, 0);
        var target = DwarfTarget.fromElf(plain);
        assertEquals(target.description(plain), target.description(image("again", 0, 0)));
        // Equal names, widths, byte orders, processors and image bases. Only e_flags or OSABI differs.
        assertNotEquals(target.description(plain), target.description(image("flags", 0, 1)));
        assertNotEquals(target.description(plain), target.description(image("linux", 3, 0)));
    }

    /** An ELF64 little-endian AArch64 header with no segments or sections. */
    private ElfImage image(String name, int osAbi, int flags) throws Exception {
        var header = ByteBuffer.allocate(64).order(ByteOrder.LITTLE_ENDIAN);
        header.putInt(0, 0x464c457f);
        header.put(4, (byte)2).put(5, (byte)1).put(6, (byte)1).put(7, (byte)osAbi);
        header.putShort(16, (short)2).putShort(18, (short)AARCH64).putInt(20, 1);
        header.putInt(48, flags).putShort(52, (short)64).putShort(54, (short)56).putShort(58, (short)64);
        Path path = directory.resolve(name + ".elf");
        Files.write(path, header.array());
        return ElfImage.read(path);
    }
}
