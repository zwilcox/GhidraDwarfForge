package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import ghidradwarfforge.output.OutputPathPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class PeOutputPolicyTest {
    @TempDir Path directory;

    private static PeImage.Identity identity(PeImage.IdentitySource kind, String name) {
        return new PeImage.Identity(kind, new byte[16], 0, 1, name.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void choosesTheRecordedCodeViewLeafOrTheOriginalModuleStem() throws Exception {
        var input = Files.write(directory.resolve("engine.core.dll"), new byte[] {1, 2});
        Path outputDirectory = directory.toRealPath();
        var recorded = identity(PeImage.IdentitySource.RSDS, "Z:\\build\\old/tmp/Δ.pdb");
        var paths = OutputPathPolicy.resolvePe(input, null, recorded);
        assertEquals(outputDirectory.resolve("Δ.pdb"), paths.artifact());
        assertEquals(outputDirectory.resolve("Δ.pdb.c"), paths.source());
        assertTrue(paths.defaultOutput());
        var legacy = identity(PeImage.IdentitySource.NB10, "D:\\build\\other.pdb");
        assertEquals(outputDirectory.resolve("other.pdb"), OutputPathPolicy.resolvePe(input, null, legacy).artifact());
        assertEquals(outputDirectory.resolve("other.pdb.c"), OutputPathPolicy.resolvePe(input, null, legacy).source());
        for (var kind : PeImage.IdentitySource.values()) {
            var id = identity(kind, kind == PeImage.IdentitySource.IMAGE_SHA256 ? "ignored.pdb" : "");
            assertEquals(outputDirectory.resolve("engine.core.pdb"), OutputPathPolicy.resolvePe(input, null, id).artifact());
            assertEquals(".image.pdb", PeOutputName.forModule(".image", id));
            assertEquals("module.pdb", PeOutputName.forModule("module", id));
        }
        var explicit = OutputPathPolicy.resolvePe(input, directory.resolve("selected.pdb"), recorded);
        assertEquals(outputDirectory.resolve("selected.pdb.c"), explicit.source());
        assertFalse(explicit.defaultOutput());
        assertThrows(IOException.class, () -> OutputPathPolicy.resolvePe(input, input, recorded));
        assertThrows(IOException.class, () -> OutputPathPolicy.resolvePe(input, directory.resolve("AUX.pdb"), recorded));
        assertThrows(IOException.class, () -> OutputPathPolicy.resolvePe(input, null,
            identity(PeImage.IdentitySource.RSDS, "engine.core.dll")));
    }

    @Test
    void validatesOnlyTheLeafAndChecksBothPublishedFilenames() throws Exception {
        for (String leaf : List.of("", ".", "..", "x ", "bad.", "Lpt².log", "con .x", "bad*name", "A:B",
                "NUL", "COM9.pdb", "CONOUT$", "bad\nname", "😀".repeat(64))) {
            assertFalse(PeOutputName.portableLeaf(leaf), leaf);
            assertThrows(IOException.class, () -> PeOutputName.forModule("module.exe",
                identity(PeImage.IdentitySource.RSDS, "directory/" + leaf)));
        }
        byte[] malformed = {(byte)0xff, '/', 'a'};
        var path = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 0, 1, malformed);
        assertEquals("a", PeOutputName.forModule("m", path));
        malformed[2] = (byte)0xfe;
        var invalid = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 0, 1, malformed);
        assertThrows(IOException.class, () -> PeOutputName.forModule("m", invalid));
        var input = Files.createFile(directory.resolve("m.exe"));
        var longName = identity(PeImage.IdentitySource.RSDS, "a".repeat(254));
        assertThrows(IOException.class, () -> OutputPathPolicy.resolvePe(input, null, longName));
    }

    @Test
    void readsMachineWidthAndPreferredBaseFromTheOriginalOptionalHeader() throws Exception {
        for (boolean wide : List.of(false, true)) {
            var fixture = PeImageTest.fixture(wide, true);
            var input = Files.write(directory.resolve("m.exe"), fixture.array());
            var target = PeTarget.fromImage(PeImage.read(input, () -> false));
            assertEquals(wide ? 8 : 4, target.addressBytes());
            assertEquals(wide ? 0x140000000L : 0xc0000000L, target.preferredImageBase().orElseThrow());
            fixture.putShort(0x84, (short)(wide ? 0x14c : 0x8664));
            Files.write(input, fixture.array());
            assertThrows(IllegalArgumentException.class, () -> PeTarget.fromImage(PeImage.read(input, () -> false)));
        }
        assertThrows(IllegalArgumentException.class, () -> PeTarget.forMachine(0xffff));
        assertEquals("SuperH4", PeTarget.forMachine(0x1a6).ghidraProcessor());
        assertEquals("PowerPC", PeTarget.forMachine(0x1f0).ghidraProcessor());
    }
}
