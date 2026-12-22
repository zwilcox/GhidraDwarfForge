package ghidradwarfforge.pe;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CancellationException;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ghidradwarfforge.output.CompanionArtifactPublisher;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbSection;
import ghidradwarfforge.pdb.PdbWriter;

final class PdbOwnershipTest {
    private static final String IMAGE = "12".repeat(32);
    private static final String SOURCE = "34".repeat(32);
    private static final String OTHER = "56".repeat(32);
    @TempDir Path tmp;

    private static byte[] pdb(int modules, byte[] marker) {
        byte[] header = new byte[40];
        ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN)
            .putInt(8, 0x2000).putInt(12, 0x1000).putInt(36, 0x60000020);
        var units = new ArrayList<PdbContent.Module>();
        List<PdbContent.Public> publics = new ArrayList<>();
        for (int i = 0; i < modules; i++) {
            String name = "fn" + i;
            long address = 0x140001000L + i * 8L;
            units.add(new PdbContent.Module(name, name + ".obj", PdbContent.Language.C,
                List.of(new PdbContent.Procedure(name, true, address, 8)), List.of()));
            publics.add(new PdbContent.Public(name, address, true));
        }
        var model = new PdbContent(new PdbIdentity(new byte[16], 3, 7), 0x8664, 0x140000000L,
            List.of(new PdbSection(header, 0x1000, 0x2000)), units, publics);
        return PdbWriter.write(model, () -> false, marker);
    }

    private static String digest(byte[] input) {
        return HexFormat.of().formatHex(FileDigests.newSha256().digest(input));
    }

    private Path sealed(int modules) throws IOException {
        Path file = Files.createTempFile(tmp, "roundtrip-", ".pdb");
        Files.write(file, pdb(modules, PdbOwnership.marker(IMAGE, SOURCE)));
        PdbOwnership.sealStage(file, PdbOwnership.marker(IMAGE, SOURCE), () -> false);
        return file;
    }

    @Test
    void verifiesTheNamedStreamAcrossModuleLayoutsAndReruns() throws IOException {
        for (int modules : new int[] {0, 1, 600}) {
            // 600 modules put the stream directory on multiple blocks.
            Path file = sealed(modules);
            byte[] expected = Files.readAllBytes(file);
            PdbOwnership.verify(file, SOURCE, digest(expected), () -> false);
            assertArrayEquals(expected, Files.readAllBytes(file));
            assertArrayEquals(expected, Files.readAllBytes(sealed(modules)));
        }
    }

    @Test
    void pathBoundMarkerAcceptsRebuildsAndRejectsAnotherInputWithTheSameName() throws IOException {
        Path input = tmp.resolve("original/module.exe");
        Path anotherInput = tmp.resolve("elsewhere/module.exe");
        for (Path file : List.of(input, anotherInput)) {
            Files.createDirectories(file.getParent());
            Files.write(file, new byte[] {1});
        }
        byte[] marker = PdbOwnership.marker(IMAGE, SOURCE, input);
        Path file = Files.write(tmp.resolve("path-bound.pdb"), pdb(1, marker));
        PdbOwnership.sealStage(file, marker, () -> false);
        byte[] original = Files.readAllBytes(file);
        String snapshot = digest(original);
        PdbOwnership.verify(file, SOURCE, snapshot, input, IMAGE, () -> false);
        PdbOwnership.verify(file, SOURCE, snapshot, input, OTHER, () -> false);
        assertThrows(IOException.class,
            () -> PdbOwnership.verify(file, SOURCE, snapshot, anotherInput, IMAGE, () -> false));
        assertArrayEquals(original, Files.readAllBytes(file));
    }

    @Test
    void pathBoundMarkerUsesTheActualSpellingWithoutFoldingDistinctEntries() throws IOException {
        Path actual = Files.write(tmp.resolve("Fixture.exe"), new byte[] {1});
        Path otherSpelling = tmp.resolve("fixture.exe");
        byte[] marker = PdbOwnership.marker(IMAGE, SOURCE, actual);
        Path directoryAlias = Files.createDirectory(tmp.resolve("alias-parent")).resolve("..").resolve(actual.getFileName());
        assertArrayEquals(marker, PdbOwnership.marker(IMAGE, SOURCE, directoryAlias));
        Path file = Files.write(tmp.resolve("Fixture.pdb"), pdb(1, marker));
        PdbOwnership.sealStage(file, marker, () -> false);
        String snapshot = digest(Files.readAllBytes(file));
        if (Files.exists(otherSpelling)) {
            assertTrue(Files.isSameFile(actual, otherSpelling));
            assertArrayEquals(marker, PdbOwnership.marker(IMAGE, SOURCE, otherSpelling));
            PdbOwnership.verify(file, SOURCE, snapshot, otherSpelling, IMAGE, () -> false);
        }
        else {
            Files.write(otherSpelling, new byte[] {1});
            assertFalse(Files.isSameFile(actual, otherSpelling));
            assertThrows(IOException.class,
                () -> PdbOwnership.verify(file, SOURCE, snapshot, otherSpelling, IMAGE, () -> false));
        }
    }

    @Test
    void legacyMarkerRequiresTheOriginalImageHashAndModuleName() throws IOException {
        Path file = sealed(1);
        byte[] original = Files.readAllBytes(file);
        String snapshot = digest(original);
        Path input = tmp.resolve("fn0");
        PdbOwnership.verify(file, SOURCE, snapshot, input, IMAGE, () -> false);
        assertThrows(IOException.class,
            () -> PdbOwnership.verify(file, SOURCE, snapshot, input, OTHER, () -> false));
        assertThrows(IOException.class,
            () -> PdbOwnership.verify(file, SOURCE, snapshot, tmp.resolve("fn1"), IMAGE, () -> false));
        Path longName = tmp.resolve("a".repeat(128) + ".exe");
        assertThrows(IOException.class,
            () -> PdbOwnership.verify(file, SOURCE, snapshot, longName, IMAGE, () -> false));
        assertArrayEquals(original, Files.readAllBytes(file));
    }

    @Test
    void legacyOwnershipRefusesAnInvalidDbiModuleEvenWhenTheSealMatches() throws IOException {
        byte[] marker = PdbOwnership.marker(IMAGE, SOURCE);
        byte[] pristine = pdb(1, marker);
        var fields = ByteBuffer.wrap(pristine).order(ByteOrder.LITTLE_ENDIAN);
        int block = fields.getInt(32);
        int directory = fields.getInt(fields.getInt(52) * block) * block;
        int dbiSize = fields.getInt(directory + 4 + 3 * 4);
        int pageList = directory + 4 + fields.getInt(directory) * 4;
        for (int stream = 0; stream < 3; stream++) {
            int size = fields.getInt(directory + 4 + stream * 4);
            assertTrue(size >= 0 && size <= block, "small fixture stream");
            if (size > 0) {
                pageList += 4;
            }
        }
        int dbi = fields.getInt(pageList) * block;
        assertEquals(-1, fields.getInt(dbi), "DBI signature");
        assertEquals(19990903, fields.getInt(dbi + 4), "DBI version");
        for (int[] invalid : new int[][] {{0, 0}, {4, 0}, {24, 64}, {24, dbiSize}}) {
            byte[] changed = pristine.clone();
            ByteBuffer.wrap(changed).order(ByteOrder.LITTLE_ENDIAN).putInt(dbi + invalid[0], invalid[1]);
            Path file = Files.write(tmp.resolve("invalid-dbi.pdb"), changed);
            PdbOwnership.sealStage(file, marker, () -> false);
            byte[] sealed = Files.readAllBytes(file);
            String snapshot = digest(sealed);
            PdbOwnership.verify(file, SOURCE, snapshot, () -> false);
            assertThrows(IOException.class,
                () -> PdbOwnership.verify(file, SOURCE, snapshot, tmp.resolve("fn0"), IMAGE, () -> false));
            assertArrayEquals(sealed, Files.readAllBytes(file));
        }
    }

    @Test
    void rejectsMissingMarkersAndPreservesExternalFiles() throws IOException {
        byte[] foreignMarker = PdbOwnership.marker(OTHER, SOURCE);
        foreignMarker[0] ^= 1;
        for (byte[] marker : new byte[][] {null, new byte[0], foreignMarker, PdbOwnership.marker(OTHER, SOURCE)}) {
            byte[] data = pdb(1, marker);
            Path file = Files.write(tmp.resolve("foreign.pdb"), data);
            assertThrows(IOException.class, () -> PdbOwnership.verify(file, SOURCE, digest(data), () -> false));
            assertArrayEquals(data, Files.readAllBytes(file));
        }
    }

    @Test
    void rejectsUnexpectedMarkerSizes() throws IOException {
        int size = PdbOwnership.marker(IMAGE, SOURCE).length;
        for (int bytes : new int[] {size - 1, 4097}) {
            byte[] original = pdb(1, new byte[bytes]);
            Path file = Files.write(tmp.resolve("invalid-marker-size.pdb"), original);
            assertThrows(IOException.class, () -> PdbOwnership.verify(file, SOURCE, digest(original), () -> false));
            assertArrayEquals(original, Files.readAllBytes(file));
        }
    }

    @Test
    void checksSourceSealAndPublisherSnapshotSeparately() throws IOException {
        Path file = sealed(2);
        byte[] original = Files.readAllBytes(file);
        String hash = digest(original);
        assertThrows(IOException.class, () -> PdbOwnership.verify(file, OTHER, hash, () -> false));
        assertThrows(IOException.class, () -> PdbOwnership.verify(file, SOURCE, OTHER, () -> false));
        assertThrows(CancellationException.class, () -> PdbOwnership.verify(file, SOURCE, hash, () -> true));
        assertArrayEquals(original, Files.readAllBytes(file));
        // Changing padding affects the seal even though no symbol or identity changed.
        byte[] changed = original.clone();
        changed[4095] ^= 1;
        Files.write(file, changed);
        assertThrows(IOException.class, () -> PdbOwnership.verify(file, SOURCE, digest(changed), () -> false));
        assertArrayEquals(changed, Files.readAllBytes(file));
    }

    @Test
    void refusesAnIntactMarkerCopiedBetweenDifferentSymbolFiles() throws IOException {
        Path first = sealed(1);
        Path second = sealed(2);
        int size = PdbOwnership.marker(IMAGE, SOURCE).length;
        byte[] a = Files.readAllBytes(first);
        byte[] b = Files.readAllBytes(second);
        try (var input = FileChannel.open(first); var output = FileChannel.open(second)) {
            var from = new PdbOwnershipStream(input, () -> false).locate(PdbWriter.OWNERSHIP_STREAM);
            var to = new PdbOwnershipStream(output, () -> false).locate(PdbWriter.OWNERSHIP_STREAM);
            assertEquals(size, from.size());
            assertEquals(size, to.size());
            System.arraycopy(a, Math.toIntExact(from.offset()), b, Math.toIntExact(to.offset()), size);
        }
        Files.write(second, b);
        assertThrows(IOException.class, () -> PdbOwnership.verify(second, SOURCE, digest(b), () -> false));
        assertDoesNotThrow(() -> PdbOwnership.verify(first, SOURCE, digest(a), () -> false));
    }
    @Test
    void sealRequiresTheNamedStreamAndNeverPatchesOtherBytesOnRefusal() throws IOException {
        byte[] pristine = pdb(1, PdbOwnership.marker(IMAGE, SOURCE));
        String raw = new String(pristine, StandardCharsets.ISO_8859_1);
        int nameOffset = raw.indexOf(PdbWriter.OWNERSHIP_STREAM);
        assertEquals(nameOffset, raw.lastIndexOf(PdbWriter.OWNERSHIP_STREAM));
        assertTrue(nameOffset >= 0);
        byte[] renamed = pristine.clone();
        renamed[nameOffset + 1] ^= 1;
        byte[] invalidDirectory = pristine.clone();
        ByteBuffer.wrap(invalidDirectory).order(ByteOrder.LITTLE_ENDIAN).putInt(52, -1);
        for (byte[] data : List.of(renamed, invalidDirectory, java.util.Arrays.copyOf(pristine, 55))) {
            Path file = Files.write(tmp.resolve("stage.pdb"), data);
            assertThrows(IOException.class, () -> PdbOwnership.sealStage(file, PdbOwnership.marker(IMAGE, SOURCE), () -> false));
            assertArrayEquals(data, Files.readAllBytes(file));
        }
        Path file = Files.write(tmp.resolve("stage.pdb"), pristine);
        assertThrows(CancellationException.class, () -> PdbOwnership.sealStage(file, PdbOwnership.marker(IMAGE, SOURCE), () -> true));
        assertArrayEquals(pristine, Files.readAllBytes(file));
    }

    @Test
    void refusesToSealAStageForADifferentGeneration() throws IOException {
        byte[] expected = PdbOwnership.marker(IMAGE, SOURCE);
        Path input = Files.write(tmp.resolve("input.exe"), new byte[] {1});
        for (byte[] different : List.of(PdbOwnership.marker(OTHER, SOURCE),
                PdbOwnership.marker(IMAGE, SOURCE, input))) {
            byte[] pristine = pdb(1, different);
            Path file = Files.write(tmp.resolve("different-stage.pdb"), pristine);
            IOException failure = assertThrows(IOException.class,
                () -> PdbOwnership.sealStage(file, expected, () -> false));
            assertEquals("Unexpected staged PDB marker", failure.getMessage());
            assertArrayEquals(pristine, Files.readAllBytes(file));
        }
    }

    @Test
    void refusesInvalidMsfHeaderAndDirectoryWithoutReplacingThePdb() throws IOException {
        byte[] original = Files.readAllBytes(sealed(1));
        var fields = ByteBuffer.wrap(original).order(ByteOrder.LITTLE_ENDIAN);
        int block = fields.getInt(32);
        int blockCount = fields.getInt(40);
        int directory = fields.getInt(fields.getInt(52) * block) * block;
        assertUnowned(original, "signature", 0, 0);
        assertUnowned(original, "block size", 32, 2048);
        assertUnowned(original, "minimum block count", 40, 3);
        assertUnowned(original, "file length", 40, blockCount + 1);
        assertUnowned(original, "empty directory", 44, 0);
        assertUnowned(original, "unaligned directory", 44, 7);
        assertUnowned(original, "directory size budget", 44, block * block);
        assertUnowned(original, "block map outside the file", 52, blockCount);
        assertUnowned(original, "missing info stream", directory, 1);
        assertUnowned(original, "stream count cannot fit", directory, Integer.MAX_VALUE);
        assertUnowned(original, "negative stream length", directory + 4, -2);
        assertUnowned(original, "missing info stream data", directory + 8, -1);
        assertUnowned(original, "stream page list cannot fit", directory + 8, Integer.MAX_VALUE);
    }

    @Test
    void refusesInvalidNamedStreamMetadataWithoutReplacingThePdb() throws IOException {
        byte[] original = Files.readAllBytes(sealed(1));
        var fields = ByteBuffer.wrap(original).order(ByteOrder.LITTLE_ENDIAN);
        int block = fields.getInt(32);
        int directory = fields.getInt(fields.getInt(52) * block) * block;
        assertEquals(0, fields.getInt(directory + 4));
        int infoPage = directory + 4 + fields.getInt(directory) * 4;
        int info = fields.getInt(infoPage) * block;
        int infoSize = fields.getInt(directory + 8);
        int namesSize = fields.getInt(info + 28);
        int namesEnd = info + 32 + namesSize;
        int firstVector = namesEnd + 8;
        int secondVector = firstVector + 4 + fields.getInt(firstVector) * 4;
        int firstEntry = secondVector + 4 + fields.getInt(secondVector) * 4;
        assertUnowned(original, "unsupported info version", info, 0);
        assertUnowned(original, "negative names size", info + 28, -1);
        assertUnowned(original, "oversized names", info + 28, infoSize);
        assertUnowned(original, "empty named stream table", namesEnd, 0);
        assertUnowned(original, "entry count exceeds capacity", namesEnd, fields.getInt(namesEnd + 4) + 1);
        assertUnowned(original, "negative vector length", firstVector, -1);
        assertUnowned(original, "oversized vector", secondVector, infoSize);
        assertUnowned(original, "negative name offset", firstEntry, -1);
        assertUnowned(original, "out-of-range name offset", firstEntry, namesSize);
    }

    private void assertUnowned(byte[] original, String field, int offset, int value) throws IOException {
        byte[] invalid = original.clone();
        ByteBuffer.wrap(invalid).order(ByteOrder.LITTLE_ENDIAN).putInt(offset, value);
        Path existing = Files.write(tmp.resolve("existing.pdb"), invalid);
        assertThrows(IOException.class, () -> PdbOwnership.verify(existing, SOURCE, digest(invalid), () -> false), field);
        assertArrayEquals(invalid, Files.readAllBytes(existing), field);
    }

    private Path publish(int modules, String text, boolean cancelAfterStage) throws Exception {
        Path input = tmp.resolve("module.exe");
        Path sidecar = tmp.resolve("module.pdb");
        Path source = tmp.resolve("module.pdb.c");
        String imageHash = digest(Files.readAllBytes(input));
        byte[] sourceBytes = text.getBytes(StandardCharsets.UTF_8);
        String sourceHash = digest(sourceBytes);
        var staged = new java.util.concurrent.atomic.AtomicBoolean();
        var warning = CompanionArtifactPublisher.stageAndPublishOwnedPair(input, sidecar, source, stages -> {
            Files.write(stages.get(1), sourceBytes);
            Files.write(stages.get(0), pdb(modules, PdbOwnership.marker(imageHash, sourceHash)));
            PdbOwnership.sealStage(stages.get(0), PdbOwnership.marker(imageHash, sourceHash), () -> false);
            staged.set(true);
        }, (path, previousPdbHash, previousSourceHash) ->
            PdbOwnership.verify(path, previousSourceHash, previousPdbHash, () -> false),
            () -> {
                if (cancelAfterStage && staged.get()) throw new CancellationException();
            }, () -> { });
        assertTrue(warning.isEmpty());
        return sidecar;
    }

    @Test
    void journalCreatesAndReplacesOnlyItsIntactPair() throws Exception {
        byte[] image = {77, 90, 1, 2};
        Path input = Files.write(tmp.resolve("module.exe"), image);
        Path sidecar = publish(2, "synthetic v1", false);
        Path source = tmp.resolve("module.pdb.c");
        byte[] first = Files.readAllBytes(sidecar);
        publish(2, "synthetic v1", false);
        assertArrayEquals(first, Files.readAllBytes(sidecar));
        assertThrows(CancellationException.class, () -> publish(3, "synthetic v2", true));
        assertArrayEquals(first, Files.readAllBytes(sidecar));
        assertEquals("synthetic v1", Files.readString(source));
        publish(3, "synthetic v2", false);
        byte[] latest = Files.readAllBytes(sidecar);
        assertFalse(java.util.Arrays.equals(first, latest));
        assertEquals("synthetic v2", Files.readString(source));
        Files.writeString(source, "analyst change");
        assertThrows(IOException.class, () -> publish(4, "replacement", false));
        assertArrayEquals(latest, Files.readAllBytes(sidecar));
        assertEquals("analyst change", Files.readString(source));
        assertArrayEquals(image, Files.readAllBytes(input));
    }

    @Test
    void replacesAnIntactForgePairAfterTheExecutableIsRebuilt() throws Exception {
        Path input = Files.write(tmp.resolve("module.exe"), new byte[] {77, 90, 1, 2});
        Path sidecar = publish(2, "first build", false);
        byte[] oldPdb = Files.readAllBytes(sidecar);

        byte[] rebuilt = {77, 90, 3, 4};
        Files.write(input, rebuilt);
        publish(3, "rebuilt", false);

        assertArrayEquals(rebuilt, Files.readAllBytes(input));
        assertEquals("rebuilt", Files.readString(tmp.resolve("module.pdb.c")));
        assertFalse(java.util.Arrays.equals(oldPdb, Files.readAllBytes(sidecar)));
    }

    @Test
    void journalPreservesForeignOrPartialPairsAndCancellationPublishesNothing() throws Exception {
        Files.write(tmp.resolve("module.exe"), new byte[] {77, 90, 1, 2});
        Path sidecar = tmp.resolve("module.pdb");
        Path source = tmp.resolve("module.pdb.c");
        assertThrows(CancellationException.class, () -> publish(1, "source", true));
        assertFalse(Files.exists(sidecar));
        assertFalse(Files.exists(source));
        Files.writeString(source, "analyst source");
        assertThrows(IOException.class, () -> publish(1, "source", false));
        assertFalse(Files.exists(sidecar));
        byte[] vendor = pdb(1, null);
        Files.write(sidecar, vendor);
        assertThrows(IOException.class, () -> publish(1, "source", false));
        assertArrayEquals(vendor, Files.readAllBytes(sidecar));
        assertEquals("analyst source", Files.readString(source));
        try (var paths = Files.list(tmp)) {
            assertEquals(List.of("module.exe", "module.pdb", "module.pdb.c"),
                paths.map(path -> path.getFileName().toString()).sorted().toList());
        }
    }

    @Test
    void ownershipRunsUnderBothClaimsAndAnIndependentSourceEditSurvivesRollback() throws Exception {
        Path input = Files.write(tmp.resolve("module.exe"), new byte[] {77, 90, 1, 2});
        String imageHash = digest(Files.readAllBytes(input));
        Path sidecar = publish(1, "source v1", false);
        Path source = tmp.resolve("module.pdb.c");
        byte[] previous = Files.readAllBytes(sidecar);
        var verified = new java.util.concurrent.atomic.AtomicBoolean();
        assertThrows(IOException.class, () -> CompanionArtifactPublisher.stageAndPublishOwnedPair(input, sidecar, source,
            stages -> {
                Files.writeString(stages.get(1), "source v2");
                String sourceHash = digest(Files.readAllBytes(stages.get(1)));
                Files.write(stages.get(0), pdb(2, PdbOwnership.marker(imageHash, sourceHash)));
                PdbOwnership.sealStage(stages.get(0), PdbOwnership.marker(imageHash, sourceHash), () -> false);
            }, (path, previousPdbHash, previousSourceHash) -> {
                try (var children = Files.list(tmp)) {
                    assertEquals(2, children.filter(child -> child.getFileName().toString()
                        .startsWith(".ghidra-dwarf-forge-publishing-")).count());
                }
                PdbOwnership.verify(path, previousSourceHash, previousPdbHash, () -> false);
                verified.set(true);
                Path edited = Files.writeString(tmp.resolve("edited.c"), "independent save");
                Files.move(edited, source, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            }, () -> { }, () -> { }));
        assertTrue(verified.get());
        assertArrayEquals(previous, Files.readAllBytes(sidecar));
        assertEquals("independent save", Files.readString(source));
    }
}
