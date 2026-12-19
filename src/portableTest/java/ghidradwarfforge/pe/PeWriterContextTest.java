package ghidradwarfforge.pe;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class PeWriterContextTest {
    @Test
    void writerReceivesOwnedInputBytesAndOriginalSectionOrder() {
        byte[] guid = new byte[16];
        guid[1] = 23;
        byte[] path = {'x', '.', 'p', 'd', 'b'};
        var identity = new PeImage.Identity(PeImage.IdentitySource.NB10, guid, 0xfedcba98L, 7, path);
        byte[] header = new byte[40];
        var fields = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        fields.putInt(8, 0x80).putInt(12, 0x1000);
        var section = new PeImage.Section(1, header);
        var sections = new ArrayList<>(List.of(section));
        byte[] digest = new byte[32];
        digest[31] = 9;
        var file = new PeWriterContext.SourceFile("index", "probe.pdb.c", digest);
        var files = new ArrayList<>(List.of(file));
        var context = new PeWriterContext(0x8664, 0x140000000L, identity,
            sections, "probe", "probe.obj", files);

        guid[1] = 99;
        path[0] = 'y';
        header[13] = 0;
        digest[31] = 15;
        sections.clear();
        files.clear();
        context.identity().guidWireBytes()[1] = 0;
        context.identity().recordedPathBytes()[0] = 0;
        context.sections().getFirst().headerBytes()[13] = 0;
        context.sources().getFirst().sha256()[31] = 0;

        assertEquals(23, context.identity().guidWireBytes()[1]);
        assertEquals('x', context.identity().recordedPathBytes()[0]);
        assertEquals(7, context.identity().age());
        assertEquals(0xfedcba98L, context.identity().signature());
        assertEquals(0x140001000L, context.preferredImageBase() + context.sections().getFirst().rva());
        assertEquals(0x80, context.sections().getFirst().virtualExtent());
        assertEquals(9, context.sources().getFirst().sha256()[31]);
        assertEquals(3, file.checksumKind());
        assertThrows(UnsupportedOperationException.class, () -> context.sources().clear());
        assertThrows(UnsupportedOperationException.class, () -> context.sections().clear());
    }

    @Test
    void rejectsMalformedFieldsAndAmbiguousSourceBindings() {
        var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 1, 2, new byte[0]);
        var file = new PeWriterContext.SourceFile("index", "unit.pdb.c", new byte[32]);
        for (long invalid : new long[] {-1L, 0x100000000L}) {
            assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(
                PeImage.IdentitySource.RSDS, new byte[16], invalid, 1, new byte[0]));
            assertThrows(IllegalArgumentException.class, () -> new PeImage.Identity(
                PeImage.IdentitySource.RSDS, new byte[16], 0, invalid, new byte[0]));
        }
        assertThrows(IllegalArgumentException.class, () -> new PeImage.Section(1, new byte[39]));
        assertThrows(IllegalArgumentException.class, () -> new PeWriterContext(0x8664, 0, identity,
            List.of(new PeImage.Section(2, new byte[40])), "module", "object", List.of()));
        for (String invalid : List.of("..", "../unit.c", "C:\\unit.c", "dir/unit.c")) {
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext.SourceFile("index", invalid, new byte[32]));
        }
        assertThrows(IllegalArgumentException.class, () -> new PeWriterContext.SourceFile("index", "unit.c", new byte[16]));
        for (var duplicate : List.of(new PeWriterContext.SourceFile("index", "part.c", new byte[32]),
                new PeWriterContext.SourceFile("part", "unit.pdb.c", new byte[32]))) {
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext(0x8664, 0, identity,
                List.of(), "module", "object", List.of(file, duplicate)));
        }
    }

    @Test
    void rejectsInvalidMachineAndNamesBeforeWritingCodeView() {
        var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 1, 2, new byte[0]);
        for (int invalid : new int[]{0, 0x10000}) {
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext(invalid, 0, identity,
                List.of(), "fixture", "fixture.obj", List.of()));
        }
        for (String invalid : new String[]{null, " ", "fixture\0obj"}) {
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext(0x8664, 0, identity,
                List.of(), "fixture", invalid, List.of()));
        }
        assertThrows(IllegalArgumentException.class, () -> new PeWriterContext.SourceFile("index", "unit.c", null));
    }

    @Test
    void rejectsTooManySourcesBeforeTheWriterCanStageOutputs() {
        var identity = new PeImage.Identity(PeImage.IdentitySource.RSDS, new byte[16], 1, 2, new byte[0]);
        int limit = 65_535;
        var files = java.util.stream.IntStream.rangeClosed(1, limit + 1).mapToObj(number -> {
            String name = "part-" + number + ".c";
            return new PeWriterContext.SourceFile(name, name, new byte[32]);
        }).toList();
        var context = new PeWriterContext(0x8664, 0, identity, List.of(), "module", "object", files.subList(0, limit));
        assertEquals(limit, context.sources().size());
        var failure = assertThrows(IllegalArgumentException.class,
            () -> new PeWriterContext(0x8664, 0, identity, List.of(), "module", "object", files));
        assertTrue(failure.getMessage().contains("increase --source-lines"), failure.getMessage());
    }

    @Test
    void requiresCanonicalHashesForBothArtifactsInAnOwnedPublication() {
        String hash = "a3".repeat(32);
        for (String invalid : new String[]{null, "a3", "A3".repeat(32), "g3".repeat(32)}) {
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext.Ownership(invalid, hash));
            assertThrows(IllegalArgumentException.class, () -> new PeWriterContext.Ownership(hash, invalid));
        }
        var owned = new PeWriterContext.Ownership(hash, "b4".repeat(32));
        assertEquals(hash, owned.imageSha256());
        assertEquals("b4".repeat(32), owned.sourceSha256());
    }
}
