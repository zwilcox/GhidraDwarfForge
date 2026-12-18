package ghidradwarfforge.pe;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;

import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pdb.PdbWriter;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class PdbBackendTest {
    @TempDir Path directory;
    private static final ExportControl RUN = new ExportControl(() -> false, ignored -> { });

    private static ExportModel model(ExportModel.Target target) {
        return new ExportModel(target, "x86:LE:64:default", "windows", ExportModel.Language.C,
            new ExportRequest(List.of(), null, null, "probe.pdb.c", null));
    }

    @Test
    void sealsLegacyOwnershipForBackendCallersThatOmitTheInputPath() throws Exception {
        String image = "12".repeat(32);
        String source = "34".repeat(32);
        var id = new PeImage.Identity(PeImage.IdentitySource.IMAGE_SHA256, new byte[16], 7, 1, new byte[0]);
        var ownership = new PeWriterContext.Ownership(image, source);
        var context = new PeWriterContext(0x8664, 0, id, List.of(), "probe.exe", "probe.obj", List.of(), ownership);
        var backend = new PdbBackend(context);
        Path stage = Files.createFile(directory.resolve("legacy.pdb"));
        backend.write(model(PeTarget.forMachine(0x8664).describe(0)), stage, RUN);
        String snapshot = FileDigests.read(stage).sha256();
        PdbBackend.verifyOwnership(stage, snapshot, source, directory.resolve("probe.exe"), image, () -> false);
        assertThrows(java.io.IOException.class,
            () -> PdbBackend.verifyOwnership(stage, snapshot, source, directory.resolve("other.exe"), image, () -> false));
    }

    @Test
    void writesTheOriginalMachineAndExactWireIdentityIntoTheAssignedStage() throws Exception {
        byte[] guid = new byte[16];
        for (int i = 0; i < guid.length; i++) guid[i] = (byte)(i * 19);
        var stage = Files.createFile(directory.resolve("debug.stage"));
        for (var source : PeImage.IdentitySource.values()) {
            var id = new PeImage.Identity(source, guid, 0xfedcba98L, 0xa2345678L, new byte[0]);
            var context = new PeWriterContext(0x8664, 0x140000000L, id, List.of(), "probe", "probe.obj", List.of());
            var model = model(PeTarget.forMachine(context.machine()).describe(context.preferredImageBase()));
            var backend = new PdbBackend(context);
            var result = backend.write(model, stage, RUN);
            assertEquals(ExportBackend.Format.PE_PDB, result.format());
            assertEquals(source.name(), result.identitySource());
            assertEquals(0, result.functionCount());
            assertEquals(model.target(), result.target());
            var module = new PdbContent.Module("probe", "probe.obj", PdbContent.Language.C, List.of(), List.of());
            byte[] expected = PdbWriter.write(new PdbContent(new PdbIdentity(guid, 0xa2345678L, 0xfedcba98L),
                0x8664, 0x140000000L, List.of(), List.of(module), List.of()));
            assertArrayEquals(expected, Files.readAllBytes(stage));
            Files.write(stage, Arrays.copyOf(expected, expected.length + 513));
            backend.write(model, stage, RUN);
            assertArrayEquals(expected, Files.readAllBytes(stage));
        }
    }

    @Test
    void countsOnlyMappedProceduresAndIdentifiesTheUnmappedFunction() throws Exception {
        var id = new PeImage.Identity(PeImage.IdentitySource.IMAGE_SHA256, new byte[16], 7, 1, new byte[0]);
        var target = PeTarget.forMachine(0x8664).describe(0);
        var backend = new PdbBackend(new PeWriterContext(0x8664, 0, id, List.of(), "p", "p.obj", List.of()));
        var model = new ExportModel(target, "x86:LE:64:default", "windows", ExportModel.Language.C,
            new ExportRequest(List.of(new ghidradwarfforge.model.FunctionSymbol("curated", 0x1020, 8)),
                null, null, "p.pdb.c", null));
        Path stage = Files.createFile(directory.resolve("with-input-symbols.pdb"));
        var result = backend.write(model, stage, RUN);
        assertEquals(0, result.inventory().functions());
        assertEquals(1, result.inventory().omissions().size());
        var omission = result.inventory().omissions().getFirst();
        assertEquals("curated", omission.name());
        assertEquals(OptionalLong.of(0x1020), omission.ownerAddress());
        assertEquals("UNMAPPED_PROCEDURE", omission.reason());
    }

    @Test
    void checksModelAgreementAndCancellationBeforeChangingAStage() throws Exception {
        var id = new PeImage.Identity(PeImage.IdentitySource.IMAGE_SHA256, new byte[16], 7, 1, new byte[0]);
        var backend = new PdbBackend(new PeWriterContext(0x8664, 0, id, List.of(), "p", "p.obj", List.of()));
        var stage = directory.resolve("stage");
        byte[] original = {8, 9};
        Files.write(stage, original);
        var wrong = model(new ExportModel.Target("other", 4, true, "x86", OptionalLong.of(0), "fixture"));
        assertThrows(java.io.IOException.class, () -> backend.write(wrong, stage, RUN));
        assertArrayEquals(original, Files.readAllBytes(stage));
        var right = model(PeTarget.forMachine(0x8664).describe(0));
        for (int stop : List.of(1, 2, 3)) {
            Files.write(stage, original);
            var checks = new AtomicInteger();
            var control = new ExportControl(() -> checks.incrementAndGet() == stop, ignored -> { });
            assertThrows(CancellationException.class, () -> backend.write(right, stage, control));
            assertEquals(stop, checks.get());
            if (stop <= 2) assertArrayEquals(original, Files.readAllBytes(stage));
        }
        assertThrows(java.nio.file.NoSuchFileException.class,
            () -> backend.write(right, directory.resolve("unallocated"), RUN));
    }
}
