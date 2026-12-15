package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Objects;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.pdb.PdbWriter;

/** Writes the recovered names into the publisher's private PDB stage. */
public final class PdbBackend implements ExportBackend<PdbBackend.Result> {
    public static final String PRODUCER = "GhidraDwarfForge Java PDB";
    private final PeWriterContext context;
    private final Path inputPath;

    public PdbBackend(PeWriterContext context) {
        this(context, null);
    }

    /** The production caller supplies the resolved original executable path. */
    public PdbBackend(PeWriterContext context, Path inputPath) {
        this.context = Objects.requireNonNull(context);
        this.inputPath = inputPath;
    }

    public record Result(ExportModel.Target target, String identitySource,
            ExportInventory inventory, int publicNamesExported, PdbLocationInventory locations) implements ExportBackend.StagedResult {
        public Result {
            Objects.requireNonNull(inventory);
            Objects.requireNonNull(locations);
            if (publicNamesExported < 0) throw new IllegalArgumentException("Negative public name count");
        }

        public Result(ExportModel.Target target, String identitySource, ExportInventory inventory, int publicNamesExported) {
            this(target, identitySource, inventory, publicNamesExported, PdbLocationInventory.EMPTY);
        }

        public Result(ExportModel.Target target, String identitySource, ExportInventory inventory) {
            this(target, identitySource, inventory, 0);
        }
        @Override public Format format() { return Format.PE_PDB; }
        @Override public String producer() { return PRODUCER; }
    }

    @Override public Result write(ExportModel model, Path stagedDebugFile, ExportControl control) throws IOException {
        control.checkCancelled();
        var target = PeTarget.forMachine(context.machine()).describe(context.preferredImageBase());
        if (!target.equals(model.target())) throw new IOException("Export model target differs from the bound PE image");
        var plan = PdbSymbolPlan.build(context, model, control);
        var ownership = context.ownership();
        byte[] marker = ownershipMarker(ownership);
        byte[] pdb = PdbWriter.write(plan.content(), control.cancelled(), marker);
        control.checkCancelled();
        try (var out = Files.newOutputStream(stagedDebugFile, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)) {
            int offset = 0;
            while (offset < pdb.length) {
                control.checkCancelled();
                int count = Math.min(pdb.length - offset, 64 * 1024);
                out.write(pdb, offset, count);
                offset += count;
            }
        }
        if (marker != null) {
            PdbOwnership.sealStage(stagedDebugFile, marker, control.cancelled());
        }
        control.checkCancelled();
        return new Result(target, context.identity().source().name(), plan.inventory(), plan.content().publics().size(),
            plan.locations());
    }

    private byte[] ownershipMarker(PeWriterContext.Ownership ownership) throws IOException {
        if (ownership == null) return null;
        if (inputPath == null) return PdbOwnership.marker(ownership.imageSha256(), ownership.sourceSha256());
        return PdbOwnership.marker(ownership.imageSha256(), ownership.sourceSha256(), inputPath);
    }

    /** Identify the currently locked, intact Forge pair even after the PE has been rebuilt. */
    public static void verifyOwnership(Path pdb, String previousPdbSha256,
            String previousSourceSha256, Path inputPath, String inputImageSha256,
            BooleanSupplier cancelled) throws IOException {
        PdbOwnership.verify(pdb, previousSourceSha256, previousPdbSha256,
            Objects.requireNonNull(inputPath, "original PE path"), inputImageSha256, cancelled);
    }
}
