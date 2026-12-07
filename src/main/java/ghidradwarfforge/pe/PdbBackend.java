package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Objects;
import java.util.OptionalLong;

import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.pdb.PdbIdentity;
import ghidradwarfforge.pdb.PdbWriter;

/** Supplies the observed PE identity to the portable Java writer for an M1 symbol-free PDB. */
public final class PdbBackend implements ExportBackend<PdbBackend.Result> {
    public static final String PRODUCER = "GhidraDwarfForge Java PDB";
    private final PeWriterContext context;

    public PdbBackend(PeWriterContext context) {
        this.context = Objects.requireNonNull(context);
    }

    public record Result(ExportModel.Target target, String identitySource,
            ExportInventory inventory) implements ExportBackend.StagedResult {
        public Result { Objects.requireNonNull(inventory); }
        @Override public Format format() { return Format.PE_PDB; }
        @Override public String producer() { return PRODUCER; }
    }

    @Override public Result write(ExportModel model, Path stagedDebugFile, ExportControl control) throws IOException {
        control.checkCancelled();
        var target = PeTarget.forMachine(context.machine()).describe(context.preferredImageBase());
        if (!target.equals(model.target())) throw new IOException("Export model target differs from the bound PE image");
        var identity = context.identity();
        byte[] pdb = PdbWriter.writeEmpty(new PdbIdentity(identity.guidWireBytes(), identity.age(), identity.signature()),
            context.machine());
        control.checkCancelled();
        // The shared publisher creates and owns this stage before calling the backend.
        try (var out = Files.newOutputStream(stagedDebugFile, StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS)) {
            out.write(pdb);
        }
        control.checkCancelled();
        return new Result(target, identity.source().name(), symbolFreeInventory(model, control));
    }

    private static ExportInventory symbolFreeInventory(ExportModel model, ExportControl control) {
        var omissions = new ArrayList<ExportInventory.Omission>();
        for (var function : model.program().functions()) {
            control.checkCancelled();
            omissions.add(unencoded(function.qualifiedDisplayName(), OptionalLong.of(function.address()), "function"));
        }
        var types = model.program().typeModel();
        if (types != null) {
            for (var node : types.types().nodes()) {
                control.checkCancelled();
                omissions.add(unencoded(node.key(), OptionalLong.empty(), "type"));
            }
            for (var global : types.globals()) {
                control.checkCancelled();
                omissions.add(unencoded(GlobalScopeNames.qualifiedName(global),
                    global.declaration() ? OptionalLong.empty() : OptionalLong.of(global.address()), "global"));
            }
            for (var function : types.functions()) {
                control.checkCancelled();
                var owner = OptionalLong.of(function.address());
                omissions.add(unencoded(function.name(), owner, "signature"));
                for (int i = 0; i < function.parameters().size(); i++) {
                    control.checkCancelled();
                    omissions.add(unencoded(ExportInventory.parameterIdentity(i, function.parameters().get(i).name()), owner, "parameter"));
                }
                for (var local : function.locals()) {
                    control.checkCancelled();
                    omissions.add(unencoded(local.name(), owner, "local"));
                }
            }
            for (var local : types.functionStatics()) {
                control.checkCancelled();
                omissions.add(unencoded(local.name(), OptionalLong.of(local.ownerAddress()), "function static"));
            }
        }
        return omissions.isEmpty() ? ExportInventory.EMPTY : new ExportInventory(0, 0, 0, 0, 0, omissions);
    }

    private static ExportInventory.Omission unencoded(String name, OptionalLong address, String field) {
        return new ExportInventory.Omission(name, address, field, "SYMBOL_FREE_PDB",
            "The symbol-free PDB writer emits no symbol or type records");
    }
}
