package ghidradwarfforge.export;

import java.io.IOException;
import java.nio.file.Path;

/** A format-specific writer bound to the observed input and that format's options. */
@FunctionalInterface
public interface ExportBackend<R extends ExportBackend.StagedResult> {
    enum Format { ELF_DWARF, PE_PDB }

    interface StagedResult {
        Format format();
        ExportModel.Target target();
        String producer();
        String identitySource();
        ExportInventory inventory();
        default int functionCount() { return inventory().functions(); }
    }

    R write(ExportModel model, Path stagedDebugFile, ExportControl control) throws IOException;
}
