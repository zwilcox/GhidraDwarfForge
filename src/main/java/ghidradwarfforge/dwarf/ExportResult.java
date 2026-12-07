package ghidradwarfforge.dwarf;

import java.util.List;

import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportInventory;

/** The actual DWARF sections and emission inventory produced for one stage. */
public record ExportResult(ExportModel.Target target, ExportInventory inventory,
        List<String> sectionNames, String producer, String identitySource,
        ExportEmission emission) implements ExportBackend.StagedResult {
    public ExportResult {
        java.util.Objects.requireNonNull(inventory);
        sectionNames = List.copyOf(sectionNames);
    }

    @Override public ExportBackend.Format format() { return ExportBackend.Format.ELF_DWARF; }
}
