package ghidradwarfforge.dwarf;

import java.util.List;

import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.elf.DwarfTarget;

/** The target, function count, emitted section names and coverage of one staged sidecar. */
public record ExportResult(DwarfTarget target, int functionCount,
        List<String> sectionNames, String producer,
        ExportEmission emission) {
}
