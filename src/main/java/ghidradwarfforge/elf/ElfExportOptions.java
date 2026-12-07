package ghidradwarfforge.elf;

import java.util.List;
import ghidradwarfforge.unwind.CallFramePlan;

/** ELF-specific symbols, instruction-mode evidence, and independently proven DWARF frame data. */
public record ElfExportOptions(List<ElfFunctionModeCue> modeCues, List<ElfFunctionAlias> aliases,
        List<ElfFunctionModeCue> aliasModeCues, List<Arm32SectionModes.Evidence> sectionModes,
        CallFramePlan framePlan) {
    public ElfExportOptions {
        modeCues = List.copyOf(modeCues);
        aliases = List.copyOf(aliases);
        aliasModeCues = List.copyOf(aliasModeCues);
        sectionModes = List.copyOf(sectionModes);
    }
}
