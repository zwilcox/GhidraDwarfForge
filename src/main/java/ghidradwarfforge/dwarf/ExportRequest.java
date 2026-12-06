package ghidradwarfforge.dwarf;

import java.util.List;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import ghidradwarfforge.annotations.SyntheticConstants;
import ghidradwarfforge.elf.Arm32SectionModes;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.elf.ElfFunctionModeCue;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.unwind.CallFramePlan;

/** Inputs used to emit a single staged sidecar. The destination is chosen by its publisher. */
public record ExportRequest(List<FunctionSymbol> functions,
        SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel, String sourceFileName,
        BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues, List<ElfFunctionAlias> aliases,
        List<ElfFunctionModeCue> aliasModeCues, List<Arm32SectionModes.Evidence> sectionModes,
        SyntheticConstants syntheticConstants, Consumer<String> diagnostic,
        CallFramePlan framePlan) {
    public ExportRequest {
        Objects.requireNonNull(cancelled, "cancelled");
        Objects.requireNonNull(diagnostic, "diagnostic");
        functions = List.copyOf(functions);
        modeCues = List.copyOf(modeCues);
        aliases = List.copyOf(aliases);
        aliasModeCues = List.copyOf(aliasModeCues);
        sectionModes = List.copyOf(sectionModes);
    }
}
