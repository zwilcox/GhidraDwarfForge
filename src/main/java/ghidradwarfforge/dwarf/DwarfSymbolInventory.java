package ghidradwarfforge.dwarf;

import java.util.ArrayList;
import java.util.OptionalLong;

import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportInventory;
import ghidradwarfforge.export.ExportInventory.Omission;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;

/** Adapts the DWARF producer's actual records to the common backend result. */
final class DwarfSymbolInventory {
    private DwarfSymbolInventory() { }

    static ExportInventory from(ExportEmission emission, ProgramTypeModel model, SyntheticSourceFile source,
            ExportControl control) {
        int parameters = 0;
        int locals = 0;
        int statics = 0;
        var omissions = new ArrayList<Omission>();
        for (var function : emission.functions()) {
            control.checkCancelled();
            for (var variable : function.variables()) {
                control.checkCancelled();
                switch (variable.kind()) {
                    case PARAMETER -> parameters++;
                    case LOCAL -> locals++;
                    case FUNCTION_STATIC -> statics++;
                }
                if (variable.location() instanceof ExportEmission.NoLocation missing) {
                    String name = variable.kind() == ExportEmission.Kind.PARAMETER
                        ? ExportInventory.parameterIdentity(variable.parameterOrdinal(), variable.displayName())
                        : variable.internalName();
                    omissions.add(new Omission(name, OptionalLong.of(function.function().address()),
                        "location", missing.reason(), missing.diagnostic()));
                }
            }
        }
        if (source != null) {
            for (var function : source.functions()) {
                control.checkCancelled();
                if (function.failureDiagnostic() != null) {
                    omissions.add(new Omission(function.name(), OptionalLong.of(function.address()),
                        "source", "DECOMPILATION_FAILED", function.failureDiagnostic()));
                }
                else if (function.omissionDiagnostic() != null) {
                    omissions.add(new Omission(function.name(), OptionalLong.of(function.address()),
                        "source", "SOURCE_OMITTED", function.omissionDiagnostic()));
                }
            }
        }
        // emitGlobals emits one variable DIE per retained global, including declaration-only globals.
        return new ExportInventory(emission.functions().size(), model == null ? 0 : model.globals().size(),
            parameters, locals, statics, omissions);
    }
}
