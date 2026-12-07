package ghidradwarfforge.export;

import java.util.List;
import ghidradwarfforge.annotations.SyntheticConstants;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;

/** Recovered program data shared by symbol writers. Symbol-only callers can omit source and type data. */
public record ExportRequest(List<FunctionSymbol> functions, SyntheticSourceFile syntheticSource,
        ProgramTypeModel typeModel, String sourceFileName, SyntheticConstants syntheticConstants) {
    public ExportRequest {
        functions = List.copyOf(functions);
    }
}
