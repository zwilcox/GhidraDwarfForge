package ghidradwarfforge.export;

import java.util.List;
import ghidradwarfforge.annotations.SyntheticConstants;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.source.InstructionLine;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;

/** Recovered program data shared by symbol writers. Symbol-only callers can omit source and type data. */
public record ExportRequest(List<FunctionSymbol> functions, SyntheticSourceFile syntheticSource,
        ProgramTypeModel typeModel, String sourceFileName, SyntheticConstants syntheticConstants,
        List<PublicName> publicNames, List<InstructionLine> instructionLines) {
    /** A spelling at a program address explicitly marked as an external entry point. */
    public record PublicName(String name, long address, boolean function) {
        public PublicName {
            if (name == null || name.isBlank() || name.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("Invalid external entry point name");
            }
        }
    }

    public ExportRequest(List<FunctionSymbol> functions, SyntheticSourceFile syntheticSource,
            ProgramTypeModel typeModel, String sourceFileName, SyntheticConstants syntheticConstants) {
        this(functions, syntheticSource, typeModel, sourceFileName, syntheticConstants, List.of());
    }

    public ExportRequest(List<FunctionSymbol> functions, SyntheticSourceFile syntheticSource,
            ProgramTypeModel typeModel, String sourceFileName, SyntheticConstants syntheticConstants, List<PublicName> publicNames) {
        this(functions, syntheticSource, typeModel, sourceFileName, syntheticConstants, publicNames, List.of());
    }

    public ExportRequest {
        functions = List.copyOf(functions);
        publicNames = List.copyOf(publicNames);
        instructionLines = List.copyOf(instructionLines);
    }
}
