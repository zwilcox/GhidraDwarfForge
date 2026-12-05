// Save analyst function, variable and member names in the private debuglink fixture.
// @category DWARF.Tests

import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.LocalVariableImpl;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.symbol.SourceType;

public class CurateDebuglinkEntry extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected fixture entry address");
        }
        var function = getFunctionAt(toAddr(args[0]));
        if (function == null) {
            throw new AssertionError("fixture entry function was not analyzed");
        }
        function.setName("debuglink_analyst_entry", SourceType.USER_DEFINED);
        var manager = currentProgram.getDataTypeManager();
        var shape = new StructureDataType("debuglink_analyst_state", 0, manager);
        shape.add(IntegerDataType.dataType, "debuglink_analyst_member", null);
        var saved = manager.addDataType(shape, DataTypeConflictHandler.DEFAULT_HANDLER);
        function.addLocalVariable(new LocalVariableImpl("debuglink_saved_state", 0, saved,
            VariableStorage.UNASSIGNED_STORAGE, false, currentProgram, SourceType.USER_DEFINED), SourceType.USER_DEFINED);
        analyzeChanges(currentProgram);
        println("debuglink-research-analyst-name=APPLIED");
    }
}
