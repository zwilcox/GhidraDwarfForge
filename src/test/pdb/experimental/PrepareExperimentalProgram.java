// Save analyst-defined function, type and global names into the original PE's Ghidra program.
//@category Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.symbol.SourceType;

public class PrepareExperimentalProgram extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 3) throw new IllegalArgumentException("Expected exact language, function RVA and data RVA");
        if (!currentProgram.getLanguageID().getIdAsString().equals(args[0]) || currentProgram.getDefaultPointerSize() != 4) {
            throw new IllegalArgumentException("Unexpected static fixture language " + currentProgram.getLanguageID());
        }
        var base = currentProgram.getImageBase();
        var entry = base.addNoWrap(Long.decode(args[1]));
        var global = base.addNoWrap(Long.decode(args[2]));
        var memory = currentProgram.getMemory();
        if (!memory.getBlock(entry).isExecute() || !memory.getBlock(global).isWrite() ||
                memory.getInt(global) != 7 || memory.getInt(global.add(4)) != 17) {
            throw new AssertionError("Fixture addresses or original aggregate values differ");
        }
        var function = getFunctionAt(entry);
        if (function == null) {
            disassemble(entry);
            function = createFunction(entry, null);
        }
        if (function == null || !function.getEntryPoint().equals(entry)) throw new AssertionError("Missing entry body");
        function.setName("curated_forge_seven", SourceType.USER_DEFINED);
        function.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
        currentProgram.getSymbolTable().addExternalEntryPoint(entry);
        var types = currentProgram.getDataTypeManager();
        var pair = new StructureDataType(new CategoryPath("/experimental"), "RecoveredPair", 0, types);
        pair.add(IntegerDataType.dataType, "first", null);
        pair.add(IntegerDataType.dataType, "second", null);
        var saved = types.addDataType(pair, DataTypeConflictHandler.DEFAULT_HANDLER);
        clearListing(global, global.addNoWrap(7));
        createData(global, saved);
        var label = currentProgram.getSymbolTable().createLabel(global, "curated_pair", SourceType.USER_DEFINED);
        label.setPrimary();
        currentProgram.getSymbolTable().addExternalEntryPoint(global);
        println("Curated static fixture " + currentProgram.getLanguageID() + " entry=" + entry + " global=" + global);
    }
}
