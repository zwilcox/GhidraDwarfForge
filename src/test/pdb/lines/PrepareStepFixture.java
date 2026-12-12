// Save analyst names, the stepping signature, and a function with missing instruction bytes.
//@category Tests
import com.google.gson.JsonParser;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.listing.ReturnParameterImpl;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

public class PrepareStepFixture extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var exports = JsonParser.parseString(Files.readString(Path.of(getScriptArgs()[0]))).getAsJsonObject();
        var manager = currentProgram.getDataTypeManager();
        var integer = new IntegerDataType(manager);
        var memory = currentProgram.getMemory();
        var missing = memory.getBlock(".absent");
        if (missing == null || !missing.isInitialized()) throw new AssertionError("Expected fixture return paths");
        clearListing(missing.getStart(), missing.getEnd());
        memory.convertToUninitialized(missing);
        for (String name : List.of("write_steps", "missing_body", "after_gap")) {
            var address = currentProgram.getImageBase().addNoWrap(exports.get(name).getAsLong());
            var block = currentProgram.getMemory().getBlock(address);
            if (block == null || !block.isExecute()) throw new AssertionError("Expected executable section for " + name);
            var function = getFunctionAt(address);
            if (function == null) {
                disassemble(address);
                function = createFunction(address, name);
            }
            if (function == null) throw new AssertionError("No saved function at " + address);
            function.setName("curated_" + name, SourceType.USER_DEFINED);
            var args = name.equals("write_steps")
                ? new ParameterImpl[] { new ParameterImpl("slots", PointerDataType.getPointer(integer, manager), currentProgram) }
                : new ParameterImpl[0];
            function.updateFunction("__fastcall", new ReturnParameterImpl(integer, currentProgram),
                Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS, true, SourceType.USER_DEFINED, args);
        }
        println("Saved the three stepping fixture functions");
    }
}
