// Curates a linked i386 function and an analysis-only function in read/write data.
// @category DWARF.Tests

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.symbol.SourceType;

public class PrepareElf32Rebase extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var start = getFunctionAt(toAddr("00401000"));
        if (start == null) throw new AssertionError("missing entry function");
        if (!start.getName().equals("_start")) start.setName("_start", SourceType.USER_DEFINED);
        var high = getFunctionAt(toAddr("81000000"));
        if (high == null) throw new AssertionError("missing high function");
        high.setName("recovered_high", SourceType.USER_DEFINED);
        high.setReturnType(IntegerDataType.dataType, SourceType.USER_DEFINED);
        var incoming = new ParameterImpl("incoming", IntegerDataType.dataType,
            currentProgram.getRegister("ECX"), currentProgram, SourceType.USER_DEFINED);
        high.replaceParameters(Function.FunctionUpdateType.CUSTOM_STORAGE, true,
            SourceType.USER_DEFINED, incoming);
        var data = toAddr("81001000");
        if (currentProgram.getMemory().getBlock(data).isExecute()) throw new AssertionError("data is executable");
        currentProgram.getFunctionManager().createFunction("analyst_data_only", data,
            new AddressSet(data), SourceType.USER_DEFINED);
        if (getScriptArgs()[0].equals("rebase")) {
            var original = currentProgram.getImageBase();
            currentProgram.setImageBase(original.addWrap(0x80000000L), true);
            if (!high.getEntryPoint().equals(toAddr("01000000"))) throw new AssertionError("function did not wrap");
        }
    }
}
