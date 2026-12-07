// Apply analyst names to the dedicated stripped x64 PE fixture using independently linked RVAs.
//@category Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.symbol.SourceType;

public final class PrepareDbiFixture extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 5 || !currentProgram.getName().equals("fixture.exe") ||
                !currentProgram.getExecutableFormat().equals(ghidra.app.util.opinion.PeLoader.PE_NAME)) {
            throw new IllegalArgumentException("Expected the dedicated PE fixture, preferred base, three RVAs and rebase delta");
        }
        var base = currentProgram.getImageBase();
        if (base.getOffset() != Long.decode(args[0])) throw new IllegalStateException("Unexpected PE import base");
        for (int i = 0; i < 2; i++) {
            String name = i == 0 ? "curated_scale" : "curated_entry";
            var address = base.addNoWrap(Long.decode(args[1 + i]));
            var f = getFunctionAt(address);
            if (f == null) throw new IllegalStateException("Analysis did not recover the fixture function at " + address);
            f.setName(name, SourceType.USER_DEFINED);
            if (!f.getName().equals(name)) throw new IllegalStateException("Could not apply analyst function name");
        }
        var address = base.addNoWrap(Long.decode(args[3]));
        var integer = new IntegerDataType(currentProgram.getDataTypeManager());
        DataUtilities.createData(currentProgram, address, integer, integer.getLength(),
            DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
        var label = currentProgram.getSymbolTable().createLabel(address, "curated_counter", SourceType.USER_DEFINED);
        label.setPrimary();
        if (getInt(address) != 7 || !label.isPrimary()) throw new IllegalStateException("Incorrect fixture global");
        long delta = Long.decode(args[4]);
        if (delta != 0) {
            currentProgram.setImageBase(base.addNoWrap(delta), true);
            if (!getFunctionAt(base.addNoWrap(delta + Long.decode(args[1]))).getName().equals("curated_scale")) {
                throw new IllegalStateException("Rebasing lost the analyst's callee");
            }
        }
        println("Prepared the recovered M2 PE symbols");
    }
}
