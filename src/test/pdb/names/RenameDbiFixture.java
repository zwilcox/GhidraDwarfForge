// Rename the recovered callee between two exports to the same owned PE/PDB destination.
//@category Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SourceType;

public final class RenameDbiFixture extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (arguments.length != 1 || !currentProgram.getName().equals("fixture.exe")) {
            throw new IllegalArgumentException("Expected the DBI fixture and the callee RVA");
        }
        var callee = getFunctionAt(currentProgram.getImageBase().addNoWrap(Long.decode(arguments[0])));
        if (callee == null || !callee.getName().equals("curated_scale")) {
            throw new IllegalStateException("Expected the recovered callee at the original fixture address");
        }
        callee.setName("revised_scale", SourceType.USER_DEFINED);
        println("Renamed the recovered callee to " + callee.getName());
    }
}
