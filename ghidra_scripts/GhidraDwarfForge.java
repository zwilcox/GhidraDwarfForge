// Safe GhidraDwarfForge entry point used by the GUI Script Manager and headless analyzer.
// @category DWARF

import ghidra.app.script.GhidraScript;
import ghidradwarfforge.GhidraExportCommand;

public class GhidraDwarfForge extends GhidraScript {
    @Override
    protected void run() throws Exception {
        GhidraExportCommand.run(this, state, currentProgram, monitor);
    }
}
