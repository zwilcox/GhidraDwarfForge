// Retain the imported bytes and MD5 while modeling a saved program without SHA-256.
// @category DWARF.Tests

import ghidra.app.script.GhidraScript;

public class ClearFixtureImportSha extends GhidraScript {
    @Override
    protected void run() {
        if (currentProgram.getMemory().getAllFileBytes().size() != 1 ||
                !currentProgram.getExecutableMD5().matches("[0-9a-fA-F]{32}") ||
                !currentProgram.getExecutableSHA256().matches("[0-9a-fA-F]{64}")) {
            throw new IllegalStateException("expected a real imported ELF with both digests");
        }
        currentProgram.setExecutableSHA256("");
        println("fixture-import-sha-cleared");
    }
}
