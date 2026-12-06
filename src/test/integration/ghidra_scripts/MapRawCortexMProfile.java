// Explicit analyst memory map for one raw Cortex-M profile fixture; never inferred.
// @category DWARF.Tests
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;

public class MapRawCortexMProfile extends GhidraScript {
    @Override
    protected void run() throws Exception {
        if (getScriptArgs().length != 1) throw new IllegalArgumentException("curation.json required");
        var manifest = new Gson().fromJson(Files.readString(Path.of(getScriptArgs()[0])), JsonObject.class);
        var layout = manifest.getAsJsonObject("layout");
        var memory = currentProgram.getMemory();
        if (memory.getBlocks().length != 1 || memory.getAllFileBytes().size() != 1) {
            throw new AssertionError("fixture must begin with one raw input block");
        }
        var flash = memory.getBlocks()[0];
        long flashBase = layout.get("flash").getAsLong();
        if (flash.getStart().getOffset() != flashBase) throw new AssertionError("raw flash is not at the selected base");
        flash.setName("flash");
        flash.setPermissions(true, false, true);
        long data = layout.get("sdata").getAsLong();
        long endData = layout.get("edata").getAsLong();
        long load = layout.get("sidata").getAsLong();
        var initialized = memory.createInitializedBlock("ram-initialization", toAddr(data),
            memory.getAllFileBytes().getFirst(), load - flashBase, endData - data, false);
        initialized.setPermissions(true, true, false);
        long bss = layout.get("sbss").getAsLong();
        var unknown = memory.createUninitializedBlock("unknown-ram", toAddr(bss),
            layout.get("ebss").getAsLong() - bss, false);
        unknown.setPermissions(true, true, false);
        currentProgram.getProgramContext().setValue(currentProgram.getRegister("TMode"),
            flash.getStart(), flash.getEnd(), BigInteger.ONE);
        for (var element : manifest.getAsJsonArray("functions")) {
            monitor.checkCancelled();
            var row = element.getAsJsonObject();
            var entry = toAddr(row.get("entry").getAsLong());
            var body = new AddressSet();
            for (var item : row.getAsJsonArray("ranges")) {
                var range = item.getAsJsonArray();
                body.add(toAddr(range.get(0).getAsLong()), toAddr(range.get(1).getAsLong() - 1));
            }
            if (!new DisassembleCommand(entry, body, true).applyTo(currentProgram, monitor)) {
                throw new AssertionError("raw fixture failed to decode " + row.get("name"));
            }
            // Ghidra derives the body from flow; the curation script checks it against the compiler.
            var function = createFunction(entry, row.get("name").getAsString());
            if (function == null || !body.contains(function.getBody())) {
                throw new AssertionError("flow body leaves the compiler Thumb mapping: " + row.get("name"));
            }
        }
        println("raw-cortex-m-profile-map=PASS flash=0x" + Long.toHexString(flashBase) +
            " bytes=" + flash.getSize());
    }
}
