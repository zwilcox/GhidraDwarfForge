// Gives three globals a never-defined structure, a typedef of it, and a structure ending in a zero-length array.
// @category DWARF.Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import com.google.gson.GsonBuilder;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.symbol.SourceType;
import ghidradwarfforge.GhidraImageBase;

public class PrepareZeroLengthTypes extends GhidraScript {
    private static final CategoryPath CATEGORY = new CategoryPath("/ForgeZeroLength");

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2 || !(args[0].equals("curate") || args[0].equals("observe"))) {
            throw new IllegalArgumentException("Expected curate|observe output.json");
        }
        var manager = currentProgram.getDataTypeManager();
        if (args[0].equals("curate")) {
            var placeholder = manager.resolve(new StructureDataType(CATEGORY, "placeholder", 0, manager),
                DataTypeConflictHandler.REPLACE_HANDLER);
            var alias = manager.resolve(new TypedefDataType(CATEGORY, "placeholder_t", placeholder, manager),
                DataTypeConflictHandler.REPLACE_HANDLER);
            var layout = new StructureDataType(CATEGORY, "packet", 0, manager);
            layout.add(new IntegerDataType(manager), "count", null);
            layout.add(new ArrayDataType(new CharDataType(manager), 0, 1, manager), "data", null);
            var packet = manager.resolve(layout, DataTypeConflictHandler.REPLACE_HANDLER);
            for (var global : Map.of("opaque_handle", placeholder, "aliased_handle", alias, "current_packet", packet)
                    .entrySet()) {
                var symbol = getSymbols(global.getKey(), currentProgram.getGlobalNamespace()).get(0);
                var pointer = new PointerDataType(global.getValue(), manager);
                DataUtilities.createData(currentProgram, symbol.getAddress(), pointer, pointer.getLength(),
                    DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
                createLabel(symbol.getAddress(), global.getKey(), true, SourceType.USER_DEFINED);
            }
        }
        var placeholder = (Structure) manager.getDataType(CATEGORY, "placeholder");
        var packet = (Structure) manager.getDataType(CATEGORY, "packet");
        var data = packet.getComponent(packet.getNumComponents() - 1);
        // Ghidra reports each zero-length type as one byte; the export must not.
        if (!placeholder.isNotYetDefined() || placeholder.getLength() != 1 || packet.getLength() != 4 ||
                !data.getFieldName().equals("data") || data.getOffset() != 4 || data.getLength() != 0 ||
                !data.getDataType().isZeroLength() || data.getDataType().getLength() != 1) {
            throw new AssertionError("Ghidra no longer describes the zero-length fixture types as expected");
        }
        long delta = currentProgram.getImageBase().getOffset() - GhidraImageBase.originalImageBase(currentProgram);
        var globals = new LinkedHashMap<String, Object>();
        for (String name : new String[] { "opaque_handle", "aliased_handle", "current_packet" }) {
            var symbol = getSymbols(name, currentProgram.getGlobalNamespace()).get(0);
            var type = (Pointer) getDataAt(symbol.getAddress()).getDataType();
            globals.put(name, Map.of("address", symbol.getAddress().getOffset() - delta,
                "target", type.getDataType().getPathName()));
        }
        Files.writeString(Path.of(args[1]), new GsonBuilder().setPrettyPrinting().create().toJson(Map.of(
            "globals", globals, "delta", delta,
            "origin", GhidraImageBase.class.getProtectionDomain().getCodeSource().getLocation().toString())) + "\n");
    }
}
