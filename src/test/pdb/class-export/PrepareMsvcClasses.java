// Apply the fixture's named data members from a native source-layout probe.
//@category Tests
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.symbol.SourceType;
import ghidradwarfforge.GhidraClassBindings;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;

public class PrepareMsvcClasses extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 1) throw new IllegalArgumentException("Expected the native field probe output");
        var lines = Files.readAllLines(Path.of(args[0]));
        var symbols = currentProgram.getSymbolTable();
        var manager = currentProgram.getDataTypeManager();
        var owners = new LinkedHashMap<String, GhidraClass>();
        var drafts = new LinkedHashMap<String, Structure>();
        var saved = new LinkedHashMap<String, Structure>();
        for (var line : lines) {
            monitor.checkCancelled();
            var cells = line.split(" ");
            if (!cells[0].equals("type")) continue;
            var qualified = cells[1].split("::");
            if (cells.length != 3 || qualified.length != 2 || drafts.containsKey(cells[1])) {
                throw new IllegalArgumentException("Invalid class layout " + line);
            }
            var parent = symbols.getOrCreateNameSpace(currentProgram.getGlobalNamespace(), qualified[0], SourceType.USER_DEFINED);
            var existing = symbols.getNamespace(qualified[1], parent);
            var owner = existing == null ? symbols.createClass(parent, qualified[1], SourceType.USER_DEFINED)
                : existing instanceof GhidraClass c ? c : symbols.convertNamespaceToClass(existing);
            owners.put(cells[1], owner);
            var category = new CategoryPath("/" + qualified[0]);
            var draft = new StructureDataType(category, qualified[1], Integer.parseInt(cells[2]), manager);
            drafts.put(cells[1], draft);
        }
        int fieldCount = 0;
        for (var entry : drafts.entrySet()) {
            monitor.checkCancelled();
            String name = entry.getKey();
            var draft = entry.getValue();
            for (String line : lines) {
                if (!line.startsWith("field " + name + " ")) continue;
                var cells = line.split(" ");
                if (cells.length != 5) throw new IllegalArgumentException("Invalid field layout " + line);
                DataType type = cells[3].equals("int") ? IntegerDataType.dataType : saved.get(cells[3]);
                int offset = Integer.parseInt(cells[4]);
                if (type == null || offset < 0 || offset > draft.getLength() - type.getLength()) {
                    throw new IllegalArgumentException("Unsupported member type or extent " + line);
                }
                draft.replaceAtOffset(offset, type, type.getLength(), cells[2], "Measured on the original MSVC target");
                fieldCount++;
            }
            var type = (Structure) manager.resolve(draft, DataTypeConflictHandler.REPLACE_HANDLER);
            saved.put(name, type);
            GhidraClassBindings.save(currentProgram, owners.get(name), type,
                "Named fields and class size from the independent native source-layout probe", monitor);
            println("Saved class " + type.getPathName() + " bytes=" + type.getLength());
        }
        if (saved.size() != 12 || fieldCount != 14) throw new IllegalArgumentException("Incomplete source layout probe");
        println("CURATED_MSVC_FIELDS classes=" + saved.size() + " fields=" + fieldCount);
    }
}
