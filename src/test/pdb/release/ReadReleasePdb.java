// Apply one compiler or Forge PDB to a fresh PE import and report the types Ghidra installed.
//@category Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import com.google.gson.Gson;
import com.google.gson.JsonParser;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbParser;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.pdb.pdbapplicator.DefaultPdbApplicator;
import ghidra.app.util.pdb.pdbapplicator.PdbApplicatorOptions;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Structure;

public class ReadReleasePdb extends GhidraScript {
    record Type(String name, int size) {}
    record Field(String name, int offset, int size, String type) {}
    record Observation(String language, String imageSha256, String guid, int age, long functionRva,
            List<String> symbols, Type result, List<Type> parameters, String aggregate, int size, List<Field> fields) {}

    private Type describe(DataType type) {
        return new Type(type.getName(), type.getLength());
    }

    private List<Structure> definitions(String name) throws Exception {
        var result = new ArrayList<Structure>();
        var types = currentProgram.getDataTypeManager().getAllStructures();
        while (types.hasNext()) {
            monitor.checkCancelled();
            var type = types.next();
            if (type.getName().equals(name) && !type.isNotYetDefined()) {
                result.add(type);
            }
        }
        return result;
    }

    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 3) throw new IllegalArgumentException("Expected PDB, fixture facts and result file");
        var facts = JsonParser.parseString(Files.readString(Path.of(args[1]))).getAsJsonObject();
        var language = currentProgram.getLanguageID().getIdAsString();
        var sha256 = currentProgram.getExecutableSHA256();
        if (!facts.get("language").getAsString().equals(language) ||
                !facts.get("imageSha256").getAsString().equalsIgnoreCase(sha256)) {
            throw new AssertionError("The imported executable or processor differs from the fixture");
        }
        var aggregate = facts.get("aggregate").getAsString();
        if (!definitions(aggregate).isEmpty()) throw new AssertionError("The fresh import already defines " + aggregate);
        long rva = facts.get("functionRva").getAsLong();
        var address = currentProgram.getImageBase().addNoWrap(rva);
        var log = new MessageLog();
        String guid;
        int age;
        try (var pdb = PdbParser.parse(Path.of(args[0]).toFile(), new PdbReaderOptions(), monitor)) {
            pdb.deserialize();
            guid = pdb.getGuid().toString();
            age = pdb.getAge();
            var applicator = new DefaultPdbApplicator(pdb, currentProgram, currentProgram.getDataTypeManager(),
                currentProgram.getImageBase(), new PdbApplicatorOptions(), monitor, log);
            applicator.applyNoAnalysisState();
        }
        println(log.toString());
        var function = getFunctionAt(address);
        if (function == null) throw new AssertionError("No applied function at " + address);
        var names = Arrays.stream(currentProgram.getSymbolTable().getSymbols(address))
            .map(symbol -> symbol.getName()).sorted().toList();
        var parameters = Arrays.stream(function.getParameters()).filter(p -> !p.isAutoParameter())
            .map(p -> describe(p.getDataType())).toList();
        var types = definitions(aggregate);
        if (types.size() != 1) throw new AssertionError("Expected one complete " + aggregate + ", found " + types);
        var type = types.get(0);
        var fields = Arrays.stream(type.getDefinedComponents())
            .map(field -> new Field(field.getFieldName(), field.getOffset(), field.getLength(), field.getDataType().getName())).toList();
        var observed = new Observation(language, sha256, guid, age, rva, names, describe(function.getReturnType()),
            parameters, type.getName(), type.getLength(), fields);
        Files.writeString(Path.of(args[2]), new Gson().toJson(observed));
    }
}
