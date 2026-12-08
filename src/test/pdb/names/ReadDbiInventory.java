// Read the fixture PDB through the host Ghidra loader independently of the writer.
//@category Tests
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import com.google.gson.Gson;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.pdb2.pdbreader.MsSymbolIterator;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbParser;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AbstractDataMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AbstractProcedureMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AbstractPublicMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AddressMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.NameMsSymbol;
import ghidra.app.script.GhidraScript;

/** Independent fixture reader using Ghidra's own MSF, DBI and CodeView implementation. */
public final class ReadDbiInventory extends GhidraScript {
    private record Row(String module, String kind, String name, int section, long offset, long length) { }
    private record Inventory(String guid, long age, long signature, List<String> modules, List<Row> symbols) { }

    private static void collect(String module, MsSymbolIterator symbols, List<Row> result) {
        while (symbols.hasNext()) {
            var symbol = symbols.next();
            String kind;
            long length = 0;
            if (symbol instanceof AbstractProcedureMsSymbol procedure) {
                kind = "procedure";
                length = procedure.getProcedureLength();
            }
            else if (symbol instanceof AbstractPublicMsSymbol) kind = "public";
            else if (symbol instanceof AbstractDataMsSymbol) kind = "data";
            else continue;
            var location = (AddressMsSymbol) symbol;
            result.add(new Row(module, kind, ((NameMsSymbol) symbol).getName(), location.getSegment(),
                location.getOffset(), length));
        }
    }

    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 2) throw new IllegalArgumentException("Expected input PDB and output JSON paths");
        var bytes = java.nio.file.Files.readAllBytes(Path.of(args[0]));
        try (var provider = new ByteArrayProvider(bytes);
                var pdb = PdbParser.parse(provider, new PdbReaderOptions(), monitor)) {
            pdb.deserialize();
            var dbi = pdb.getDebugInfo();
            var modules = new ArrayList<String>();
            var symbols = new ArrayList<Row>();
            collect("", dbi.getSymbolIterator(), symbols);
            for (int i = 1; i <= dbi.getNumModules(); i++) {
                String name = dbi.getModuleInformation(i).getModuleName();
                modules.add(name);
                collect(name, dbi.getSymbolIterator(i), symbols);
            }
            var inventory = new Inventory(pdb.getGuid().toString(), Integer.toUnsignedLong(pdb.getAge()),
                Integer.toUnsignedLong(pdb.getSignature()), modules, symbols);
            java.nio.file.Files.writeString(Path.of(args[1]), new Gson().toJson(inventory));
        }
    }
}
