// Decode CodeView's separated-code record through Ghidra's PDB reader.
//@category Tests
import com.google.gson.Gson;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbParser;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.AbstractProcedureMsSymbol;
import ghidra.app.util.bin.format.pdb2.pdbreader.symbol.SeparatedCodeFromCompilerSupportMsSymbol;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

public class ReadSplitRecords extends GhidraScript {
    private record Fragment(String name, int section, long start, long length, int parentSection, long parentStart,
            long parentLength, long parentRecord, long scopeParent, long record, long endRecord, long parentEndRecord) { }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        var fragments = new ArrayList<Fragment>();
        try (var provider = new ByteArrayProvider(Files.readAllBytes(Path.of(args[0])));
                var pdb = PdbParser.parse(provider, new PdbReaderOptions(), monitor)) {
            pdb.deserialize();
            var dbi = pdb.getDebugInfo();
            for (int i = 1; i <= dbi.getNumModules(); i++) {
                var records = dbi.getSymbolIterator(i);
                var procedures = new HashMap<Long, AbstractProcedureMsSymbol>();
                var kinds = new HashMap<Long, Integer>();
                var inModule = new ArrayList<Fragment>();
                while (records.hasNext()) {
                    long at = records.getCurrentOffset();
                    var symbol = records.next();
                    kinds.put(at, symbol.getPdbId());
                    if (symbol instanceof AbstractProcedureMsSymbol procedure) {
                        procedures.put(at, procedure);
                    }
                    else if (symbol instanceof SeparatedCodeFromCompilerSupportMsSymbol separated) {
                        long scopeParent = separated.getParentPointer();
                        var candidates = procedures.entrySet().stream().filter(entry ->
                            entry.getValue().getSegment() == separated.getSegmentParent() &&
                            entry.getValue().getOffset() == separated.getOffsetParent()).toList();
                        if (candidates.size() != 1) {
                            throw new AssertionError("Separated code does not name one earlier procedure by section and offset");
                        }
                        var owner = candidates.getFirst();
                        var parent = owner.getValue();
                        inModule.add(new Fragment(parent.getName(), separated.getSegment(), separated.getOffset(),
                            separated.getBlockLength(), separated.getSegmentParent(), separated.getOffsetParent(),
                            parent.getProcedureLength(), owner.getKey(), scopeParent, at, separated.getEndPointer(), parent.getEndPointer()));
                    }
                }
                for (var fragment : inModule) {
                    boolean topLevel = fragment.scopeParent() == 0 && fragment.parentEndRecord() + 4 == fragment.record();
                    boolean nested = fragment.scopeParent() == fragment.parentRecord() &&
                        fragment.endRecord() < fragment.parentEndRecord();
                    if (!(fragment.parentRecord() < fragment.record() && fragment.record() < fragment.endRecord()
                            && (topLevel || nested)
                            && Integer.valueOf(6).equals(kinds.get(fragment.endRecord()))
                            && Integer.valueOf(6).equals(kinds.get(fragment.parentEndRecord())))) {
                        throw new AssertionError("Bad separated-code scope boundaries: " + fragment);
                    }
                }
                fragments.addAll(inModule);
            }
        }
        if (fragments.size() != 1 || !fragments.getFirst().name().equals("curated_split_body")) {
            throw new AssertionError("Expected one separated fragment of the curated function: " + fragments);
        }
        Files.writeString(Path.of(args[1]), new Gson().toJson(List.copyOf(fragments)));
        println("Decoded the separated fragment and its parent procedure with Ghidra's PDB reader");
    }
}
