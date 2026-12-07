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
            long parentLength, long parentRecord, long record, long endRecord, long parentEndRecord) { }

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
                        long parentRecord = separated.getParentPointer();
                        var parent = procedures.get(parentRecord);
                        if (parent == null) {
                            throw new AssertionError("Separated code does not point to an earlier procedure");
                        }
                        inModule.add(new Fragment(parent.getName(), separated.getSegment(), separated.getOffset(),
                            separated.getBlockLength(), separated.getSegmentParent(), separated.getOffsetParent(),
                            parent.getProcedureLength(), parentRecord, at, separated.getEndPointer(), parent.getEndPointer()));
                        if (parent.getSegment() != separated.getSegmentParent() || parent.getOffset() != separated.getOffsetParent()) {
                            throw new AssertionError("The separated-code record disagrees with its parent entry address");
                        }
                    }
                }
                for (var fragment : inModule) {
                    if (!(fragment.parentRecord() < fragment.record() && fragment.record() < fragment.endRecord()
                            && fragment.endRecord() < fragment.parentEndRecord()
                            && Integer.valueOf(6).equals(kinds.get(fragment.endRecord()))
                            && Integer.valueOf(6).equals(kinds.get(fragment.parentEndRecord())))) {
                        throw new AssertionError("Bad nested CodeView end record: " + fragment);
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
