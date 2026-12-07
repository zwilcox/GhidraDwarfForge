// Apply the exported PDB through the host's own PDB reader to a fresh import of the original image.
//@category Tests
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.TreeSet;

import ghidra.app.script.GhidraScript;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbParser;
import ghidra.app.util.bin.format.pdb2.pdbreader.PdbReaderOptions;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.pdb.pdbapplicator.DefaultPdbApplicator;
import ghidra.app.util.pdb.pdbapplicator.PdbApplicatorOptions;
import ghidra.program.model.data.Structure;

public class CheckExperimentalPdb extends GhidraScript {
    @Override
    protected void run() throws Exception {
        var args = getScriptArgs();
        if (args.length != 5) throw new IllegalArgumentException("Expected language, function RVA, data RVA, PDB and source");
        if (!currentProgram.getLanguageID().getIdAsString().equals(args[0])) throw new AssertionError("Unexpected language");
        var entry = currentProgram.getImageBase().addNoWrap(Long.decode(args[1]));
        var global = currentProgram.getImageBase().addNoWrap(Long.decode(args[2]));
        var symbols = currentProgram.getSymbolTable();
        if (Arrays.stream(symbols.getSymbols(entry)).anyMatch(s -> s.getName().equals("curated_forge_seven")) ||
                Arrays.stream(symbols.getSymbols(global)).anyMatch(s -> s.getName().equals("curated_pair"))) {
            throw new AssertionError("Fresh import already has the analyst names");
        }
        var pdbFile = Path.of(args[3]).toFile();
        var source = Path.of(args[4]);
        var options = new PdbApplicatorOptions();
        options.setApplySourceLineNumbers(true);
        var log = new MessageLog();
        try (var pdb = PdbParser.parse(pdbFile, new PdbReaderOptions(), monitor)) {
            pdb.deserialize();
            var applicator = new DefaultPdbApplicator(pdb, currentProgram, currentProgram.getDataTypeManager(),
                currentProgram.getImageBase(), options, monitor, log);
            applicator.applyNoAnalysisState();
        }
        println(log.toString());
        var function = getFunctionAt(entry);
        if (function == null || Arrays.stream(symbols.getSymbols(entry)).noneMatch(s -> s.getName().equals("curated_forge_seven")) ||
                function.getReturnType().getLength() != 4 || !function.getReturnType().getName().equals("int")) {
            throw new AssertionError("The imported PDB lost the function address, name or signed integer return type");
        }
        var data = getDataAt(global);
        if (Arrays.stream(symbols.getSymbols(global)).noneMatch(s -> s.getName().equals("curated_pair")) ||
                data == null || !(data.getBaseDataType() instanceof Structure pair) || !pair.getName().equals("RecoveredPair") ||
                pair.getLength() != 8 || pair.getNumComponents() != 2 ||
                !pair.getComponent(0).getFieldName().equals("first") || pair.getComponent(0).getOffset() != 0 ||
                !pair.getComponent(1).getFieldName().equals("second") || pair.getComponent(1).getOffset() != 4 ||
                currentProgram.getMemory().getInt(global) != 7 || currentProgram.getMemory().getInt(global.add(4)) != 17) {
            throw new AssertionError("The imported PDB lost the data address, fields or values");
        }
        var text = Files.readAllLines(source);
        var manager = currentProgram.getSourceFileManager();
        var lines = new TreeSet<Integer>();
        for (var file : manager.getMappedSourceFiles()) {
            String name = file.getFilename();
            if (!source.getFileName().toString().equals(name)) continue;
            for (var row : manager.getSourceMapEntries(file)) {
                monitor.checkCancelled();
                if (!function.getBody().contains(row.getBaseAddress())) continue;
                int line = row.getLineNumber();
                if (line < 1 || line > text.size()) throw new AssertionError("Source row outside the published file");
                if (text.get(line - 1).strip().equals("return 7;")) lines.add(line);
            }
        }
        if (lines.isEmpty()) throw new AssertionError("No imported source row locates the leaf's return statement");
        println("EXPERIMENTAL_STATIC_ROUND_TRIP " + args[0] + " function=" + entry + " aggregate=" + global + " sourceLines=" + lines);
    }
}
