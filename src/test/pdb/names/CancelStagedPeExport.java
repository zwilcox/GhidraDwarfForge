// Exercise the production command after it begins writing a real staged PE source.
//@category Tests
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CancellationException;

import ghidra.app.script.GhidraScript;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitorAdapter;
import ghidradwarfforge.GhidraExportCommand;

public final class CancelStagedPeExport extends GhidraScript {
    @Override
    protected void run() throws Exception {
        List<String> arguments = List.of(getScriptArgs());
        int outputIndex = arguments.indexOf("--output");
        if (outputIndex < 0 || outputIndex + 1 >= arguments.size()) {
            throw new IllegalArgumentException("Expected --output followed by the fixture PDB path");
        }
        Path pdb = Path.of(arguments.get(outputIndex + 1)).toAbsolutePath();
        Path source = pdb.resolveSibling(pdb.getFileName() + ".c");
        if (Files.exists(pdb) || Files.exists(source)) throw new IllegalArgumentException("Expected an empty output pair");
        var staged = new TaskMonitorAdapter(true) {
            boolean sawSource;

            @Override
            public boolean isCancelled() {
                if (!sawSource) {
                    try (var files = Files.newDirectoryStream(pdb.getParent(), "*-stage-1-*.staged")) {
                        for (var file : files) {
                            if (Files.size(file) > 0) {
                                sawSource = true;
                                cancel();
                                break;
                            }
                        }
                    }
                    catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                }
                return super.isCancelled();
            }
        };
        try {
            GhidraExportCommand.run(this, state, currentProgram, staged);
            throw new AssertionError("The cancelled PE export returned success");
        }
        catch (CancelledException | CancellationException expected) {
            if (!staged.sawSource || Files.exists(pdb) || Files.exists(source)) {
                throw new AssertionError("The staged cancellation did not preserve the empty output pair", expected);
            }
            try (var files = Files.newDirectoryStream(pdb.getParent(), "*.staged")) {
                if (files.iterator().hasNext()) throw new AssertionError("An uncommitted stage survived cancellation");
            }
            println("Verified PE cancellation after staged synthetic source bytes, with both final paths absent");
        }
    }
}
