// Capture the independent listing widths and token rows used to check a packaged PE export.
//@category Tests
import com.google.gson.Gson;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidradwarfforge.AddressNormalizer;
import ghidradwarfforge.GhidraFunctionSymbols;
import ghidradwarfforge.GhidraSyntheticSource;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.targets.WindowsX64CallingConvention;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

public class CapturePeRows extends GhidraScript {
    record Row(long rva, int length, int line, String function, boolean fallThroughOnly) { }

    @Override
    protected void run() throws Exception {
        var out = Path.of(getScriptArgs()[0]);
        var image = PeImage.read(Path.of(currentProgram.getExecutablePath()), monitor::isCancelled);
        var space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        long delta = AddressNormalizer.rebaseDelta(currentProgram.getImageBase().getOffset(), image.preferredImageBase());
        var functions = GhidraFunctionSymbols.extractDetailed(currentProgram, monitor, this::println, delta).functions();
        var allocation = WindowsX64CallingConvention.forProgram(currentProgram, image).orElseThrow();
        var source = GhidraSyntheticSource.decompileDetailed(currentProgram, functions, delta, monitor, allocation, this::println).source();
        var rows = new TreeMap<Long, Row>(Long::compareUnsigned);
        for (var function : source.functionTokens()) {
            Address entry = currentProgram.getImageBase().addNoWrap(function.address() - image.preferredImageBase());
            var saved = getFunctionAt(entry);
            if (saved == null || !function.name().equals(saved.getName())) throw new AssertionError("Absent token owner");
            for (var line : function.lines()) {
                for (long address : line.addresses()) {
                    monitor.checkCancelled();
                    long rva = address - image.preferredImageBase();
                    var loaded = currentProgram.getImageBase().addNoWrap(rva);
                    var instruction = getInstructionAt(loaded);
                    if (instruction == null || !space.equals(loaded.getAddressSpace()) ||
                            !saved.getBody().contains(loaded, instruction.getMaxAddress())) continue;
                    boolean linear = instruction.getFlowType().isFallthrough() && !instruction.getFlowType().isJump() &&
                        !instruction.getFlowType().isCall() && !instruction.getFlowType().isTerminal();
                    var row = new Row(rva, instruction.getLength(), line.line(), function.name(), linear);
                    rows.merge(rva, row, (first, next) -> first.line() <= next.line() ? first : next);
                }
            }
        }
        if (rows.size() < 4) throw new AssertionError("Too few token-backed instruction starts");
        Files.write(out.resolve("logical.c"), source.utf8());
        Files.writeString(out.resolve("listing.json"), new Gson().toJson(Map.of("rows", List.copyOf(rows.values()),
            "functions", source.functions())));
        println("Captured independent PE listing extents and token line numbers");
    }
}
