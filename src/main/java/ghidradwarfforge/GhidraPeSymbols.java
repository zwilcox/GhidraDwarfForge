package ghidradwarfforge;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import ghidradwarfforge.targets.GhidraWindowsImageStores;
import ghidradwarfforge.types.ProgramTypeModel;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.function.Consumer;

import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.targets.WindowsI386Frames;
import ghidradwarfforge.source.InstructionLine;

/** Takes one snapshot of the current listing and produces the synthetic C projection for a PE image. */
final class GhidraPeSymbols {
    private GhidraPeSymbols() { }

    record Extraction(ExportModel model, List<GhidraFunctionSymbols.SkippedFunction> skippedFunctions) { }

    static Extraction extract(Program program, PeImage image, FileDigests.Observation original,
            ExportModel.Target target, String sourceName,
            TaskMonitor monitor, Consumer<String> diagnostic, int decompileTimeout) throws CancelledException, IOException {
        String languageId = program.getLanguageID().getIdAsString();
        long delta = AddressNormalizer.rebaseDelta(program.getImageBase().getOffset(), image.preferredImageBase());
        var extraction = GhidraFunctionSymbols.extractDetailed(program, monitor, diagnostic, delta);
        var functions = extraction.functions();
        var abi = ghidradwarfforge.targets.WindowsX64CallingConvention.forProgram(program, image);
        var allocation = abi.<GhidraParameterAllocation>map(profile -> profile).orElse(GhidraParameterAllocation.UNCHANGED);
        // As for ELF, an export of 1,000 or more functions uses up to four decompiler processes.
        var decompiled = GhidraSyntheticSource.decompileObserved(program, functions, delta, monitor, allocation,
            diagnostic, (function, result, task) -> { }, decompileTimeout);
        var registers = abi.isPresent() ? abi.get().registers(monitor) : languageRegisters(program, target, monitor);
        ProgramTypeModel types;
        var path = original.path();
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        try (var channel = FileChannel.open(path)) {
            GhidraWindowsImageStores stores = null;
            try {
                stores = GhidraWindowsImageStores.forProgram(program, image, channel, monitor);
            }
            catch (IOException unavailable) {
                diagnostic.accept("Omitted Windows image-store evidence: " + unavailable.getMessage());
            }
            types = GhidraTypeGraph.extractFromDecompilation(program, functions, decompiled,
                new GhidraTypeGraph.ExtractionOptions(registers, delta, allocation, null, null),
                stores == null ? null : stores::find, monitor, diagnostic);
        }
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var listing = program.getListing();
        var lines = InstructionLine.fromTokens(decompiled.source(), functions, start -> {
            var address = space.getAddress(AddressNormalizer.toGhidraAddress(start, delta, space.getSize()));
            var instruction = listing.getInstructionAt(address);
            return instruction == null ? 0 : instruction.getLength();
        }, monitor::isCancelled);
        var request = new ExportRequest(functions, decompiled.source(), types, sourceName, null,
            publicNames(program, delta, monitor), lines);
        var compiler = program.getCompilerSpec();
        var defaultConvention = compiler.getDefaultCallingConvention();
        var frames = WindowsI386Frames.extract(program, image, original, functions, delta, monitor, diagnostic);
        var model = new ExportModel(target, languageId, compiler.getCompilerSpecID().getIdAsString(),
            ExportModel.Language.C, request, defaultConvention == null ? "" : defaultConvention.getName(), frames);
        return new Extraction(model, extraction.skippedFunctions());
    }

    private static TargetRegisterMap languageRegisters(Program program, ExportModel.Target target, TaskMonitor monitor)
            throws CancelledException {
        String languageId = program.getLanguageID().getIdAsString();
        var names = new TreeSet<String>();
        for (var register : program.getLanguage().getRegisters()) {
            monitor.checkCancelled();
            if (register.isBaseRegister()) names.add(register.getName());
        }
        return new TargetRegisterMap("pe-" + target.name(), "Ghidra language " + languageId, names)
            .withLanguage(languageId);
    }

    private static List<ExportRequest.PublicName> publicNames(Program program, long delta, TaskMonitor monitor)
            throws CancelledException {
        var table = program.getSymbolTable();
        var space = program.getAddressFactory().getDefaultAddressSpace();
        var addresses = table.getExternalEntryPointIterator();
        var names = new ArrayList<ExportRequest.PublicName>();
        while (addresses.hasNext()) {
            monitor.checkCancelled();
            var address = addresses.next();
            var block = program.getMemory().getBlock(address);
            if (!space.equals(address.getAddressSpace()) || block == null || !block.isLoaded() ||
                    block.isMapped() || block.isOverlay()) continue;
            long preferred = AddressNormalizer.toPreferredAddress(address.getOffset(), delta, space.getSize());
            boolean isFunction = program.getFunctionManager().getFunctionAt(address) != null;
            for (var symbol : table.getSymbols(address)) {
                monitor.checkCancelled();
                if (symbol.isPrimary() || symbol.getSource() == SourceType.IMPORTED) {
                    names.add(new ExportRequest.PublicName(symbol.getName(true), preferred, isFunction));
                }
            }
        }
        return names;
    }
}
