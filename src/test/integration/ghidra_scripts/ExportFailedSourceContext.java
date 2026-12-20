// Exercise real native decompilation failures through production source/type/DWARF components.
// @category DWARF.Tests
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompileOptions;
import ghidradwarfforge.GhidraFunctionSymbols;
import ghidradwarfforge.GhidraSyntheticSource;
import ghidradwarfforge.GhidraSourceContext;
import ghidradwarfforge.GhidraTypeGraph;
import ghidradwarfforge.GhidraTargetAgreement;
import ghidradwarfforge.GhidraAnnotationInventory;
import ghidradwarfforge.GhidraListingAnnotationSource;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.dwarf.DwarfSidecarExporter;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter;
import ghidradwarfforge.source.SourceContextMode;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParser;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import ghidradwarfforge.output.SourceBundle;
import ghidradwarfforge.output.SourceBundleStore;
import ghidradwarfforge.output.CompanionArtifactPublisher;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.elf.DebugSectionCompression;
import java.util.TreeMap;

public class ExportFailedSourceContext extends GhidraScript {
    @Override protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3 && args.length != 4) throw new IllegalArgumentException("labels input output-directory [source-lines]");
        int sourceLines = args.length == 4 ? Integer.parseInt(args[3]) : 0;
        if (sourceLines < 0) throw new IllegalArgumentException("negative source line target");
        var labels = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        long delta = Math.subtractExact(currentProgram.getImageBase().getOffset(), labels.getAsJsonObject("_imageBase").get("address").getAsLong());
        var selectedFunctions = GhidraFunctionSymbols.extract(currentProgram, monitor, ignored -> {}, delta).stream()
            .filter(function -> List.of("annotation_probe", "annotation_conflicts", "annotation_failure").contains(function.name())).toList();
        if (selectedFunctions.size() != 3) throw new AssertionError("selected function set missing");
        var target = GhidraTargetAgreement.requireAgreement(currentProgram, ElfImage.read(Path.of(args[1])));
        var inventory = GhidraAnnotationInventory.read(currentProgram, new GhidraAnnotationInventory.Limits(10000, 1000000), monitor);
        Path directory = Path.of(args[2]);
        Files.createDirectories(directory);
        for (String mode : args.length == 4 ? List.of("all", "mixed", "empty") : List.of("all", "mixed")) {
            var functions = selectedFunctions;
            var decoded = ghidradwarfforge.GhidraInstructionEvidence.capture(currentProgram, functions, delta, monitor, ignored -> {});
            var context = new GhidraSourceContext(currentProgram, SourceContextMode.BOTH, GhidraSourceContext.Limits.DEFAULT);
            var failures = new ArrayList<String>();
            var decompiled = GhidraSyntheticSource.decompileDetailed(currentProgram, mode.equals("empty") ? List.of() : functions, delta, monitor,
                (decompiler, function, timeout, taskMonitor) -> {
                    var options = new DecompileOptions();
                    options.setPRECommentIncluded(false); options.setPLATECommentIncluded(false);
                    options.setPOSTCommentIncluded(false); options.setEOLCommentIncluded(false);
                    options.setHeadCommentIncluded(false); options.setWARNCommentIncluded(true);
                    boolean fail = mode.equals("all") || function.getName().equals("annotation_probe");
                    if (fail) options.setMaxInstructions(1);
                    if (!decompiler.setOptions(options)) throw new AssertionError("native options rejected");
                    var result = decompiler.decompileFunction(function, timeout, taskMonitor);
                    if (fail) {
                        if (result.decompileCompleted() || !result.getErrorMessage().contains("maximum allowable instructions"))
                            throw new AssertionError("expected genuine native instruction-limit failure");
                        failures.add(function.getName());
                    }
                    else if (!result.decompileCompleted()) throw new AssertionError("subsequent native function did not recover");
                    context.accept(function, result, taskMonitor);
                    return result;
                });
            if (failures.size() != (mode.equals("empty") ? 0 : mode.equals("all") ? 3 : 1)) throw new AssertionError("failure count differs");
            var types = GhidraTypeGraph.extract(currentProgram, functions, target.name(), delta, monitor,
                ignored -> {}, decompiled.recoveredReturns(), decompiled.recoveredParameters());
            var contextual = context.compose(decompiled.source(), delta, 4 * 1024 * 1024, monitor);
            var annotated = GhidraListingAnnotationSource.compose(currentProgram, inventory, contextual, delta,
                4 * 1024 * 1024, monitor);
            if (!mode.equals("mixed") && (!annotated.source().mappedLines().isEmpty() ||
                    annotated.source().functions().stream().anyMatch(function -> function.decompiled())))
                throw new AssertionError("all-failed source acquired executable evidence");
            Path output = directory.resolve(mode + ".dbg");
            Path source = Path.of(output + ".c");
            var bundle = sourceLines == 0 ? null : SourceBundle.prepare(
                FileDigests.read(Path.of(args[1])).sha256(), source.getFileName().toString(),
                annotated.source(), sourceLines, monitor::isCancelled);
            Path original = Path.of(args[1]);
            class Generation implements CompanionArtifactPublisher.GenerationWriter {
                private SourceBundleStore.Installed installed;
                private MinimalDwarfSidecarExporter.ExportResult result;

                @Override public void installSourceFiles(SourceBundleStore.Installer installer) throws Exception {
                    if (bundle != null) {
                        installed = installer.install(bundle, List.of(original, output, source), monitor::isCancelled);
                    }
                }

                @Override public void write(List<Path> stages) throws Exception {
                    Path sidecarStage = stages.get(0);
                    result = new MinimalDwarfSidecarExporter(DebugSectionCompression.NONE, Map.of(),
                        bundle == null ? null : bundle.fileLayout()).export(original, sidecarStage, MinimalDwarfSidecarExporter.FunctionSymbol.of(functions),
                            annotated.source(), types, source.getFileName().toString(), monitor::isCancelled);
                    if (installed == null) {
                        annotated.source().writeAtomically(stages.get(1));
                    }
                    else {
                        Files.write(stages.get(1), bundle.indexBytes(monitor::isCancelled));
                        installed.synchronizeSidecarTime(sidecarStage, monitor::isCancelled);
                    }
                }

                void verify() throws Exception {
                    monitor.checkCancelled();
                    if (installed != null) installed.verify(monitor::isCancelled);
                }
            }
            var generation = new Generation();
            CompanionArtifactPublisher.stageAndPublish(original, List.of(output, source), generation, generation::verify);
            if (generation.installed != null && source.getFileSystem().supportedFileAttributeViews().contains("posix")) {
                var expected = Files.getPosixFilePermissions(source);
                for (Path dependency : generation.installed.files()) {
                    if (!Files.getPosixFilePermissions(dependency).equals(expected)) {
                        throw new AssertionError("source dependency mode differs from published index: " + dependency);
                    }
                }
            }
            var emitted = generation.result;
            if (mode.equals("empty")) {
                // Empty source is valid with known symbols. An empty symbol selection
                // remains an explicit native-export refusal, with no published change.
                for (Path rejected : List.of(output, directory.resolve("no-selection.dbg"))) {
                    byte[] before = Files.exists(rejected) ? Files.readAllBytes(rejected) : null;
                    Path rejectedSource = Path.of(rejected + ".c");
                    byte[] sourceBefore = Files.exists(rejectedSource) ? Files.readAllBytes(rejectedSource) : null;
                    boolean refused = false;
                    try {
                        CompanionArtifactPublisher.stageAndPublish(original, List.of(rejected, rejectedSource), stages -> {
                            new MinimalDwarfSidecarExporter(DebugSectionCompression.NONE, Map.of(),
                                bundle == null ? null : bundle.fileLayout())
                                .export(original, stages.get(0), List.of(), annotated.source(), types);
                            Files.writeString(stages.get(1), "unexpected source publication");
                        }, monitor::checkCancelled);
                    }
                    catch (IllegalArgumentException expected) {
                        if (!expected.getMessage().equals("at least one function is required")) throw expected;
                        refused = true;
                    }
                    if (!refused || (before == null ? Files.exists(rejected) :
                            !java.util.Arrays.equals(before, Files.readAllBytes(rejected))) ||
                            (sourceBefore == null ? Files.exists(rejectedSource) :
                            !java.util.Arrays.equals(sourceBefore, Files.readAllBytes(rejectedSource)))) {
                        throw new AssertionError("empty function selection changed published output");
                    }
                    try (var children = Files.list(directory)) {
                        if (children.anyMatch(path -> path.getFileName().toString().endsWith(".staged")))
                            throw new AssertionError("empty selection left staging files");
                    }
                }
                generation.verify();
            }
            if (!emitted.sectionNames().contains(".debug_line")) throw new AssertionError("source-file table is missing");
            var receipt = new TreeMap<String, Object>();
            receipt.put("mode", mode); receipt.put("nativeFailures", failures);
            receipt.put("sourceLines", sourceLines);
            receipt.put("emptySelectionRefusals", mode.equals("empty") ? 2 : 0);
            receipt.put("sourceFiles", emitted.emission().lines().files().names());
            receipt.put("sourceFunctions", annotated.source().functions());
            receipt.put("mappedLines", annotated.source().mappedLines());
            receipt.put("emittedLines", emitted.emission().lines());
            var coverage = ghidradwarfforge.coverage.ExportCoverage.build(types, annotated.source(), decoded,
                emitted.emission(), monitor::isCancelled);
            receipt.put("sourceCoverage", coverage.functions().stream().map(function -> function.source()).toList());
            for (var function : coverage.functions()) {
                if (failures.contains(function.function().name()) &&
                        (function.source().lineVisibleInstructions() != 0 || function.signature().emitted())) {
                    throw new AssertionError("failed function acquired emitted coverage or signature");
                }
            }
            receipt.put("functions", functions); receipt.put("recoveredSignatures", types.functions().size());
            receipt.put("origin", DwarfSidecarExporter.class.getProtectionDomain().getCodeSource().getLocation().toString());
            Files.writeString(directory.resolve(mode + ".json"), new GsonBuilder().setPrettyPrinting().create().toJson(receipt) + "\n");
        }
        println("failed-source-context=PASS");
    }
}
