package ghidradwarfforge;

import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.dwarf.DwarfSidecarExporter;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.pe.PeImage;
import ghidradwarfforge.pe.PdbBackend;
import ghidradwarfforge.pe.PeOutputName;
import ghidradwarfforge.pe.PeWriterContext;
import ghidradwarfforge.targets.GhidraMsvcRtti;
import ghidradwarfforge.targets.WindowsAmd64Frames;
import ghidradwarfforge.targets.WindowsI386StackFrames;
import ghidradwarfforge.output.PdbExportReport;
import ghidradwarfforge.elf.ElfExportOptions;
import ghidradwarfforge.dwarf.ExportResult;
import ghidradwarfforge.elf.DwarfTarget;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.output.CompanionArtifactPublisher;
import ghidradwarfforge.output.SourceBundleStore;
import ghidradwarfforge.output.ExportReport;
import ghidradwarfforge.output.CoverageReportClaims;
import ghidradwarfforge.output.CoverageReportJson;
import ghidradwarfforge.coverage.ExportCoverage;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.output.OutputPathPolicy;
import ghidradwarfforge.performance.ExportPhase;
import ghidra.util.exception.CancelledException;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.Consumer;

/** One export invocation from the Ghidra Script Manager or headless analyzer. */
public final class GhidraExportCommand {
    private static final Set<String> FLAGS = Set.of("export", "packaged-natives", "gdb-loader", "mmio");
    private static final Set<String> VALUE_OPTIONS = Set.of(
        "input", "output", "formatters", "target-profile", "raw-firmware", "firmware-inputs",
        "compress-debug-sections", "source-context", "source-lines", "decompile-timeout",
        "synthesize-unwind", "unwind-stack-separation", "unwind-relocated-pointers",
        "annotation-record-limit", "annotation-text-limit", "annotation-source-limit");

    private final GhidraScript script;
    private final GhidraState state;
    private final Program currentProgram;
    private final TaskMonitor monitor;

    private PreparedReport committed;
    private PdbExportReport.Prepared committedPdbReport;
    private final List<String> publicationWarnings = new ArrayList<>();

    private GhidraExportCommand(GhidraScript script, GhidraState state, Program program, TaskMonitor monitor) {
        this.script = script;
        this.state = state;
        this.currentProgram = program;
        this.monitor = monitor;
    }

    public static void run(GhidraScript script, GhidraState state, Program program, TaskMonitor monitor) throws Exception {
        new GhidraExportCommand(script, state, program, monitor).execute();
    }

    private void execute() throws Exception {
        try {
            ExportPhase.measure("export", () -> {
                runExport();
                return null;
            });
        }
        catch (Exception failure) {
            if (committed == null && committedPdbReport == null) {
                boolean cancelled = failure instanceof CancelledException || failure instanceof CancellationException;
                script.printerr("GhidraDwarfForge report: " +
                    ExportReport.terminal(cancelled ? ExportReport.Status.CANCELLED : ExportReport.Status.FATAL,
                        failure).toTerminalJson());
                throw failure;
            }
            publicationWarnings.add("Export committed. Post-publication processing failed: " + failure);
        }
        if (committed != null) finishReport();
        if (committedPdbReport != null) {
            for (String warning : publicationWarnings) script.printerr("GhidraDwarfForge: " + warning);
            script.println("GhidraDwarfForge report: " + committedPdbReport.json());
            committedPdbReport.writeAdditionalLocations(script::println);
        }
    }

    private void finishReport() {
        var result = committed;
        if (!publicationWarnings.isEmpty()) {
            ExportReport report = result.report();
            for (String warning : publicationWarnings) {
                script.printerr("GhidraDwarfForge: " + warning);
                report = report.withPublicationWarning(warning);
            }
            try {
                result = new PreparedReport(report.prepare(result.coverage(), () -> false),
                    result.outputHash(), result.sourceHash(), result.coverage(), report, result.output());
            }
            catch (IOException | RuntimeException unavailable) {
                // Keep the validated completed record if warnings would exceed the schema's bounds.
                script.printerr("Using the staged export report after a publication warning: " + unavailable);
            }
        }
        final PreparedReport prepared = result;
        String omittedDetail = prepared.text().omittedDetail();
        if (script.isRunningHeadless()) {
            if (omittedDetail != null) script.println("GhidraDwarfForge: " + omittedDetail);
            script.println("GhidraDwarfForge report: " + prepared.text().json());
        }
        else {
            script.println("GhidraDwarfForge report: schema 4; " +
                ghidradwarfforge.output.CoveragePresentation.summary(prepared.coverage(), prepared.status(), omittedDetail));
            // Publication is already complete. A presentation failure must not
            // change the export outcome or masquerade as an artifact failure.
            javax.swing.SwingUtilities.invokeLater(() -> {
                try {
                    ghidradwarfforge.output.CoverageReportGui.show(state.getTool().getToolFrame(),
                        prepared.coverage(), prepared.status(), prepared.text(),
                        prepared.output().resolveSibling(prepared.output().getFileName() + ".report.json"));
                }
                catch (RuntimeException failure) {
                    script.printerr("Coverage window could not open; artifacts were exported: " + failure);
                }
            });
        }
    }

    private void runExport() throws Exception {
        if (currentProgram == null) {
            throw new IllegalStateException("GhidraDwarfForge requires an open program");
        }

        script.println(ExporterPreflight.describe(currentProgram));
        String[] arguments = script.getScriptArgs();
        Map<String, String> options = parseOptions(arguments);
        if (options.containsKey("packaged-natives")) {
            script.println("--packaged-natives is deprecated. DWARF export uses the Java producer.");
        }
        if (!options.containsKey("export")) {
            script.println("Symbol export was not requested. Pass --export to write the debug sidecar and generated source.");
            return;
        }

        CompanionArtifactPublisher.requireSupportedHost();
        String executablePath = options.getOrDefault("input", currentProgram.getExecutablePath());
        if (executablePath == null || executablePath.isBlank()) {
            throw new IllegalStateException("The current program has no executable path; supply --input=<original executable>");
        }
        Path requestedInput = hostPath(executablePath);
        Path requestedOutput = options.containsKey("output") ? hostPath(options.get("output")) : null;
        GhidraExportConsistency consistency;
        try {
            consistency = GhidraExportConsistency.capture(currentProgram, requestedInput, monitor::isCancelled);
        }
        catch (IOException unavailable) {
            throw new IOException("Cannot read original executable " + requestedInput +
                "; supply --input=<path> when Ghidra's executable path is stale", unavailable);
        }
        var format = ExporterPreflight.select(currentProgram.getExecutableFormat(), consistency.observedInput(),
            options.containsKey("raw-firmware"));
        if (format == ExportBackend.Format.PE_PDB) {
            runPeExport(requestedInput, requestedOutput, arguments, options, consistency);
            return;
        }

        String targetProfile = options.get("target-profile");
        if (targetProfile != null && !targetProfile.equals("cortex-m3")) {
            throw new IllegalArgumentException("unsupported --target-profile=" + targetProfile);
        }
        var rawTarget = options.containsKey("raw-firmware")
            ? ghidradwarfforge.firmware.FirmwareTarget.select(options.get("raw-firmware")) : null;
        Path firmwareInputs = options.containsKey("firmware-inputs") ? hostPath(options.get("firmware-inputs")) : null;
        if (rawTarget == null && firmwareInputs != null) {
            throw new IllegalArgumentException("--firmware-inputs requires explicit --raw-firmware=<profile>");
        }
        if (rawTarget != null && targetProfile != null) {
            throw new IllegalArgumentException("select the raw target with --raw-firmware, without --target-profile");
        }
        int sourceLineTarget = parseSourceLineTarget(options.get("source-lines"));
        int decompileTimeout = GhidraSyntheticSource.timeoutSeconds(options.get("decompile-timeout"));
        var unwindOptions = ghidradwarfforge.unwind.UnwindOptions.parse(options);
        boolean synthesizeUnwind = unwindOptions.mode() != ghidradwarfforge.unwind.UnwindOptions.Mode.OFF;
        var annotationLimits = ghidradwarfforge.source.AnnotationLimits.fromOptions(options);
        var sourceContextMode = ghidradwarfforge.source.SourceContextMode.parse(
            options.getOrDefault("source-context", "off"));
        var compression = ghidradwarfforge.elf.DebugSectionCompression.parse(
            options.getOrDefault("compress-debug-sections", "none"));
        Path formatterSelectionPath = options.containsKey("formatters") ? hostPath(options.get("formatters")) : null;
        var formatterSelection = formatterSelectionPath == null ? null :
            ghidradwarfforge.output.FormatterSelection.readWithDigest(formatterSelectionPath, monitor::isCancelled);
        var mmioProfile = options.containsKey("mmio") ?
            ghidradwarfforge.GhidraMmioProfile.read(currentProgram, monitor) : null;
        if (mmioProfile != null && formatterSelection != null) {
            throw new IllegalArgumentException("MMIO snapshots require standalone export without automatic formatters");
        }
        if (rawTarget != null && (formatterSelection != null ||
                options.containsKey("gdb-loader") || synthesizeUnwind)) {
            throw new IllegalArgumentException("raw firmware requires explicit remote symbol-file loading; " +
                "Automatic loaders, formatters and optional unwind synthesis are not selected by this mode");
        }
        script.println("DWARF producer: " + DwarfSidecarExporter.PRODUCER_VERSION);
        var paths = selectOutputPaths(requestedInput, requestedOutput, arguments, null);
        Path input = consistency.inputPath();
        Path reportedInput = paths.input();
        Path output = paths.artifact();
        Path sourceOutput = paths.source();
        boolean gdbLoader = options.containsKey("gdb-loader");
        Path companionOutput = output.resolveSibling(output.getFileName() + ".gdb.py");
        Path unwindOutput = output.resolveSibling(output.getFileName() + ".unwind.json");
        Path formatterOutput = ghidradwarfforge.formatters.FormatterPlan.outputPath(output);
        Path firmwareManifest = output.resolveSibling(output.getFileName() + ".firmware.json");
        Path mmioOutput = output.resolveSibling(output.getFileName() + ".mmio.json");
        List<Path> generation = new ArrayList<>(List.of(output, sourceOutput));
        if (rawTarget != null) generation.add(firmwareManifest);
        if (synthesizeUnwind) generation.add(unwindOutput);
        if (gdbLoader) generation.add(companionOutput);
        if (formatterSelection != null) generation.add(formatterOutput);
        if (mmioProfile != null) generation.add(mmioOutput);
        var protectedInputs = collectProtectedInputs(reportedInput, formatterSelectionPath, firmwareInputs);
        ghidradwarfforge.GhidraProjectOutputProtection.requireSafeOutputs(currentProgram, generation, monitor);
        String inputHash = consistency.inputSha256();
        String importedHash = currentProgram.getExecutableSHA256();
        if (rawTarget == null) {
            consistency.requireImportedExecutable(monitor::isCancelled);
        }
        else if (importedHash != null && !importedHash.isBlank() &&
                !importedHash.equalsIgnoreCase(inputHash)) {
            throw new IllegalStateException("selected original ELF does not match Ghidra's " +
                "imported executable SHA-256: " + input);
        }
        script.println("  input: " + reportedInput);
        String outputPolicy = paths.defaultOutput() ? "default beside executable" :
            requestedOutput == null ? "GUI fallback" : "explicit";
        script.println("  output policy: " + outputPolicy);

        try (var firmware = rawTarget == null ? null :
                ghidradwarfforge.firmware.GhidraFirmwareSession.open(currentProgram, rawTarget,
                    input, firmwareInputs, monitor)) {
            ElfImage originalElf = firmware == null ? ElfImage.readForExport(input) : firmware.image().witness();
            DwarfTarget target = GhidraTargetAgreement.requireAgreement(currentProgram, originalElf);
            if (targetProfile != null) {
                ghidradwarfforge.GhidraCortexM3Profile.requireAgreement(currentProgram, originalElf, monitor);
            }
            if (firmware != null) protectedInputs.addAll(firmware.protectedInputs());
            CompanionArtifactPublisher.validate(input, generation, protectedInputs.toArray(Path[]::new));
            long importedImageBase = firmware == null ? GhidraImageBase.originalImageBase(currentProgram) :
                currentProgram.getImageBase().getOffset();
            long rebaseDelta = firmware == null ? AddressNormalizer.rebaseDelta(
                currentProgram.getImageBase().getOffset(), importedImageBase) : 0;
            if (firmware == null) {
                script.println("  ELF minimum PT_LOAD VA: 0x" + Long.toHexString(originalElf.preferredImageBase()));
                script.println("  Ghidra original ELF image base: 0x" + Long.toHexString(importedImageBase));
                script.println("  Ghidra-to-ELF address delta: 0x" + Long.toHexString(rebaseDelta));
            }
            else script.println("  raw firmware: explicit current memory-map addresses; no implicit relocation");
            List<String> diagnostics = new ArrayList<>();
            Consumer<String> diagnostic = message -> {
                diagnostics.add(message);
                script.printerr("GhidraDwarfForge: " + message);
            };
            if (targetProfile != null) {
                diagnostic.accept(GhidraCortexM3Profile.DESCRIPTION);
            }
            originalElf.sectionTableFault().ifPresent(reason -> diagnostic.accept(
                "Original ELF section table was not used (" + reason +
                "); exported from the program headers as a sectionless image"));
            var recovered = !synthesizeUnwind ? null : ExportPhase.measure("unwind-recovery", () -> {
                var condition = unwindOptions.condition(originalElf, rebaseDelta, monitor::isCancelled, diagnostic);
                var result = condition.conditional() ?
                    ghidradwarfforge.unwind.GhidraUnwindRecovery.recoverConditioned(currentProgram,
                        originalElf, rebaseDelta, monitor, condition) :
                    ghidradwarfforge.unwind.GhidraUnwindRecovery.recover(currentProgram, originalElf, rebaseDelta, monitor);
                if (condition.conditional()) diagnostic.accept("Synthetic unwind uses explicit external conditions, not proved runtime facts: " + condition.basis());
                result.refusals().forEach((address, reason) -> diagnostic.accept("Unwind omitted at database address " + address + ": " + reason));
                if (result.plan().isEmpty()) diagnostic.accept("No supported synthetic unwind rules were recovered; original metadata is preserved");
                return result;
            });
            var extraction = GhidraFunctionSymbols.extractDetailed(currentProgram, monitor,
                diagnostic, rebaseDelta, firmware == null ? originalElf : null);
            var functions = extraction.functions();
            var decoded = ExportPhase.measure("coverage-instruction-capture", () ->
                GhidraInstructionEvidence.capture(currentProgram, functions,
                    rebaseDelta, monitor, diagnostic));
            var aliases = GhidraFunctionAliases.extract(currentProgram, functions,
                rebaseDelta, monitor, diagnostic);
            var sectionModes = ghidradwarfforge.GhidraArm32SectionModes.extract(currentProgram,
                originalElf, functions, target, rebaseDelta, monitor, diagnostic);
            var modeCues = GhidraArm32FunctionModes.extract(currentProgram, functions,
                target, rebaseDelta, monitor, diagnostic);
            var aliasModeCues = GhidraArm32FunctionModes.extractAliases(currentProgram, aliases,
                target, rebaseDelta, monitor, diagnostic);
            monitor.checkCancelled();
            var allocation = ghidradwarfforge.targets.TargetParameterAllocation.forProgram(
                currentProgram, originalElf, monitor, diagnostic);
            var inventory = ExportPhase.measure("annotation-inventory", () ->
                ghidradwarfforge.GhidraAnnotationInventory.read(currentProgram,
                    new ghidradwarfforge.GhidraAnnotationInventory.Limits(
                        annotationLimits.records(), annotationLimits.textUnits()), monitor));
            var dynamicEquates = new ghidradwarfforge.GhidraEquateEvidence.DynamicCollector(currentProgram, inventory, monitor);
            var sourceContext = new ghidradwarfforge.GhidraSourceContext(currentProgram, sourceContextMode,
                ghidradwarfforge.GhidraSourceContext.Limits.DEFAULT);
            var decompilation = ExportPhase.measure("decompilation-and-source", () ->
                GhidraSyntheticSource.decompileObserved(currentProgram, functions,
                    rebaseDelta, monitor, allocation, diagnostic, (function, result, taskMonitor) -> {
                        sourceContext.accept(function, result, taskMonitor);
                        if (result != null && result.decompileCompleted() && result.getHighFunction() != null) {
                            dynamicEquates.accept(result.getHighFunction(), taskMonitor);
                        }
                    }, decompileTimeout));
            monitor.checkCancelled();
            var elfRegisters = ElfRegisterProfile.forElf(
                target.name(), originalElf, monitor::isCancelled).withLanguage(currentProgram.getLanguageID().getIdAsString());
            var registers = firmware == null ? elfRegisters : ElfRegisterProfile.withArmVfpBank(elfRegisters,
                firmware.image().target().codeLimits().vfpDoubleRegisters(),
                "raw firmware profile " + firmware.image().target().profile() + " FPU register bank");
            var callEntries = new ArrayList<ghidradwarfforge.GhidraCallParameters.Entry>();
            var extractedTypeModel = ExportPhase.measure("types-and-storage", () -> {
                var extractionOptions = new GhidraTypeGraph.ExtractionOptions(registers, rebaseDelta,
                    allocation, callEntries::add, mmioProfile);
                var extractedTypes = GhidraTypeGraph.extractFromDecompilation(currentProgram, functions,
                    decompilation, extractionOptions, monitor, diagnostic);
                return ghidradwarfforge.GhidraCompilerCallPolicy.apply(currentProgram,
                    target, originalElf, extractedTypes, monitor, diagnostic);
            });
            monitor.checkCancelled();
            var callSites = ExportPhase.measure("call-site-recovery", () ->
                ghidradwarfforge.calls.GhidraCallSitePlan.recover(currentProgram, functions, extractedTypeModel,
                    callEntries, registers, originalElf, rebaseDelta, monitor));
            var typeModel = callSites.types();
            callSites.diagnostics().forEach((address, reasons) -> reasons.forEach(reason ->
                diagnostic.accept("Call-site metadata at ELF address 0x" + Long.toHexString(address) + ": " + reason)));
            var annotated = ExportPhase.measure("source-annotations", () -> {
                var contextualSource = sourceContext.compose(decompilation.source(), rebaseDelta,
                    annotationLimits.sourceBytes(), monitor);
                var evidence = ghidradwarfforge.GhidraEquateEvidence.interpret(currentProgram, inventory,
                    dynamicEquates.snapshot(monitor), monitor);
                if (evidence.isEmpty()) {
                    var comments = ghidradwarfforge.GhidraListingAnnotationSource.compose(currentProgram,
                        inventory, contextualSource, rebaseDelta, annotationLimits.sourceBytes(), monitor).source();
                    return new PreparedSource(comments,
                        new ghidradwarfforge.annotations.SyntheticConstants(List.of(), java.util.Set.of()));
                }
                var reserved = ghidradwarfforge.elf.EquateNameReservations.read(originalElf, typeModel,
                    functions, aliases, monitor::isCancelled, diagnostic);
                reserved = ghidradwarfforge.GhidraEquateNames.extend(currentProgram, reserved, monitor);
                var catalog = ghidradwarfforge.annotations.EquateCatalog.plan(evidence, reserved, reserved.size(), monitor::isCancelled);
                var constants = catalog.entries().stream().flatMap(entry -> entry.constants().stream())
                    .map(constant -> new ghidradwarfforge.annotations.SyntheticConstant(constant.name(),
                        constant.value().bits(), constant.value().signed(), constant.value().value())).toList();
                try {
                    var comments = ghidradwarfforge.GhidraListingAnnotationSource.compose(currentProgram,
                        inventory, contextualSource, rebaseDelta, annotationLimits.sourceBytes(), monitor).source();
                    var source = ghidradwarfforge.GhidraEquateSource.compose(comments, catalog, annotationLimits.sourceBytes(), monitor);
                    return new PreparedSource(source, new ghidradwarfforge.annotations.SyntheticConstants(constants,
                        reserved.namedReservations()));
                }
                catch (IllegalArgumentException limit) {
                    throw new IllegalArgumentException(limit.getMessage() +
                        "; raise --annotation-source-limit to preserve the full source; outputs were not published", limit);
                }
            });
            var source = annotated.source();
            var sourceBundle = sourceLineTarget == 0 ? null : ghidradwarfforge.output.SourceBundle.prepare(
                inputHash, sourceOutput.getFileName().toString(), source, sourceLineTarget, monitor::isCancelled);
            var sourceProtectedPaths = new ArrayList<Path>(generation);
            sourceProtectedPaths.add(input);
            sourceProtectedPaths.addAll(protectedInputs);
            var formatterPlan = formatterSelection == null ? null :
                ghidradwarfforge.formatters.FormatterPlan.prepare(typeModel, formatterSelection.selection(), monitor::isCancelled);
            var model = new ExportModel(target.description(originalElf), currentProgram.getLanguageID().getIdAsString(),
                currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString(), ExportModel.Language.C,
                new ExportRequest(functions, source, typeModel, sourceOutput.getFileName().toString(), annotated.constants()));
            var control = new ExportControl(monitor::isCancelled, diagnostic);
            var elfOptions = new ElfExportOptions(modeCues, aliases, aliasModeCues, sectionModes,
                firmware == null && recovered != null ? recovered.plan().orElse(null) : null);
            var dwarfWriter = new DwarfSidecarExporter(compression, formatterPlan == null ? Map.of() : formatterPlan.aliases(),
                sourceBundle == null ? null : sourceBundle.fileLayout(), callSites.plan());
            var backend = firmware == null ? dwarfWriter.bind(consistency.observedInput(), elfOptions)
                : dwarfWriter.bind(firmware.image(), elfOptions);
            class Generation implements CompanionArtifactPublisher.GenerationWriter {
                private SourceBundleStore.Installed sourceDependencies;
                private PreparedGeneration prepared;

                void verify() throws Exception {
                    consistency.requireUnchanged(monitor::isCancelled);
                    if (!reportedInput.toRealPath().equals(input)) {
                        throw new IOException("Original ELF selection changed during export: " + reportedInput);
                    }
                    if (firmware != null) firmware.requireUnchanged(monitor);
                    // The first consistency check runs before the writer installs source parts.
                    if (sourceDependencies != null) sourceDependencies.verify(monitor::isCancelled);
                    if (formatterSelection != null && !formatterSelection.sha256().equals(
                            FileDigests.read(formatterSelectionPath, monitor::isCancelled).sha256())) {
                        throw new IOException("formatter selection changed during export");
                    }
                }

                @Override public void installSourceFiles(SourceBundleStore.Installer installer) throws IOException {
                    if (sourceBundle != null) {
                        sourceDependencies = installer.install(sourceBundle, sourceProtectedPaths, monitor::isCancelled);
                    }
                }

                @Override public void write(List<Path> stages) throws Exception {
                    Path stagedOutput = stages.get(0);
                    Path stagedSource = stages.get(1);
                    var result = backend.write(model, stagedOutput, control);
                    if (sourceBundle != null) sourceDependencies.synchronizeSidecarTime(stagedOutput, monitor::isCancelled);
                    if (sourceBundle == null) source.writeAtomically(stagedSource);
                    else Files.write(stagedSource, sourceBundle.indexBytes(monitor::isCancelled));
                    // Validate the complete report while both files are still staged. Report
                    // paths describe the final generation; digests describe its staged bytes.
                    var coverage = ExportPhase.measure("coverage-assembly", () ->
                        ExportCoverage.build(typeModel, source, decoded, result.emission(),
                            monitor::isCancelled));
                    var profile = new CoverageReportJson.Profile(
                        currentProgram.getLanguageID().getIdAsString(),
                        currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString());
                    String outputHash = FileDigests.read(stagedOutput, monitor::isCancelled).sha256();
                    String sourceHash = FileDigests.read(stagedSource, monitor::isCancelled).sha256();
                    ExportReport report = ExportReport.completed(target, result.producer(),
                        reportedInput, inputHash, output, outputHash, sourceOutput, sourceHash,
                        result.functionCount(), result.sectionNames(), source, typeModel,
                        extraction.skippedFunctions(), diagnostics);
                    var typeEvidence = ExportPhase.measure("coverage-type-evidence", () ->
                        ghidradwarfforge.output.CoverageTypeEvidence.capture(typeModel, result.emission(), coverage,
                            monitor::isCancelled));
                    var claims = new CoverageReportClaims(profile, coverage, typeEvidence);
                    var text = ExportPhase.measure("coverage-report-preflight", () ->
                        report.prepare(claims, monitor::isCancelled));
                    var preparedReport = new PreparedReport(text, outputHash, sourceHash, claims, report,
                        output);
                    String companionHash = null;
                    int index = 2;
                    if (firmware != null) {
                        Files.writeString(stages.get(index++), firmware.manifest(output,
                            outputHash, sourceOutput, sourceHash, monitor),
                            java.nio.charset.StandardCharsets.UTF_8);
                    }
                    if (synthesizeUnwind) {
                        String evidence = ghidradwarfforge.output.UnwindEvidenceJson.describe(originalElf, recovered,
                            rebaseDelta, inputHash, outputHash, sourceHash, monitor::isCancelled);
                        Files.writeString(stages.get(index++), evidence + "\n", java.nio.charset.StandardCharsets.UTF_8);
                    }
                    if (gdbLoader) {
                        String companion = ghidradwarfforge.elf.GdbCompanion.render(input,
                            stages.get(0), stages.get(1), output, sourceOutput, monitor::isCancelled);
                        Path stage = stages.get(index++);
                        Files.writeString(stage, companion, java.nio.charset.StandardCharsets.UTF_8);
                        companionHash = FileDigests.read(stage, monitor::isCancelled).sha256();
                    }
                    if (formatterPlan != null) {
                        Files.writeString(stages.get(index++), formatterPlan.render(input, stages.get(0), output,
                            monitor::isCancelled), java.nio.charset.StandardCharsets.UTF_8);
                    }
                    if (mmioProfile != null) {
                        Files.writeString(stages.get(index), mmioProfile.render(originalElf, stages.get(0),
                            monitor::isCancelled), java.nio.charset.StandardCharsets.UTF_8);
                    }
                    prepared = new PreparedGeneration(preparedReport, result, companionHash);
                }
            }
            var writer = new Generation();
            var cleanup = CompanionArtifactPublisher.stageAndPublish(input, generation, writer,
                writer::verify, monitor::checkCancelled);
            committed = writer.prepared.report();
            cleanup.ifPresent(problem -> publicationWarnings.add(problem.getMessage()));
            var result = writer.prepared.result();
            var prepared = committed;
            script.println("GhidraDwarfForge symbol export PASS");
            if (sourceBundle != null) {
                script.println("  synthetic source parts: " + sourceBundle.manifest().parts().size());
                script.println("  source manifest: " + sourceOutput.resolveSibling(sourceBundle.manifestName()));
            }
            script.println("  output: " + output);
            if (firmware != null) script.println("  firmware provenance: " + firmwareManifest);
            if (mmioProfile != null) script.println("  explicit MMIO snapshot profile: " + mmioOutput);
            script.println("  output SHA-256: " + prepared.outputHash());
            if (formatterPlan != null) script.println("  optional GDB/LLDB formatters: " + formatterOutput);
            script.println("  input SHA-256: " + inputHash);
            script.println("  target: " + result.target().name());
            script.println("  functions: " + result.functionCount());
            script.println("  sections: " + result.sectionNames());
            script.println("  source: " + sourceOutput);
            script.println("  source SHA-256: " + prepared.sourceHash());
            if (gdbLoader) {
                script.println("  GDB companion: " + companionOutput);
                script.println("  GDB companion SHA-256: " + writer.prepared.companionHash());
                script.println("  Load explicitly in GDB with: source " + companionOutput);
            }
            else if (Files.exists(companionOutput, LinkOption.NOFOLLOW_LINKS)) {
                String action = rawTarget == null ? " Select --gdb-loader to regenerate it for this sidecar." : "";
                script.println("  This export preserved the existing GDB companion at " + companionOutput + "." + action);
            }
            if (synthesizeUnwind) script.println("  unwind evidence: " + unwindOutput + " (recovered rules, independent validation NOT_RUN)");
            printExportCounts(prepared.report().counts(), typeModel.variableStorage().variables().size());
        }
    }

    private void runPeExport(Path input, Path requestedOutput, String[] arguments, Map<String, String> options,
            GhidraExportConsistency consistency) throws Exception {
        for (String option : options.keySet()) {
            if (!Set.of("export", "input", "output", "packaged-natives", "source-lines", "decompile-timeout").contains(option)) {
                throw new IllegalArgumentException("The PE/PDB exporter does not support --" + option);
            }
        }
        consistency.requireImportedExecutable(monitor::isCancelled);
        var image = PeImage.readObserved(consistency.observedInput(), monitor::isCancelled);
        var target = ExporterPreflight.requirePeAgreement(currentProgram, image);
        var paths = selectOutputPaths(input, requestedOutput, arguments, image.identity());
        var outputs = List.of(paths.artifact(), paths.source());
        GhidraProjectOutputProtection.requireSafeOutputs(currentProgram, outputs, monitor);
        var protectedInputs = collectProtectedInputs(paths.input(), null, null);
        CompanionArtifactPublisher.validate(consistency.inputPath(), outputs, protectedInputs.toArray(Path[]::new));
        String sourceName = paths.source().getFileName().toString();
        // Reject option errors before extraction and decompilation, as the ELF path does.
        int decompileTimeout = GhidraSyntheticSource.timeoutSeconds(options.get("decompile-timeout"));
        int lineTarget = parseSourceLineTarget(options.get("source-lines"));
        Consumer<String> diagnostic = message -> script.printerr("GhidraDwarfForge: " + message);
        var extraction = GhidraPeSymbols.extract(currentProgram, image, consistency.observedInput(), target,
            sourceName, monitor, diagnostic, decompileTimeout);
        var model = extraction.model();
        var classLayouts = GhidraMsvcRtti.read(currentProgram, image, consistency.observedInput(), monitor, diagnostic);
        var control = new ExportControl(monitor::isCancelled, diagnostic);
        var frames = new HashMap<>(WindowsI386StackFrames.fromUnwind(model.frames(), control));
        frames.putAll(WindowsAmd64Frames.extract(currentProgram, image, consistency.observedInput(),
            model.program().functions(), monitor, diagnostic));
        var source = model.program().syntheticSource();
        var bundle = lineTarget == 0 ? null : ghidradwarfforge.output.SourceBundle.prepare(
            consistency.inputSha256(), sourceName, source, lineTarget, monitor::isCancelled);
        var protectedSourcePaths = new ArrayList<>(protectedInputs);
        protectedSourcePaths.addAll(outputs);
        if (bundle != null) {
            PeWriterContext.requireSourceFileCount(bundle.manifest().parts().size());
            var partPaths = bundle.fileNames().stream().map(paths.source().getParent()::resolve).toList();
            GhidraProjectOutputProtection.requireSafeOutputs(currentProgram, partPaths, monitor);
        }
        String module = paths.input().toRealPath(LinkOption.NOFOLLOW_LINKS).getFileName().toString();
        class Generation implements CompanionArtifactPublisher.GenerationWriter {
            PdbExportReport.Prepared report;
            SourceBundleStore.Installed installedSources;

            @Override public void installSourceFiles(SourceBundleStore.Installer installer) throws IOException {
                if (bundle != null) {
                    installedSources = installer.install(bundle, protectedSourcePaths, control.cancelled());
                }
            }

            void verify() throws IOException {
                consistency.requireUnchanged(control.cancelled());
                if (installedSources != null) installedSources.verify(control.cancelled());
            }

            @Override public void write(List<Path> stages) throws IOException {
                control.checkCancelled();
                if (bundle == null) source.writeAtomically(stages.get(1));
                else Files.write(stages.get(1), bundle.indexBytes(control.cancelled()));
                var sourceDigest = FileDigests.read(stages.get(1), control.cancelled()).sha256();
                var ownership = new PeWriterContext.Ownership(consistency.inputSha256(), sourceDigest);
                var files = new ArrayList<PeWriterContext.SourceFile>();
                if (bundle == null) {
                    files.add(new PeWriterContext.SourceFile(sourceName, sourceName, java.util.HexFormat.of().parseHex(sourceDigest)));
                }
                else for (var part : bundle.manifest().parts()) {
                    control.checkCancelled();
                    files.add(new PeWriterContext.SourceFile(part.fileName(), part.fileName(), java.util.HexFormat.of().parseHex(part.sha256())));
                }
                var context = new PeWriterContext(image.machine(), image.preferredImageBase(), image.identity(), image.sections(),
                    module, module + ".obj", files, ownership, bundle == null ? null : bundle.partitions(), classLayouts, frames);
                var result = new PdbBackend(context, paths.input()).write(model, stages.get(0), control);
                var artifacts = new ExportReport.Artifacts(paths.input().toString(), consistency.inputSha256(),
                    paths.artifact().toString(), FileDigests.read(stages.get(0), control.cancelled()).sha256(),
                    paths.source().toString(), sourceDigest);
                report = PdbExportReport.completed(result, context, artifacts, source, extraction.skippedFunctions(),
                    control.cancelled()).prepare(control.cancelled());
            }
        }
        var generation = new Generation();
        var cleanup = CompanionArtifactPublisher.stageAndPublishOwnedPair(consistency.inputPath(), paths.artifact(),
            paths.source(), generation, (existing, previousPdb, previousSource) ->
                PdbBackend.verifyOwnership(existing, previousPdb, previousSource, paths.input(),
                    consistency.inputSha256(), control.cancelled()),
            generation::verify, monitor::checkCancelled);
        committedPdbReport = generation.report;
        cleanup.ifPresent(problem -> publicationWarnings.add(problem.getMessage()));
        script.println("GhidraDwarfForge symbol export PASS");
        script.println("  PDB: " + paths.artifact());
        script.println("  identity: " + image.identity().source() + ", age " + image.identity().age());
    }

    private OutputPathPolicy.ExportPaths selectOutputPaths(Path requestedInput, Path requestedOutput,
            String[] arguments, PeImage.Identity peIdentity) throws IOException, CancelledException {
        try {
            return peIdentity == null ? OutputPathPolicy.resolve(requestedInput, requestedOutput)
                : OutputPathPolicy.resolvePe(requestedInput, requestedOutput, peIdentity);
        }
        catch (IOException defaultFailure) {
            if (requestedOutput != null || script.isRunningHeadless() ||
                    !Files.isRegularFile(requestedInput) ||
                    !Files.isReadable(requestedInput)) {
                String hint = script.isRunningHeadless() && requestedOutput == null &&
                        Files.isRegularFile(requestedInput) && Files.isReadable(requestedInput)
                        ? "; supply --output=<writable-sidecar-path>" : "";
                throw new IOException(defaultFailure.getMessage() + hint, defaultFailure);
            }
            // Ghidra 12.2 also feeds script arguments into GUI prompts. Forge has
            // already parsed these flags, so the analyst must choose the directory.
            Path selectedDirectory;
            script.setScriptArgs(null);
            try {
                selectedDirectory = script.askDirectory("Select GhidraDwarfForge output directory", "Select").toPath();
            }
            finally {
                script.setScriptArgs(arguments);
            }
            String module = requestedInput.getFileName().toString();
            Path selectedOutput = selectedDirectory.resolve(peIdentity == null ? module + ".dbg"
                : PeOutputName.forModule(module, peIdentity));
            return peIdentity == null ? OutputPathPolicy.resolve(requestedInput, selectedOutput)
                : OutputPathPolicy.resolvePe(requestedInput, selectedOutput, peIdentity);
        }
    }

    private List<Path> collectProtectedInputs(Path reportedInput, Path formatterSelectionPath, Path firmwareInputs) {
        var protectedInputs = new ArrayList<>(List.of(reportedInput));
        String importedPath = currentProgram.getExecutablePath();
        if (importedPath != null && !importedPath.isBlank()) {
            try {
                Path imported = hostPath(importedPath);
                if (Files.isRegularFile(imported)) protectedInputs.add(imported);
            }
            catch (java.nio.file.InvalidPathException staleForeignPath) {
                // The saved import name can belong to another operating system.
            }
        }
        if (formatterSelectionPath != null) protectedInputs.add(formatterSelectionPath);
        if (firmwareInputs != null) protectedInputs.add(firmwareInputs);
        return protectedInputs;
    }

    private static int parseSourceLineTarget(String selected) {
        if (selected == null) return 0;
        if (!selected.matches("[1-9][0-9]{0,9}")) {
            throw new IllegalArgumentException("--source-lines requires a positive integer");
        }
        try {
            return Integer.parseInt(selected);
        }
        catch (NumberFormatException invalid) {
            throw new IllegalArgumentException("--source-lines exceeds the supported integer range", invalid);
        }
    }

    private void printExportCounts(ExportReport.Counts counts, int totalVariables) {
        script.println("  decompiled functions: " + counts.functionsDecompiled());
        script.println("  mapped source lines: " + counts.mappedSourceLines());
        script.println("  function signatures: " + counts.functionSignatures());
        script.println("  local variables: " + counts.localVariables());
        script.println("  defensible variable locations: " + counts.defensibleVariableLocations());
        script.println("  omitted variable locations: " +
            (totalVariables - counts.defensibleVariableLocations()));
        script.println("  canonical types: " + counts.canonicalTypes());
        script.println("  global variables: " + counts.globalVariables());
        script.println("  function-owned static variables: " + counts.functionStaticVariables());
    }

    private record PreparedSource(ghidradwarfforge.source.SyntheticSourceFile source,
            ghidradwarfforge.annotations.SyntheticConstants constants) { }

    private record PreparedGeneration(PreparedReport report, ExportResult result,
            String companionHash) { }

    private record PreparedReport(ExportReport.Prepared text, String outputHash, String sourceHash,
            CoverageReportClaims coverage, ExportReport report, Path output) {
        String status() { return report.status().name(); }
    }

    private static Map<String, String> parseOptions(String[] arguments) {
        Map<String, String> result = new LinkedHashMap<>();
        for (int index = 0; index < arguments.length; index++) {
            String argument = arguments[index];
            if (!argument.startsWith("--")) {
                throw new IllegalArgumentException(
                    "expected --name=value or --name value script argument, found " + argument);
            }
            int separator = argument.indexOf('=');
            String name;
            String value;
            if (separator >= 0) {
                name = argument.substring(2, separator);
                value = argument.substring(separator + 1);
            }
            else {
                name = argument.substring(2);
                if (FLAGS.contains(name)) {
                    value = "true";
                }
                else {
                    if (++index >= arguments.length || arguments[index].startsWith("--")) {
                        throw new IllegalArgumentException("missing value for option " + argument);
                    }
                    value = arguments[index];
                }
            }
            if (name.isBlank() || value.isBlank() || result.put(name, value) != null) {
                throw new IllegalArgumentException("invalid/duplicate option " + argument);
            }
        }
        for (String name : result.keySet()) {
            if (!FLAGS.contains(name) && !VALUE_OPTIONS.contains(name)) {
                throw new IllegalArgumentException("unknown option --" + name);
            }
            if (FLAGS.contains(name) && !result.get(name).equals("true")) {
                throw new IllegalArgumentException("--" + name + " does not take a value");
            }
        }
        return result;
    }

    private static Path hostPath(String value) {
        String normalized = value;
        if (File.separatorChar == '\\' && value.length() >= 4 && value.charAt(0) == '/' &&
                Character.isLetter(value.charAt(1)) && value.charAt(2) == ':' &&
                (value.charAt(3) == '/' || value.charAt(3) == '\\')) {
            normalized = value.substring(1);
        }
        return Path.of(normalized);
    }

}
