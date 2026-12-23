package ghidradwarfforge.dwarf;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;

import ghidradwarfforge.export.ExportBackend;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.ExportModel;
import ghidradwarfforge.export.ExportRequest;
import ghidradwarfforge.elf.ElfExportOptions;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.firmware.FirmwareExportImage;
import ghidradwarfforge.elf.MatchedElfSidecarWriter;
import ghidradwarfforge.elf.ElfLocalFunctionSymbol;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.output.FileSystemPaths;
import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.performance.ExportPhase;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.TypeGraph;

import ghidradwarfforge.elf.DwarfTarget;
import ghidradwarfforge.model.FunctionRange;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.dwarf.DwarfDeclarationIndex.FunctionKey;
import ghidradwarfforge.dwarf.DwarfUnitProducer.ProductionResult;

/** Emits DWARF 5 from the recovered program model into a staged ELF sidecar. */
public final class DwarfSidecarExporter {
    public static final String PRODUCER_VERSION = "GhidraDwarfForge Java DWARF 5";

    private final ghidradwarfforge.elf.DebugSectionCompression compression;

    private final Map<String, String> formatterAliases;

    private final Dwarf5LineTable.FileLayout sourceFiles;

    private final ghidradwarfforge.calls.CallSitePlan callSites;

    /** Use the call-site plan recovered for the selected program. */
    public DwarfSidecarExporter(ghidradwarfforge.elf.DebugSectionCompression compression,
            Map<String, String> formatterAliases, Dwarf5LineTable.FileLayout sourceFiles,
            ghidradwarfforge.calls.CallSitePlan callSites) {
        this.compression = Objects.requireNonNull(compression, "compression");
        this.sourceFiles = sourceFiles;
        this.callSites = Objects.requireNonNull(callSites, "callSites");
        this.formatterAliases = java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(formatterAliases));
        if (formatterAliases.values().stream().anyMatch(name -> !name.matches("__forge_formatter_[0-9a-f]{64}")) ||
                new java.util.HashSet<>(formatterAliases.values()).size() != formatterAliases.size()) {
            throw new IllegalArgumentException("invalid formatter type witness names");
        }
    }

    public ExportResult export(Path input, Path output, ExportRequest request,
            ElfExportOptions options, ExportControl control) throws IOException {
        return exportInternal(input, output, request, options, control, null, null, null);
    }

    public ExportBackend<ExportResult> bind(FileDigests.Observation input, ElfExportOptions options) {
        Objects.requireNonNull(input, "original ELF observation");
        return (model, stage, control) -> exportInternal(input.path(), stage, model.program(), options,
            control, null, input, model.target());
    }

    public ExportBackend<ExportResult> bind(FirmwareExportImage firmware, ElfExportOptions options) {
        Objects.requireNonNull(firmware, "explicit firmware image");
        return (model, stage, control) -> exportFirmware(firmware, stage, model.program(), options,
            control, model.target());
    }

    public ExportResult exportFirmware(FirmwareExportImage firmware, Path output, ExportRequest request,
            ElfExportOptions options, ExportControl control) throws IOException {
        return exportFirmware(firmware, output, request, options, control, null);
    }

    private ExportResult exportFirmware(FirmwareExportImage firmware, Path output, ExportRequest request,
            ElfExportOptions options, ExportControl control, ExportModel.Target expectedTarget) throws IOException {
        Objects.requireNonNull(firmware, "explicit firmware image");
        firmware.requireSafeOutput(output);
        firmware.requireInputsUnchanged(control.cancelled());
        var result = exportInternal(firmware.witnessPath(), output, request, options, control,
            firmware, null, expectedTarget);
        firmware.requireInputsUnchanged(control.cancelled());
        return result;
    }

    private ExportResult exportInternal(Path input, Path output, ExportRequest request, ElfExportOptions options,
            ExportControl control, FirmwareExportImage firmware, FileDigests.Observation observed,
            ExportModel.Target expectedTarget) throws IOException {
        var cancelled = control.cancelled();
        var diagnostic = control.diagnostic();
        var typeModel = request.typeModel();
        var syntheticSource = request.syntheticSource();
        var aliases = options.aliases();
        var framePlan = options.framePlan();
        var syntheticConstants = request.syntheticConstants();
        var constants = syntheticConstants.values();
        var constantNames = new java.util.HashSet<String>();
        for (var constant : constants) {
            DwarfUnitProducer.checkCancelled(cancelled);
            if (!constantNames.add(constant.name())) throw new IllegalArgumentException("duplicate synthetic constant name");
        }
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("DWARF export cancelled");
        }
        Path source = requireFile(input, firmware == null ? "input ELF" : "private firmware byte witness");
        if (request.functions().isEmpty()) {
            throw new IllegalArgumentException("at least one function is required");
        }
        List<FunctionSymbol> ordered = new ArrayList<>(request.functions());
        ordered.sort(Comparator.comparing(FunctionSymbol::address, Long::compareUnsigned)
            .thenComparing(FunctionSymbol::name));
        FunctionSymbol.validateDisplayNames(ordered);
        Path destination = FileSystemPaths.resolveLeaf(output, "DWARF sidecar path");

        ElfImage elf = observed == null ? ElfImage.readForExport(source) : ElfImage.readObservedForExport(observed);
        elf.sectionTableFault().ifPresent(reason -> diagnostic.accept("Original ELF section table was not used (" + reason +
            "); exported from the program headers as a sectionless image"));
        DwarfTarget target = DwarfTarget.fromElf(elf);
        var description = target.description(elf);
        if (expectedTarget != null && !description.equals(expectedTarget)) {
            throw new IOException("Export model target differs from the bound ELF image");
        }
        if (typeModel != null && typeModel.classScopes().inheritance().abi() !=
                ghidradwarfforge.targets.CxxAbiProfile.UNSPECIFIED) {
            typeModel.classScopes().inheritance().abi().requireTarget(elf.machine(), target.addressBytes(), elf.byteOrder());
        }
        if (framePlan != null && (framePlan.addressBytes() != target.addressBytes() || framePlan.order() != elf.byteOrder())) {
            throw new IllegalArgumentException("frame plan target layout differs from original ELF");
        }
        typeModel = target.applyCallRestrictions(elf, typeModel, cancelled, diagnostic);
        var vtableReserved = new java.util.HashSet<>(constantNames);
        vtableReserved.addAll(formatterAliases.values());
        for (var function : ordered) vtableReserved.add(function.qualifiedDisplayName());
        for (var alias : aliases) vtableReserved.add(alias.name());
        var vtables = ghidradwarfforge.elf.VtableSymbols.plan(elf, typeModel, vtableReserved, cancelled, diagnostic);
        typeModel = vtables.types();
        Map<Integer, String> constantTypeNames = new java.util.TreeMap<>();
        if (!constants.isEmpty()) {
            var namesModel = typeModel == null ? new ProgramTypeModel(new TypeGraph(List.of()), List.of(), List.of()) : typeModel;
            var reserved = ghidradwarfforge.elf.EquateNameReservations.read(elf, namesModel, ordered, aliases,
                cancelled, diagnostic).withNames(syntheticConstants.reservedNames(), cancelled);
            for (var constant : constants) {
                DwarfUnitProducer.checkCancelled(cancelled);
                if (reserved.test(constant.name())) throw new IllegalArgumentException("synthetic constant shadows a real name");
                constantTypeNames.put(constant.bits() * 2 + (constant.signed() ? 1 : 0), "");
            }
            for (int key : constantTypeNames.keySet()) {
                String base = "forge_equate_type_" + (key % 2 == 1 ? "s" : "u") + key / 2;
                String name = base;
                long suffix = 0;
                long bound = Math.addExact(reserved.size(), constantNames.size());
                while (reserved.test(name) || constantNames.contains(name)) {
                    DwarfUnitProducer.checkCancelled(cancelled);
                    if (++suffix > bound) throw new IllegalArgumentException("incomplete constant type name bound");
                    name = base + "_" + suffix;
                }
                constantNames.add(name);
                constantTypeNames.put(key, name);
            }
        }
        List<ElfLocalFunctionSymbol> modeSymbols = target.planFunctionModeSymbols(
            elf, options.modeCues(), ordered, cancelled, diagnostic);
        List<ghidradwarfforge.elf.ElfLocalSymbol> supplemental = new ArrayList<>(modeSymbols);
        supplemental.addAll(vtables.symbols());
        var plannedAliases = target.planFunctionAliases(elf, aliases, ordered, modeSymbols,
            options.aliasModeCues(), cancelled, diagnostic);
        supplemental.addAll(plannedAliases);
        var reservedFunctions = new ArrayList<>(modeSymbols);
        reservedFunctions.addAll(plannedAliases);
        supplemental.addAll(ghidradwarfforge.elf.Arm32SectionModes.plan(
            elf, options.sectionModes(), reservedFunctions, cancelled, diagnostic));
        callSites.validate(ordered, typeModel, target.addressBytes());
        var originReserved = new java.util.HashSet<>(constantNames);
        originReserved.addAll(formatterAliases.values());
        for (var symbol : supplemental) originReserved.add(symbol.name());
        var originSymbols = target.planCallOriginSymbols(elf, callSites, ordered, typeModel, aliases,
            originReserved, cancelled, diagnostic);
        supplemental.addAll(originSymbols);
        var acceptedAliasNames = plannedAliases.stream().map(ElfLocalFunctionSymbol::name)
            .collect(java.util.stream.Collectors.toSet());
        var relatedAliases = aliases.stream().filter(alias -> acceptedAliasNames.contains(alias.name()))
            .distinct().sorted(Comparator.comparing(ElfFunctionAlias::name)).toList();
        var globalReservedNames = new ArrayList<String>();
        for (var function : ordered) globalReservedNames.add(function.qualifiedDisplayName());
        for (var alias : plannedAliases) globalReservedNames.add(alias.name());
        if (typeModel != null) {
            for (var declaration : typeModel.functionDeclarations()) globalReservedNames.add(declaration.name());
            for (var alias : ghidradwarfforge.types.ClassScopeNames.build(typeModel.types(), typeModel.classScopes()).aliases()) {
                globalReservedNames.add(alias.name());
            }
        }
        for (var witness : formatterAliases.entrySet()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            if (typeModel == null || typeModel.types().lookup(witness.getKey()) == null ||
                    constantNames.contains(witness.getValue()) || globalReservedNames.contains(witness.getValue()) ||
                    typeModel.types().nodes().stream().anyMatch(node -> node.name().equals(witness.getValue())) ||
                    typeModel.globals().stream().anyMatch(value -> value.name().equals(witness.getValue()))) {
                throw new IllegalArgumentException("missing or conflicting formatter canonical type witness");
            }
        }
        var globalNames = typeModel == null ? new GlobalScopeNames.Plan(Set.of(), Set.of(), List.of()) :
            GlobalScopeNames.build(typeModel.globals(), typeModel.types(), globalReservedNames);
        for (String message : globalNames.diagnostics()) diagnostic.accept(message);
        byte[] addressRanges = DwarfAddressRanges.build(ordered,
            target.addressBytes(), elf.byteOrder());
        String unitName = request.sourceFileName();
        if (unitName == null || unitName.isBlank() ||
                unitName.contains("/") || unitName.contains("\\")) {
            throw new IllegalArgumentException("synthetic source filename is invalid");
        }
        // Staging and final artifacts share their parent directory. Record that
        // directory, not the random staging filename or the debugger's CWD.
        Path sourceDirectory = destination.getParent();
        if (sourceDirectory == null) {
            throw new IllegalArgumentException("synthetic source directory is missing");
        }
        String directoryName = sourceDirectory.toString();
        if (sourceDirectory.getFileSystem().getSeparator().equals("\\")) {
            directoryName = directoryName.replace('\\', '/');
        }
        var fileLayout = sourceFiles == null ? Dwarf5LineTable.FileLayout.single(unitName) : sourceFiles;
        if (!fileLayout.names().getFirst().equals(unitName)) {
            throw new IllegalArgumentException("source index filename differs from compilation unit");
        }
        fileLayout.requireSource(syntheticSource);
        Dwarf5LineTable.Result linePlan = Dwarf5LineTable.buildWithPlan(
            fileLayout, directoryName, target.addressBytes(), elf.byteOrder(), ordered,
            syntheticSource == null ? List.of() : syntheticSource.mappedLines(), syntheticSource != null);
        // Failed source functions remain symbol-only. Do not serialize orphan
        // scope/location lists for declarations that produce() will not emit.
        var declarations = DwarfDeclarationIndex.build(ordered, typeModel, syntheticSource, cancelled);
        var emittedSignatures = declarations.signatures();
        var scopedOwners = emittedSignatures.keySet().stream().map(FunctionKey::address)
            .collect(java.util.stream.Collectors.toSet());
        Dwarf5RangeLists.Result rangeLists = Dwarf5RangeLists.build(ordered,
            typeModel == null ? List.of() : typeModel.lexicalScopes().stream()
                .filter(scope -> scopedOwners.contains(scope.functionAddress())).toList(),
            target.addressBytes(), elf.byteOrder());
        var bodies = new HashMap<FunctionKey, List<FunctionRange>>();
        for (var function : ordered) {
            var key = FunctionKey.of(function);
            if (emittedSignatures.containsKey(key)) bodies.put(key, function.ranges());
        }
        var boundedVariables = new ArrayList<VariableLocation>();
        if (typeModel != null) {
            for (var variable : typeModel.variableStorage().variables()) {
                DwarfUnitProducer.checkCancelled(cancelled);
                var body = bodies.get(new FunctionKey(variable.functionName(), variable.functionAddress()));
                if (body == null) continue;
                // A bare expression applies at every instruction address of the enclosing DIE.
                if (body.size() == 1 && variable.locations().size() == 1) {
                    var range = variable.locations().getFirst();
                    if (body.getFirst().address() == range.start() &&
                            body.getFirst().endExclusive() == range.end()) continue;
                }
                boundedVariables.add(variable);
            }
        }
        Dwarf5LocationLists.Result locationLists = Dwarf5LocationLists.build(boundedVariables,
            target.addressBytes(), elf.byteOrder(), cancelled, DwarfRegisterTable::lookup, diagnostic);
        ProductionResult production;
        try (var phase = ExportPhase.start("dwarf-production")) {
            production = DwarfUnitProducer.produce(target, ordered,
                unitName, directoryName, syntheticSource, typeModel, declarations, rangeLists, locationLists,
                elf.byteOrder(), relatedAliases, globalNames, linePlan, constants, constantTypeNames, formatterAliases,
                callSites, originSymbols, cancelled);
            phase.completed = true;
        }
        Map<String, byte[]> sections = production.sections();
        if (sections.putIfAbsent(".debug_aranges", addressRanges) != null) {
            throw new IllegalStateException("producer supplied an unexpected address lookup");
        }
        var emittedSections = new ArrayList<>(sections.keySet());
        if (framePlan != null && !framePlan.frames().isEmpty()) emittedSections.add(".debug_frame");
        var inventory = DwarfSymbolInventory.from(production.emission(), typeModel, syntheticSource, control);
        var result = new ExportResult(description, inventory, emittedSections, PRODUCER_VERSION,
            firmware == null ? "ORIGINAL_ELF" : "FIRMWARE_WITNESS", production.emission());
        try (var phase = ExportPhase.start("elf-packaging")) {
            var writer = new MatchedElfSidecarWriter(compression, ordered);
            // Synthetic allocations have the same section indices as the checked byte
            // witness, but no code/data payload or original executable identity.
            ElfImage packaging = firmware == null ? elf : firmware.allocations();
            if (framePlan == null) writer.write(packaging, destination, sections, supplemental, cancelled, diagnostic);
            else writer.writeWithFrames(packaging, destination, sections, supplemental, framePlan, cancelled, diagnostic);
            phase.completed = true;
        }
        return result;
    }

    private static Path requireFile(Path value, String description) throws IOException {
        Path path = FileSystemPaths.resolveLeaf(value, description);
        if (!Files.isRegularFile(path)) {
            throw new IllegalArgumentException(description + " does not exist: " + path);
        }
        return path;
    }
}
