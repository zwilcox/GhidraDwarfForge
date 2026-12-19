package ghidradwarfforge;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

import ghidra.app.util.opinion.PeLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.listing.AutoParameterType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.Variable;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalLocationIterator;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.elf.ElfRegisterProfile;
import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel;
import ghidradwarfforge.locations.VariableStorageModel.Confidence;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.TypeRef;

/** Extracts Ghidra's curated listing signatures into a cycle-safe type graph. */
public final class GhidraTypeGraph {
    private GhidraTypeGraph() {
    }

    /** Target layout and optional storage evidence for a single type extraction. */
    public record ExtractionOptions(TargetRegisterMap registers, long rebaseDelta,
            GhidraParameterAllocation allocation, Consumer<GhidraCallParameters.Entry> parameterEntries,
            GhidraMmioProfile mmio) {
        public ExtractionOptions {
            Objects.requireNonNull(registers, "target registers");
            Objects.requireNonNull(allocation, "parameter allocation");
        }

        public ExtractionOptions(TargetRegisterMap registers, long rebaseDelta) {
            this(registers, rebaseDelta, GhidraParameterAllocation.UNCHANGED, null, null);
        }
    }

    /** Use the return, parameter and static evidence from the same decompilation pass. */
    public static ProgramTypeModel extractFromDecompilation(Program program, List<FunctionSymbol> functions,
            GhidraSyntheticSource.Decompilation decompilation, ExtractionOptions options,
            TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        return extractFromDecompilation(program, functions, decompilation, options, null, monitor, diagnostic);
    }

    static ProgramTypeModel extractFromDecompilation(Program program, List<FunctionSymbol> functions,
            GhidraSyntheticSource.Decompilation decompilation, ExtractionOptions options,
            CallMemoryEffects.ImageStores imageStores, TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        return extract(program, functions, options.registers(), options.rebaseDelta(), monitor, diagnostic,
            decompilation.recoveredReturns(), decompilation.recoveredParameters(), decompilation.recoveredStatics(),
            options.allocation(), options.parameterEntries(), options.mmio(), imageStores);
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, String targetName, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        return extract(program, exportedFunctions, targetName, rebaseDelta, monitor,
            diagnostic, Map.of());
    }

    /** Optional scalar return evidence from the same successful decompiler pass. */
    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, String targetName, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns) throws CancelledException {
        return extract(program, exportedFunctions, targetName, rebaseDelta, monitor,
            diagnostic, recoveredReturns, Map.of());
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, String targetName, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters)
            throws CancelledException {
        return extract(program, exportedFunctions, ElfRegisterProfile.forTarget(targetName).withLanguage(program.getLanguageID().getIdAsString()),
            rebaseDelta, monitor, diagnostic, recoveredReturns, recoveredParameters);
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, TargetRegisterMap registerMap, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters)
            throws CancelledException {
        return extract(program, exportedFunctions, registerMap, rebaseDelta, monitor, diagnostic,
            recoveredReturns, recoveredParameters, Map.of());
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, TargetRegisterMap registerMap, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics)
            throws CancelledException {
        return extract(program, exportedFunctions, registerMap, rebaseDelta, monitor, diagnostic,
            recoveredReturns, recoveredParameters, recoveredStatics, GhidraParameterAllocation.UNCHANGED);
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, TargetRegisterMap registerMap, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics,
            GhidraParameterAllocation allocation) throws CancelledException {
        return extract(program, exportedFunctions, registerMap, rebaseDelta, monitor, diagnostic,
            recoveredReturns, recoveredParameters, recoveredStatics, allocation, null);
    }

    /** Optional entry-storage snapshots share this extraction's canonical formal identities and allocation. */
    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, TargetRegisterMap registerMap, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics,
            GhidraParameterAllocation allocation,
            Consumer<GhidraCallParameters.Entry> parameterEntries) throws CancelledException {
        return extract(program, exportedFunctions, registerMap, rebaseDelta, monitor, diagnostic,
            recoveredReturns, recoveredParameters, recoveredStatics, allocation, parameterEntries, null);
    }

    public static ProgramTypeModel extract(Program program,
            List<FunctionSymbol> exportedFunctions, TargetRegisterMap registerMap, long rebaseDelta,
            TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns,
            Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics,
            GhidraParameterAllocation allocation,
            Consumer<GhidraCallParameters.Entry> parameterEntries, GhidraMmioProfile mmio) throws CancelledException {
        return extract(program, exportedFunctions, registerMap, rebaseDelta, monitor, diagnostic, recoveredReturns,
            recoveredParameters, recoveredStatics, allocation, parameterEntries, mmio, null);
    }

    private static ProgramTypeModel extract(Program program, List<FunctionSymbol> exportedFunctions,
            TargetRegisterMap registerMap, long rebaseDelta, TaskMonitor monitor, Consumer<String> diagnostic,
            Map<Long, DataType> recoveredReturns, Map<Long, GhidraSyntheticSource.ParameterRecovery> recoveredParameters,
            Map<Long, GhidraStaticRecovery.Result> recoveredStatics, GhidraParameterAllocation allocation,
            Consumer<GhidraCallParameters.Entry> parameterEntries, GhidraMmioProfile mmio,
            CallMemoryEffects.ImageStores imageStores) throws CancelledException {
        monitor.checkCancelled();
        int addressBits = program.getAddressFactory().getDefaultAddressSpace().getSize();
        String stackLifetimeTransition = PeLoader.PE_NAME.equals(program.getExecutableFormat())
            ? "subsequent transfers or analyst-attributed full-width stores to its live slot establish the current value; other overlapping assignments, unknown aliases "
            : "subsequent transfers preserve the current value; overlapping assignments, unknown aliases ";
        var dataTypes = new GhidraDataTypes(program, diagnostic);
        var objects = new DefinedObjects(program, dataTypes, diagnostic);
        var classScopes = new GhidraClassScopes(program, monitor, diagnostic);
        List<DataType> favoriteTypes = new ArrayList<>(
            program.getDataTypeManager().getFavorites());
        favoriteTypes.sort(Comparator.comparing(DataType::getPathName)
            .thenComparing(type -> type.getClass().getName()));
        for (DataType favorite : favoriteTypes) {
            dataTypes.reserve(favorite);
        }
        Map<Long, FunctionSymbol> selected = new HashMap<>();
        for (FunctionSymbol symbol : exportedFunctions) {
            selected.put(symbol.address(), symbol);
        }
        List<ProgramTypeModel.FunctionSignature> signatures = new ArrayList<>();
        var functionOwners = new HashMap<Address, Long>();
        List<ProgramTypeModel.FunctionStaticVariable> functionStatics = new ArrayList<>();
        var lexicalScopes = new ArrayList<LexicalScopeModel>();
        List<VariableLocation> variableLocations = new ArrayList<>();
        FunctionIterator functions = program.getFunctionManager().getFunctions(true);
        while (functions.hasNext()) {
            monitor.checkCancelled();
            Function function = functions.next();
            if (!function.getEntryPoint().getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())) continue;
            long address;
            try {
                address = GhidraImageBase.toElfAddress(
                    function.getEntryPoint(), rebaseDelta);
            }
            catch (ArithmeticException overflow) {
                continue;
            }
            FunctionSymbol symbol = selected.remove(address);
            if (symbol == null) {
                continue;
            }
            // Resolve instruction-level stack depths only when an exported
            // location needs them, then share that profile within this function.
            GhidraVariableStorage.StackDepthProfile stackDepths = null;
            int firstVariable = variableLocations.size();
            // The effective ABI return may be a hidden pointer (or void).
            // Preserve the curated signature independently of that carrier.
            DataType formalReturn = function.getReturn().getFormalDataType();
            DataType recoveredReturn = recoveredReturns.get(address);
            if (acceptRecoveredReturn(function, recoveredReturn)) {
                formalReturn = recoveredReturn;
                diagnostic.accept("Using decompiler-recovered scalar return for " +
                    symbol.name() + ": " + recoveredReturn.getName() +
                    "; saved DEFAULT undefined signature remains unchanged");
            }
            TypeRef returnType = dataTypes.reserve(formalReturn);
            List<TypeGraph.Parameter> parameters = new ArrayList<>();
            var allocationResult = allocation.resolve(function, monitor, diagnostic);
            var correctedStorage = allocationResult.storage();
            for (Parameter parameter : function.getParameters()) {
                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {
                    if (!parameter.isAutoParameter()) throw new IllegalStateException("Cannot omit an explicit parameter");
                    continue;
                }
                DataType formalType = parameter.getFormalDataType();
                int logicalLength = formalType == null ? parameter.getLength()
                    : formalType.getLength();
                String parameterName = safeParameterName(parameter);
                parameters.add(new TypeGraph.Parameter(parameterName,
                    dataTypes.reserve(formalType), parameter.isAutoParameter(),
                    parameter.getAutoParameterType() == AutoParameterType.RETURN_STORAGE_PTR,
                    parameter.getAutoParameterType() == AutoParameterType.THIS));
                if (parameterEntries != null) {
                    parameterEntries.accept(GhidraCallParameters.snapshot(function, parameters.size() - 1,
                        parameters.getLast(), correctedStorage.getOrDefault(parameter.getOrdinal(), parameter.getVariableStorage()),
                        parameter.getVariableStorage() != null && parameter.getVariableStorage().isForcedIndirect()));
                }
                if (!parameterName.isBlank() && logicalLength > 0) {
                    var physical = correctedStorage.getOrDefault(parameter.getOrdinal(), parameter.getVariableStorage());
                    Storage storage = GhidraVariableStorage.stableParameter(program, function,
                        parameter, physical, registerMap, monitor);
                    boolean indirect = parameter.isForcedIndirect() || (physical != null && physical.isForcedIndirect());
                    var prefix = indirect
                        ? StackValueFlow.proveIndirect(program, function, parameter, physical, registerMap, monitor)
                        : ParameterPrefixes.parameterPrefix(program, function,
                            parameter, physical, registerMap, storage, monitor);
                    if (prefix.isEmpty() && storage instanceof UnavailableStorage) {
                        prefix = StackValueFlow.prove(program, function, parameter, physical, registerMap, monitor);
                    }
                    if (imageStores != null && !indirect && parameter.getAutoParameterType() == AutoParameterType.THIS
                            && storage instanceof UnavailableStorage) {
                        var object = StackValueFlow.proveObjectPointer(program, function, parameter, physical,
                            registerMap, imageStores, monitor);
                        if (!object.isEmpty()) prefix = prefix.isEmpty() ? object : StackValueFlow.extendUnavailable(prefix, object);
                    }
                    if (storage instanceof UnavailableStorage && physical != null && physical.getVarnodeCount() > 1) {
                        var pieces = CompositeValueFlow.prove(program, function, parameter, physical, registerMap, monitor);
                        prefix = prefix.isEmpty() ? pieces : StackValueFlow.extendUnavailable(prefix, pieces);
                    }
                    if (prefix.isEmpty() && storage instanceof StackStorage && stackDepths == null) {
                        stackDepths = GhidraVariableStorage.stackDepthProfile(program, function, monitor);
                    }
                    List<LocationRange> ranges = prefix.isEmpty()
                        ? locationRanges(symbol, storage, stackDepths, registerMap, rebaseDelta, addressBits,
                            parameter.getSource())
                        : parameterPrefixRanges(prefix, rebaseDelta, addressBits, parameter.getSource());
                    variableLocations.add(new VariableLocation(symbol.name(), address,
                        parameterName, VariableKind.PARAMETER, logicalLength, ranges));
                    if (storage instanceof UnavailableStorage unavailable) {
                        diagnostic.accept((prefix.isEmpty() ? "Omitted location for " :
                            indirect ? "Limited location to proven indirect-parameter carrier lifetime for " :
                            ParameterPrefixes.hasStackPiece(parameter.getVariableStorage())
                                ? "Limited location to proven incoming mixed-storage lifetime for " :
                            prefix.stream().anyMatch(interval -> interval.storage() instanceof
                                ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage)
                                ? "Limited location to proven stack-spill lifetime for " :
                            prefix.stream().filter(interval -> interval.storage().available())
                                .count() > 1 ? "Limited location to proven register-copy lifetime for " :
                                "Limited location to proven incoming-register lifetime for ") +
                            symbol.name() + "::" + parameterName + ": " +
                            (indirect && !prefix.isEmpty()
                                ? "the formal object follows the proven ABI pointer; unproven carrier intervals are unavailable"
                                : unavailable.diagnostic()));
                    }
                }
            }
            List<ProgramTypeModel.LocalVariable> locals = new ArrayList<>();
            // Read saved scopes before parameter recovery, but report their diagnostics where they always were.
            var scopeDiagnostics = new ArrayList<String>();
            var savedScopes = GhidraLexicalScopes.read(function, monitor, scopeDiagnostics::add);
            var recovery = recoveredParameters.get(address);
            if (recovery != null && acceptRecoveredParameters(function)) {
                java.util.Set<String> names = new java.util.HashSet<>();
                for (Variable local : function.getLocalVariables()) {
                    names.add(local.getName());
                }
                // A saved scope can show a function-level local under another name, which a parameter must not take.
                savedScopes.ifPresent(saved -> saved.locals().stream().filter(local -> local.block().isEmpty())
                    .forEach(local -> names.add(local.displayName())));
                String omission = recovery.omission();
                for (var parameter : recovery.parameters()) {
                    if (!names.add(parameter.name()) ||
                            !GhidraSyntheticSource.supportedParameterType(parameter.type())) {
                        omission = "unresolved type or conflicting listing-local name";
                        break;
                    }
                }
                if (omission != null) {
                    diagnostic.accept("Omitted decompiler parameter recovery for " + symbol.name() + ": " + omission);
                }
                else {
                    for (var parameter : recovery.parameters()) {
                        parameters.add(new TypeGraph.Parameter(parameter.name(),
                            dataTypes.reserve(parameter.type()), false));
                        var storage = new UnavailableStorage(OmissionReason.UNKNOWN_LIFETIME,
                            "decompiler name/type evidence has no validated variable lifetime");
                        var evidence = new Evidence(Confidence.DECOMPILER,
                            "Ghidra decompiler parameter metadata; no listing storage or inferred location emitted");
                        variableLocations.add(new VariableLocation(symbol.name(), address,
                            parameter.name(), VariableKind.PARAMETER, parameter.type().getLength(),
                            symbol.ranges().stream().map(range -> new LocationRange(
                                range.address(), range.endExclusive(), storage, evidence)).toList()));
                    }
                    diagnostic.accept("Using decompiler-recovered parameter names/types for " +
                        symbol.name() + "; locations omitted and DEFAULT prototype remains unspecified");
                }
            }
            Map<Variable, GhidraLocalMappings.Group> mergedOwners = new HashMap<>();
            for (var group : GhidraLocalMappings.extract(program, function, monitor, diagnostic)) {
                for (var mapping : group.mappings()) mergedOwners.put(mapping.variable(), group);
                diagnostic.accept("Saved Ghidra merged-local identity for " + symbol.name() + "::" +
                    group.canonical().getName() + ": " + group.mappings().stream().map(mapping ->
                        mapping.variable().getName() + " at " + mapping.definition() + " in " +
                        (mapping.register() == null ? mapping.variable().getVariableStorage().toString() :
                            mapping.register().getName())).toList() + "; analyst mappings, not original compiler facts");
            }
            var memoryLocals = new LinkedHashMap<Variable, ProgramTypeModel.LocalVariable>();
            var staticRecovery = recoveredStatics.get(address);
            if (staticRecovery != null) staticRecovery.diagnostics().forEach(diagnostic);
            for (Variable variable : function.getLocalVariables()) {
                monitor.checkCancelled();
                var merged = mergedOwners.get(variable);
                if (merged != null && merged.canonical() != variable) continue;
                String localName = variable.getName();
                if (localName == null || localName.isBlank() || variable.getLength() <= 0) {
                    diagnostic.accept("Skipped unnamed or zero-size local in " + symbol.name());
                    continue;
                }
                var localStorage = variable.getVariableStorage();
                locals.add(new ProgramTypeModel.LocalVariable(localName,
                    variable.getLength(), dataTypes.reserve(variable.getDataType()),
                    variable.getFirstUseOffset(), localStorage != null && variable.hasAssignedStorage(),
                    variable.getSource().name()));
                if (localStorage != null && localStorage.isMemoryStorage()) {
                    memoryLocals.put(variable, locals.getLast());
                    continue;
                }
                Storage storage = merged == null ? GhidraVariableStorage.stableLocal(program, function,
                    variable, registerMap, monitor) : new UnavailableStorage(OmissionReason.UNKNOWN_LIFETIME,
                        "saved merged local requires proof of its latest definition and storage");
                var linearPrefix = merged == null ? GhidraVariableStorage.localPrefix(program, function, variable,
                    registerMap, storage, monitor) : List.<GhidraVariableStorage.StorageInterval>of();
                var controlFlow = merged != null ? MergedLocalLifetime.prove(program, function, merged, registerMap, monitor)
                    : linearPrefix.isEmpty()
                        ? RegisterDefinitionFlow.prove(program, function, variable, registerMap, storage, monitor)
                        : List.<GhidraVariableStorage.StorageInterval>of();
                var stackLocal = merged == null && linearPrefix.isEmpty() && controlFlow.isEmpty()
                    ? StackLocalLifetime.prove(program, function, variable, registerMap, storage, monitor)
                    : List.<GhidraVariableStorage.StorageInterval>of();
                var prefix = !stackLocal.isEmpty() ? stackLocal : controlFlow.isEmpty() ? linearPrefix : controlFlow;
                String lifetimeEvidence = !stackLocal.isEmpty()
                    ? "Saved function-owned stack local; recorded start matches a completed full-width stack STORE; " +
                        stackLifetimeTransition +
                        "and later saved slot owners retire all old copies; no original lexical scope inferred"
                    : merged != null
                    ? "Saved Ghidra canonical merged-local identity; all explicit full-width definitions " +
                        "checked against raw instructions; latest assignment invalidates previous carriers; " +
                        "all incoming paths must agree on physical storage; no original lexical scope inferred"
                    : !linearPrefix.isEmpty() && localStorage.getVarnodeCount() > 1
                    ? "Saved joined-register local; original instructions define all pieces by the saved first use " +
                        "and preserve their physical storage through the reported range"
                    : controlFlow.isEmpty()
                    ? "Curated Ghidra function-owned local; exact recorded register read or completed " +
                        "definition in a fully decoded straight-line leaf; unavailable " +
                        "before first use and after overwrite; no original lexical scope inferred"
                    : "Curated Ghidra function-owned local; recorded complete register definition " +
                        "and unchanged physical storage proven on every incoming path in a closed " +
                        "decoded control-flow graph; unproved joins and body holes have no location; " +
                        "no original lexical scope inferred";
                if (storage instanceof StackStorage && stackDepths == null) {
                    stackDepths = GhidraVariableStorage.stackDepthProfile(program, function, monitor);
                }
                List<LocationRange> ranges = prefix.isEmpty()
                    ? locationRanges(symbol, storage, stackDepths, registerMap, rebaseDelta, addressBits, variable.getSource())
                    : prefix.stream().map(interval -> new LocationRange(
                        AddressNormalizer.toElfAddress(interval.start(), rebaseDelta, addressBits),
                        AddressNormalizer.toElfExclusiveEnd(interval.end(), rebaseDelta, addressBits), interval.storage(),
                        new Evidence(evidence(variable.getSource(), interval.storage()).confidence(),
                            lifetimeEvidence)))
                        .toList();
                variableLocations.add(new VariableLocation(symbol.name(), address,
                    localName, VariableKind.LOCAL, variable.getLength(), ranges));
                if (storage instanceof UnavailableStorage unavailable) {
                    diagnostic.accept((prefix.isEmpty() ? "Omitted location for " :
                        !stackLocal.isEmpty() ? "Limited location to proven stack-local lifetime for " :
                        merged != null ? "Limited location to proven merged-local lifetime for " :
                        controlFlow.isEmpty() ? "Limited location to proven later-register-local lifetime for " :
                        "Limited location to proven control-flow-local lifetime for ") + symbol.name() + "::" +
                        localName + ": " + unavailable.diagnostic());
                }
            }
            // A suspended caller is looked up inside each call, after the callee runs.
            var functionVariables = variableLocations.subList(firstVariable, variableLocations.size());
            var limited = GhidraCallReturns.limit(program, function, List.copyOf(functionVariables),
                rebaseDelta, addressBits, monitor);
            functionVariables.clear();
            variableLocations.addAll(limited);
            boolean scopeAccepted = false;
            var scopeProperties = program.getUsrPropertyManager().getPropertyMap(GhidraLexicalScopes.PROPERTY_NAME);
            boolean scopeRecorded = scopeProperties != null && scopeProperties.hasProperty(function.getEntryPoint());
            scopeDiagnostics.forEach(diagnostic);
            if (savedScopes.isPresent()) {
                var scope = GhidraLexicalScopes.exportScope(savedScopes.get(), symbol, locals,
                    memoryLocals.keySet(), rebaseDelta, monitor, diagnostic);
                scope.ifPresent(lexicalScopes::add);
                scopeAccepted = scope.isPresent();
            }
            for (var item : memoryLocals.entrySet()) {
                monitor.checkCancelled();
                Variable variable = item.getKey();
                locals.remove(item.getValue());
                Symbol savedSymbol = variable.getSymbol();
                var storage = variable.getVariableStorage();
                if (savedSymbol == null || savedSymbol.getSource() == SourceType.DEFAULT ||
                        !(savedSymbol.getParentNamespace() instanceof Function) ||
                        savedSymbol.getParentNamespace().getID() != function.getID() ||
                        variable.getFirstUseOffset() != 0 || storage == null || !storage.isMemoryStorage() || storage.getVarnodeCount() != 1 ||
                        (scopeRecorded && !scopeAccepted)) {
                    diagnostic.accept("Omitted memory local " + variable.getName() + ": unsupported identity, first-use or rejected lexical scope");
                    continue;
                }
                var memoryAddress = storage.getVarnodes()[0].getAddress();
                var memoryBlock = program.getMemory().getBlock(memoryAddress);
                if (memoryBlock == null || !memoryBlock.isLoaded() ||
                        objects.staticBindings().read(savedSymbol.getID(), monitor, diagnostic).status() != GhidraStaticBindings.Status.ABSENT) continue;
                if (memoryBlock.isOverlay() || memoryBlock.isMapped() ||
                        !memoryAddress.getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())) {
                    diagnostic.accept("Omitted memory local " + variable.getName() + ": unsupported memory mapping");
                    continue;
                }
                DataType type = variable.getDataType();
                boolean inferred = Undefined.isUndefined(type);
                if (inferred) type = GhidraStaticRecovery.accept(program, function, savedSymbol, memoryAddress,
                    variable.getLength(), recoveredStatic(staticRecovery, savedSymbol.getID()), monitor, diagnostic, objects.staticBindings());
                if (type == null || type.getLength() <= 0 || type.getLength() != variable.getLength()) continue;
                try {
                    if (!memoryBlock.contains(memoryAddress.addNoWrap(type.getLength() - 1L))) continue;
                    long memoryOffset = GhidraImageBase.toElfAddress(memoryAddress, rebaseDelta);
                    if (!UnsignedAddress.fitsObject(memoryOffset, type.getLength(), program.getDefaultPointerSize())) continue;
                    var binding = savedScopes.isEmpty() ? null : savedScopes.get().locals().stream()
                        .filter(local -> local.variable().equals(variable)).findFirst().orElse(null);
                    functionStatics.add(new ProgramTypeModel.FunctionStaticVariable(
                        binding == null ? variable.getName() : binding.displayName(), memoryOffset, type.getLength(),
                        dataTypes.reserve(type), address, (inferred ? "DECOMPILER_INFERRED_TYPE; " : "") +
                            "SAVED_MEMORY_LOCAL: " + variable.getSource().name(), binding == null ? "" : binding.block()));
                }
                catch (ArithmeticException | ghidra.program.model.address.AddressOverflowException invalidAddress) {
                    diagnostic.accept("Omitted memory local " + variable.getName() + ": untranslatable memory extent");
                }
            }
            boolean nonDefaultConvention = nonDefaultCallingConvention(program, function);
            String callRestriction = GhidraCustomCallStorage.restriction(program, function, monitor);
            if (nonDefaultConvention) {
                diagnostic.accept("Calling convention requires target ABI classification for " + symbol.name() +
                    ": selected Ghidra calling convention " + function.getCallingConventionName() +
                    " differs from the program default; no debugger ABI mapping is established");
            }
            else if (!callRestriction.isEmpty()) {
                diagnostic.accept("Debugger-injected calls disabled for " + symbol.name() + ": " + callRestriction);
            }
            classScopes.record(function,
                ghidradwarfforge.types.ClassScopeModel.FunctionReference.definition(symbol.name(), address), parameters);
            functionOwners.put(function.getEntryPoint(), address);
            signatures.add(new ProgramTypeModel.FunctionSignature(symbol.name(), address,
                returnType, parameters, locals, function.hasVarArgs(), function.hasNoReturn(),
                nonNull(function.getCallingConventionName()),
                function.getSignatureSource().name(), nonDefaultConvention, callRestriction,
                effectiveCallingConvention(function)));
        }
        for (FunctionSymbol missing : selected.values()) {
            diagnostic.accept("No Ghidra signature found for exported function " +
                missing.name());
        }
        var globals = objects.collect(rebaseDelta, functionOwners, lexicalScopes, recoveredStatics,
            functionStatics, monitor);
        var conflictingStatics = ProgramTypeModel.conflictingStatics(signatures, lexicalScopes, functionStatics);
        for (var variable : conflictingStatics.stream().sorted(Comparator
                .comparing(ProgramTypeModel.FunctionStaticVariable::ownerAddress, Long::compareUnsigned)
                .thenComparing(ProgramTypeModel.FunctionStaticVariable::block)
                .thenComparing(ProgramTypeModel.FunctionStaticVariable::name)
                .thenComparing(ProgramTypeModel.FunctionStaticVariable::address, Long::compareUnsigned)).toList()) {
            monitor.checkCancelled();
            diagnostic.accept("Omitted static " + variable.name() + " at 0x" + Long.toHexString(variable.address()) +
                ": conflicting declaration in the same function/lexical scope");
        }
        functionStatics.removeAll(conflictingStatics);
        collectExternalGlobals(program, dataTypes, globals, monitor);
        var declarations = extractExternalFunctions(program, dataTypes, classScopes, allocation, monitor, diagnostic);
        classScopes.prepare(dataTypes::reserve);
        var graph = dataTypes.finish(mmio, monitor);
        if (mmio != null) mmio.validateAliases(graph, monitor);
        return new ProgramTypeModel(graph,
            signatures, globals, new VariableStorageModel(variableLocations), functionStatics,
            declarations, lexicalScopes, classScopes.finish(graph, signatures, declarations),
            GhidraFunctionRelations.extract(program, signatures, declarations, rebaseDelta, monitor, diagnostic));
    }

    private static void collectExternalGlobals(Program program, GhidraDataTypes dataTypes,
            List<ProgramTypeModel.GlobalVariable> globals, TaskMonitor monitor) throws CancelledException {
        List<String> externalLibraries = new ArrayList<>(List.of(
            program.getExternalManager().getExternalLibraryNames()));
        externalLibraries.sort(String::compareTo);
        for (String library : externalLibraries) {
            ExternalLocationIterator locations =
                program.getExternalManager().getExternalLocations(library);
            while (locations.hasNext()) {
                monitor.checkCancelled();
                ExternalLocation location = locations.next();
                DataType type = location.getDataType();
                String name = location.getLabel();
                if (location.isFunction() || location.getSource() == SourceType.DEFAULT ||
                        name == null || name.isBlank() || type == null || type.getLength() <= 0) {
                    continue;
                }
                globals.add(new ProgramTypeModel.GlobalVariable(name, 0, type.getLength(),
                    dataTypes.reserve(type), true, location.getSource().name()));
            }
        }
    }

    private static List<ProgramTypeModel.FunctionDeclaration> extractExternalFunctions(Program program,
            GhidraDataTypes dataTypes, GhidraClassScopes classScopes, GhidraParameterAllocation allocation,
            TaskMonitor monitor, Consumer<String> diagnostic) throws CancelledException {
        List<ProgramTypeModel.FunctionDeclaration> declarations = new ArrayList<>();
        FunctionIterator externals = program.getFunctionManager().getExternalFunctions();
        while (externals.hasNext()) {
            monitor.checkCancelled();
            Function external = externals.next();
            if (external.getSignatureSource() == SourceType.DEFAULT) {
                continue;
            }
            List<TypeGraph.Parameter> parameters = new ArrayList<>();
            var allocationResult = allocation.resolveDeclaration(external, monitor, diagnostic);
            for (Parameter parameter : external.getParameters()) {
                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {
                    if (!parameter.isAutoParameter()) throw new IllegalStateException("Cannot omit an explicit parameter");
                    continue;
                }
                monitor.checkCancelled();
                parameters.add(new TypeGraph.Parameter(safeParameterName(parameter),
                    dataTypes.reserve(parameter.getFormalDataType()), parameter.isAutoParameter(),
                    parameter.getAutoParameterType() == AutoParameterType.RETURN_STORAGE_PTR,
                    parameter.getAutoParameterType() == AutoParameterType.THIS));
            }
            // An external-space placeholder is not an address in this image.
            // Preserve its persistent identity and full Ghidra display name only.
            boolean nonDefaultConvention = nonDefaultCallingConvention(program, external);
            String callRestriction = GhidraCustomCallStorage.restriction(program, external, monitor);
            if (nonDefaultConvention) {
                diagnostic.accept("Calling convention requires target ABI classification for " + external.getName(true) +
                    ": selected Ghidra calling convention " + external.getCallingConventionName() +
                    " differs from the program default; no debugger ABI mapping is established");
            }
            else if (!callRestriction.isEmpty()) {
                diagnostic.accept("Debugger-injected calls disabled for " + external.getName(true) + ": " + callRestriction);
            }
            classScopes.record(external,
                ghidradwarfforge.types.ClassScopeModel.FunctionReference.declaration(external.getName(true),
                    "external:" + Long.toUnsignedString(external.getID())), parameters);
            declarations.add(new ProgramTypeModel.FunctionDeclaration(
                "external:" + Long.toUnsignedString(external.getID()), external.getName(true),
                dataTypes.reserve(external.getReturn().getFormalDataType()), parameters,
                external.hasVarArgs(), external.hasNoReturn(),
                external.getCallingConventionName(), external.getSignatureSource().name(),
                nonDefaultConvention, callRestriction, effectiveCallingConvention(external)));
        }
        return declarations;
    }

    private static GhidraStaticRecovery.Candidate recoveredStatic(GhidraStaticRecovery.Result result, long id) {
        if (result == null) return null;
        var candidates = result.candidates().stream().filter(candidate -> candidate.symbolId() == id).toList();
        return candidates.size() == 1 ? candidates.getFirst() : null;
    }

    static boolean acceptRecoveredReturn(Function function, DataType recovered) {
        return function.getSignatureSource() == SourceType.DEFAULT &&
            function.getReturn().getSource() == SourceType.DEFAULT &&
            !function.hasCustomVariableStorage() &&
            Undefined.isUndefined(function.getReturn().getFormalDataType()) &&
            recovered != null && !Undefined.isUndefined(recovered) &&
            recovered.getLength() > 0 &&
            (recovered instanceof AbstractIntegerDataType ||
                recovered instanceof AbstractFloatDataType || recovered instanceof BooleanDataType);
    }

    static boolean acceptRecoveredParameters(Function function) {
        return function.getSignatureSource() == SourceType.DEFAULT &&
            !function.hasCustomVariableStorage() && function.getParameterCount() == 0 &&
            !function.hasVarArgs();
    }

    /** Compare resolved models, not architecture-specific names or a raw default alias. */
    static boolean nonDefaultCallingConvention(Program program, Function function) {
        var selected = function.getCallingConvention();
        var fallback = program.getCompilerSpec().getDefaultCallingConvention();
        return selected != null && fallback != null &&
            !selected.getName().equals(fallback.getName());
    }

    /**
     * FunctionDB.updateParametersAndReturn uses this fallback for dynamic storage.
     * Keep it distinct from the recorded name; unresolved custom storage has no fallback proof.
     */
    static String effectiveCallingConvention(Function function) {
        var selected = function.getCallingConvention();
        if (selected != null) return selected.getName();
        if (function.hasCustomVariableStorage() ||
                !Function.UNKNOWN_CALLING_CONVENTION_STRING.equals(function.getCallingConventionName())) return "";
        var fallback = function.getProgram().getFunctionManager().getDefaultCallingConvention();
        return fallback == null ? "" : fallback.getName();
    }

    private static List<String> namespacePath(Namespace namespace) {
        List<String> reversed = new ArrayList<>();
        for (Namespace current = namespace; current != null && !current.isGlobal();
                current = current.getParentNamespace()) {
            if (current.getType() != Namespace.Type.NAMESPACE) {
                return List.of();
            }
            reversed.add(current.getName());
        }
        java.util.Collections.reverse(reversed);
        return List.copyOf(reversed);
    }

    private static Evidence evidence(SourceType source, Storage storage) {
        Confidence confidence = switch (source) {
            case USER_DEFINED -> Confidence.USER_DEFINED;
            case IMPORTED -> Confidence.IMPORTED;
            case AI -> Confidence.DECOMPILER;
            case ANALYSIS, DEFAULT -> Confidence.ANALYSIS;
        };
        String suffix = storage instanceof RegisterRelativeStorage
                ? "; translated from Ghidra stack coordinates using analyzed " +
                    "instruction-level stack-pointer depth"
            : storage instanceof RegisterStorage
                ? "; register remains unmodified and function contains no calls"
                : "";
        return new Evidence(confidence, "Ghidra listing variable storage (" + source + ")" +
            suffix);
    }

    private static List<LocationRange> locationRanges(FunctionSymbol symbol,
            Storage storage, GhidraVariableStorage.StackDepthProfile stackDepths,
            TargetRegisterMap registerMap, long rebaseDelta, int addressBits, SourceType source) {
        if (!(storage instanceof StackStorage stack)) {
            return symbol.ranges().stream()
                .map(range -> new LocationRange(range.address(), range.endExclusive(),
                    storage, evidence(source, storage)))
                .toList();
        }
        List<LocationRange> result = new ArrayList<>();
        for (GhidraVariableStorage.StorageInterval interval :
                GhidraVariableStorage.stackIntervals(stackDepths, stack, registerMap)) {
            long start = AddressNormalizer.toElfAddress(interval.start(), rebaseDelta, addressBits);
            long end = AddressNormalizer.toElfExclusiveEnd(interval.end(), rebaseDelta, addressBits);
            if (Long.compareUnsigned(start, end) < 0) {
                result.add(new LocationRange(start, end, interval.storage(),
                    evidence(source, interval.storage())));
            }
        }
        if (!result.isEmpty()) {
            return List.copyOf(result);
        }
        Storage unavailable = new UnavailableStorage(OmissionReason.UNKNOWN_LIFETIME,
            "no instruction has a defensible stack-pointer depth");
        return symbol.ranges().stream()
            .map(range -> new LocationRange(range.address(), range.endExclusive(),
                unavailable, evidence(source, unavailable)))
            .toList();
    }

    private static List<LocationRange> parameterPrefixRanges(
            List<GhidraVariableStorage.StorageInterval> intervals, long rebaseDelta, int addressBits,
            SourceType source) {
        boolean mixed = intervals.stream().anyMatch(interval ->
            interval.storage() instanceof CompositeStorage composite && composite.pieces().stream()
                .anyMatch(piece -> piece.storage() instanceof RegisterRelativeStorage));
        return intervals.stream().map(interval -> {
            var confidence = evidence(source, interval.storage()).confidence();
            Evidence evidence = new Evidence(confidence,
                "Ghidra listing parameter storage (" + source + "); fully decoded " +
                    (mixed ? "instruction paths with exact register/stack pieces and proven " +
                        "stack-pointer coordinates; each piece must survive every incoming path" :
                        "instruction path with incoming bits and completed exact-bit register " +
                        "copies, stack stores/reloads or inspected direct-leaf preservation, as applicable") + "; unproven intervals are unavailable");
            return new LocationRange(AddressNormalizer.toElfAddress(interval.start(), rebaseDelta, addressBits),
                AddressNormalizer.toElfExclusiveEnd(interval.end(), rebaseDelta, addressBits),
                interval.storage(), evidence);
        }).toList();
    }

    private static String safeParameterName(Parameter parameter) {
        String name = parameter.getName();
        return name == null ? "" : name;
    }

    private static String nonNull(String value) {
        return value == null ? "" : value;
    }

    private static final class DefinedObjects {
        private final Program program;
        private final GhidraDataTypes dataTypes;
        private GhidraStaticBindings.Reader staticBindings;
        private final Consumer<String> diagnostic;
        DefinedObjects(Program program, GhidraDataTypes dataTypes, Consumer<String> diagnostic) {
            this.dataTypes = dataTypes;
            this.program = program;
            this.diagnostic = diagnostic;
        }

        private GhidraStaticBindings.Reader staticBindings() {
            if (staticBindings == null) staticBindings = new GhidraStaticBindings.Reader(program);
            return staticBindings;
        }

        List<ProgramTypeModel.GlobalVariable> collect(long rebaseDelta, Map<Address, Long> functionOwners,
                List<LexicalScopeModel> lexicalScopes, Map<Long, GhidraStaticRecovery.Result> recoveredStatics,
                List<ProgramTypeModel.FunctionStaticVariable> functionStatics, TaskMonitor monitor) throws CancelledException {
            List<ProgramTypeModel.GlobalVariable> globals = new ArrayList<>();
            var scopedBlocks = new HashSet<LexicalScopeModel.Key>();
            for (var scope : lexicalScopes) {
                for (var block : scope.blocks()) {
                    monitor.checkCancelled();
                    scopedBlocks.add(new LexicalScopeModel.Key(scope.functionAddress(), block.id()));
                }
            }
            SymbolIterator symbols = program.getSymbolTable().getAllSymbols(true);
            while (symbols.hasNext()) {
                monitor.checkCancelled();
                Symbol symbol = symbols.next();
                if (symbol.getSymbolType() != SymbolType.LABEL || symbol.getID() <= 0) continue;
                var staticBinding = staticBindings().read(symbol.getID(), monitor, diagnostic);
                if (staticBinding.status() == GhidraStaticBindings.Status.REJECTED) continue;
                MemoryBlock block = program.getMemory().getBlock(symbol.getAddress());
                if (symbol.isExternal() || symbol.getSource() == SourceType.DEFAULT ||
                        !symbol.getAddress().isMemoryAddress() || block == null ||
                        !block.isLoaded()) {
                    continue;
                }
                if (block.isOverlay() || block.isMapped() || !symbol.getAddress().getAddressSpace().equals(
                        program.getAddressFactory().getDefaultAddressSpace())) {
                    diagnostic.accept("Omitted global " + symbol.getName(true) +
                        ": no established runtime mapping for overlay, mapped or nondefault memory");
                    continue;
                }
                Data data = program.getListing().getDataAt(symbol.getAddress());
                DataType objectType = data == null ? null : data.getDataType();
                boolean inferredType = objectType == null || !data.isDefined();
                if (inferredType) {
                    if (!(symbol.getParentNamespace() instanceof Function owner)) continue;
                    Long ownerAddress = functionOwners.get(owner.getEntryPoint());
                    if (ownerAddress == null) {
                        diagnostic.accept("Skipped function-owned static variable " +
                            symbol.getName(true) + "; owning function was not exported");
                        continue;
                    }
                    objectType = GhidraStaticRecovery.accept(program, owner, symbol, symbol.getAddress(), 0,
                        recoveredStatic(recoveredStatics.get(ownerAddress), symbol.getID()), monitor, diagnostic, staticBindings());
                }
                if (objectType == null) continue;
                int objectSize = inferredType ? objectType.getLength() : data.getLength();
                if (objectSize <= 0) continue;
                long address;
                try {
                    address = GhidraImageBase.toElfAddress(symbol.getAddress(), rebaseDelta);
                }
                catch (ArithmeticException invalidAddress) {
                    diagnostic.accept("Skipped unsupported global address extent " + symbol.getName() + ": " + invalidAddress.getMessage());
                    continue;
                }
                if (!UnsignedAddress.fitsObject(address, objectSize, program.getDefaultPointerSize())) {
                    diagnostic.accept("Skipped unsupported global address extent " + symbol.getName());
                    continue;
                }
                if (staticBinding.status() == GhidraStaticBindings.Status.VALID) {
                    var binding = staticBinding.binding();
                    Long ownerAddress = functionOwners.get(binding.owner().getEntryPoint());
                    if (ownerAddress == null || (!binding.block().isEmpty() &&
                            !scopedBlocks.contains(new LexicalScopeModel.Key(ownerAddress, binding.block())))) {
                        diagnostic.accept("Omitted explicitly scoped static " + symbol.getName(true) +
                            ": its function or saved lexical scope was not exported");
                        continue;
                    }
                    functionStatics.add(new ProgramTypeModel.FunctionStaticVariable(binding.displayName(), address,
                        objectSize, dataTypes.reserveObject(objectType, inferredType ? null : data), ownerAddress,
                        "EXPLICIT_STATIC_BINDING: " + binding.evidence(), binding.block()));
                    diagnostic.accept("Using explicit static ownership for " + symbol.getName(true) +
                        " in " + binding.owner().getName(true) + "; " + binding.evidence());
                    continue;
                }
                if (symbol.getParentNamespace() instanceof Function owner) {
                    Long ownerAddress = functionOwners.get(owner.getEntryPoint());
                    if (ownerAddress == null) {
                        diagnostic.accept("Skipped function-owned static variable " +
                            symbol.getName(true) + "; owning function was not exported");
                        continue;
                    }
                    functionStatics.add(new ProgramTypeModel.FunctionStaticVariable(
                        symbol.getName(), address, objectSize,
                        dataTypes.reserveObject(objectType, inferredType ? null : data), ownerAddress,
                        (inferredType ? "DECOMPILER_INFERRED_TYPE; " : "") + symbol.getSource().name()));
                    continue;
                }
                globals.add(new ProgramTypeModel.GlobalVariable(symbol.getName(), address,
                    objectSize, dataTypes.reserveObject(objectType, inferredType ? null : data), false,
                    symbol.getSource().name(),
                    namespacePath(symbol.getParentNamespace())));
            }
            return globals;
        }
    }
}
