package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_LANGUAGE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_STMT_LIST;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_RANGES;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DECL_FILE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DECL_LINE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ARTIFICIAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_BIT_SIZE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_BYTE_SIZE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALLING_CONVENTION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CONST_VALUE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DATA_BIT_OFFSET;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ENCODING;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_EXTERNAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NORETURN;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NAME;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_COMP_DIR;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_PRODUCER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_PROTOTYPED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_SPECIFICATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_IMPORT;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_TRAMPOLINE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_IMPORTED_DECLARATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_LANG_C11;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBPROGRAM;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_BASE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_CONST_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNSPECIFIED_PARAMETERS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_VARIABLE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_SIGNED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_UNSIGNED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NORMAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NOCALL;
import ghidradwarfforge.annotations.SyntheticConstant;
import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.coverage.ExportEmission.ExpressionLocation;
import ghidradwarfforge.coverage.ExportEmission.FunctionEmission;
import ghidradwarfforge.coverage.ExportEmission.Kind;
import ghidradwarfforge.coverage.ExportEmission.Location;
import ghidradwarfforge.coverage.ExportEmission.VariableEmission;
import ghidradwarfforge.elf.ElfLocalFunctionSymbol;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.dwarf.DwarfLocationExpression.AddressOperation;
import ghidradwarfforge.dwarf.DwarfLocationExpression.Expression;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.FunctionStaticPolicy;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionLines;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.elf.DwarfTarget;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.dwarf.DwarfDeclarationIndex.FunctionKey;
import ghidradwarfforge.dwarf.DwarfScopeDies.ClassAllocation;
import ghidradwarfforge.dwarf.DwarfVariableLocations.VariableKey;

/** Builds the compilation unit's DIE tree and encodes its DWARF sections. */
final class DwarfUnitProducer {
    private DwarfUnitProducer() {
    }

    record ProductionResult(Map<String, byte[]> sections,
            ExportEmission emission) {
    }

    static ProductionResult produce(DwarfTarget target, List<FunctionSymbol> functions,
            String unitName, String directoryName, SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            byte[] lineTable, Dwarf5RangeLists.Result rangeLists,
            Dwarf5LocationLists.Result locationLists,
            ByteOrder byteOrder, List<ElfFunctionAlias> aliases, GlobalScopeNames.Plan globalNames,
            Dwarf5LineTable.Result linePlan, List<SyntheticConstant> constants,
            Map<Integer, String> constantTypeNames, Map<String, String> formatterAliases,
            ghidradwarfforge.calls.CallSitePlan callSites, List<ElfLocalFunctionSymbol> originSymbols,
            BooleanSupplier cancelled) {
        Die unit = Die.compilationUnit();
        unit.string(DW_AT_NAME, unitName);
        // This is the generated source's directory, not an inferred original
        // compiler working directory. Keep CU and line-table lookup aligned.
        unit.string(DW_AT_COMP_DIR, directoryName);
        unit.string(DW_AT_PRODUCER, DwarfSidecarExporter.PRODUCER_VERSION);
        unit.constant(DW_AT_LANGUAGE, DW_LANG_C11);
        emitSyntheticConstants(unit, constants, constantTypeNames, byteOrder, cancelled);
        Map<List<String>, Die> namespaceDies = DwarfScopeDies.allocateNamespaces(unit, typeModel);
        ClassAllocation classes = DwarfScopeDies.allocateClassScopes(unit,
            typeModel, namespaceDies);
        TypeGraph graph = typeModel == null ? new TypeGraph(List.of()) : typeModel.types();
        var types = new DwarfTypeDies(unit, graph, classes.types());
        var typeReferences = types.populate(byteOrder, () -> checkCancelled(cancelled));
        types.emitFormatterAliases(unit, formatterAliases, () -> checkCancelled(cancelled));
        Map<FunctionKey, FunctionLines> sourceFunctions = DwarfDeclarationIndex.sourceFunctions(syntheticSource);
        var declarationLines = DwarfDeclarationIndex.declarationLines(syntheticSource, cancelled);
        var scopesByAddress = new HashMap<Long, LexicalScopeModel>();
        if (typeModel != null) {
            for (var scope : typeModel.lexicalScopes()) {
                checkCancelled(cancelled);
                scopesByAddress.put(scope.functionAddress(), scope);
            }
        }
        Map<FunctionKey, ProgramTypeModel.FunctionSignature> signatures =
            DwarfDeclarationIndex.emittedFunctionSignatures(functions, typeModel, syntheticSource);
        Map<ClassScopeModel.FunctionReference, Die> methodDeclarations = DwarfScopeDies.allocateMethodDeclarations(
            typeModel, classes.scopes(), types, signatures);
        DwarfScopeDies.emitInheritance(typeModel, classes.scopes(), methodDeclarations, cancelled);
        Map<VariableKey, VariableLocation> variableLocations =
            DwarfVariableLocations.variableLocations(typeModel);
        Map<Long, Die> functionDies = new HashMap<>();
        Map<Long, Die> callOrigins = DwarfFunctionDies.emitCallOrigins(unit, originSymbols, cancelled);
        Map<Long, Map<Integer, Die>> formalDies = new HashMap<>();
        Set<Long> sourceFailedFunctions = new java.util.HashSet<>();
        Map<FunctionKey, List<VariableEmission>> emittedVariables = new LinkedHashMap<>();
        Map<Long, FunctionKey> emittedOwners = new HashMap<>();
        Map<ClassScopeModel.FunctionReference, Die> relatedFunctions = new HashMap<>();
        Map<LexicalScopeModel.Key, Die> lexicalOwners = new HashMap<>();
        var functionStatics = FunctionStaticPolicy.select(typeModel, syntheticSource)
            .exported();
        if (lineTable.length != 0) {
            unit.sectionOffset(DW_AT_STMT_LIST, ".debug_line", 0);
        }
        if (!rangeLists.empty()) {
            unit.sectionOffset(DW_AT_RANGES, ".debug_rnglists", rangeLists.compilationUnitOffset());
        }
        for (FunctionSymbol function : functions) {
            checkCancelled(cancelled);
            List<VariableEmission> declarations = new ArrayList<>();
            emittedVariables.put(FunctionKey.of(function), declarations);
            emittedOwners.put(function.address(), FunctionKey.of(function));
            Die die = unit.child(DW_TAG_SUBPROGRAM);
            functionDies.put(function.address(), die);
            relatedFunctions.put(ClassScopeModel.FunctionReference.definition(function.name(), function.address()), die);
            // C11 stays truthful. Plain analyst scopes are a flat display
            // name on the CU-owned definition, not guessed language scopes.
            die.string(DW_AT_NAME, function.qualifiedDisplayName());
            callOrigins.putIfAbsent(function.address(), die);
            DwarfFunctionDies.emitFunctionRange(die, function, rangeLists);
            FunctionLines sourceFunction = sourceFunctions.get(FunctionKey.of(function));
            boolean sourceFailed = sourceFunction != null && sourceFunction.failureDiagnostic() != null;
            if (sourceFunction != null && sourceFunction.decompiled()) {
                var declarationPosition = linePlan.files().locate(declarationLines.get(sourceFunction));
                die.constant(DW_AT_DECL_FILE, declarationPosition.file());
                die.constant(DW_AT_DECL_LINE, declarationPosition.line());
            }
            ProgramTypeModel.FunctionSignature signature = sourceFailed ? null :
                signatures.get(FunctionKey.of(function));
            if (sourceFailed) sourceFailedFunctions.add(function.address());
            if (signature != null) {
                Die declaration = methodDeclarations.get(ClassScopeModel.FunctionReference.definition(
                    function.name(), function.address()));
                if (declaration != null) {
                    die.reference(DW_AT_SPECIFICATION, declaration);
                }
                // A DEFAULT listing signature does not establish a complete
                // argument list, even when its scalar return was recovered.
                if (!signature.signatureSource().equals("DEFAULT")) {
                    die.flag(DW_AT_PROTOTYPED, true);
                }
                if (DwarfTypeDies.knownCallingConvention(signature.callingConvention()) || signature.debuggerCallsDisabled()) {
                    die.constant(DW_AT_CALLING_CONVENTION, signature.debuggerCallsDisabled()
                            ? DW_CC_NOCALL : DW_CC_NORMAL);
                }
                types.addReference(die, signature.returnType());
                if (signature.noReturn()) {
                    die.flag(DW_AT_NORETURN, true);
                }
                for (int ordinal = 0; ordinal < signature.parameters().size(); ordinal++) {
                    checkCancelled(cancelled);
                    TypeGraph.Parameter parameter = signature.parameters().get(ordinal);
                    Die parameterDie = DwarfFunctionDies.emitCallableParameter(die, parameter, types);
                    if (!parameter.returnStorage()) {
                        formalDies.computeIfAbsent(function.address(), ignored -> new HashMap<>()).put(ordinal, parameterDie);
                    }
                    Location location = DwarfVariableLocations.addVariableLocation(parameterDie,
                        variableLocations.get(new VariableKey(function.address(),
                            VariableKind.PARAMETER, parameter.name())), locationLists, target.addressBytes(), byteOrder, cancelled);
                    declarations.add(new VariableEmission(Kind.PARAMETER, ordinal,
                        parameter.name(), parameter.name(), "", parameter.type(),
                        parameter.artificial(), parameter.returnStorage(), location));
                }
                if (signature.variadic()) {
                    die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
                }
                var scopes = scopesByAddress.get(function.address());
                Map<String, Die> lexicalDies = DwarfFunctionDies.emitLexicalBlocks(die, scopes, rangeLists, lexicalOwners,
                    cancelled);
                for (ProgramTypeModel.LocalVariable local : signature.locals()) {
                    checkCancelled(cancelled);
                    var binding = scopes == null ? null : scopes.local(local.name());
                    Die parent = binding == null ? die : Objects.requireNonNull(lexicalDies.get(binding.block()));
                    Die localDie = parent.child(DW_TAG_VARIABLE);
                    localDie.string(DW_AT_NAME, binding == null ? local.name() : binding.displayName());
                    types.addReference(localDie, local.type());
                    Location location = DwarfVariableLocations.addVariableLocation(localDie,
                        variableLocations.get(new VariableKey(function.address(),
                            VariableKind.LOCAL, local.name())), locationLists, target.addressBytes(), byteOrder, cancelled);
                    declarations.add(new VariableEmission(Kind.LOCAL, -1, local.name(),
                        binding == null ? local.name() : binding.displayName(),
                        binding == null ? "" : binding.block(), local.type(), false, false, location));
                }
            }
        }
        if (typeModel != null) {
            DwarfFunctionDies.emitFunctionDeclarations(unit, typeModel, types, methodDeclarations, relatedFunctions);
            for (ProgramTypeModel.FunctionStaticVariable variable :
                    functionStatics) {
                checkCancelled(cancelled);
                Die owner = variable.block().isEmpty() ? functionDies.get(variable.ownerAddress()) :
                    lexicalOwners.get(new LexicalScopeModel.Key(variable.ownerAddress(), variable.block()));
                if (owner == null) {
                    throw new IllegalArgumentException("missing exported owner for static " +
                        variable.name());
                }
                Die die = owner.child(DW_TAG_VARIABLE);
                die.string(DW_AT_NAME, variable.name());
                types.addReference(die, variable.type());
                DwarfVariableLocations.addAddressLocation(die, variable.address(), target.addressBytes(), byteOrder, cancelled);
                emittedVariables.get(Objects.requireNonNull(emittedOwners.get(variable.ownerAddress())))
                    .add(new VariableEmission(Kind.FUNCTION_STATIC, -1, variable.name(),
                        variable.name(), variable.block(), variable.type(), false, false,
                        new ExpressionLocation(new Expression(List.of(new AddressOperation(variable.address()))))));
            }
            for (var thunk : typeModel.functionRelations().thunks()) {
                Die origin = relatedFunctions.get(thunk.function());
                Die destination = relatedFunctions.get(thunk.target());
                if (origin != null && destination != null) {
                    origin.reference(DW_AT_TRAMPOLINE, destination);
                }
            }
            DwarfFunctionDies.emitGlobals(unit, typeModel, types, namespaceDies, globalNames,
                target.addressBytes(), byteOrder, cancelled);
        }
        for (var alias : aliases) {
            Die owner = functionDies.get(alias.address());
            if (owner == null) throw new IllegalStateException("accepted alias has no emitted primary");
            Die imported = unit.child(DW_TAG_IMPORTED_DECLARATION);
            imported.string(DW_AT_NAME, alias.name());
            imported.reference(DW_AT_IMPORT, owner);
        }
        DwarfFunctionDies.emitCallSites(callSites, functionDies, callOrigins,
            formalDies, sourceFailedFunctions, target.addressBytes(), byteOrder, cancelled);
        Map<String, byte[]> supplemental = new LinkedHashMap<>();
        if (lineTable.length != 0) {
            supplemental.put(".debug_line", lineTable.clone());
        }
        if (!rangeLists.empty()) {
            supplemental.put(".debug_rnglists", rangeLists.section());
        }
        if (!locationLists.empty()) {
            supplemental.put(".debug_loclists", locationLists.section());
        }
        var result = DwarfCompilationUnit.write(unit, target.addressBytes(), byteOrder, supplemental, cancelled);
        List<FunctionEmission> emittedFunctions = new ArrayList<>();
        for (FunctionSymbol function : functions) {
            checkCancelled(cancelled);
            emittedFunctions.add(new FunctionEmission(function, signatures.get(FunctionKey.of(function)),
                emittedVariables.get(FunctionKey.of(function))));
        }
        return new ProductionResult(result, new ExportEmission(
            graph, typeReferences,
            linePlan, emittedFunctions));
    }

    static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("DWARF emission cancelled");
        }
    }

    private static void emitSyntheticConstants(Die unit, List<SyntheticConstant> constants, Map<Integer, String> typeNames,
            ByteOrder byteOrder,
            BooleanSupplier cancelled) {
        Map<Integer, Die> types = new HashMap<>();
        for (var constant : constants) {
            checkCancelled(cancelled);
            int key = constant.bits() * 2 + (constant.signed() ? 1 : 0);
            Die type = types.get(key);
            if (type == null) {
                Die base = unit.child(DW_TAG_BASE_TYPE);
                base.string(DW_AT_NAME, typeNames.get(key));
                base.constant(DW_AT_BYTE_SIZE, (constant.bits() + 7) / 8);
                if (constant.bits() % 8 != 0) {
                    base.constant(DW_AT_BIT_SIZE, constant.bits());
                    // DWARF 5 section 5.1 counts from the beginning of storage.
                    // Integer constants occupy its low bits in either byte order.
                    base.uleb(DW_AT_DATA_BIT_OFFSET, byteOrder == ByteOrder.BIG_ENDIAN ? 8 - constant.bits() % 8 : 0);
                }
                base.constant(DW_AT_ENCODING, constant.signed() ? DW_ATE_SIGNED : DW_ATE_UNSIGNED);
                type = unit.child(DW_TAG_CONST_TYPE);
                type.reference(DW_AT_TYPE, base);
                types.put(key, type);
            }
            Die die = unit.child(DW_TAG_VARIABLE);
            die.string(DW_AT_NAME, constant.name());
            die.reference(DW_AT_TYPE, type);
            die.flag(DW_AT_ARTIFICIAL, true);
            die.flag(DW_AT_EXTERNAL, true);
            if (constant.signed()) die.sleb(DW_AT_CONST_VALUE, constant.value());
            else die.uleb(DW_AT_CONST_VALUE, constant.value());
            // Deliberately no location, lifetime, source row or recovered-variable coverage entry.
        }
    }
}
