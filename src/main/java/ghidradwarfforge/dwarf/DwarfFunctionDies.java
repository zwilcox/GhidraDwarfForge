package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_CALL_SITE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_CALL_SITE_PARAMETER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_ALL_CALLS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_ALL_TAIL_CALLS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_PC;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_RETURN_PC;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_ORIGIN;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_VALUE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALL_TAIL_CALL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_HIGH_PC;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_LOW_PC;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ENTRY_PC;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_RANGES;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_LEXICAL_BLOCK;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_LOCATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DECLARATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ARTIFICIAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_OBJECT_POINTER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALLING_CONVENTION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_EXTERNAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NORETURN;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NAME;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_PROTOTYPED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_SPECIFICATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_IMPORT;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_IMPORTED_DECLARATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBPROGRAM;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_FORMAL_PARAMETER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNSPECIFIED_PARAMETERS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_VARIABLE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NORMAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NOCALL;
import ghidradwarfforge.elf.ElfLocalFunctionSymbol;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.model.FunctionSymbol;

/** Function, parameter, lexical-block, global and call-site DIEs. */
final class DwarfFunctionDies {
    private DwarfFunctionDies() {
    }

    static Map<Long, Die> emitCallOrigins(Die unit, List<ElfLocalFunctionSymbol> originSymbols,
            BooleanSupplier cancelled) {
        var origins = new HashMap<Long, Die>();
        // The ELF planner admits unique canonical entries in unsigned address order.
        // These artificial declarations supply a name for the call origin without claiming a signature or body.
        for (var symbol : originSymbols) {
            DwarfUnitProducer.checkCancelled(cancelled);
            Die declaration = unit.child(DW_TAG_SUBPROGRAM);
            declaration.string(DW_AT_NAME, symbol.name());
            declaration.flag(DW_AT_DECLARATION, true);
            declaration.flag(DW_AT_ARTIFICIAL, true);
            origins.put(symbol.value(), declaration);
        }
        return origins;
    }

    static void emitFunctionRange(Die die, FunctionSymbol function, Dwarf5RangeLists.Result rangeLists) {
        if (!function.usesRangeList()) {
            die.address(DW_AT_LOW_PC, function.ranges().get(0).address());
            die.constant(DW_AT_HIGH_PC, function.size());
        }
        else {
            Long offset = rangeLists.functionOffsets().get(function);
            if (offset == null) {
                throw new IllegalStateException("missing range list for " + function.name());
            }
            die.sectionOffset(DW_AT_RANGES, ".debug_rnglists", offset);
        }
        // DWARF 5 section 2.18: coverage and the actual execution entry
        // are independent. Retain the explicit entry even for readers
        // that also derive it from our first serialized range.
        if (function.address() != function.ranges().get(0).address()) {
            die.address(DW_AT_ENTRY_PC, function.address());
        }
    }

    static Map<String, Die> emitLexicalBlocks(Die function, LexicalScopeModel scopes,
            Dwarf5RangeLists.Result rangeLists, Map<LexicalScopeModel.Key, Die> lexicalOwners,
            BooleanSupplier cancelled) {
        if (scopes == null) return Map.of();
        Map<String, Die> blocks = new HashMap<>();
        blocks.put("", function);
        for (var block : scopes.blocks()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            Die parent = Objects.requireNonNull(blocks.get(block.parent()), "lexical parent");
            Die blockDie = parent.child(DW_TAG_LEXICAL_BLOCK);
            blocks.put(block.id(), blockDie);
            var key = new LexicalScopeModel.Key(scopes.functionAddress(), block.id());
            lexicalOwners.put(key, blockDie);
            if (block.ranges().size() == 1) {
                var range = block.ranges().getFirst();
                blockDie.address(DW_AT_LOW_PC, range.address());
                blockDie.constant(DW_AT_HIGH_PC, range.size());
            }
            else {
                Long offset = rangeLists.lexicalOffsets().get(key);
                blockDie.sectionOffset(DW_AT_RANGES, ".debug_rnglists", Objects.requireNonNull(offset, "lexical ranges"));
            }
        }
        return blocks;
    }

    static Die emitCallableParameter(Die owner, TypeGraph.Parameter parameter,
            DwarfTypeDies types) {
        // GDB derives return-buffer transport from the return type. An artificial scoped
        // variable preserves the carrier without shifting the arguments of an injected call.
        Die child = owner.child(parameter.returnStorage() ? DW_TAG_VARIABLE : DW_TAG_FORMAL_PARAMETER);
        if (!parameter.name().isBlank()) child.string(DW_AT_NAME, parameter.name());
        types.addReference(child, parameter.type());
        if (parameter.artificial()) child.flag(DW_AT_ARTIFICIAL, true);
        if (parameter.objectPointer()) owner.reference(DW_AT_OBJECT_POINTER, child);
        return child;
    }

    static void emitFunctionDeclarations(Die unit, ProgramTypeModel typeModel,
            DwarfTypeDies types, Map<ClassScopeModel.FunctionReference, Die> methodDeclarations,
            Map<ClassScopeModel.FunctionReference, Die> relatedFunctions) {
        for (ProgramTypeModel.FunctionDeclaration declaration : typeModel.functionDeclarations()) {
            var reference = ClassScopeModel.FunctionReference.declaration(declaration.name(), declaration.key());
            Die die = unit.child(DW_TAG_SUBPROGRAM);
            relatedFunctions.put(reference, die);
            die.string(DW_AT_NAME, declaration.name());
            Die methodDeclaration = methodDeclarations.get(reference);
            if (methodDeclaration != null) {
                die.reference(DW_AT_SPECIFICATION, methodDeclaration);
            }
            die.flag(DW_AT_DECLARATION, true);
            die.flag(DW_AT_EXTERNAL, true);
            die.flag(DW_AT_PROTOTYPED, true);
            types.addReference(die, declaration.returnType());
            if (DwarfTypeDies.knownCallingConvention(declaration.callingConvention()) || declaration.debuggerCallsDisabled()) {
                die.constant(DW_AT_CALLING_CONVENTION, declaration.debuggerCallsDisabled()
                        ? DW_CC_NOCALL : DW_CC_NORMAL);
            }
            if (declaration.noReturn()) {
                die.flag(DW_AT_NORETURN, true);
            }
            for (TypeGraph.Parameter parameter : declaration.parameters()) {
                emitCallableParameter(die, parameter, types);
            }
            if (declaration.variadic()) {
                die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
            }
        }
    }

    static void emitGlobals(Die unit, ProgramTypeModel typeModel, DwarfTypeDies types,
            Map<List<String>, Die> namespaceDies, GlobalScopeNames.Plan globalNames, int addressBytes,
            ByteOrder byteOrder, BooleanSupplier cancelled) {
        for (ProgramTypeModel.GlobalVariable global : typeModel.globals()) {
            boolean qualified = globalNames.qualified().contains(global);
            Die die = (qualified ? unit : DwarfScopeDies.namespaceParent(global.namespace(), namespaceDies, unit))
                .child(DW_TAG_VARIABLE);
            die.string(DW_AT_NAME, qualified ? GlobalScopeNames.qualifiedName(global) : global.name());
            if (qualified) {
                // A synthetic lookup import records the actual namespace
                // association without duplicating the variable's location.
                Die association = DwarfScopeDies.namespaceParent(global.namespace(), namespaceDies, unit)
                    .child(DW_TAG_IMPORTED_DECLARATION);
                if (globalNames.shortAliases().contains(global)) association.string(DW_AT_NAME, global.name());
                association.reference(DW_AT_IMPORT, die);
            }
            types.addReference(die, global.type());
            if (global.declaration()) {
                die.flag(DW_AT_DECLARATION, true);
                die.flag(DW_AT_EXTERNAL, true);
            }
            else {
                DwarfVariableLocations.addAddressLocation(die, global.address(), addressBytes, byteOrder, cancelled);
            }
        }
    }

    static void emitCallSites(ghidradwarfforge.calls.CallSitePlan plan, Map<Long, Die> functions, Map<Long, Die> origins,
            Map<Long, Map<Integer, Die>> formals, Set<Long> sourceFailures, int addressBytes,
            ByteOrder byteOrder, BooleanSupplier cancelled) {
        for (var function : plan.functions()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            // A failed decompilation retains the promised symbol-only function.
            if (sourceFailures.contains(function.caller())) continue;
            Die owner = Objects.requireNonNull(functions.get(function.caller()));
            short completeness = function.completeness() == ghidradwarfforge.calls.CallSitePlan.Completeness.ALL_TAILS ?
                DW_AT_CALL_ALL_TAIL_CALLS : DW_AT_CALL_ALL_CALLS;
            // False is semantically absent in DWARF. It does not assert coverage;
            // it also permits partial inventories under LLVM's attribute-presence check.
            owner.flag(completeness, function.completeness() != ghidradwarfforge.calls.CallSitePlan.Completeness.PARTIAL);
            for (var site : function.sites()) {
                DwarfUnitProducer.checkCancelled(cancelled);
                Die die = owner.child(DW_TAG_CALL_SITE);
                die.address(DW_AT_CALL_PC, site.instructionAddress());
                die.address(DW_AT_CALL_RETURN_PC, site.returnPc());
                if (site.tail()) die.flag(DW_AT_CALL_TAIL_CALL, true);
                if (site.callee() != null) {
                    die.reference(DW_AT_CALL_ORIGIN, Objects.requireNonNull(origins.get(site.callee())));
                }
                for (var argument : site.arguments()) {
                    DwarfUnitProducer.checkCancelled(cancelled);
                    Die formal = formals.getOrDefault(site.callee(), Map.of()).get(argument.ordinal());
                    if (formal == null) continue;
                    Die child = die.child(DW_TAG_CALL_SITE_PARAMETER);
                    var location = new java.io.ByteArrayOutputStream();
                    location.write(0x90); // DW_OP_regx
                    int register = argument.dwarfRegister();
                    do {
                        int part = register & 0x7f;
                        register >>>= 7;
                        location.write(part | (register == 0 ? 0 : 0x80));
                    } while (register != 0);
                    child.expression(DW_AT_LOCATION, location.toByteArray());
                    child.expression(DW_AT_CALL_VALUE, argument.value().dwarf(addressBytes, byteOrder));
                    // GDB 15.1 accepts either register location or formal reference,
                    // rejecting a parameter with both. The plan already validates
                    // formal identity; register entry values use the location form.
                }
            }
        }
    }
}
