package ghidradwarfforge.dwarf;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.BooleanSupplier;

import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_INHERITANCE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ACCESSIBILITY;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CONTAINING_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_VIRTUALITY;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_VTABLE_ELEM_LOCATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DECLARATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALLING_CONVENTION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DATA_MEMBER_LOCATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_EXTERNAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NORETURN;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NAME;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_PROTOTYPED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_SPECIFICATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBPROGRAM;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_NAMESPACE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_STRUCTURE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_TYPEDEF;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNSPECIFIED_PARAMETERS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NORMAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NOCALL;
import ghidradwarfforge.coverage.ExportEmission.Kind;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.dwarf.DwarfDeclarationIndex.FunctionKey;

/** Namespace and class scopes, method declarations and inheritance DIEs. */
final class DwarfScopeDies {
    private DwarfScopeDies() {
    }

    record ClassAllocation(Map<Long, Die> scopes, Map<String, Die> types) { }

    static ClassAllocation allocateClassScopes(Die unit, ProgramTypeModel model,
            Map<List<String>, Die> namespaces) {
        var scopes = new LinkedHashMap<Long, Die>();
        var declarations = new HashMap<Long, Die>();
        var types = new LinkedHashMap<String, Die>();
        if (model == null) return new ClassAllocation(scopes, types);
        var bindings = new HashMap<Long, ClassScopeModel.Binding>();
        for (var binding : model.classScopes().bindings()) bindings.put(binding.classId(), binding);
        var names = ghidradwarfforge.types.ClassScopeNames.build(model.types(), model.classScopes());
        var paths = new HashMap<Long, List<String>>();
        paths.put(0L, List.of());
        for (var scope : model.classScopes().scopes()) {
            Die parent = scope.parent() == 0 ? unit : Objects.requireNonNull(declarations.get(scope.parent()));
            var parts = new ArrayList<>(paths.get(scope.parent()));
            parts.add(scope.name());
            var path = List.copyOf(parts);
            paths.put(scope.id(), path);
            Die die;
            if (scope.kind() == ClassScopeModel.Kind.NAMESPACE) {
                die = namespaces.get(path);
                if (die == null) {
                    die = parent.child(DW_TAG_NAMESPACE);
                    die.string(DW_AT_NAME, scope.name());
                    namespaces.put(path, die);
                }
                declarations.put(scope.id(), die);
            }
            else {
                // Preserve real lexical ownership on the declaration. Keep the
                // canonical definition at CU scope: GDB's C11 cooked index and
                // full reader disagree on names of namespace-nested types.
                Die declaration = parent.child(DW_TAG_STRUCTURE_TYPE);
                declaration.string(DW_AT_NAME, scope.name());
                declaration.flag(DW_AT_DECLARATION, true);
                declarations.put(scope.id(), declaration);
                die = unit.child(DW_TAG_STRUCTURE_TYPE);
                die.reference(DW_AT_SPECIFICATION, declaration);
                var binding = bindings.get(scope.id());
                if (binding == null) {
                    die.string(DW_AT_NAME, names.names().get(scope.id()));
                    die.flag(DW_AT_DECLARATION, true);
                    // GDB's C index omits declaration-only structure names.
                    // A typedef exposes the already collision-checked spelling
                    // while its target remains incomplete; do not invent a size.
                    typeAlias(unit, die,
                        names.names().get(scope.id()));
                }
                else types.put(binding.type().key(), die);
            }
            scopes.put(scope.id(), die);
        }
        for (var alias : names.aliases()) {
            typeAlias(unit, scopes.get(alias.classId()), alias.name());
        }
        return new ClassAllocation(scopes, types);
    }

    private static void typeAlias(Die parent, Die target, String name) {
        Die alias = parent.child(DW_TAG_TYPEDEF);
        alias.string(DW_AT_NAME, name);
        alias.reference(DW_AT_TYPE, target);
    }

    static Map<ClassScopeModel.FunctionReference, Die> allocateMethodDeclarations(
            ProgramTypeModel model,
            Map<Long, Die> scopes, DwarfTypeDies types,
            Map<FunctionKey, ProgramTypeModel.FunctionSignature> emitted) {
        var result = new LinkedHashMap<ClassScopeModel.FunctionReference, Die>();
        if (model == null) return result;
        var external = new HashMap<ClassScopeModel.FunctionReference, ProgramTypeModel.FunctionDeclaration>();
        for (var declaration : model.functionDeclarations()) {
            external.put(ClassScopeModel.FunctionReference.declaration(declaration.name(), declaration.key()), declaration);
        }
        for (var method : model.classScopes().methods()) {
            var target = method.function();
            var definition = target.declarationKey().isEmpty() ? emitted.get(new FunctionKey(target.name(), target.address())) : null;
            var declaration = external.get(target);
            // Genuine source failure remains symbol-only; no specification may
            // reintroduce a signature indirectly through the class declaration.
            if (definition == null && declaration == null) continue;
            var parameters = definition != null ? definition.parameters() : declaration.parameters();
            TypeRef returnType = definition != null ? definition.returnType() : declaration.returnType();
            boolean variadic = definition != null ? definition.variadic() : declaration.variadic();
            boolean noReturn = definition != null ? definition.noReturn() : declaration.noReturn();
            String convention = definition != null ? definition.callingConvention() : declaration.callingConvention();
            boolean disabled = definition != null ? definition.debuggerCallsDisabled() : declaration.debuggerCallsDisabled();
            Die die = Objects.requireNonNull(scopes.get(method.classId())).child(DW_TAG_SUBPROGRAM);
            die.string(DW_AT_NAME, method.name());
            die.flag(DW_AT_DECLARATION, true);
            die.flag(DW_AT_EXTERNAL, true);
            if (definition == null || !definition.signatureSource().equals("DEFAULT")) {
                die.flag(DW_AT_PROTOTYPED, true);
            }
            types.addReference(die, returnType);
            if (DwarfTypeDies.knownCallingConvention(convention) || disabled) {
                die.constant(DW_AT_CALLING_CONVENTION, disabled ? DW_CC_NOCALL : DW_CC_NORMAL);
            }
            if (noReturn) die.flag(DW_AT_NORETURN, true);
            for (var parameter : parameters) {
                DwarfFunctionDies.emitCallableParameter(die, parameter, types);
            }
            if (variadic) die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
            result.put(target, die);
        }
        return result;
    }

    static void emitInheritance(ProgramTypeModel model, Map<Long, Die> classes,
            Map<ClassScopeModel.FunctionReference, Die> methods,
            BooleanSupplier cancelled) {
        if (model == null) return;
        var inheritance = model.classScopes().inheritance();
        if (inheritance.bases().isEmpty() && inheritance.virtualMethods().isEmpty()) return;
        var bindings = new HashMap<Long, ClassScopeModel.Binding>();
        for (var binding : model.classScopes().bindings()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            bindings.put(binding.classId(), binding);
        }
        var types = model.types().byKey();
        for (var base : inheritance.bases()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            Die owner = Objects.requireNonNull(classes.get(base.derivedClassId()));
            Die die = owner.child(DW_TAG_INHERITANCE);
            die.reference(DW_AT_TYPE, Objects.requireNonNull(classes.get(base.baseClassId())));
            die.constant(DW_AT_ACCESSIBILITY, accessibility(base.access()));
            if (base.location() instanceof ghidradwarfforge.types.InheritanceModel.FixedBase fixed) {
                die.constant(DW_AT_DATA_MEMBER_LOCATION, fixed.offset());
            }
            else if (base.location() instanceof ghidradwarfforge.types.InheritanceModel.VirtualBase virtual) {
                die.constant(DW_AT_VIRTUALITY, 1);
                long size = types.get(bindings.get(base.derivedClassId()).type().key()).byteSize();
                die.expression(DW_AT_DATA_MEMBER_LOCATION, ghidradwarfforge.dwarf.DwarfInheritanceExpression.virtualBase(inheritance.abi(), virtual, size));
            }
        }
        var identities = new HashMap<Long, ClassScopeModel.Method>();
        for (var method : model.classScopes().methods()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            identities.put(method.id(), method);
        }
        for (var virtual : inheritance.virtualMethods()) {
            DwarfUnitProducer.checkCancelled(cancelled);
            var method = Objects.requireNonNull(identities.get(virtual.methodId()));
            Die die = methods.get(method.function());
            if (die == null) continue; // Preserve genuine source-failure symbol-only behavior.
            die.constant(DW_AT_ACCESSIBILITY, accessibility(virtual.access()));
            die.constant(DW_AT_VIRTUALITY, virtual.virtuality() == ghidradwarfforge.types.InheritanceModel.Virtuality.PURE_VIRTUAL ? 2 : 1);
            die.reference(DW_AT_CONTAINING_TYPE, Objects.requireNonNull(classes.get(method.classId())));
            die.expression(DW_AT_VTABLE_ELEM_LOCATION, ghidradwarfforge.dwarf.DwarfInheritanceExpression.virtualSlot(virtual.slot()));
        }
    }

    private static int accessibility(ghidradwarfforge.types.InheritanceModel.Access access) {
        return switch (access) { case PUBLIC -> 1; case PROTECTED -> 2; case PRIVATE -> 3; };
    }

    static Map<List<String>, Die> allocateNamespaces(Die unit, ProgramTypeModel typeModel) {
        List<List<String>> paths = new ArrayList<>();
        if (typeModel != null) {
            for (ProgramTypeModel.GlobalVariable global : typeModel.globals()) {
                addNamespacePrefixes(paths, global.namespace());
            }
        }
        paths = paths.stream().distinct()
            .sorted(Comparator.comparing(path -> String.join("\u0000", path))).toList();
        Map<List<String>, Die> result = new LinkedHashMap<>();
        for (List<String> path : paths) {
            List<String> parentPath = path.subList(0, path.size() - 1);
            Die parent = parentPath.isEmpty() ? unit : Objects.requireNonNull(
                result.get(parentPath), "namespace parent " + parentPath);
            Die die = parent.child(DW_TAG_NAMESPACE);
            die.string(DW_AT_NAME, path.get(path.size() - 1));
            result.put(path, die);
        }
        return result;
    }

    private static void addNamespacePrefixes(List<List<String>> paths, List<String> path) {
        for (int length = 1; length <= path.size(); length++) {
            paths.add(List.copyOf(path.subList(0, length)));
        }
    }

    static Die namespaceParent(List<String> path,
            Map<List<String>, Die> namespaceDies, Die unit) {
        return path.isEmpty() ? unit : Objects.requireNonNull(namespaceDies.get(path),
            "namespace " + path);
    }
}
