package ghidradwarfforge.pdbmodel;

import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.targets.MsvcClassHierarchy;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** A saved class method and an original decorated export must agree on the owner and code entry. */
final class PdbMemberFunctions {
    private record Owner(String key, String name, MsvcClassHierarchy layout, MsvcClassHierarchy.Method method) { }
    private final Map<ClassScopeModel.FunctionReference, Owner> owners = new HashMap<>();
    private final Map<String, List<PdbTypes.Method>> emitted = new HashMap<>();
    private final Map<String, MsvcClassHierarchy> allLayouts;

    PdbMemberFunctions(ProgramTypeModel model, Map<String, String> names, Map<String, MsvcClassHierarchy> layouts) {
        allLayouts = layouts;
        if (layouts.isEmpty()) return;
        var bindings = new HashMap<Long, String>();
        for (var binding : model.classScopes().bindings()) bindings.put(binding.classId(), binding.type().key());
        var candidates = new HashMap<String, Map<Long, List<MsvcClassHierarchy.Method>>>();
        for (var entry : layouts.entrySet()) {
            var byAddress = new HashMap<Long, List<MsvcClassHierarchy.Method>>();
            for (var method : entry.getValue().methods()) {
                byAddress.computeIfAbsent(method.address(), unused -> new ArrayList<>()).add(method);
            }
            candidates.put(entry.getKey(), byAddress);
        }
        for (var method : model.classScopes().methods()) {
            String key = bindings.get(method.classId());
            String name = names.get(key);
            var matches = candidates.get(name);
            if (!method.function().declarationKey().isEmpty() || matches == null) continue;
            var rows = matches.get(method.function().address());
            if (rows == null || rows.size() != 1) continue;
            var entry = rows.getFirst();
            // Constructors, destructors and compiler helpers have additional ABI-specific return or hidden arguments.
            if (entry.decoratedName().startsWith("??")) continue;
            owners.put(method.function(), new Owner(key, method.name(), layouts.get(name), entry));
        }
    }

    List<PdbTypes.Method> forClass(String key) { return emitted.getOrDefault(key, List.of()); }

    String add(ProgramTypeModel.FunctionSignature function, TypeGraph graph, PdbTypes.CallingConvention convention,
            List<PdbTypes.Type> output, Set<String> keys) {
        var owner = owners.get(ClassScopeModel.FunctionReference.definition(function.name(), function.address()));
        if (owner == null) return null;
        var entry = owner.method();
        var thisParameter = function.parameters().stream().filter(TypeGraph.Parameter::objectPointer).findFirst();
        if (entry.isStatic() != thisParameter.isEmpty()) return null;
        String thisType = null;
        int pointerSize = 0;
        if (thisParameter.isPresent()) {
            var node = graph.lookup(thisParameter.get().type().key());
            if (!(node instanceof TypeGraph.IndirectionType ptr) || ptr.kind() != TypeGraph.IndirectionKind.POINTER ||
                    (ptr.byteSize() != 4 && ptr.byteSize() != 8)) return null;
            pointerSize = (int) ptr.byteSize();
            thisType = ptr.key();
        }
        var kind = entry.isStatic() ? PdbTypes.MethodKind.STATIC : PdbTypes.MethodKind.VANILLA;
        int slotOffset = -1;
        if (entry.isVirtual()) {
            var primary = owner.layout().tables().stream().filter(table -> table.objectOffset() == 0).findFirst();
            if (primary.isEmpty()) return null;
            int slot = primary.get().functionAddresses().indexOf(entry.address());
            if (slot < 0 || slot != primary.get().functionAddresses().lastIndexOf(entry.address())) return null;
            if (owner.layout().bases().size() == 1) {
                kind = PdbTypes.MethodKind.INTRODUCING_VIRTUAL;
                slotOffset = slot * pointerSize;
            } else {
                // A derived method overrides only a slot already supplied by a primary nonvirtual base.
                var base = owner.layout().bases().stream().filter(b -> b.parent() == 0 && !b.descriptor().virtual()
                    && b.descriptor().memberDisplacement() == 0).findFirst();
                if (base.isEmpty() || !hasPrimarySlot(base.get().descriptor().typeName(), slot)) return null;
                kind = PdbTypes.MethodKind.VIRTUAL;
            }
        }
        String key = reserve(keys, "pdb-member:" + Long.toUnsignedString(function.address(), 16));
        if (thisType != null && (entry.isConst() || entry.isVolatile())) {
            String qualifiers = reserve(keys, key + ":object");
            output.add(new PdbTypes.Qualified(qualifiers, entry.isConst(), entry.isVolatile(), false, owner.key()));
            thisType = reserve(keys, key + ":this");
            output.add(new PdbTypes.Pointer(thisType, pointerSize, PdbTypes.PointerKind.POINTER, qualifiers));
        }
        var args = function.parameters().stream().filter(p -> !p.objectPointer() && !p.returnStorage())
            .map(p -> p.type().key()).toList();
        output.add(new PdbTypes.MemberFunction(key, function.returnType().key(), owner.key(), thisType, args,
            function.variadic(), convention, 0, false));
        var access = PdbTypes.Access.valueOf(entry.access().name());
        emitted.computeIfAbsent(owner.key(), unused -> new ArrayList<>())
            .add(new PdbTypes.Method(owner.name(), key, access, kind, slotOffset));
        return key;
    }

    private boolean hasPrimarySlot(String name, int slot) {
        var base = allLayouts.get(name);
        return base != null && base.tables().stream().anyMatch(table ->
            table.objectOffset() == 0 && table.functionAddresses().size() > slot);
    }

    private static String reserve(Set<String> keys, String initial) {
        String key = initial;
        while (!keys.add(key)) key += "_";
        return key;
    }
}
