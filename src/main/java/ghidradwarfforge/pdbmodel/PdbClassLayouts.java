package ghidradwarfforge.pdbmodel;

import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.targets.MsvcClassHierarchy;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Joins current Ghidra class bindings to original Microsoft RTTI by unambiguous qualified name. */
final class PdbClassLayouts {
    private final Map<String, String> nameByKey = new HashMap<>();
    private final Map<String, String> keyByName = new HashMap<>();
    private final Map<String, MsvcClassHierarchy> hierarchies = new HashMap<>();

    PdbClassLayouts(ProgramTypeModel model, List<MsvcClassHierarchy> layouts) {
        if (layouts.isEmpty()) return;
        var paths = new HashMap<Long, String>();
        var shortNames = new HashMap<Long, String>();
        paths.put(0L, "");
        for (var scope : model.classScopes().scopes()) {
            String parent = paths.get(scope.parent());
            paths.put(scope.id(), parent.isEmpty() ? scope.name() : parent + "::" + scope.name());
            shortNames.put(scope.id(), scope.name());
        }
        var conflicts = new HashSet<String>();
        var types = model.types().byKey();
        for (var binding : model.classScopes().bindings()) {
            String name = paths.get(binding.classId());
            var type = types.get(binding.type().key());
            if (!(type instanceof TypeGraph.AggregateType aggregate) || aggregate.kind() == TypeGraph.AggregateKind.UNION ||
                    !(type.name().equals(shortNames.get(binding.classId())) || type.name().equals(name))) continue;
            if (keyByName.putIfAbsent(name, type.key()) != null) conflicts.add(name);
        }
        conflicts.forEach(keyByName::remove);
        keyByName.forEach((name, key) -> nameByKey.put(key, name));
        conflicts.clear();
        for (var layout : layouts) {
            String name = layout.bases().getFirst().descriptor().typeName();
            if (hierarchies.putIfAbsent(name, layout) != null) conflicts.add(name);
        }
        conflicts.forEach(hierarchies::remove);
    }

    PdbMemberFunctions members(ProgramTypeModel model) {
        return new PdbMemberFunctions(model, nameByKey, hierarchies);
    }

    PdbTypes.Aggregate apply(PdbTypes.Aggregate aggregate, List<PdbTypes.Method> methods) {
        String name = nameByKey.get(aggregate.key());
        if (name == null) return aggregate;
        var layout = hierarchies.get(name);
        if (layout == null) {
            return new PdbTypes.Aggregate(aggregate.key(), name, aggregate.size(), false, aggregate.scoped(), aggregate.members(),
                null, aggregate.declaration());
        }
        var bases = new ArrayList<PdbTypes.BaseClass>();
        var virtual = new LinkedHashMap<String, PdbTypes.VirtualBase>();
        for (var base : layout.bases()) {
            if (base.parent() < 0) continue;
            var descriptor = base.descriptor();
            String key = keyByName.get(descriptor.typeName());
            // MS RTTI collapses private and protected access into one flag. CodeView distinguishes them.
            if (key == null || key.equals(aggregate.key()) || (descriptor.attributes() & 0x0d) != 0) continue;
            if (descriptor.virtual()) {
                if (descriptor.memberDisplacement() != 0 || descriptor.vbptrDisplacement() >= aggregate.size()) continue;
                // A base inside a virtual base is reached through that base's vbtable entry, so it carries the
                // same displacements. Only a base with its own entry is a virtual base.
                var parent = layout.bases().get(base.parent()).descriptor();
                if (parent.virtual() && parent.vbptrDisplacement() == descriptor.vbptrDisplacement() &&
                        parent.vbtableDisplacement() == descriptor.vbtableDisplacement()) continue;
                var candidate = new PdbTypes.VirtualBase(key, base.parent() != 0, descriptor.vbptrDisplacement(),
                    descriptor.vbtableDisplacement() / 4, PdbTypes.Access.PUBLIC);
                var prior = virtual.get(key);
                if (prior == null || (prior.indirect() && !candidate.indirect())) virtual.put(key, candidate);
            } else if (base.parent() == 0 && descriptor.memberDisplacement() < aggregate.size()) {
                bases.add(new PdbTypes.BaseClass(key, descriptor.memberDisplacement(), PdbTypes.Access.PUBLIC));
            }
        }
        // A member of a base's type at that base's offset is the base itself, which its base record describes.
        var members = aggregate.members().stream().filter(member -> bases.stream().noneMatch(base ->
            base.type().equals(member.type()) && base.offset() == member.offset())).toList();
        int slots = layout.tables().stream().filter(table -> table.objectOffset() == 0)
            .mapToInt(table -> table.functionAddresses().size()).findFirst().orElse(0);
        boolean introduced = slots > 0 && layout.bases().size() == 1;
        var root = layout.bases().getFirst().descriptor();
        var cxx = new PdbTypes.Cxx(root.uniqueName().startsWith(".?AV"), root.uniqueName(), bases,
            List.copyOf(virtual.values()), slots, introduced, List.of(), methods, List.of(), false);
        return new PdbTypes.Aggregate(aggregate.key(), name, aggregate.size(), false, aggregate.scoped(), members, cxx,
            aggregate.declaration());
    }
}
