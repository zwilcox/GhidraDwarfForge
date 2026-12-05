package ghidradwarfforge.elf;

import java.util.HashSet;
import java.util.Map;

import ghidradwarfforge.types.TypeGraph.QualifiedType;
import ghidradwarfforge.types.TypeGraph.TypedefType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;

/** A call classifier can follow a typedef or qualifier only if each step preserves ABI width. */
final class CallTypeAliases {
    private CallTypeAliases() { }

    static TypeNode resolve(Map<String, TypeNode> types, TypeRef reference, Runnable checkCancelled) {
        TypeNode node = types.get(reference.key());
        if (!(node instanceof TypedefType || node instanceof QualifiedType)) return node;
        var visited = new HashSet<String>();
        while (node instanceof TypedefType || node instanceof QualifiedType) {
            checkCancelled.run();
            if (!visited.add(node.key()) || visited.size() > 64) return null;
            TypeRef target = node instanceof TypedefType alias ? alias.target() : ((QualifiedType)node).target();
            TypeNode next = types.get(target.key());
            if (next == null || node.byteSize() != next.byteSize()) return null;
            node = next;
        }
        return node;
    }
}
