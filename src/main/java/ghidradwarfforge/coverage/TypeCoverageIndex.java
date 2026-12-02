package ghidradwarfforge.coverage;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.coverage.TypeGraphEvidence.Kind;
import ghidradwarfforge.coverage.TypeGraphEvidence.State;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.OpaqueType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.types.TypeGraph.VoidType;

/** Reusable canonical graph index; no recursive walks or per-root graph rescans. */
public final class TypeCoverageIndex {
    interface References {
        Kind kind();
        boolean emitted();
        Map<String, Integer> recoveredReferences();
        Map<String, Integer> emittedReferences();
    }

    private record ModelReferences(Kind kind, boolean emitted, Map<String, Integer> recoveredReferences,
            Map<String, Integer> emittedReferences) implements References { }

    private final Map<String, ? extends References> nodes;
    private final Set<String> incompleteRoots;

    /**
     * The emission map must come from successful type emission, not allocation or
     * extraction alone. Keys identify represented canonical types; values identify
     * their actually represented semantic references. A represented VoidType has
     * an empty entry: its deliberate absence of DW_AT_type is not a missing DIE.
     * Qualifier chains and member/parameter DIEs retain their one canonical node.
     * Reference lists preserve multiplicity (two members with the same type are
     * two references), although the reachable node population is deduplicated.
     * Missing edges are allowed and prevent a complete-root claim. Unknown edges
     * and dangling references are rejected as inconsistent emission evidence.
     */
    public TypeCoverageIndex(TypeGraph recovered,
            Map<String, List<TypeRef>> emittedReferences, BooleanSupplier cancelled) {
        this(modelReferences(recovered, emittedReferences, cancelled), cancelled);
    }

    private static Map<String, ModelReferences> modelReferences(TypeGraph recovered,
            Map<String, List<TypeRef>> emittedReferences, BooleanSupplier cancelled) {
        Objects.requireNonNull(recovered);
        Objects.requireNonNull(emittedReferences);
        checkCancelled(cancelled);
        var nodes = new HashMap<String, ModelReferences>();
        for (TypeNode node : recovered.nodes()) {
            checkCancelled(cancelled);
            boolean emitted = emittedReferences.containsKey(node.key());
            nodes.put(node.key(), new ModelReferences(kindOf(node), emitted, referenceCounts(node.references(), cancelled),
                emitted ? referenceCounts(emittedReferences.get(node.key()), cancelled) : Map.of()));
        }
        for (String key : emittedReferences.keySet()) {
            checkCancelled(cancelled);
            if (!nodes.containsKey(key)) throw new IllegalArgumentException("unknown emitted type " + key);
        }
        return nodes;
    }

    static Kind kindOf(TypeNode node) {
        if (node instanceof VoidType) return Kind.IMPLICIT_VOID;
        if (node instanceof OpaqueType) return Kind.OPAQUE;
        return Kind.RESOLVED;
    }

    /** Both callers supply privately owned, immutable-after-construction reference maps. */
    TypeCoverageIndex(Map<String, ? extends References> nodes, BooleanSupplier cancelled) {
        this.nodes = nodes;
        var parents = new HashMap<String, List<String>>();
        var incomplete = new HashSet<String>();
        var pending = new ArrayDeque<String>();
        for (var entry : nodes.entrySet()) {
            checkCancelled(cancelled);
            var node = entry.getValue();
            for (String child : node.recoveredReferences().keySet()) {
                checkCancelled(cancelled);
                if (!nodes.containsKey(child)) throw new IllegalArgumentException("unknown recovered type reference " + child);
                parents.computeIfAbsent(child, ignored -> new ArrayList<>()).add(entry.getKey());
            }
            for (var edge : node.emittedReferences().entrySet()) {
                checkCancelled(cancelled);
                var child = nodes.get(edge.getKey());
                if (child == null || !child.emitted() ||
                        edge.getValue() > node.recoveredReferences().getOrDefault(edge.getKey(), 0)) {
                    throw new IllegalArgumentException("unexpected or dangling emitted type reference " + edge.getKey());
                }
            }
            if (!node.emitted() || node.kind() == Kind.OPAQUE || !node.recoveredReferences().equals(node.emittedReferences())) {
                incomplete.add(entry.getKey());
                pending.addLast(entry.getKey());
            }
        }
        // Propagate once over reverse edges, including strongly connected cycles.
        while (!pending.isEmpty()) {
            checkCancelled(cancelled);
            for (String parent : parents.getOrDefault(pending.removeFirst(), List.of())) {
                checkCancelled(cancelled);
                if (incomplete.add(parent)) {
                    pending.addLast(parent);
                }
            }
        }
        checkCancelled(cancelled);
        incompleteRoots = incomplete;
    }

    /**
     * Roots are distinct canonical identities, not declaration counts. Emitted
     * roots must be attached to this function's actual declarations: types that
     * exist elsewhere in the CU cannot make a symbol-only function look complete.
     */
    public TypeCoverage measure(List<TypeRef> recoveredRoots, List<TypeRef> emittedRoots,
            BooleanSupplier cancelled) {
        return measure(recoveredRoots, emittedRoots, null, cancelled);
    }

    TypeCoverage measure(List<TypeRef> recoveredRoots, List<TypeRef> emittedRoots,
            Map<String, State> states, BooleanSupplier cancelled) {
        checkCancelled(cancelled);
        Set<String> recovered = keys(recoveredRoots, cancelled);
        Set<String> emitted = keys(emittedRoots, cancelled);
        for (String root : recovered) {
            checkCancelled(cancelled);
            if (!nodes.containsKey(root)) {
                throw new IllegalArgumentException("unknown recovered type root " + root);
            }
        }
        long complete = 0;
        for (String root : emitted) {
            checkCancelled(cancelled);
            if (!recovered.contains(root) || !nodes.get(root).emitted()) {
                throw new IllegalArgumentException("unrecovered or unrepresented emitted type root " + root);
            }
            if (!incompleteRoots.contains(root)) {
                complete++;
            }
        }
        Set<String> recoveredReachable = reachable(recovered, false, cancelled);
        Set<String> emittedReachable = reachable(emitted, true, cancelled);
        long resolved = 0;
        long opaque = 0;
        long missing = 0;
        long voids = 0;
        long emittedVoids = 0;
        for (String key : recoveredReachable) {
            checkCancelled(cancelled);
            Kind kind = nodes.get(key).kind();
            boolean present = emittedReachable.contains(key);
            State state;
            if (kind == Kind.IMPLICIT_VOID) {
                voids++;
                if (present) emittedVoids++;
                state = present ? State.IMPLICIT_VOID : State.VOID_NOT_EMITTED;
            }
            else if (!present) {
                missing++;
                state = State.NOT_EMITTED;
            }
            else if (kind == Kind.OPAQUE) {
                opaque++;
                state = State.OPAQUE;
            }
            else {
                resolved++;
                state = State.RESOLVED;
            }
            if (states != null) states.put(key, state);
        }
        checkCancelled(cancelled);
        return new TypeCoverage(recovered.size(), emitted.size(), complete,
            recoveredReachable.size() - voids, resolved, opaque, missing, voids, emittedVoids);
    }

    private static Set<String> keys(List<TypeRef> references, BooleanSupplier cancelled) {
        Objects.requireNonNull(references);
        Set<String> result = new HashSet<>();
        for (TypeRef reference : references) {
            checkCancelled(cancelled);
            result.add(Objects.requireNonNull(reference).key());
        }
        return result;
    }

    static Map<String, Integer> referenceCounts(List<TypeRef> references,
            BooleanSupplier cancelled) {
        Objects.requireNonNull(references);
        Map<String, Integer> result = new HashMap<>();
        for (TypeRef reference : references) {
            checkCancelled(cancelled);
            result.merge(Objects.requireNonNull(reference).key(), 1, Math::addExact);
        }
        return result;
    }

    private Set<String> reachable(Set<String> roots, boolean emitted,
            BooleanSupplier cancelled) {
        Set<String> result = new HashSet<>();
        ArrayDeque<String> pending = new ArrayDeque<>();
        for (String root : roots) {
            checkCancelled(cancelled);
            if (result.add(root)) pending.addLast(root);
        }
        while (!pending.isEmpty()) {
            checkCancelled(cancelled);
            var node = nodes.get(pending.removeFirst());
            var references = emitted ? node.emittedReferences() : node.recoveredReferences();
            for (String child : references.keySet()) {
                checkCancelled(cancelled);
                if (result.add(child)) pending.addLast(child);
            }
        }
        return result;
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("type coverage cancelled");
        }
    }
}
