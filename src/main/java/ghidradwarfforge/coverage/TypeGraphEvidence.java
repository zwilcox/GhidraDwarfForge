package ghidradwarfforge.coverage;

import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.OpaqueType;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/**
 * Canonical recovered nodes and successful producer references, retained once per graph.
 * Keys identify reported definitions, not proof of historical identity across database forks.
 * Retained in metric definition two as one shared graph plus function roots.
 */
public final class TypeGraphEvidence {
    private static final Set<String> RESOLVED_DEFINITIONS = Set.of("BaseType", "IndirectionType", "QualifiedType",
        "ArrayType", "TypedefType", "EnumType", "AggregateType", "SubroutineType");
    public enum Kind { RESOLVED, OPAQUE, IMPLICIT_VOID }
    public enum State { RESOLVED, OPAQUE, NOT_EMITTED, IMPLICIT_VOID, VOID_NOT_EMITTED }

    public record Node(String key, String name, String definitionKind, long byteSize, Kind kind,
            boolean emitted, Map<String, Integer> recoveredReferences,
            Map<String, Integer> emittedReferences, String diagnostic) implements TypeCoverageIndex.References {
        public Node {
            if (key == null || key.isBlank() || name == null || name.isBlank() ||
                    definitionKind == null || definitionKind.isBlank() || byteSize < 0 || kind == null || diagnostic == null) {
                throw new IllegalArgumentException("invalid type evidence node");
            }
            boolean validKind = switch (kind) {
                case RESOLVED -> RESOLVED_DEFINITIONS.contains(definitionKind);
                case OPAQUE -> definitionKind.equals("OpaqueType");
                case IMPLICIT_VOID -> definitionKind.equals("VoidType") && byteSize == 0;
            };
            if (!validKind) throw new IllegalArgumentException("type kind differs from definition");
            recoveredReferences = owned(recoveredReferences);
            emittedReferences = owned(emittedReferences);
            if ((!emitted && !emittedReferences.isEmpty()) ||
                    (kind != Kind.RESOLVED && (!recoveredReferences.isEmpty() || !emittedReferences.isEmpty())) ||
                    (kind == Kind.OPAQUE ? diagnostic.isBlank() : !diagnostic.isEmpty())) {
                throw new IllegalArgumentException("inconsistent type node evidence");
            }
        }
        private static Map<String, Integer> owned(Map<String, Integer> references) {
            var copy = new TreeMap<String, Integer>();
            references.forEach((key, count) -> {
                if (key == null || key.isBlank() || count == null || count <= 0) {
                    throw new IllegalArgumentException("invalid type reference multiplicity");
                }
                copy.put(key, count);
            });
            return Collections.unmodifiableMap(copy);
        }
    }

    public record View(TypeCoverage totals, Map<String, State> states) {
        public View { states = Collections.unmodifiableMap(new TreeMap<>(states)); }
    }

    private final Map<String, Node> nodes;
    private final TypeCoverageIndex index;

    private TypeGraphEvidence(Map<String, Node> nodes, BooleanSupplier cancelled) {
        this.nodes = Collections.unmodifiableMap(nodes);
        this.index = new TypeCoverageIndex(this.nodes, cancelled);
    }

    public Map<String, Node> nodes() { return nodes; }
    @Override public boolean equals(Object other) {
        return other instanceof TypeGraphEvidence evidence && nodes.equals(evidence.nodes);
    }
    @Override public int hashCode() { return nodes.hashCode(); }

    public static TypeGraphEvidence capture(TypeGraph recovered, Map<String, List<TypeRef>> actual,
            BooleanSupplier cancelled) {
        check(cancelled);
        var nodes = new ArrayList<Node>();
        var keys = new HashSet<String>();
        for (var node : recovered.nodes()) {
            check(cancelled);
            keys.add(node.key());
            Kind kind = TypeCoverageIndex.kindOf(node);
            nodes.add(new Node(node.key(), node.name(), node.getClass().getSimpleName(), node.byteSize(), kind,
                actual.containsKey(node.key()), TypeCoverageIndex.referenceCounts(node.references(), cancelled),
                TypeCoverageIndex.referenceCounts(actual.getOrDefault(node.key(), List.of()), cancelled), node instanceof OpaqueType opaque ? opaque.diagnostic() : ""));
        }
        for (String key : actual.keySet()) {
            check(cancelled);
            if (!keys.contains(key)) throw new IllegalArgumentException("unrecovered emitted type " + key);
        }
        return of(nodes, cancelled);
    }

    /** Validate graph consistency without reading any artifact or inventing absent edges. */
    public static TypeGraphEvidence of(List<Node> supplied, BooleanSupplier cancelled) {
        check(cancelled);
        var nodes = new TreeMap<String, Node>();
        for (Node node : supplied) {
            check(cancelled);
            if (nodes.put(node.key(), node) != null) throw new IllegalArgumentException("duplicate type definition " + node.key());
        }
        return new TypeGraphEvidence(nodes, cancelled);
    }

    /** An allocated type elsewhere does not establish that a declaration actually uses it. */
    public View inspect(List<TypeRef> recoveredRoots, List<TypeRef> attachedRoots, BooleanSupplier cancelled) {
        var states = new HashMap<String, State>();
        var totals = index.measure(recoveredRoots, attachedRoots, states, cancelled);
        return new View(totals, states);
    }

    public TypeCoverage measure(List<TypeRef> recoveredRoots, List<TypeRef> attachedRoots, BooleanSupplier cancelled) {
        return index.measure(recoveredRoots, attachedRoots, cancelled);
    }

    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("type graph evidence cancelled");
    }
}
