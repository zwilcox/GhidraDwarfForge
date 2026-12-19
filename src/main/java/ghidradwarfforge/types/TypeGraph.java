package ghidradwarfforge.types;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Native-independent canonical type graph. References use stable keys instead
 * of nested Java objects, so recursive types never recurse during traversal.
 */
public record TypeGraph(List<TypeNode> nodes) {
    /** Meaningful value bytes for location proofs, excluding floating ABI tail padding. */
    public long valueByteSize(TypeRef reference) {
        var seen = new java.util.HashSet<String>();
        TypeNode node = lookup(reference.key());
        while (node != null && seen.add(node.key())) {
            if (node instanceof TypedefType alias) node = lookup(alias.target().key());
            else if (node instanceof QualifiedType qualified) node = lookup(qualified.target().key());
            else return node instanceof BaseType base ? base.valueByteSize() : node.byteSize();
        }
        throw new IllegalArgumentException("unresolved value size for " + reference.key());
    }

    public enum BaseEncoding {
        ADDRESS, BOOLEAN, FLOAT, SIGNED, SIGNED_CHAR, UNSIGNED, UNSIGNED_CHAR, UTF
    }

    public enum AggregateKind {
        STRUCTURE, UNION
    }

    public enum IndirectionKind {
        POINTER, LVALUE_REFERENCE, RVALUE_REFERENCE
    }

    public enum Qualifier {
        ATOMIC, CONST, RESTRICT, VOLATILE
    }

    public record TypeRef(String key) {
        public TypeRef {
            requireText(key, "type reference key");
        }
    }

    public sealed interface TypeNode permits VoidType, BaseType, IndirectionType,
            QualifiedType, ArrayType, TypedefType, EnumType, AggregateType,
            SubroutineType, OpaqueType {
        String key();

        String name();

        long byteSize();

        List<TypeRef> references();
    }

    public record VoidType(String key) implements TypeNode {
        public VoidType {
            requireText(key, "void key");
        }

        @Override
        public String name() {
            return "void";
        }

        @Override
        public long byteSize() {
            return 0;
        }

        @Override
        public List<TypeRef> references() {
            return List.of();
        }
    }

    /** Object size includes ABI padding; value size bounds the meaningful storage bits. */
    public record BaseType(String key, String name, long byteSize,
            BaseEncoding encoding, long valueByteSize) implements TypeNode {
        public BaseType(String key, String name, long byteSize, BaseEncoding encoding) {
            this(key, name, byteSize, encoding, byteSize);
        }

        public BaseType {
            common(key, name, byteSize, false);
            if (encoding == null) {
                throw new IllegalArgumentException("base encoding is required");
            }
            if (valueByteSize <= 0 || valueByteSize > byteSize ||
                    (encoding != BaseEncoding.FLOAT && valueByteSize != byteSize)) {
                throw new IllegalArgumentException("invalid base value size");
            }
        }

        @Override
        public List<TypeRef> references() {
            return List.of();
        }
    }

    public record IndirectionType(String key, String name, long byteSize,
            IndirectionKind kind, TypeRef target) implements TypeNode {
        public IndirectionType {
            common(key, name, byteSize, false);
            if (kind == null || target == null) {
                throw new IllegalArgumentException("indirection kind/target are required");
            }
        }

        @Override
        public List<TypeRef> references() {
            return List.of(target);
        }
    }

    public record QualifiedType(String key, String name, long byteSize,
            List<Qualifier> qualifiers, TypeRef target) implements TypeNode {
        public QualifiedType {
            common(key, name, byteSize, true);
            if (target == null || qualifiers == null || qualifiers.isEmpty()) {
                throw new IllegalArgumentException("qualified type requires qualifiers/target");
            }
            qualifiers = qualifiers.stream().distinct().sorted().toList();
        }

        @Override
        public List<TypeRef> references() {
            return List.of(target);
        }
    }

    public record ArrayType(String key, String name, long byteSize, TypeRef element,
            long elementCount) implements TypeNode {
        public ArrayType {
            common(key, name, byteSize, true);
            if (element == null || elementCount < 0) {
                throw new IllegalArgumentException("invalid array element/count");
            }
        }

        @Override
        public List<TypeRef> references() {
            return List.of(element);
        }
    }

    public record TypedefType(String key, String name, long byteSize,
            TypeRef target) implements TypeNode {
        public TypedefType {
            common(key, name, byteSize, true);
            if (target == null) {
                throw new IllegalArgumentException("typedef target is required");
            }
        }

        @Override
        public List<TypeRef> references() {
            return List.of(target);
        }
    }

    public record Enumerator(String name, long value) {
        public Enumerator {
            requireText(name, "enumerator name");
        }
    }

    public record EnumType(String key, String name, long byteSize, boolean signed,
            List<Enumerator> values) implements TypeNode {
        public EnumType {
            common(key, name, byteSize, false);
            values = List.copyOf(values);
        }

        @Override
        public List<TypeRef> references() {
            return List.of();
        }
    }

    /**
     * Aggregate member layout as reported by Ghidra. A zero {@code bitSize}
     * denotes an ordinary (non-bit-field) member. For a bit field,
     * {@code storageBitOffset} is the LSB offset within {@code storageByteSize}
     * bytes at {@code byteOffset}. This component storage can be smaller than
     * the declared base type and must not be inferred from that type's size.
     */
    public record Member(String name, TypeRef type, long byteOffset, int bitSize,
            int storageBitOffset, int storageByteSize) {
        public Member {
            requireText(name, "member name");
            if (type == null || byteOffset < 0 || bitSize < 0 ||
                    storageBitOffset < 0 || storageByteSize < 0 ||
                    (bitSize == 0 && (storageBitOffset != 0 || storageByteSize != 0)) ||
                    (bitSize > 0 && (storageByteSize == 0 ||
                        (long) storageBitOffset + bitSize > 8L * storageByteSize))) {
                throw new IllegalArgumentException("invalid aggregate member");
            }
        }

        public Member(String name, TypeRef type, long byteOffset) {
            this(name, type, byteOffset, 0, 0, 0);
        }
    }

    /**
     * A structure or union.
     *
     * @param declaration whether the program names the type without defining it, as C's
     *     {@code struct S;} does; such a type has no size and no members
     */
    public record AggregateType(String key, String name, long byteSize,
            AggregateKind kind, List<Member> members, boolean declaration) implements TypeNode {
        public AggregateType {
            common(key, name, byteSize, true);
            if (kind == null) {
                throw new IllegalArgumentException("aggregate kind is required");
            }
            members = List.copyOf(members);
            if (declaration && (byteSize != 0 || !members.isEmpty())) {
                throw new IllegalArgumentException("a declared aggregate has no size or members: " + key);
            }
        }

        /** A defined structure or union. */
        public AggregateType(String key, String name, long byteSize, AggregateKind kind, List<Member> members) {
            this(key, name, byteSize, kind, members, false);
        }

        @Override
        public List<TypeRef> references() {
            return members.stream().map(Member::type).toList();
        }
    }

    public record Parameter(String name, TypeRef type, boolean artificial,
            boolean returnStorage, boolean objectPointer) {
        public Parameter(String name, TypeRef type, boolean artificial,
                boolean returnStorage) {
            this(name, type, artificial, returnStorage, false);
        }

        public Parameter(String name, TypeRef type, boolean artificial) {
            this(name, type, artificial, false);
        }

        public Parameter {
            if (name == null || type == null || (returnStorage && !artificial) ||
                    (objectPointer && (!artificial || returnStorage))) {
                throw new IllegalArgumentException("invalid subroutine parameter");
            }
        }
    }

    public record SubroutineType(String key, String name, long byteSize,
            TypeRef returnType, List<Parameter> parameters,
            boolean variadic, String callingConvention, String debuggerCallRestriction,
            boolean nonDefaultCallingConvention) implements TypeNode {
        public SubroutineType(String key, String name, long byteSize,
                TypeRef returnType, List<Parameter> parameters, boolean variadic,
                String callingConvention, String debuggerCallRestriction) {
            this(key, name, byteSize, returnType, parameters, variadic, callingConvention, debuggerCallRestriction, false);
        }
        public SubroutineType(String key, String name, long byteSize,
                TypeRef returnType, List<Parameter> parameters, boolean variadic) {
            this(key, name, byteSize, returnType, parameters, variadic, "", "");
        }

        public SubroutineType {
            common(key, name, byteSize, true);
            if (returnType == null || callingConvention == null || debuggerCallRestriction == null) {
                throw new IllegalArgumentException("subroutine return type and call metadata are required");
            }
            parameters = List.copyOf(parameters);
        }

        public boolean debuggerCallsDisabled() {
            return nonDefaultCallingConvention || !debuggerCallRestriction.isEmpty();
        }

        public SubroutineType restrictDebuggerCalls(String restriction) {
            if (restriction.isEmpty() || debuggerCallRestriction.equals(restriction) ||
                    debuggerCallRestriction.endsWith("; " + restriction)) {
                return this;
            }
            return new SubroutineType(key, name, byteSize, returnType, parameters, variadic,
                callingConvention, debuggerCallRestriction.isEmpty() ? restriction :
                    debuggerCallRestriction + "; " + restriction, nonDefaultCallingConvention);
        }

        @Override
        public List<TypeRef> references() {
            List<TypeRef> result = new ArrayList<>();
            result.add(returnType);
            parameters.stream().map(Parameter::type).forEach(result::add);
            return List.copyOf(result);
        }
    }

    public record OpaqueType(String key, String name, long byteSize,
            String diagnostic) implements TypeNode {
        public OpaqueType {
            common(key, name, byteSize, true);
            requireText(diagnostic, "opaque-type diagnostic");
        }

        @Override
        public List<TypeRef> references() {
            return List.of();
        }
    }

    public TypeGraph {
        if (nodes == null) {
            throw new IllegalArgumentException("type nodes are required");
        }
        Map<String, TypeNode> byKey = new HashMap<>();
        for (TypeNode node : nodes) {
            if (node == null || byKey.put(node.key(), node) != null) {
                throw new IllegalArgumentException("null or duplicate type node");
            }
        }
        for (TypeNode node : nodes) {
            for (TypeRef reference : node.references()) {
                if (!byKey.containsKey(reference.key())) {
                    throw new IllegalArgumentException("type " + node.key() +
                        " refers to missing type " + reference.key());
                }
            }
        }
        nodes = nodes.stream().sorted(Comparator.comparing(TypeNode::key)).toList();
    }

    /** Search the canonical key-sorted list without materializing an index for one reference. */
    public TypeNode lookup(String key) {
        int low = 0;
        int high = nodes.size() - 1;
        while (low <= high) {
            int middle = (low + high) >>> 1;
            TypeNode node = nodes.get(middle);
            int order = node.key().compareTo(key);
            if (order == 0) return node;
            if (order < 0) low = middle + 1;
            else high = middle - 1;
        }
        return null;
    }

    public Map<String, TypeNode> byKey() {
        Map<String, TypeNode> result = new LinkedHashMap<>();
        for (TypeNode node : nodes) {
            result.put(node.key(), node);
        }
        return Collections.unmodifiableMap(result);
    }

    private static void common(String key, String name, long byteSize,
            boolean zeroSizeAllowed) {
        requireText(key, "type key");
        requireText(name, "type name");
        if (byteSize < 0 || (!zeroSizeAllowed && byteSize == 0)) {
            throw new IllegalArgumentException("invalid byte size for " + key);
        }
    }

    private static void requireText(String value, String description) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(description + " is required");
        }
    }
}
