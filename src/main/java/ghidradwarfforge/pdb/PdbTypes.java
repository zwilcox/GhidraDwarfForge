package ghidradwarfforge.pdb;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The types a PDB describes. Each type has a key, and types refer to one another by key,
 * so recursive and mutually recursive types need no special form. The writer turns them
 * into CodeView records in a deterministic order: the order of {@code types}, each type
 * after the types it needs.
 *
 * <p>Typedefs have no type record in CodeView. A reference to a typedef is a reference
 * to its target, and the typedef itself becomes an {@code S_UDT} name.
 */
public record PdbTypes(List<Type> types) {
    public static final PdbTypes NONE = new PdbTypes(List.of());

    public PdbTypes {
        types = List.copyOf(types);
        Map<String, Type> keyed = new HashMap<>();
        for (Type type : types) {
            if (keyed.putIfAbsent(type.key(), type) != null) {
                throw new IllegalArgumentException("duplicate type key " + type.key());
            }
        }
        for (Type type : types) {
            for (String reference : type.references()) {
                if (!keyed.containsKey(reference)) {
                    throw new IllegalArgumentException(type.key() + " refers to unknown type " + reference);
                }
            }
            if (type instanceof Aggregate aggregate) {
                for (Member member : aggregate.members()) {
                    boolean embeddable = member.bitSize() == 0 && keyed.get(member.type()) instanceof Aggregate;
                    if (member.name().isEmpty() && !embeddable) {
                        throw new IllegalArgumentException(aggregate.key() + " has an unnamed member that is not a "
                            + "structure or union");
                    }
                }
            }
        }
    }

    public sealed interface Type permits Void, Base, Pointer, Qualified, Array, Typedef, Enum, Aggregate, Procedure,
            Opaque {
        String key();

        default List<String> references() {
            return List.of();
        }
    }

    public enum Encoding { ADDRESS, BOOLEAN, CHARACTER, FLOAT, SIGNED, SIGNED_CHAR, UNSIGNED, UNSIGNED_CHAR }

    public enum PointerKind { POINTER, LVALUE_REFERENCE, RVALUE_REFERENCE }

    public enum CallingConvention { DEFAULT, CDECL, STDCALL, FASTCALL, THISCALL, VECTORCALL }

    public record Void(String key) implements Type {
        public Void {
            text(key, "key");
        }
    }

    /** A base type. The writer picks the CodeView base type from the encoding, size and name. */
    public record Base(String key, String name, long size, Encoding encoding) implements Type {
        public Base {
            text(key, "key");
            text(name, "name");
            Objects.requireNonNull(encoding, "encoding");
            positive(size, "base type size");
        }
    }

    /** A pointer or reference of 4 or 8 bytes. */
    public record Pointer(String key, long size, PointerKind kind, String target) implements Type {
        public Pointer {
            text(key, "key");
            text(target, "pointer target");
            Objects.requireNonNull(kind, "kind");
            if (size != 4 && size != 8) {
                throw new IllegalArgumentException("a pointer is 4 or 8 bytes: " + size);
            }
        }

        @Override
        public List<String> references() {
            return List.of(target);
        }
    }

    /** CodeView has no atomic qualifier; restrict applies only to pointers. */
    public record Qualified(String key, boolean isConst, boolean isVolatile, boolean isRestrict, String target)
            implements Type {
        public Qualified {
            text(key, "key");
            text(target, "qualified target");
        }

        @Override
        public List<String> references() {
            return List.of(target);
        }
    }

    public record Array(String key, long size, String element, long count) implements Type {
        public Array {
            text(key, "key");
            text(element, "array element");
            if (size < 0 || count < 0) {
                throw new IllegalArgumentException("negative array size or count");
            }
        }

        @Override
        public List<String> references() {
            return List.of(element);
        }
    }

    public record Typedef(String key, String name, String target) implements Type {
        public Typedef {
            text(key, "key");
            text(name, "name");
            text(target, "typedef target");
        }

        @Override
        public List<String> references() {
            return List.of(target);
        }
    }

    public record Enumerator(String name, long value) {
        public Enumerator {
            text(name, "enumerator name");
        }
    }

    /**
     * {@code scoped} marks a type declared inside a function, named {@code function::type}. Each
     * enumerator's value is read in the enumeration's size and signedness: higher bits are
     * ignored, and in an unsigned 8-byte enumeration a negative value stands for one at or above
     * 2^63.
     */
    public record Enum(String key, String name, long size, boolean signed, boolean scoped, List<Enumerator> values)
            implements Type {
        public Enum {
            text(key, "key");
            text(name, "name");
            if (size != 1 && size != 2 && size != 4 && size != 8) {
                throw new IllegalArgumentException("an enumeration is 1, 2, 4 or 8 bytes: " + size);
            }
            values = List.copyOf(values);
        }
    }

    /**
     * A member. For a bit field, {@code bitSize} is nonzero, {@code offset} is the byte offset of
     * its storage and {@code bitOffset} counts from that byte's least significant bit. An empty
     * name marks an anonymous structure or union member, whose own members belong to the
     * enclosing type.
     */
    public record Member(String name, String type, long offset, int bitSize, int bitOffset) {
        public Member {
            if (name == null || name.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("member name must be text without NUL");
            }
            text(type, "member type");
            if (offset < 0 || offset > 0xFFFF_FFFFL || bitSize < 0 || bitSize > 0xFF || bitOffset < 0
                    || bitOffset > 0xFF || (bitSize == 0 && bitOffset != 0)) {
                throw new IllegalArgumentException("member " + name + " has an invalid offset or bit field");
            }
        }

        public Member(String name, String type, long offset) {
            this(name, type, offset, 0, 0);
        }
    }

    public record Aggregate(String key, String name, long size, boolean union, boolean scoped, List<Member> members)
            implements Type {
        public Aggregate {
            text(key, "key");
            text(name, "name");
            if (size < 0) {
                throw new IllegalArgumentException("negative aggregate size");
            }
            members = List.copyOf(members);
        }

        @Override
        public List<String> references() {
            return members.stream().map(Member::type).toList();
        }
    }

    public record Procedure(String key, String returnType, List<String> parameters, boolean variadic,
            CallingConvention convention) implements Type {
        public Procedure {
            text(key, "key");
            text(returnType, "return type");
            parameters = List.copyOf(parameters);
            parameters.forEach(parameter -> text(parameter, "parameter type"));
            Objects.requireNonNull(convention, "convention");
        }

        @Override
        public List<String> references() {
            var all = new java.util.ArrayList<String>(parameters);
            all.add(0, returnType);
            return all;
        }
    }

    /** A named type whose layout is unknown; only its size is described. */
    public record Opaque(String key, String name, long size) implements Type {
        public Opaque {
            text(key, "key");
            text(name, "name");
            if (size < 0) {
                throw new IllegalArgumentException("negative opaque size");
            }
        }
    }

    private static void text(String value, String what) {
        if (value == null || value.isEmpty() || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(what + " must be non-empty text without NUL");
        }
    }

    private static void positive(long value, String what) {
        if (value <= 0) {
            throw new IllegalArgumentException(what + " must be positive: " + value);
        }
    }
}
