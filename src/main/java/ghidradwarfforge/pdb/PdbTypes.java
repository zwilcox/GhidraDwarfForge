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
 *
 * <p>C++ types carry their namespaces and enclosing classes in their names, such as
 * {@code shapes::Tagged::Tag}, and may carry a decorated unique name, such as
 * {@code .?AUTag@Tagged@shapes@@}. A structure or class lists its bases, virtual function
 * table, static members, methods and nested types in its {@link Cxx} part, and a method's
 * type is a {@link MemberFunction}.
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
            if (type instanceof MemberFunction function) {
                if (!(keyed.get(function.classType()) instanceof Aggregate)) {
                    throw new IllegalArgumentException(function.key() + " is a member of " + function.classType()
                        + ", which is not a structure or class");
                }
                if (function.thisType() != null && !(keyed.get(function.thisType()) instanceof Pointer)) {
                    throw new IllegalArgumentException("the this type of " + function.key() + " is not a pointer");
                }
            }
            if (type instanceof Aggregate aggregate && aggregate.cxx() != null) {
                checkCxx(aggregate, keyed);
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
            MemberFunction, Opaque {
        String key();

        default List<String> references() {
            return List.of();
        }
    }

    public enum Encoding { ADDRESS, BOOLEAN, CHARACTER, FLOAT, SIGNED, SIGNED_CHAR, UNSIGNED, UNSIGNED_CHAR }

    public enum PointerKind { POINTER, LVALUE_REFERENCE, RVALUE_REFERENCE }

    public enum CallingConvention { DEFAULT, CDECL, STDCALL, FASTCALL, THISCALL, VECTORCALL }

    /** A member's access, as CodeView codes it. */
    public enum Access {
        PRIVATE(1), PROTECTED(2), PUBLIC(3);

        final int code;

        Access(int code) {
            this.code = code;
        }
    }

    /**
     * How a method takes part in virtual calls, as CodeView codes it. An introducing kind
     * starts a new slot in the virtual function table; the others override a slot or have none.
     */
    public enum MethodKind {
        VANILLA(0), VIRTUAL(1), STATIC(2), INTRODUCING_VIRTUAL(4), PURE_VIRTUAL(5), PURE_INTRODUCING_VIRTUAL(6);

        final int code;

        MethodKind(int code) {
            this.code = code;
        }

        /** Whether the method starts a slot, whose offset its record then carries. */
        public boolean introducing() {
            return this == INTRODUCING_VIRTUAL || this == PURE_INTRODUCING_VIRTUAL;
        }
    }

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
     * {@code scoped} marks a type declared inside a function, named {@code function::type}.
     * {@code uniqueName} is a C++ enumeration's decorated name, or null. Each enumerator's value
     * is read in the enumeration's size and signedness: higher bits are ignored, and in an
     * unsigned 8-byte enumeration a negative value stands for one at or above 2^63.
     */
    public record Enum(String key, String name, long size, boolean signed, boolean scoped, List<Enumerator> values,
            String uniqueName) implements Type {
        public Enum {
            text(key, "key");
            text(name, "name");
            if (size != 1 && size != 2 && size != 4 && size != 8) {
                throw new IllegalArgumentException("an enumeration is 1, 2, 4 or 8 bytes: " + size);
            }
            values = List.copyOf(values);
            if (uniqueName != null) {
                text(uniqueName, "unique name");
            }
        }

        /** An enumeration without a unique name. */
        public Enum(String key, String name, long size, boolean signed, boolean scoped, List<Enumerator> values) {
            this(key, name, size, signed, scoped, values, null);
        }
    }

    /**
     * A member. For a bit field, {@code bitSize} is nonzero, {@code offset} is the byte offset of
     * its storage and {@code bitOffset} counts from that byte's least significant bit. An empty
     * name marks an anonymous structure or union member, whose own members belong to the
     * enclosing type. A C member is public.
     */
    public record Member(String name, String type, long offset, int bitSize, int bitOffset, Access access) {
        public Member {
            if (name == null || name.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("member name must be text without NUL");
            }
            text(type, "member type");
            Objects.requireNonNull(access, "access");
            if (offset < 0 || offset > 0xFFFF_FFFFL || bitSize < 0 || bitSize > 0xFF || bitOffset < 0
                    || bitOffset > 0xFF || (bitSize == 0 && bitOffset != 0)) {
                throw new IllegalArgumentException("member " + name + " has an invalid offset or bit field");
            }
        }

        public Member(String name, String type, long offset, int bitSize, int bitOffset) {
            this(name, type, offset, bitSize, bitOffset, Access.PUBLIC);
        }

        public Member(String name, String type, long offset) {
            this(name, type, offset, 0, 0, Access.PUBLIC);
        }
    }

    /**
     * A structure, class or union.
     *
     * @param members the data members, in offset order as declared
     * @param cxx the C++ parts, or null for a C structure or union
     * @param declaration whether the program names the type without defining it; such a type has
     *     no size or members and is written only as a forward reference
     */
    public record Aggregate(String key, String name, long size, boolean union, boolean scoped, List<Member> members,
            Cxx cxx, boolean declaration) implements Type {
        public Aggregate {
            text(key, "key");
            text(name, "name");
            if (size < 0) {
                throw new IllegalArgumentException("negative aggregate size");
            }
            members = List.copyOf(members);
            if (declaration && (size != 0 || !members.isEmpty())) {
                throw new IllegalArgumentException("a declared aggregate has no size or members: " + key);
            }
        }

        /** A defined structure, class or union. */
        public Aggregate(String key, String name, long size, boolean union, boolean scoped, List<Member> members,
                Cxx cxx) {
            this(key, name, size, union, scoped, members, cxx, false);
        }

        /** A defined C structure or union. */
        public Aggregate(String key, String name, long size, boolean union, boolean scoped, List<Member> members) {
            this(key, name, size, union, scoped, members, null);
        }

        @Override
        public List<String> references() {
            var all = new java.util.ArrayList<String>(members.stream().map(Member::type).toList());
            if (cxx != null) {
                all.addAll(cxx.references());
            }
            return all;
        }
    }

    /** A non-virtual base class at a byte offset in the derived class: {@code LF_BCLASS}. */
    public record BaseClass(String type, long offset, Access access) {
        public BaseClass {
            text(type, "base class");
            Objects.requireNonNull(access, "access");
            if (offset < 0 || offset > 0xFFFF_FFFFL) {
                throw new IllegalArgumentException("base class offset out of range: " + offset);
            }
        }
    }

    /**
     * A virtual base class: {@code LF_VBCLASS}, or {@code LF_IVBCLASS} when the class inherits
     * it only through another base. The class finds it through its virtual base table pointer,
     * at {@code pointerOffset} bytes into the class, whose table holds the base's offset at
     * {@code tableIndex}.
     */
    public record VirtualBase(String type, boolean indirect, long pointerOffset, long tableIndex, Access access) {
        public VirtualBase {
            text(type, "virtual base class");
            Objects.requireNonNull(access, "access");
            if (pointerOffset < 0 || pointerOffset > 0xFFFF_FFFFL || tableIndex < 1 || tableIndex > 0xFFFF_FFFFL) {
                throw new IllegalArgumentException("virtual base pointer offset or table index out of range");
            }
        }
    }

    /** A static data member: {@code LF_STMEMBER}. */
    public record StaticMember(String name, String type, Access access) {
        public StaticMember {
            text(name, "static member name");
            text(type, "static member type");
            Objects.requireNonNull(access, "access");
        }
    }

    /**
     * A method. Methods sharing a name are overloads, written as {@code LF_METHOD} with an
     * {@code LF_METHODLIST}; a name with one method is an {@code LF_ONEMETHOD}.
     *
     * @param type the key of the method's {@link MemberFunction}
     * @param tableOffset for an introducing kind, the byte offset of its slot in the virtual
     *     function table; otherwise -1
     */
    public record Method(String name, String type, Access access, MethodKind kind, long tableOffset) {
        public Method {
            text(name, "method name");
            text(type, "method type");
            Objects.requireNonNull(access, "access");
            Objects.requireNonNull(kind, "kind");
            if (kind.introducing() ? tableOffset < 0 || tableOffset > 0xFFFF_FFFFL : tableOffset != -1) {
                throw new IllegalArgumentException("method " + name + " has a table offset only if it introduces a slot");
            }
        }
    }

    /** A type declared inside a class, under its unqualified name: {@code LF_NESTTYPE}. */
    public record NestedType(String name, String type) {
        public NestedType {
            text(name, "nested type name");
            text(type, "nested type");
        }
    }

    /**
     * The C++ parts of a structure or class. The field list holds the bases, the virtual
     * bases, the virtual function table pointer, the data members, the static members, the
     * methods and the nested types, in that order.
     *
     * @param isClass {@code LF_CLASS} rather than {@code LF_STRUCTURE}
     * @param uniqueName the decorated name, such as {@code .?AUBase@shapes@@}, or null
     * @param tableSlots the slots of the class's primary virtual function table, which its
     *     record's shape names; 0 if it has none
     * @param tablePointer whether the class introduces its own virtual function table pointer,
     *     at offset 0: {@code LF_VFUNCTAB}. Such a class has slots.
     * @param constructorOrDestructor whether the class has a constructor or destructor that
     *     isn't trivial, as clang and MSVC mark it
     */
    public record Cxx(boolean isClass, String uniqueName, List<BaseClass> bases, List<VirtualBase> virtualBases,
            int tableSlots, boolean tablePointer, List<StaticMember> statics, List<Method> methods,
            List<NestedType> nested, boolean constructorOrDestructor) {
        public Cxx {
            if (uniqueName != null) {
                text(uniqueName, "unique name");
            }
            bases = List.copyOf(bases);
            virtualBases = List.copyOf(virtualBases);
            statics = List.copyOf(statics);
            methods = List.copyOf(methods);
            nested = List.copyOf(nested);
            if (tableSlots < 0 || tableSlots > 0xFFFF || (tablePointer && tableSlots == 0)) {
                throw new IllegalArgumentException("a virtual function table pointer needs 1 to 65535 slots");
            }
        }

        List<String> references() {
            var all = new java.util.ArrayList<String>();
            bases.forEach(base -> all.add(base.type()));
            virtualBases.forEach(base -> all.add(base.type()));
            statics.forEach(member -> all.add(member.type()));
            methods.forEach(method -> all.add(method.type()));
            nested.forEach(type -> all.add(type.type()));
            return all;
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

    /**
     * A member function's type: {@code LF_MFUNCTION}.
     *
     * @param classType the key of the class the function is a member of
     * @param thisType the key of the pointer type of {@code this}, or null for a static member
     *     function. The pointer is to the class, or to a qualified class for a const or
     *     volatile method; the writer marks it const, as clang does, since {@code this}
     *     cannot change.
     * @param thisAdjust what the function adds to {@code this} on entry, for a method that
     *     overrides one of a base at a nonzero offset
     * @param constructor whether the function is a constructor
     */
    public record MemberFunction(String key, String returnType, String classType, String thisType,
            List<String> parameters, boolean variadic, CallingConvention convention, int thisAdjust,
            boolean constructor) implements Type {
        public MemberFunction {
            text(key, "key");
            text(returnType, "return type");
            text(classType, "class type");
            if (thisType != null) {
                text(thisType, "this type");
            }
            parameters = List.copyOf(parameters);
            parameters.forEach(parameter -> text(parameter, "parameter type"));
            Objects.requireNonNull(convention, "convention");
        }

        @Override
        public List<String> references() {
            var all = new java.util.ArrayList<String>(List.of(returnType, classType));
            if (thisType != null) {
                all.add(thisType);
            }
            all.addAll(parameters);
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

    /** Checks that a class's bases are structures or classes and its methods are its own. */
    private static void checkCxx(Aggregate aggregate, Map<String, Type> keyed) {
        Cxx cxx = aggregate.cxx();
        if (aggregate.union() && (!cxx.bases().isEmpty() || !cxx.virtualBases().isEmpty() || cxx.tablePointer())) {
            throw new IllegalArgumentException("union " + aggregate.key() + " has a base or a virtual function table");
        }
        var bases = new java.util.ArrayList<String>();
        cxx.bases().forEach(base -> bases.add(base.type()));
        cxx.virtualBases().forEach(base -> bases.add(base.type()));
        for (String base : bases) {
            if (!(keyed.get(base) instanceof Aggregate parent) || parent.union()) {
                throw new IllegalArgumentException(aggregate.key() + " derives from " + base
                    + ", which is not a structure or class");
            }
        }
        for (Method method : cxx.methods()) {
            if (!(keyed.get(method.type()) instanceof MemberFunction function)
                || !function.classType().equals(aggregate.key())) {
                throw new IllegalArgumentException("method " + method.name() + " of " + aggregate.key()
                    + " needs a member function type of that class");
            }
            if ((method.kind() == MethodKind.STATIC) != (function.thisType() == null)) {
                throw new IllegalArgumentException("method " + method.name() + " of " + aggregate.key()
                    + " has a this type exactly when it isn't static");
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
