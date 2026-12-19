package ghidradwarfforge.pdb;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Turns {@link PdbTypes} into TPI and IPI records and assigns their type indices.
 *
 * <p>Each type is emitted after the types it needs. A pointer, a qualifier or a function
 * signature refers to a structure or union through a forward reference, as compilers do,
 * so recursive types need no cycle; the definition follows once the current top-level
 * type is done. An array they refer to before it is complete refers to its elements the same
 * way. Otherwise a member or array element held by value refers to the definition itself.
 * The order depends only on the order of the input types, and identical records share one
 * index.
 *
 * <p>A member without a name, as C allows for a nested structure or union, is replaced by
 * that type's members at their offsets within the outer type, as clang does. When two
 * structures or unions share a name, each gets its key as a unique name, so a forward
 * reference resolves to the right definition, unless it has a C++ unique name of its own.
 *
 * <p>A C++ class's field list holds its bases, virtual bases, virtual function table
 * pointer, data members, static members, methods and nested types, as clang writes them.
 * Bases, nested classes and the class of a member function refer to forward references,
 * like pointers. A virtual base's table pointer has clang's type, {@code const int *}.
 */
final class TypeTable {
    /**
     * The deepest chain of types one type may be built from, through typedefs, pointers, qualifiers,
     * arrays, members and signatures. Each level is a Java stack frame or a few, so a deeper chain
     * fails with a diagnostic rather than exhausting the stack.
     */
    static final int MAX_NESTING = 256;
    static final int FIRST_INDEX = 0x1000;
    static final int T_NOTYPE = 0x0000;
    static final int T_VOID = 0x0003;
    static final int T_INT4 = 0x0074;
    static final int T_ULONG = 0x0022;
    static final int T_UQUAD = 0x0023;
    static final int POINTER_NEAR32 = 0x0a;
    static final int POINTER_64 = 0x0c;
    static final int MODE_POINTER_32 = 0x0400;
    static final int MODE_POINTER_64 = 0x0600;

    /** A typedef or named type: an {@code S_UDT} record. */
    record Udt(String name, int type) {
    }

    private final Map<String, PdbTypes.Type> types = new HashMap<>();
    private final int pointerSize;
    private final int indexType;
    private final List<byte[]> tpi = new ArrayList<>();
    private final List<byte[]> ipi = new ArrayList<>();
    private final Map<String, Integer> complete = new HashMap<>();
    private final Map<String, Integer> forward = new HashMap<>();
    private final Set<String> defining = new HashSet<>();
    private final Set<String> referencedArrays = new HashSet<>();
    private final ArrayDeque<String> pending = new ArrayDeque<>();
    private final List<Udt> udts = new ArrayList<>();
    private final Map<String, Integer> strings = new HashMap<>();
    private final Map<String, Integer> functionIds = new HashMap<>();
    private final Map<ByteBuffer, Integer> tpiIndices = new HashMap<>();
    private final Map<ByteBuffer, Integer> ipiIndices = new HashMap<>();
    private final Set<String> sharedNames = new HashSet<>();
    private final Set<String> flattening = new HashSet<>();
    /** The structures, classes and enumerations a class declares. */
    private final Set<String> nested = new HashSet<>();

    TypeTable(PdbTypes model, int pointerSize) {
        model.types().forEach(type -> types.put(type.key(), type));
        this.pointerSize = pointerSize;
        indexType = pointerSize == 8 ? T_UQUAD : T_ULONG;
        Set<String> names = new HashSet<>();
        Set<String> embedded = new HashSet<>();
        for (PdbTypes.Type type : model.types()) {
            if ((type instanceof PdbTypes.Aggregate || type instanceof PdbTypes.Opaque) && !names.add(name(type))) {
                sharedNames.add(name(type));
            }
            if (type instanceof PdbTypes.Aggregate aggregate) {
                aggregate.members().stream().filter(member -> member.name().isEmpty())
                    .forEach(member -> embedded.add(member.type()));
                if (aggregate.cxx() != null) {
                    aggregate.cxx().nested().forEach(declared -> nested.add(declared.type()));
                }
            }
        }
        for (PdbTypes.Type type : model.types()) {
            if (embedded.contains(type.key())) {
                // Emitted only if something else refers to it.
                continue;
            }
            complete(type.key());
            while (!pending.isEmpty()) {
                complete(pending.removeFirst());
            }
        }
    }

    List<byte[]> typeRecords() {
        return List.copyOf(tpi);
    }

    List<byte[]> idRecords() {
        return List.copyOf(ipi);
    }

    List<Udt> udts() {
        return List.copyOf(udts);
    }

    /**
     * The number of parameters of a procedure type, or -1 for no type, a type that isn't a
     * procedure, or a procedure with a variable argument list, whose argument list has one
     * more entry than its named parameters.
     */
    int parameters(String key) {
        return key != null && types.get(key) instanceof PdbTypes.Procedure procedure && !procedure.variadic()
            ? procedure.parameters().size() : -1;
    }

    /** The index of a type's definition, or {@code T_NOTYPE} for no type. */
    int index(String key) {
        return key == null ? T_NOTYPE : complete(key);
    }

    /** The {@code LF_FUNC_ID} for a function with a known signature. */
    int functionId(String name, int type) {
        return functionIds.computeIfAbsent(type + ":" + name, ignored -> add(ipi, TypeRecords.functionId(type, name)));
    }

    /**
     * The id record for a procedure whose type is {@code typeKey}, with index {@code type}:
     * {@code LF_MFUNC_ID} for a member function, named without its class's name, and
     * otherwise {@code LF_FUNC_ID}.
     */
    int functionId(String name, String typeKey, int type) {
        if (types.get(withoutTypedefs(typeKey)) instanceof PdbTypes.MemberFunction function) {
            String className = ((PdbTypes.Aggregate) types.get(function.classType())).name();
            String member = name.startsWith(className + "::") ? name.substring(className.length() + 2) : name;
            return add(ipi, TypeRecords.memberFunctionId(reference(function.classType()), type, member));
        }
        return functionId(name, type);
    }

    /** The {@code LF_BUILDINFO} for a module: directory, tool, source, PDB and command line. */
    int buildInfo(String tool, String source) {
        List<Integer> arguments = new ArrayList<>();
        for (String value : List.of("", tool, source, "", "")) {
            arguments.add(strings.computeIfAbsent(value, text -> add(ipi, TypeRecords.stringId(text))));
        }
        return add(ipi, TypeRecords.buildInfo(arguments));
    }

    /** The CodeView base type for a base type, or -1 if it has none. */
    static int simple(PdbTypes.Base base) {
        long size = base.size();
        String name = base.name();
        boolean isLong = name.matches("(signed |unsigned )?long( int)?|long (unsigned|signed)( int)?|u?long");
        return switch (base.encoding()) {
            case BOOLEAN -> size == 1 ? 0x30 : size == 2 ? 0x31 : size == 4 ? 0x32 : size == 8 ? 0x33 : -1;
            case FLOAT -> size == 2 ? 0x46 : size == 4 ? 0x40 : size == 8 ? 0x41 : size == 10 ? 0x42
                : size == 16 ? 0x43 : -1;
            case SIGNED_CHAR -> size == 1 ? (name.equals("char") ? 0x70 : 0x10) : -1;
            case UNSIGNED_CHAR -> size == 1 ? 0x20 : -1;
            case CHARACTER -> size == 1 ? 0x7c : size == 2 ? (name.equals("wchar_t") ? 0x71 : 0x7a)
                : size == 4 ? 0x7b : -1;
            case SIGNED -> size == 1 ? 0x10 : size == 2 ? 0x11 : size == 4 ? (isLong ? 0x12 : 0x74)
                : size == 8 ? 0x13 : size == 16 ? 0x78 : -1;
            case UNSIGNED, ADDRESS -> size == 1 ? 0x20 : size == 2 ? 0x21 : size == 4 ? (isLong ? 0x22 : 0x75)
                : size == 8 ? 0x23 : size == 16 ? 0x79 : -1;
        };
    }

    private int complete(String key) {
        Integer known = complete.get(key);
        if (known != null) {
            return known;
        }
        enter(defining, key);
        int index = switch (types.get(key)) {
            case PdbTypes.Void ignored -> T_VOID;
            case PdbTypes.Base base -> {
                int simple = simple(base);
                yield simple >= 0 ? simple : opaque(base.name(), base.size());
            }
            case PdbTypes.Pointer pointer -> pointer(pointer, false, false, false);
            case PdbTypes.Qualified qualified -> qualified(qualified);
            case PdbTypes.Array array -> add(tpi, TypeRecords.array(complete(array.element()), indexType, array.size()));
            case PdbTypes.Typedef typedef -> {
                int target = complete(typedef.target());
                udts.add(new Udt(typedef.name(), target));
                yield target;
            }
            case PdbTypes.Enum enumeration -> enumeration(enumeration);
            // A declared structure has no definition: everything refers to its forward reference.
            case PdbTypes.Aggregate aggregate when aggregate.declaration() -> reference(key);
            case PdbTypes.Aggregate aggregate -> aggregate(aggregate);
            case PdbTypes.Procedure procedure -> procedure(procedure);
            case PdbTypes.MemberFunction function -> memberFunction(function);
            case PdbTypes.Opaque opaque -> opaque(opaque);
        };
        defining.remove(key);
        complete.put(key, index);
        return index;
    }

    /**
     * Marks {@code key} as being built through one of the three recursive paths. Every type being
     * built is in exactly one of their sets, so together they measure the current nesting depth.
     */
    private void enter(Set<String> building, String key) {
        if (defining.size() + referencedArrays.size() + flattening.size() >= MAX_NESTING) {
            throw new IllegalArgumentException("type " + key + " nests more than " + MAX_NESTING + " types deep");
        }
        if (!building.add(key)) {
            throw new IllegalArgumentException("type " + key + " contains itself by value");
        }
    }

    /** The index a pointer, qualifier or signature uses: a forward reference for a structure or union. */
    private int reference(String key) {
        String resolved = withoutTypedefs(key);
        PdbTypes.Type type = types.get(resolved);
        if (type instanceof PdbTypes.Aggregate aggregate) {
            return forward(aggregate.key(), kind(aggregate), declaration(aggregate.key(), aggregate.scoped()),
                aggregate.name(), uniqueName(aggregate));
        }
        if (type instanceof PdbTypes.Opaque opaque) {
            return forward(opaque.key(), TypeRecords.LF_STRUCTURE, 0, opaque.name(),
                uniqueName(opaque.key(), opaque.name()));
        }
        if (type instanceof PdbTypes.Array array && !complete.containsKey(resolved)) {
            return referencedArray(resolved, array);
        }
        if (defining.contains(resolved)) {
            // A signature that reaches itself through a pointer, as Ghidra can describe; CodeView
            // records must refer to earlier records, so the inner reference becomes void.
            return T_VOID;
        }
        return complete(resolved);
    }

    /**
     * An array a pointer, qualifier or signature refers to before the array itself is complete.
     * Its elements are referred to the same way, so a structure that points to an array of
     * itself, such as {@code struct S { S (*p)[2]; }}, keeps that type whichever comes first.
     */
    private int referencedArray(String key, PdbTypes.Array array) {
        enter(referencedArrays, key);
        int element = reference(array.element());
        referencedArrays.remove(key);
        return add(tpi, TypeRecords.array(element, indexType, array.size()));
    }

    private String withoutTypedefs(String key) {
        Set<String> seen = new HashSet<>();
        String current = key;
        while (types.get(current) instanceof PdbTypes.Typedef typedef) {
            if (!seen.add(current)) {
                throw new IllegalArgumentException("typedef " + key + " refers to itself");
            }
            current = typedef.target();
        }
        return current;
    }

    private int forward(String key, int kind, int properties, String name, String uniqueName) {
        Integer known = forward.get(key);
        if (known != null) {
            return known;
        }
        int index = add(tpi, TypeRecords.aggregate(kind, 0, properties | TypeRecords.PROPERTY_FORWARD_REFERENCE, 0, 0, 0,
            name, uniqueName));
        forward.put(key, index);
        if (!complete.containsKey(key)) {
            pending.add(key);
        }
        return index;
    }

    private int pointer(PdbTypes.Pointer pointer, boolean isConst, boolean isVolatile, boolean isRestrict) {
        int target = reference(pointer.target());
        boolean plain = !isConst && !isVolatile && !isRestrict && pointer.kind() == PdbTypes.PointerKind.POINTER;
        if (plain && target < FIRST_INDEX && (target & 0x0F00) == 0) {
            return target | (pointer.size() == 8 ? MODE_POINTER_64 : MODE_POINTER_32);
        }
        int mode = switch (pointer.kind()) {
            case POINTER -> 0;
            case LVALUE_REFERENCE -> 1;
            case RVALUE_REFERENCE -> 4;
        };
        int attributes = (pointer.size() == 8 ? POINTER_64 : POINTER_NEAR32) | mode << 5 | (isVolatile ? 1 << 9 : 0)
            | (isConst ? 1 << 10 : 0) | (isRestrict ? 1 << 12 : 0) | (int) pointer.size() << 13;
        return add(tpi, TypeRecords.pointer(target, attributes));
    }

    private int qualified(PdbTypes.Qualified qualified) {
        if (types.get(withoutTypedefs(qualified.target())) instanceof PdbTypes.Pointer pointer
                && (qualified.isConst() || qualified.isVolatile() || qualified.isRestrict())) {
            return pointer(pointer, qualified.isConst(), qualified.isVolatile(), qualified.isRestrict());
        }
        if (!qualified.isConst() && !qualified.isVolatile()) {
            return complete(qualified.target());
        }
        int modifiers = (qualified.isConst() ? 1 : 0) | (qualified.isVolatile() ? 2 : 0);
        return add(tpi, TypeRecords.modifier(reference(qualified.target()), modifiers));
    }

    private int enumeration(PdbTypes.Enum enumeration) {
        int size = (int) enumeration.size();
        int unused = 64 - 8 * size;
        List<byte[]> members = new ArrayList<>();
        for (PdbTypes.Enumerator enumerator : enumeration.values()) {
            // The value's low bits in the enumeration's size, read with its signedness, so an
            // unsigned value at or above 2^63 gets an unsigned leaf as clang writes it.
            long bits = enumerator.value() << unused;
            long value = enumeration.signed() ? bits >> unused : bits >>> unused;
            members.add(TypeRecords.enumerator(enumerator.name(), value, enumeration.signed()));
        }
        int underlying = enumeration.signed() ? (size == 1 ? 0x10 : size == 2 ? 0x11 : size == 4 ? 0x74 : 0x13)
            : (size == 1 ? 0x20 : size == 2 ? 0x21 : size == 4 ? 0x75 : 0x23);
        int properties = declaration(enumeration.key(), enumeration.scoped());
        // Like clang, no S_UDT for an enum: debuggers find it by name in the type stream.
        return add(tpi, TypeRecords.enumeration(members.size(), properties, underlying, fieldList(members),
            enumeration.name(), enumeration.uniqueName()));
    }

    /** The properties of where a type is declared: in a function, in a class, or neither. */
    private int declaration(String key, boolean scoped) {
        return (scoped ? TypeRecords.PROPERTY_SCOPED : 0) | (nested.contains(key) ? TypeRecords.PROPERTY_NESTED : 0);
    }

    private static int kind(PdbTypes.Aggregate aggregate) {
        return aggregate.union() ? TypeRecords.LF_UNION
            : aggregate.cxx() != null && aggregate.cxx().isClass() ? TypeRecords.LF_CLASS : TypeRecords.LF_STRUCTURE;
    }

    private int aggregate(PdbTypes.Aggregate aggregate) {
        List<byte[]> members = new ArrayList<>();
        PdbTypes.Cxx cxx = aggregate.cxx();
        int shape = 0;
        if (cxx != null) {
            for (PdbTypes.BaseClass base : cxx.bases()) {
                members.add(TypeRecords.baseClass(base.access().code, reference(base.type()), base.offset()));
            }
            for (PdbTypes.VirtualBase base : cxx.virtualBases()) {
                members.add(TypeRecords.virtualBase(base.indirect(), base.access().code, reference(base.type()),
                    virtualBasePointer(), base.pointerOffset(), base.tableIndex()));
            }
            if (cxx.tableSlots() > 0) {
                shape = add(tpi, TypeRecords.tableShape(cxx.tableSlots()));
            }
            if (cxx.tablePointer()) {
                members.add(TypeRecords.tablePointer(add(tpi, TypeRecords.pointer(shape, plainPointer()))));
            }
        }
        addMembers(aggregate, 0, PdbTypes.Access.PUBLIC, members);
        // Each overload counts as a member, as in clang's count.
        int overloads = 0;
        if (cxx != null) {
            for (PdbTypes.StaticMember member : cxx.statics()) {
                members.add(TypeRecords.staticMember(member.access().code, reference(member.type()), member.name()));
            }
            Map<String, List<PdbTypes.Method>> byName = new LinkedHashMap<>();
            cxx.methods().forEach(method -> byName.computeIfAbsent(method.name(), name -> new ArrayList<>()).add(method));
            for (List<PdbTypes.Method> methods : byName.values()) {
                List<Integer> methodTypes = new ArrayList<>();
                methods.forEach(method -> methodTypes.add(complete(method.type())));
                if (methods.size() == 1) {
                    members.add(TypeRecords.oneMethod(methods.get(0), methodTypes.get(0)));
                } else {
                    members.add(TypeRecords.overloadedMethod(methods.size(),
                        add(tpi, TypeRecords.methodList(methods, methodTypes)), methods.get(0).name()));
                    overloads += methods.size() - 1;
                }
            }
            for (PdbTypes.NestedType type : cxx.nested()) {
                members.add(TypeRecords.nestedType(reference(type.type()), type.name()));
            }
        }
        int properties = declaration(aggregate.key(), aggregate.scoped())
            | (aggregate.union() ? TypeRecords.PROPERTY_SEALED : 0);
        if (cxx != null) {
            properties |= (cxx.constructorOrDestructor() ? TypeRecords.PROPERTY_CONSTRUCTOR_OR_DESTRUCTOR : 0)
                | (cxx.nested().isEmpty() ? 0 : TypeRecords.PROPERTY_CONTAINS_NESTED);
        }
        int index = add(tpi, TypeRecords.aggregate(kind(aggregate), members.size() + overloads, properties,
            fieldList(members), shape, aggregate.size(), aggregate.name(), uniqueName(aggregate)));
        // A type declared in a function gets its S_UDT in that function's scope, not among the globals.
        if (!aggregate.scoped()) {
            udts.add(new Udt(aggregate.name(), index));
        }
        return index;
    }

    /**
     * Adds an aggregate's members at {@code base}, replacing each unnamed member by its own members. A member is no
     * more accessible than {@code limit}, the access of the unnamed members that hold it, as C++ makes the members
     * of an anonymous union members of the enclosing class with the anonymous member's access. clang 16 instead gives
     * them the enclosing record's default access.
     */
    private void addMembers(PdbTypes.Aggregate aggregate, long base, PdbTypes.Access limit, List<byte[]> members) {
        enter(flattening, aggregate.key());
        for (PdbTypes.Member member : aggregate.members()) {
            long offset = base + member.offset();
            if (offset > 0xFFFF_FFFFL) {
                throw new IllegalArgumentException("member offset past 4 GB in " + aggregate.key());
            }
            PdbTypes.Access access = member.access().code < limit.code ? member.access() : limit;
            if (member.name().isEmpty()) {
                addMembers((PdbTypes.Aggregate) types.get(member.type()), offset, access, members);
                continue;
            }
            int type = complete(member.type());
            if (member.bitSize() > 0) {
                type = add(tpi, TypeRecords.bitfield(type, member.bitSize(), member.bitOffset()));
            }
            members.add(TypeRecords.dataMember(access.code, member.name(), type, offset));
        }
        flattening.remove(aggregate.key());
    }

    /** The key, as a unique name, for a structure or union whose name another one shares. */
    private String uniqueName(String key, String name) {
        return sharedNames.contains(name) ? key : null;
    }

    /** An aggregate's C++ unique name, or else its key if another aggregate shares its name. */
    private String uniqueName(PdbTypes.Aggregate aggregate) {
        PdbTypes.Cxx cxx = aggregate.cxx();
        return cxx != null && cxx.uniqueName() != null ? cxx.uniqueName() : uniqueName(aggregate.key(), aggregate.name());
    }

    /** The attributes of a plain pointer of the image's width. */
    private int plainPointer() {
        return (pointerSize == 8 ? POINTER_64 : POINTER_NEAR32) | pointerSize << 13;
    }

    /** A virtual base table pointer's type: {@code const int *}, as clang writes it. */
    private int virtualBasePointer() {
        return add(tpi, TypeRecords.pointer(add(tpi, TypeRecords.modifier(T_INT4, 1)), plainPointer()));
    }

    private static String name(PdbTypes.Type type) {
        return type instanceof PdbTypes.Aggregate aggregate ? aggregate.name() : ((PdbTypes.Opaque) type).name();
    }

    /** A structure with no members and the given size, for a type whose layout is unknown. */
    private int opaque(String name, long size) {
        int index = add(tpi, TypeRecords.aggregate(false, 0, 0, fieldList(List.of()), size, name));
        udts.add(new Udt(name, index));
        return index;
    }

    private int opaque(PdbTypes.Opaque opaque) {
        int index = add(tpi, TypeRecords.aggregate(false, 0, 0, fieldList(List.of()), opaque.size(), opaque.name(),
            uniqueName(opaque.key(), opaque.name())));
        udts.add(new Udt(opaque.name(), index));
        return index;
    }

    private int procedure(PdbTypes.Procedure procedure) {
        int returnType = reference(procedure.returnType());
        List<Integer> arguments = new ArrayList<>();
        procedure.parameters().forEach(parameter -> arguments.add(reference(parameter)));
        if (procedure.variadic()) {
            arguments.add(T_NOTYPE);
        }
        int argumentList = add(tpi, TypeRecords.argumentList(arguments));
        return add(tpi, TypeRecords.procedure(returnType, convention(procedure.convention()), arguments.size(),
            argumentList));
    }

    private int memberFunction(PdbTypes.MemberFunction function) {
        int returnType = reference(function.returnType());
        int classType = reference(function.classType());
        int thisType = function.thisType() == null ? T_NOTYPE
            : pointer((PdbTypes.Pointer) types.get(function.thisType()), true, false, false);
        List<Integer> arguments = new ArrayList<>();
        function.parameters().forEach(parameter -> arguments.add(reference(parameter)));
        if (function.variadic()) {
            arguments.add(T_NOTYPE);
        }
        int argumentList = add(tpi, TypeRecords.argumentList(arguments));
        return add(tpi, TypeRecords.memberFunction(returnType, classType, thisType, convention(function.convention()),
            function.constructor() ? TypeRecords.FUNCTION_CONSTRUCTOR : 0, arguments.size(), argumentList,
            function.thisAdjust()));
    }

    private static int convention(PdbTypes.CallingConvention convention) {
        return switch (convention) {
            case DEFAULT, CDECL -> 0x00;
            case FASTCALL -> 0x04;
            case STDCALL -> 0x07;
            case THISCALL -> 0x0b;
            case VECTORCALL -> 0x18;
        };
    }

    /**
     * Writes a field list, splitting it when it would pass the record limit. The first members go in
     * the segment the type refers to, which ends with {@code LF_INDEX} to the rest; later segments are
     * written first, so every continuation refers to an earlier index.
     */
    private int fieldList(List<byte[]> members) {
        List<List<byte[]>> segments = new ArrayList<>();
        List<byte[]> current = new ArrayList<>();
        int length = 4;
        for (byte[] member : members) {
            if (!current.isEmpty() && length + member.length > TypeRecords.MAX_RECORD - TypeRecords.CONTINUATION) {
                segments.add(current);
                current = new ArrayList<>();
                length = 4;
            }
            current.add(member);
            length += member.length;
        }
        segments.add(current);
        int next = 0;
        for (int segment = segments.size() - 1; segment >= 0; segment--) {
            next = add(tpi, TypeRecords.fieldList(segments.get(segment), next));
        }
        return next;
    }

    /** Adds a record, or returns the index of an identical one already in the same stream. */
    private int add(List<byte[]> records, byte[] record) {
        Map<ByteBuffer, Integer> known = records == tpi ? tpiIndices : ipiIndices;
        Integer same = known.get(ByteBuffer.wrap(record));
        if (same != null) {
            return same;
        }
        records.add(record);
        int index = FIRST_INDEX + records.size() - 1;
        known.put(ByteBuffer.wrap(record), index);
        return index;
    }
}
