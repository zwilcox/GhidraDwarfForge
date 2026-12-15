package ghidradwarfforge.pdbmodel;

import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.targets.MsvcClassHierarchy;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Builds the PDB writer's types from a program's {@link ProgramTypeModel}.
 *
 * <p>Each node of the type graph becomes one PDB type with the same key, in graph order, so
 * the writer's record order follows the graph's and the output is deterministic. Each
 * function signature becomes a procedure type; signatures with the same return type,
 * parameters, variadic flag and convention share a key.
 *
 * <p>Where CodeView cannot express a node exactly, the mapper keeps its name and size:
 * <ul>
 * <li>a pointer that is not 4 or 8 bytes, or an enum that is not 1, 2, 4 or 8 bytes,
 * becomes an opaque type;
 * <li>the atomic qualifier is dropped;
 * <li>a floating type whose value is narrower than its storage, such as an x87 extended
 * value padded to 12 or 16 bytes, becomes an opaque type of its full size, so an array of it
 * keeps its stride: CodeView's 80-bit type is 10 bytes, and its 128-bit type would read the
 * value as a different format;
 * <li>a bit field is placed in a storage unit the size of its declared type, as compilers
 * place it, when it fits in one; otherwise it keeps Ghidra's storage bytes.
 * </ul>
 * A function's calling convention is recorded only when Ghidra marks it as different from the
 * program's default; otherwise the procedure uses the default convention code.
 */
public final class PdbTypeMapper {
    /** The prefix of the keys given to function signatures; a counter follows it. */
    static final String SIGNATURE = "pdb-signature:";

    private PdbTypeMapper() {
    }

    /**
     * The mapped types, and the procedure type key for each function signature.
     *
     * @param types the types, ready for {@code PdbContent}
     * @param signatures each function's procedure type key, by function
     */
    public record Mapping(PdbTypes types, Map<ProgramTypeModel.FunctionSignature, String> signatures) {
        public Mapping {
            signatures = Map.copyOf(signatures);
        }

        /** The key of a function's procedure type. */
        public String functionType(ProgramTypeModel.FunctionSignature function) {
            String key = signatures.get(function);
            if (key == null) {
                throw new IllegalArgumentException("not a function of the mapped model: " + function.name());
            }
            return key;
        }
    }

    public static Mapping map(ProgramTypeModel model) {
        return map(model, false, "");
    }

    /** Preserve the exact resolved convention when the target assigns different ABIs to these names. */
    public static Mapping map(ProgramTypeModel model, boolean distinguishNamedConventions, String compilerDefault) {
        return map(model, distinguishNamedConventions, compilerDefault, List.of());
    }

    public static Mapping map(ProgramTypeModel model, boolean distinguishNamedConventions, String compilerDefault,
            List<MsvcClassHierarchy> classLayouts) {
        TypeGraph graph = model.types();
        var classes = new PdbClassLayouts(model, classLayouts);
        var memberFunctions = classes.members(model);
        List<PdbTypes.Type> types = new ArrayList<>();
        Set<String> keys = new HashSet<>();
        for (TypeGraph.TypeNode node : graph.nodes()) {
            types.add(type(graph, node, distinguishNamedConventions, compilerDefault));
            keys.add(node.key());
        }
        Map<List<Object>, String> shared = new LinkedHashMap<>();
        Map<ProgramTypeModel.FunctionSignature, String> signatures = new LinkedHashMap<>();
        int next = 0;
        for (ProgramTypeModel.FunctionSignature function : model.functions()) {
            String returnType = function.returnType().key();
            List<String> parameters = parameters(function.parameters());
            PdbTypes.CallingConvention convention =
                convention(function.callingConvention(), function.nonDefaultCallingConvention(),
                    distinguishNamedConventions, compilerDefault);
            // Ghidra can label the receiver-bearing signature __thiscall even on a unified PE ABI.
            PdbTypes.CallingConvention memberConvention =
                !distinguishNamedConventions && convention == PdbTypes.CallingConvention.THISCALL
                    ? PdbTypes.CallingConvention.DEFAULT : convention;
            String memberKey = memberFunctions.add(function, graph, memberConvention, types, keys);
            if (memberKey != null) {
                signatures.put(function, memberKey);
                continue;
            }
            List<Object> shape = List.of(returnType, parameters, function.variadic(), convention);
            String key = shared.get(shape);
            if (key == null) {
                do {
                    key = SIGNATURE + next++;
                } while (keys.contains(key));
                shared.put(shape, key);
                types.add(new PdbTypes.Procedure(key, returnType, parameters, function.variadic(), convention));
            }
            signatures.put(function, key);
        }
        if (!classLayouts.isEmpty()) {
            types.replaceAll(type -> type instanceof PdbTypes.Aggregate aggregate ?
                classes.apply(aggregate, memberFunctions.forClass(aggregate.key())) : type);
        }
        return new Mapping(new PdbTypes(types), signatures);
    }

    private static PdbTypes.Type type(TypeGraph graph, TypeGraph.TypeNode node,
            boolean distinguishNamedConventions, String compilerDefault) {
        String key = node.key();
        return switch (node) {
            case TypeGraph.VoidType ignored -> new PdbTypes.Void(key);
            case TypeGraph.BaseType base -> base.valueByteSize() == base.byteSize()
                ? new PdbTypes.Base(key, base.name(), base.byteSize(), encoding(base.encoding()))
                : new PdbTypes.Opaque(key, base.name(), base.byteSize());
            case TypeGraph.IndirectionType pointer -> pointer.byteSize() == 4 || pointer.byteSize() == 8
                ? new PdbTypes.Pointer(key, pointer.byteSize(), kind(pointer.kind()), pointer.target().key())
                : new PdbTypes.Opaque(key, pointer.name(), pointer.byteSize());
            case TypeGraph.QualifiedType qualified -> new PdbTypes.Qualified(key,
                qualified.qualifiers().contains(TypeGraph.Qualifier.CONST),
                qualified.qualifiers().contains(TypeGraph.Qualifier.VOLATILE),
                qualified.qualifiers().contains(TypeGraph.Qualifier.RESTRICT), qualified.target().key());
            case TypeGraph.ArrayType array -> new PdbTypes.Array(key, array.byteSize(), array.element().key(),
                array.elementCount());
            case TypeGraph.TypedefType typedef -> new PdbTypes.Typedef(key, typedef.name(), typedef.target().key());
            case TypeGraph.EnumType enumeration -> enumeration(enumeration);
            case TypeGraph.AggregateType aggregate -> new PdbTypes.Aggregate(key, aggregate.name(),
                aggregate.byteSize(), aggregate.kind() == TypeGraph.AggregateKind.UNION, false,
                aggregate.members().stream().map(member -> member(graph, member)).toList(), null,
                aggregate.declaration());
            case TypeGraph.SubroutineType function -> new PdbTypes.Procedure(key, function.returnType().key(),
                parameters(function.parameters()), function.variadic(),
                convention(function.callingConvention(), function.nonDefaultCallingConvention(),
                    distinguishNamedConventions, compilerDefault));
            case TypeGraph.OpaqueType opaque -> new PdbTypes.Opaque(key, opaque.name(), opaque.byteSize());
        };
    }

    private static PdbTypes.Type enumeration(TypeGraph.EnumType enumeration) {
        long size = enumeration.byteSize();
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            return new PdbTypes.Opaque(enumeration.key(), enumeration.name(), size);
        }
        return new PdbTypes.Enum(enumeration.key(), enumeration.name(), size, enumeration.signed(), false,
            enumeration.values().stream().map(value -> new PdbTypes.Enumerator(value.name(), value.value())).toList());
    }

    /**
     * A member. A bit field moves to the storage unit of its declared type's size that holds
     * all of its bits, which is where compilers put it and what a debugger reads.
     */
    static PdbTypes.Member member(TypeGraph graph, TypeGraph.Member member) {
        String type = member.type().key();
        if (member.bitSize() == 0) {
            return new PdbTypes.Member(member.name(), type, member.byteOffset());
        }
        long first = 8 * member.byteOffset() + member.storageBitOffset();
        long unit = graph.valueByteSize(member.type());
        if (unit > 0 && unit <= 8) {
            long offset = first / (8 * unit) * unit;
            long position = first - 8 * offset;
            if (position + member.bitSize() <= 8 * unit) {
                return new PdbTypes.Member(member.name(), type, offset, member.bitSize(), (int) position);
            }
        }
        return new PdbTypes.Member(member.name(), type, member.byteOffset(), member.bitSize(),
            member.storageBitOffset());
    }

    /** The declared parameters; a hidden return-storage pointer is not one. */
    private static List<String> parameters(List<TypeGraph.Parameter> parameters) {
        return parameters.stream().filter(parameter -> !parameter.returnStorage())
            .map(parameter -> parameter.type().key()).toList();
    }

    private static PdbTypes.CallingConvention convention(String name, boolean nonDefault,
            boolean distinguishNamedConventions, String compilerDefault) {
        if (distinguishNamedConventions && name.equals("default")) {
            return convention(compilerDefault, true);
        }
        return convention(name, distinguishNamedConventions || nonDefault);
    }

    static PdbTypes.CallingConvention convention(String name, boolean nonDefault) {
        if (!nonDefault) {
            return PdbTypes.CallingConvention.DEFAULT;
        }
        return switch (name) {
            case "__cdecl" -> PdbTypes.CallingConvention.CDECL;
            case "__stdcall" -> PdbTypes.CallingConvention.STDCALL;
            case "__fastcall" -> PdbTypes.CallingConvention.FASTCALL;
            case "__thiscall" -> PdbTypes.CallingConvention.THISCALL;
            case "__vectorcall" -> PdbTypes.CallingConvention.VECTORCALL;
            default -> PdbTypes.CallingConvention.DEFAULT;
        };
    }

    private static PdbTypes.Encoding encoding(TypeGraph.BaseEncoding encoding) {
        return switch (encoding) {
            case ADDRESS -> PdbTypes.Encoding.ADDRESS;
            case BOOLEAN -> PdbTypes.Encoding.BOOLEAN;
            case FLOAT -> PdbTypes.Encoding.FLOAT;
            case SIGNED -> PdbTypes.Encoding.SIGNED;
            case SIGNED_CHAR -> PdbTypes.Encoding.SIGNED_CHAR;
            case UNSIGNED -> PdbTypes.Encoding.UNSIGNED;
            case UNSIGNED_CHAR -> PdbTypes.Encoding.UNSIGNED_CHAR;
            case UTF -> PdbTypes.Encoding.CHARACTER;
        };
    }

    private static PdbTypes.PointerKind kind(TypeGraph.IndirectionKind kind) {
        return switch (kind) {
            case POINTER -> PdbTypes.PointerKind.POINTER;
            case LVALUE_REFERENCE -> PdbTypes.PointerKind.LVALUE_REFERENCE;
            case RVALUE_REFERENCE -> PdbTypes.PointerKind.RVALUE_REFERENCE;
        };
    }
}
