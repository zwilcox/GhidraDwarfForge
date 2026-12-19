package ghidradwarfforge;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.BitFieldDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.Composite;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.Dynamic;
import ghidra.program.model.data.Enum;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.ParameterDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.data.Union;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WideChar16DataType;
import ghidra.program.model.data.WideChar32DataType;
import ghidra.program.model.data.WideCharDataType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.util.UniversalID;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.AggregateKind;
import ghidradwarfforge.types.TypeGraph.AggregateType;
import ghidradwarfforge.types.TypeGraph.ArrayType;
import ghidradwarfforge.types.TypeGraph.BaseEncoding;
import ghidradwarfforge.types.TypeGraph.BaseType;
import ghidradwarfforge.types.TypeGraph.EnumType;
import ghidradwarfforge.types.TypeGraph.Enumerator;
import ghidradwarfforge.types.TypeGraph.IndirectionKind;
import ghidradwarfforge.types.TypeGraph.IndirectionType;
import ghidradwarfforge.types.TypeGraph.Member;
import ghidradwarfforge.types.TypeGraph.OpaqueType;
import ghidradwarfforge.types.TypeGraph.SubroutineType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.types.TypeGraph.TypedefType;
import ghidradwarfforge.types.TypeGraph.VoidType;

/** Interns Ghidra data types and resolves recursive references after all roots are known. */
final class GhidraDataTypes {
    private final Program program;
    private final Consumer<String> diagnostic;
    private final IdentityHashMap<DataType, String> keys = new IdentityHashMap<>();
    private final Map<String, DataType> owners = new LinkedHashMap<>();
    private final Map<String, TypeNode> nodes = new LinkedHashMap<>();
    private final ArrayDeque<DataType> pending = new ArrayDeque<>();

    GhidraDataTypes(Program program, Consumer<String> diagnostic) {
        this.program = program;
        this.diagnostic = diagnostic;
    }

    TypeRef reserve(DataType type) {
        if (type == null) {
            type = VoidDataType.dataType;
        }
        String existing = keys.get(type);
        if (existing != null) {
            return new TypeRef(existing);
        }
        String key = uniqueKey(type);
        keys.put(type, key);
        owners.putIfAbsent(key, type);
        pending.addLast(type);
        return new TypeRef(key);
    }

    TypeGraph finish(GhidraMmioProfile mmio, TaskMonitor monitor) throws CancelledException {
        if (mmio != null) mmio.contribute(this::qualify, nodes, monitor);
        while (!pending.isEmpty()) {
            monitor.checkCancelled();
            DataType type = pending.removeFirst();
            String key = keys.get(type);
            if (!nodes.containsKey(key)) {
                nodes.put(key, convert(key, type));
            }
        }
        return new TypeGraph(new ArrayList<>(nodes.values()));
    }

    TypeRef reserveObject(DataType type, Data data) {
        // Data's supported mutability setting excludes block/processor flags.
        // Apply it to this object's reference, never mutate the shared base type.
        TypeGraph.Qualifier qualifier = data == null ? null : data.isConstant()
            ? TypeGraph.Qualifier.CONST : data.isVolatile() ? TypeGraph.Qualifier.VOLATILE : null;
        return qualify(type, qualifier);
    }

    private TypeRef qualify(DataType type, TypeGraph.Qualifier qualifier) {
        return qualify(type, qualifier == null ? List.of() : List.of(qualifier));
    }

    private TypeRef qualify(DataType type, List<TypeGraph.Qualifier> qualifiers) {
        TypeRef base = reserve(type);
        if (qualifiers.isEmpty()) return base;
        String key = "qualified:" + String.join(":", qualifiers.stream().map(q -> q.name()).toList()) + ":" + base.key();
        nodes.putIfAbsent(key, new TypeGraph.QualifiedType(key,
            String.join(" ", qualifiers.stream().map(q -> q.name().toLowerCase(java.util.Locale.ROOT)).toList()) + " " + displayName(type),
            size(type), qualifiers, base));
        return new TypeRef(key);
    }

    private TypeRef reserveMember(DataType type, DataTypeComponent component) {
        boolean supported = java.util.Arrays.stream(component.getDataType().getSettingsDefinitions())
            .anyMatch(definition -> definition instanceof MutabilitySettingsDefinition);
        int mode = supported ? MutabilitySettingsDefinition.DEF.getChoice(component.getDefaultSettings())
            : MutabilitySettingsDefinition.NORMAL;
        TypeGraph.Qualifier qualifier = switch (mode) {
            case MutabilitySettingsDefinition.CONSTANT -> TypeGraph.Qualifier.CONST;
            case MutabilitySettingsDefinition.VOLATILE -> TypeGraph.Qualifier.VOLATILE;
            default -> null;
        };
        return qualify(type, qualifier);
    }

    private String uniqueKey(DataType type) {
        String base = stableKey(type);
        DataType owner = owners.get(base);
        if (owner == null || owner.isEquivalent(type)) {
            if (owner != null) {
                keys.put(type, base);
            }
            return base;
        }
        long managerId = type.getDataTypeManager() == null ? -1 :
            type.getDataTypeManager().getID(type);
        String qualified = base + ":manager-id:" + Long.toUnsignedString(managerId, 16);
        String candidate = qualified;
        for (int variant = 2; ; variant++) {
            DataType prior = owners.get(candidate);
            if (prior == null || prior.isEquivalent(type)) return candidate;
            if (managerId != -1 || !base.startsWith("type:")) {
                throw new IllegalStateException(
                    "cannot deterministically distinguish Ghidra type " + type.getPathName());
            }
            // A detached structural type has no persistent ID to contradict. Reserve
            // distinct layouts in extraction order and reuse each equivalent layout.
            candidate = qualified + ":variant:" + variant;
        }
    }

    private TypeNode convert(String key, DataType type) {
        String name = displayName(type);
        if (VoidDataType.isVoidDataType(type)) {
            return new VoidType(key);
        }
        if (type instanceof BooleanDataType) {
            return new BaseType(key, name, positiveSize(type), BaseEncoding.BOOLEAN);
        }
        if (type instanceof CharDataType integer) {
            return new BaseType(key, name, positiveSize(type), integer.isSigned()
                ? BaseEncoding.SIGNED_CHAR : BaseEncoding.UNSIGNED_CHAR);
        }
        if (type instanceof WideCharDataType || type instanceof WideChar16DataType ||
                type instanceof WideChar32DataType) {
            return new BaseType(key, name, positiveSize(type), BaseEncoding.UTF);
        }
        if (type instanceof AbstractIntegerDataType integer) {
            return new BaseType(key, name, positiveSize(type), integer.isSigned()
                ? BaseEncoding.SIGNED : BaseEncoding.UNSIGNED);
        }
        if (type instanceof AbstractFloatDataType) {
            // Ghidra distinguishes encoded floating payload from compiler
            // sizeof/array stride. DW_AT_byte_size describes the latter.
            return new BaseType(key, name, Math.max(1, type.getAlignedLength()), BaseEncoding.FLOAT, positiveSize(type));
        }
        if (type instanceof Pointer pointer) {
            return new IndirectionType(key, name, positiveSize(type),
                IndirectionKind.POINTER, reserve(pointer.getDataType()));
        }
        if (type instanceof Array array) {
            return new ArrayType(key, name, size(type),
                reserve(array.getDataType()), array.getNumElements());
        }
        if (type instanceof TypeDef typedef) {
            return new TypedefType(key, name, size(type),
                reserve(typedef.getDataType()));
        }
        if (type instanceof Enum enumeration) {
            List<Enumerator> values = new ArrayList<>();
            for (String valueName : enumeration.getNames()) {
                values.add(new Enumerator(valueName, enumeration.getValue(valueName)));
            }
            values.sort(Comparator.comparingLong(Enumerator::value)
                .thenComparing(Enumerator::name));
            return new EnumType(key, name, positiveSize(type), enumeration.isSigned(), values);
        }
        if (type instanceof Structure structure) {
            return aggregate(key, name, structure, AggregateKind.STRUCTURE);
        }
        if (type instanceof Union union) {
            return aggregate(key, name, union, AggregateKind.UNION);
        }
        if (type instanceof FunctionDefinition function) {
            if (function.hasNoReturn()) {
                diagnostic.accept("Function type " + type.getPathName() +
                    " no-return property omitted: DW_AT_noreturn describes subprograms; " +
                    "no validated subroutine-type mapping");
            }
            List<TypeGraph.Parameter> parameters = new ArrayList<>();
            for (ParameterDefinition parameter : function.getArguments()) {
                String parameterName = parameter.getName();
                parameters.add(new TypeGraph.Parameter(
                    parameterName == null ? "" : parameterName,
                    reserve(parameter.getDataType()), false));
            }
            String convention = function.getCallingConventionName();
            var selected = function.getCallingConvention();
            var fallback = program.getCompilerSpec().getDefaultCallingConvention();
            boolean nonDefaultConvention = selected != null && fallback != null &&
                !selected.getName().equals(fallback.getName());
            String restriction = selected == null || fallback == null ?
                "function type has no resolved calling convention" : "";
            if (nonDefaultConvention) {
                diagnostic.accept("Calling convention requires target ABI classification for function type " + name +
                    ": selected Ghidra calling convention " + selected.getName() +
                    " differs from the program default; no debugger ABI mapping is established");
            }
            if (!restriction.isEmpty()) {
                diagnostic.accept("Debugger-injected calls disabled for function type " + name + ": " + restriction);
            }
            return new SubroutineType(key, name, 0, reserve(function.getReturnType()),
                parameters, function.hasVarArgs(), convention == null ? "" : convention, restriction, nonDefaultConvention);
        }
        String reason = type instanceof Dynamic ? "dynamic-size Ghidra type" :
            Undefined.isUndefined(type) ? "undefined Ghidra type" :
            "unsupported Ghidra type class " + type.getClass().getName();
        diagnostic.accept("Type " + type.getPathName() + " retained as opaque: " + reason);
        return new OpaqueType(key, name, size(type), reason);
    }

    private AggregateType aggregate(String key, String name, Composite composite,
            AggregateKind kind) {
        List<Member> members = new ArrayList<>();
        for (DataTypeComponent component : composite.getDefinedComponents()) {
            DataType memberType = component.getDataType();
            int bitSize = 0;
            int storageBitOffset = 0;
            int storageByteSize = 0;
            if (memberType instanceof BitFieldDataType bitField) {
                memberType = bitField.getBaseDataType();
                bitSize = bitField.getBitSize();
                if (bitSize == 0) {
                    // A zero-width bit field imposes alignment; it has no
                    // readable value. Subsequent component offsets retain
                    // its layout effect without inventing an ordinary member.
                    continue;
                }
                storageBitOffset = bitField.getBitOffset();
                storageByteSize = bitField.getStorageSize();
            }
            String fieldName = component.getFieldName();
            if (fieldName == null || fieldName.isBlank()) {
                fieldName = component.getDefaultFieldName();
            }
            members.add(new Member(fieldName, reserveMember(memberType, component), component.getOffset(),
                bitSize, storageBitOffset, storageByteSize));
        }
        return new AggregateType(key, name, size(composite), kind, members, composite.isNotYetDefined());
    }

    private static String stableKey(DataType type) {
        // Generic undefined and transient ArrayDataType objects inherit IDs
        // generated by DataTypeImpl in this process. ArrayDB deliberately has
        // no universal ID. Use the structural fallback for both array forms;
        // retain the persistent IDs of named analyst/imported types.
        UniversalID id = type.getClass() == DefaultDataType.class || type instanceof Array ? null :
            type.getUniversalID();
        if (id != null) {
            return "uid:" + Long.toUnsignedString(id.getValue(), 16);
        }
        return "type:" + type.getClass().getName() + ":" + type.getPathName() +
            ":" + type.getLength();
    }

    private static String displayName(DataType type) {
        String name = type.getDisplayName();
        return name == null || name.isBlank() ? type.getClass().getSimpleName() : name;
    }

    private static long positiveSize(DataType type) {
        if (type.getLength() <= 0) {
            throw new IllegalArgumentException("type has no positive size: " +
                type.getPathName());
        }
        return type.getLength();
    }

    /**
     * The size in bytes of a type that may have none. Ghidra reports a zero-length type, such as
     * an array of no elements or a structure not yet defined, as one byte.
     */
    private static long size(DataType type) {
        if (type.isZeroLength() || type.isNotYetDefined()) {
            return 0;
        }
        DataType base = type;
        var seen = java.util.Collections.newSetFromMap(new IdentityHashMap<DataType, Boolean>());
        while (base instanceof TypeDef alias && seen.add(base) && seen.size() <= 64) {
            base = alias.getBaseDataType();
        }
        return Math.max(0, base instanceof AbstractFloatDataType ? type.getAlignedLength() : type.getLength());
    }
}
