package ghidradwarfforge.dwarf;

import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_BIT_SIZE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_BYTE_SIZE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DECLARATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CALLING_CONVENTION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_CONST_VALUE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_COUNT;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DATA_BIT_OFFSET;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_DATA_MEMBER_LOCATION;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_ENCODING;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_NAME;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_PROTOTYPED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_AT_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_ARRAY_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_ATOMIC_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_BASE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_CONST_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_ENUMERATION_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_ENUMERATOR;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_FORMAL_PARAMETER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_MEMBER;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_POINTER_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_REFERENCE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_RESTRICT_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_RVALUE_REFERENCE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_STRUCTURE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBRANGE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBROUTINE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_TYPEDEF;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNION_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNSPECIFIED_PARAMETERS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_UNSPECIFIED_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_TAG_VOLATILE_TYPE;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_ADDRESS;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_BOOLEAN;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_FLOAT;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_SIGNED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_SIGNED_CHAR;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_UNSIGNED;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_UNSIGNED_CHAR;
import static ghidradwarfforge.encoding.DwarfConstants.DW_ATE_UTF;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NORMAL;
import static ghidradwarfforge.encoding.DwarfConstants.DW_CC_NOCALL;

import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.AggregateType;
import ghidradwarfforge.types.TypeGraph.ArrayType;
import ghidradwarfforge.types.TypeGraph.BaseType;
import ghidradwarfforge.types.TypeGraph.EnumType;
import ghidradwarfforge.types.TypeGraph.IndirectionType;
import ghidradwarfforge.types.TypeGraph.OpaqueType;
import ghidradwarfforge.types.TypeGraph.QualifiedType;
import ghidradwarfforge.types.TypeGraph.SubroutineType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.types.TypeGraph.TypedefType;
import ghidradwarfforge.types.TypeGraph.VoidType;

/** Allocates each non-void type DIE before wiring references, including recursive types. */
final class DwarfTypeDies {
    private record AllocatedType(Die primary, List<Die> related) {
    }

    private final TypeGraph graph;
    private final Map<String, AllocatedType> allocated = new LinkedHashMap<>();

    DwarfTypeDies(Die unit, TypeGraph graph, Map<String, Die> classTypes) {
        this.graph = graph;
        for (TypeNode node : graph.nodes()) {
            if (node instanceof VoidType) {
                continue;
            }
            List<Die> related = new ArrayList<>();
            Die primary;
            if (node instanceof QualifiedType qualified) {
                for (TypeGraph.Qualifier qualifier : qualified.qualifiers()) {
                    related.add(unit.child(qualifierTag(qualifier)));
                }
                primary = related.get(0);
            }
            else {
                primary = classTypes.get(node.key());
                if (primary == null) primary = unit.child(typeTag(node));
                if (node instanceof ArrayType) {
                    related.add(primary.child(DW_TAG_SUBRANGE_TYPE));
                }
                else if (node instanceof EnumType enumeration) {
                    for (int index = 0; index < enumeration.values().size(); index++) {
                        related.add(primary.child(DW_TAG_ENUMERATOR));
                    }
                }
                else if (node instanceof AggregateType aggregate) {
                    for (int index = 0; index < aggregate.members().size(); index++) {
                        related.add(primary.child(DW_TAG_MEMBER));
                    }
                }
                else if (node instanceof SubroutineType subroutine) {
                    for (int index = 0; index < subroutine.parameters().size(); index++) {
                        related.add(primary.child(DW_TAG_FORMAL_PARAMETER));
                    }
                    if (subroutine.variadic()) {
                        related.add(primary.child(DW_TAG_UNSPECIFIED_PARAMETERS));
                    }
                }
            }
            allocated.put(node.key(), new AllocatedType(primary, List.copyOf(related)));
        }
    }

    Map<String, List<TypeRef>> populate(ByteOrder byteOrder, Runnable checkCancelled) {
        Map<String, List<TypeRef>> represented = new LinkedHashMap<>();
        for (TypeNode node : graph.nodes()) {
            checkCancelled.run();
            if (node instanceof VoidType) {
                // Void is represented by deliberately absent DW_AT_type, never a DIE.
                represented.put(node.key(), List.of());
                continue;
            }
            AllocatedType allocation = Objects.requireNonNull(allocated.get(node.key()),
                "allocated type " + node.key());
            Die die = allocation.primary();
            if (node instanceof BaseType base) {
                die.string(DW_AT_NAME, base.name());
                die.constant(DW_AT_BYTE_SIZE, base.byteSize());
                die.constant(DW_AT_ENCODING, baseEncoding(base.encoding()));
            }
            else if (node instanceof IndirectionType indirection) {
                die.constant(DW_AT_BYTE_SIZE, indirection.byteSize());
                addReference(die, indirection.target());
            }
            else if (node instanceof QualifiedType qualified) {
                for (int index = 0; index < allocation.related().size(); index++) {
                    Die target = index + 1 < allocation.related().size()
                        ? allocation.related().get(index + 1) : typeDie(qualified.target());
                    if (target != null) {
                        allocation.related().get(index).reference(DW_AT_TYPE, target);
                    }
                }
            }
            else if (node instanceof ArrayType array) {
                addReference(die, array.element());
                if (array.byteSize() > 0) {
                    die.constant(DW_AT_BYTE_SIZE, array.byteSize());
                }
                allocation.related().get(0).constant(DW_AT_COUNT, array.elementCount());
            }
            else if (node instanceof TypedefType typedef) {
                die.string(DW_AT_NAME, typedef.name());
                addReference(die, typedef.target());
            }
            else if (node instanceof EnumType enumeration) {
                die.string(DW_AT_NAME, enumeration.name());
                die.constant(DW_AT_BYTE_SIZE, enumeration.byteSize());
                die.constant(DW_AT_ENCODING, enumeration.signed() ? DW_ATE_SIGNED : DW_ATE_UNSIGNED);
                for (int index = 0; index < enumeration.values().size(); index++) {
                    TypeGraph.Enumerator value = enumeration.values().get(index);
                    Die valueDie = allocation.related().get(index);
                    valueDie.string(DW_AT_NAME, value.name());
                    if (enumeration.signed()) {
                        valueDie.sleb(DW_AT_CONST_VALUE, value.value());
                    }
                    else {
                        valueDie.constant(DW_AT_CONST_VALUE, value.value());
                    }
                }
            }
            else if (node instanceof AggregateType aggregate) {
                die.string(DW_AT_NAME, aggregate.name());
                if (aggregate.declaration()) {
                    // As GCC writes struct S; GDB then calls the type incomplete.
                    die.flag(DW_AT_DECLARATION, true);
                }
                if (aggregate.byteSize() > 0) {
                    die.constant(DW_AT_BYTE_SIZE, aggregate.byteSize());
                }
                for (int index = 0; index < aggregate.members().size(); index++) {
                    TypeGraph.Member member = aggregate.members().get(index);
                    Die memberDie = allocation.related().get(index);
                    memberDie.string(DW_AT_NAME, member.name());
                    addReference(memberDie, member.type());
                    if (member.bitSize() > 0) {
                        memberDie.constant(DW_AT_BIT_SIZE, member.bitSize());
                        memberDie.uleb(DW_AT_DATA_BIT_OFFSET, dataBitOffset(member, byteOrder));
                    }
                    else {
                        memberDie.constant(DW_AT_DATA_MEMBER_LOCATION, member.byteOffset());
                    }
                }
            }
            else if (node instanceof SubroutineType subroutine) {
                die.string(DW_AT_NAME, subroutine.name());
                if (knownCallingConvention(subroutine.callingConvention()) || subroutine.debuggerCallsDisabled()) {
                    die.constant(DW_AT_CALLING_CONVENTION, subroutine.debuggerCallsDisabled() ? DW_CC_NOCALL : DW_CC_NORMAL);
                }
                die.flag(DW_AT_PROTOTYPED, true);
                addReference(die, subroutine.returnType());
                for (int index = 0; index < subroutine.parameters().size(); index++) {
                    TypeGraph.Parameter parameter = subroutine.parameters().get(index);
                    Die parameterDie = allocation.related().get(index);
                    if (!parameter.name().isBlank()) {
                        parameterDie.string(DW_AT_NAME, parameter.name());
                    }
                    addReference(parameterDie,
                        parameter.type());
                }
            }
            else if (node instanceof OpaqueType opaque) {
                die.string(DW_AT_NAME, opaque.name());
            }
            // All semantic edges in this node's branch have succeeded, including
            // implicit void edges. Preserve repeated member/parameter references.
            represented.put(node.key(), node.references());
        }
        return represented;
    }

    private static long typeTag(TypeNode node) {
        if (node instanceof BaseType) {
            return DW_TAG_BASE_TYPE;
        }
        if (node instanceof IndirectionType indirection) {
            return switch (indirection.kind()) {
                case POINTER -> DW_TAG_POINTER_TYPE;
                case LVALUE_REFERENCE -> DW_TAG_REFERENCE_TYPE;
                case RVALUE_REFERENCE -> DW_TAG_RVALUE_REFERENCE_TYPE;
            };
        }
        if (node instanceof ArrayType) {
            return DW_TAG_ARRAY_TYPE;
        }
        if (node instanceof TypedefType) {
            return DW_TAG_TYPEDEF;
        }
        if (node instanceof EnumType) {
            return DW_TAG_ENUMERATION_TYPE;
        }
        if (node instanceof AggregateType aggregate) {
            return aggregate.kind() == TypeGraph.AggregateKind.STRUCTURE
                ? DW_TAG_STRUCTURE_TYPE : DW_TAG_UNION_TYPE;
        }
        if (node instanceof SubroutineType) {
            return DW_TAG_SUBROUTINE_TYPE;
        }
        if (node instanceof OpaqueType) {
            return DW_TAG_UNSPECIFIED_TYPE;
        }
        throw new IllegalArgumentException("unsupported type node " + node.getClass());
    }

    private static long qualifierTag(TypeGraph.Qualifier qualifier) {
        return switch (qualifier) {
            case ATOMIC -> DW_TAG_ATOMIC_TYPE;
            case CONST -> DW_TAG_CONST_TYPE;
            case RESTRICT -> DW_TAG_RESTRICT_TYPE;
            case VOLATILE -> DW_TAG_VOLATILE_TYPE;
        };
    }

    private static long baseEncoding(TypeGraph.BaseEncoding encoding) {
        return switch (encoding) {
            case ADDRESS -> DW_ATE_ADDRESS;
            case BOOLEAN -> DW_ATE_BOOLEAN;
            case FLOAT -> DW_ATE_FLOAT;
            case SIGNED -> DW_ATE_SIGNED;
            case SIGNED_CHAR -> DW_ATE_SIGNED_CHAR;
            case UNSIGNED -> DW_ATE_UNSIGNED;
            case UNSIGNED_CHAR -> DW_ATE_UNSIGNED_CHAR;
            case UTF -> DW_ATE_UTF;
        };
    }

    static boolean knownCallingConvention(String callingConvention) {
        return callingConvention != null && !callingConvention.isBlank() &&
            !callingConvention.equals("unknown");
    }

    private static long dataBitOffset(TypeGraph.Member member,
            ByteOrder byteOrder) {
        long memberStart = Math.multiplyExact(member.byteOffset(), 8L);
        if (byteOrder == ByteOrder.LITTLE_ENDIAN) {
            return Math.addExact(memberStart, member.storageBitOffset());
        }
        long storageBits = Math.multiplyExact(member.storageByteSize(), 8L);
        long fromHighEnd = Math.addExact(member.storageBitOffset(), member.bitSize());
        if (fromHighEnd > storageBits) {
            throw new IllegalArgumentException("bit field exceeds its component storage");
        }
        return Math.addExact(memberStart, storageBits - fromHighEnd);
    }

    void addReference(Die owner, TypeRef reference) {
        Die target = typeDie(reference);
        if (target != null) {
            owner.reference(DW_AT_TYPE, target);
        }
    }

    private Die typeDie(TypeRef reference) {
        TypeNode targetNode = graph.lookup(reference.key());
        if (targetNode == null) {
            throw new IllegalArgumentException("missing referenced type " + reference.key());
        }
        if (targetNode instanceof VoidType) {
            return null;
        }
        AllocatedType target = allocated.get(reference.key());
        if (target == null) {
            throw new IllegalArgumentException("unallocated referenced type " + reference.key());
        }
        return target.primary();
    }

    void emitFormatterAliases(Die unit, Map<String, String> formatterAliases, Runnable checkCancelled) {
        for (var witness : formatterAliases.entrySet()) {
            checkCancelled.run();
            var canonical = allocated.get(witness.getKey());
            if (canonical == null) {
                throw new IllegalArgumentException("missing or conflicting formatter canonical type witness");
            }
            Die alias = unit.child(DW_TAG_TYPEDEF);
            alias.string(DW_AT_NAME, witness.getValue());
            alias.reference(DW_AT_TYPE, canonical.primary());
        }
    }
}
