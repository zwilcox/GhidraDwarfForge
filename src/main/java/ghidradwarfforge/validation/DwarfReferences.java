package ghidradwarfforge.validation;

import static ghidradwarfforge.encoding.DwarfConstants.*;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Check references after every unit is decoded, including forward references and DWARF 4 type units. */
final class DwarfReferences {
    private static final int SIBLING = 0x01, ABSTRACT_ORIGIN = 0x31;
    /** Operations share the pending list with attributes, numbered above every attribute code. */
    private static final int OPERATION = 1 << 20;
    private static final int INLINED_SUBROUTINE = 0x1d, GNU_CALL_SITE = 0x4109, GNU_CALL_SITE_PARAMETER = 0x410a;
    private static final Set<Integer> TYPE_TAGS = Set.of(
        0x01, 0x02, 0x04, 0x0f, 0x10, 0x12, 0x13, 0x15, 0x16, 0x17, 0x1f, 0x20, 0x21, 0x24, 0x26,
        0x29, 0x2d, 0x31, 0x35, 0x37, 0x38, 0x3b, 0x40, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x4b);

    enum Section {
        INFO(".debug_info"), TYPES(".debug_types");
        final String name;
        Section(String name) { this.name = name; }
    }

    private record Entry(Section section, long offset) {}
    private record Reference(int attribute, int sourceTag, Entry target, long signature) {}
    private final Map<Entry, Integer> tags = new HashMap<>();
    private final Map<Long, Entry> signatures = new HashMap<>();
    private final ArrayList<Reference> pending = new ArrayList<>();
    private long count;

    void unit(Section section, DwarfUnitHeader unit) {
        if (unit.typeDie() >= 0) {
            var target = new Entry(section, unit.typeDie());
            signatures.putIfAbsent(unit.signature(), target);
            pending.add(new Reference(DW_AT_TYPE, 0, target, 0));
        }
    }

    void entry(Section section, DwarfUnitHeader unit, int offset, int tag, Map<Integer, DwarfValue> attributes)
            throws IOException {
        tags.put(new Entry(section, offset), tag);
        for (var attribute : attributes.entrySet()) {
            int name = attribute.getKey();
            var value = attribute.getValue();
            Entry target;
            if (value.unitReference()) {
                long relative = value.value();
                unit.entries().require(relative >= 0 && relative < unit.entries().end() - unit.offset(),
                    "reference outside its CU");
                target = new Entry(section, unit.offset() + relative);
            }
            else if (value.form() == DwarfValue.REF_ADDR) {
                target = new Entry(Section.INFO, value.value());
            }
            else if (value.form() == DwarfValue.REF_SIG8) {
                target = null;
            }
            else {
                if (requiresTarget(name)) throw new IOException(attributeName(name) + " lacks a resolvable reference");
                continue;
            }
            pending.add(new Reference(name, tag, target, value.value()));
            count++;
        }
    }

    /** A DIE named inside an expression, by an offset in its unit or in .debug_info. */
    void expression(Section section, DwarfUnitHeader unit, int operation, long offset, boolean unitRelative)
            throws IOException {
        Entry target;
        if (unitRelative) {
            unit.entries().require(offset >= 0 && offset < unit.entries().end() - unit.offset(), "reference outside its CU");
            target = new Entry(section, unit.offset() + offset);
        }
        else target = new Entry(Section.INFO, offset);
        pending.add(new Reference(OPERATION + operation, 0, target, 0));
    }

    long verify() throws IOException {
        for (var reference : pending) {
            var target = reference.target();
            if (target == null) {
                target = signatures.get(reference.signature());
                if (target == null) {
                    throw new IOException(attributeName(reference.attribute()) + " references unknown type signature 0x" +
                        Long.toHexString(reference.signature()));
                }
            }
            String location = target.section().name + "+0x" + Long.toHexString(target.offset());
            Integer tag = tags.get(target);
            if (tag == null) throw new IOException(attributeName(reference.attribute()) + " target " + location + " is not a DIE boundary");
            boolean valid = reference.attribute() >= OPERATION ? switch (reference.attribute() - OPERATION) {
                case 0xfa -> tag == DW_TAG_FORMAL_PARAMETER; // DW_OP_GNU_parameter_ref
                // Typed operations name a base type.
                case 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xf4, 0xf5, 0xf6, 0xf7, 0xf9 -> tag == DW_TAG_BASE_TYPE;
                default -> tag != 0;
            } : switch (reference.attribute()) {
                case DW_AT_TYPE, DW_AT_CONTAINING_TYPE -> TYPE_TAGS.contains(tag);
                case DW_AT_CALL_PARAMETER -> tag == DW_TAG_FORMAL_PARAMETER;
                case DW_AT_CALL_ORIGIN -> tag == DW_TAG_SUBPROGRAM;
                // GCC DWARF 4 and Clang (also with -gdwarf-5) describe a static data
                // member declaration with DW_TAG_member and its definition with DW_TAG_variable.
                case DW_AT_SPECIFICATION -> reference.sourceTag() == tag ||
                    (reference.sourceTag() == DW_TAG_VARIABLE && tag == DW_TAG_MEMBER);
                case ABSTRACT_ORIGIN -> switch (reference.sourceTag()) {
                    case INLINED_SUBROUTINE, GNU_CALL_SITE -> tag == DW_TAG_SUBPROGRAM;
                    // Before DWARF 5 GCC used abstract_origin for call_parameter.
                    case GNU_CALL_SITE_PARAMETER -> tag == DW_TAG_FORMAL_PARAMETER;
                    default -> reference.sourceTag() == tag;
                };
                case SIBLING -> true;
                default -> tag != 0;
            };
            if (!valid) {
                String tagName = tag == 0x41 ? "DW_TAG_type_unit" : "DW_TAG 0x" + Integer.toHexString(tag);
                if (reference.attribute() == ABSTRACT_ORIGIN || reference.attribute() == DW_AT_SPECIFICATION) {
                    throw new IOException(attributeName(reference.attribute()) + " on DW_TAG 0x" +
                        Integer.toHexString(reference.sourceTag()) + " refers to incompatible " + tagName + " at " + location);
                }
                throw new IOException(attributeName(reference.attribute()) + " refers to " + tagName + " at " + location);
            }
        }
        return count;
    }

    private static boolean requiresTarget(int attribute) {
        return switch (attribute) {
            case DW_AT_TYPE, DW_AT_CONTAINING_TYPE, DW_AT_CALL_ORIGIN, DW_AT_CALL_PARAMETER, DW_AT_SPECIFICATION,
                ABSTRACT_ORIGIN -> true;
            default -> false;
        };
    }

    private static String attributeName(int attribute) {
        if (attribute >= OPERATION) {
            return switch (attribute - OPERATION) {
                case 0x98 -> "DW_OP_call2";
                case 0x99 -> "DW_OP_call4";
                case 0x9a -> "DW_OP_call_ref";
                case 0xa0 -> "DW_OP_implicit_pointer";
                case 0xa8 -> "DW_OP_convert";
                case 0xf2 -> "DW_OP_GNU_implicit_pointer";
                case 0xfa -> "DW_OP_GNU_parameter_ref";
                default -> "DW_OP 0x" + Integer.toHexString(attribute - OPERATION);
            };
        }
        return switch (attribute) {
            case SIBLING -> "DW_AT_sibling";
            case DW_AT_TYPE -> "DW_AT_type";
            case DW_AT_CONTAINING_TYPE -> "DW_AT_containing_type";
            case DW_AT_CALL_ORIGIN -> "DW_AT_call_origin";
            case DW_AT_CALL_PARAMETER -> "DW_AT_call_parameter";
            case DW_AT_SPECIFICATION -> "DW_AT_specification";
            case ABSTRACT_ORIGIN -> "DW_AT_abstract_origin";
            default -> "DW_AT 0x" + Integer.toHexString(attribute);
        };
    }
}
