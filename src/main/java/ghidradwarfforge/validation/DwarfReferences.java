package ghidradwarfforge.validation;

import static ghidradwarfforge.nativeapi.DwarfConstants.*;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;

/** Check references after every unit is decoded, including forward references and DWARF 4 type units. */
final class DwarfReferences {
    private static final int SIBLING = 0x01, ABSTRACT_ORIGIN = 0x31;
    private static final Set<Integer> TYPE_TAGS = Set.of(
        0x01, 0x02, 0x04, 0x0f, 0x10, 0x12, 0x13, 0x15, 0x16, 0x17, 0x1f, 0x20, 0x21, 0x24, 0x26,
        0x29, 0x2d, 0x31, 0x35, 0x37, 0x38, 0x3b, 0x40, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x4b);

    enum Section {
        INFO(".debug_info"), TYPES(".debug_types");
        final String name;
        Section(String name) { this.name = name; }
    }

    private record Entry(Section section, long offset) {}
    private record Reference(int attribute, Entry target, long signature) {}
    private final Map<Entry, Integer> tags = new HashMap<>();
    private final Map<Long, Entry> signatures = new HashMap<>();
    private final ArrayList<Reference> pending = new ArrayList<>();
    private long count;

    void unit(Section section, DwarfUnitHeader unit) {
        if (unit.typeDie() >= 0) {
            var target = new Entry(section, unit.typeDie());
            signatures.putIfAbsent(unit.signature(), target);
            pending.add(new Reference(DW_AT_TYPE, target, 0));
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
            pending.add(new Reference(name, target, value.value()));
            count++;
        }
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
            boolean valid = switch (reference.attribute()) {
                case DW_AT_TYPE, DW_AT_CONTAINING_TYPE -> TYPE_TAGS.contains(tag);
                case DW_AT_CALL_PARAMETER -> tag == DW_TAG_FORMAL_PARAMETER;
                case DW_AT_CALL_ORIGIN -> tag == DW_TAG_SUBPROGRAM;
                case SIBLING -> true;
                default -> tag != 0;
            };
            if (!valid) {
                String tagName = tag == 0x41 ? "DW_TAG_type_unit" : "DW_TAG 0x" + Integer.toHexString(tag);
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
