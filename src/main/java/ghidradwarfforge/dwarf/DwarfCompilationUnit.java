package ghidradwarfforge.dwarf;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

/** A DWARF 5 compile unit with DWARF32 section offsets and CU-relative references. */
public final class DwarfCompilationUnit {
    private static final int DW_TAG_COMPILE_UNIT = 0x11;
    private static final int DW_FORM_ADDR = 0x01;
    private static final int DW_FORM_DATA2 = 0x05;
    private static final int DW_FORM_DATA4 = 0x06;
    private static final int DW_FORM_DATA8 = 0x07;
    private static final int DW_FORM_DATA1 = 0x0b;
    private static final int DW_FORM_FLAG = 0x0c;
    private static final int DW_FORM_SDATA = 0x0d;
    private static final int DW_FORM_STRP = 0x0e;
    private static final int DW_FORM_UDATA = 0x0f;
    private static final int DW_FORM_REF4 = 0x13;
    private static final int DW_FORM_SEC_OFFSET = 0x17;
    private static final int DW_FORM_EXPRLOC = 0x18;

    private record Field(int attribute, int form) { }
    private record Attribute(Field field, Consumer<DwarfCompilationUnit> writeValue) { }
    private record Shape(long tag, boolean children, List<Field> fields) { }
    private record Reference(int position, Die target) { }

    public static final class Die {
        private final long tag;
        private final List<Attribute> attributes = new ArrayList<>();
        private final List<Die> children = new ArrayList<>();

        private Die(long tag) {
            if (tag <= 0) throw new IllegalArgumentException("invalid DWARF tag");
            this.tag = tag;
        }

        public static Die compilationUnit() {
            return new Die(DW_TAG_COMPILE_UNIT);
        }

        public Die child(long tag) {
            if (tag == DW_TAG_COMPILE_UNIT) throw new IllegalArgumentException("nested compilation unit");
            Die die = new Die(tag);
            children.add(die);
            return die;
        }

        private void add(int attribute, int form, Consumer<DwarfCompilationUnit> writeValue) {
            if (attribute <= 0) throw new IllegalArgumentException("invalid DWARF attribute");
            for (Attribute previous : attributes) {
                if (previous.field.attribute == attribute) {
                    throw new IllegalArgumentException("duplicate DWARF attribute 0x" + Integer.toHexString(attribute));
                }
            }
            attributes.add(new Attribute(new Field(attribute, form), writeValue));
        }

        public void string(int attribute, String value) {
            Objects.requireNonNull(value);
            add(attribute, DW_FORM_STRP, unit -> unit.info.offset(unit.stringsByValue.computeIfAbsent(value, unit::intern)));
        }

        public void reference(int attribute, Die target) {
            Objects.requireNonNull(target);
            add(attribute, DW_FORM_REF4, unit -> {
                unit.references.add(new Reference(unit.info.size(), target));
                unit.info.offset(0);
            });
        }

        public void address(int attribute, long value) {
            add(attribute, DW_FORM_ADDR, unit -> unit.info.address(value));
        }

        public void flag(int attribute, boolean value) {
            add(attribute, DW_FORM_FLAG, unit -> unit.info.write(value ? 1 : 0));
        }

        public void constant(int attribute, long bits) {
            if ((bits >>> 8) == 0) add(attribute, DW_FORM_DATA1, unit -> unit.info.fixed(bits, 1));
            else if ((bits >>> 16) == 0) add(attribute, DW_FORM_DATA2, unit -> unit.info.fixed(bits, 2));
            else if ((bits >>> 32) == 0) add(attribute, DW_FORM_DATA4, unit -> unit.info.fixed(bits, 4));
            else add(attribute, DW_FORM_DATA8, unit -> unit.info.fixed(bits, 8));
        }

        public void uleb(int attribute, long bits) {
            add(attribute, DW_FORM_UDATA, unit -> unit.info.uleb(bits));
        }

        public void sleb(int attribute, long value) {
            add(attribute, DW_FORM_SDATA, unit -> unit.info.sleb(value));
        }

        public void expression(int attribute, byte[] bytes) {
            byte[] value = bytes.clone();
            add(attribute, DW_FORM_EXPRLOC, unit -> {
                unit.info.uleb(value.length);
                unit.info.writeBytes(value);
            });
        }

        public void sectionOffset(int attribute, String sectionName, long offset) {
            add(attribute, DW_FORM_SEC_OFFSET, unit -> {
                byte[] section = unit.sections.get(sectionName);
                if (section == null || offset < 0 || offset >= section.length) {
                    throw new IllegalArgumentException("offset outside " + sectionName);
                }
                unit.info.offset(offset);
            });
        }
    }

    private final DwarfOutput info;
    private final DwarfOutput abbreviations;
    private final DwarfOutput strings;
    private final Map<String, byte[]> sections;
    private final Map<String, Integer> stringsByValue = new HashMap<>();
    private final Map<Shape, Integer> abbreviationCodes = new HashMap<>();
    private final Map<Die, Integer> offsets = new IdentityHashMap<>();
    private final List<Reference> references = new ArrayList<>();
    private final BooleanSupplier cancelled;

    private DwarfCompilationUnit(int addressBytes, ByteOrder order, Map<String, byte[]> sections,
            BooleanSupplier cancelled) {
        info = new DwarfOutput(addressBytes, order);
        abbreviations = new DwarfOutput(addressBytes, order);
        strings = new DwarfOutput(addressBytes, order);
        this.sections = sections;
        this.cancelled = Objects.requireNonNull(cancelled);
    }

    /** Serialize at final target addresses. Only CU references need a second pass. */
    public static Map<String, byte[]> write(Die root, int addressBytes, ByteOrder order,
            Map<String, byte[]> supplemental, BooleanSupplier cancelled) {
        if (root.tag != DW_TAG_COMPILE_UNIT) throw new IllegalArgumentException("expected compilation unit");
        var unit = new DwarfCompilationUnit(addressBytes, order, supplemental, cancelled);
        unit.info.offset(0);
        unit.info.fixed(5, 2);
        unit.info.write(1); // DW_UT_compile
        unit.info.write(addressBytes);
        unit.info.offset(0); // Abbreviation table starts at section offset zero.
        unit.emit(root);
        unit.abbreviations.uleb(0);

        byte[] info = unit.info.toByteArray();
        var patch = ByteBuffer.wrap(info).order(order);
        patch.putInt(0, info.length - Integer.BYTES);
        for (Reference reference : unit.references) {
            unit.checkCancelled();
            Integer offset = unit.offsets.get(reference.target);
            if (offset == null) throw new IllegalArgumentException("DIE reference outside compilation unit");
            patch.putInt(reference.position, offset);
        }
        var result = new LinkedHashMap<String, byte[]>();
        result.put(".debug_info", info);
        result.put(".debug_abbrev", unit.abbreviations.toByteArray());
        result.put(".debug_str", unit.strings.toByteArray());
        for (var entry : supplemental.entrySet()) {
            if (result.putIfAbsent(entry.getKey(), entry.getValue()) != null) {
                throw new IllegalArgumentException("duplicate section " + entry.getKey());
            }
        }
        return result;
    }

    private void emit(Die root) {
        // Namespace and lexical scope depth come from the input program.
        var stack = new ArrayDeque<Iterator<Die>>();
        Die die = root;
        while (true) {
            checkCancelled();
            offsets.put(die, info.size());
            var shape = new Shape(die.tag, !die.children.isEmpty(),
                die.attributes.stream().map(Attribute::field).toList());
            info.uleb(abbreviationCodes.computeIfAbsent(shape, this::abbreviation));
            for (Attribute attribute : die.attributes) attribute.writeValue.accept(this);
            if (shape.children) stack.push(die.children.iterator());
            while (!stack.isEmpty() && !stack.peek().hasNext()) {
                info.uleb(0);
                stack.pop();
            }
            if (stack.isEmpty()) return;
            die = stack.peek().next();
        }
    }

    private int abbreviation(Shape shape) {
        int code = abbreviationCodes.size() + 1;
        abbreviations.uleb(code);
        abbreviations.uleb(shape.tag);
        abbreviations.write(shape.children ? 1 : 0);
        for (Field field : shape.fields) {
            abbreviations.uleb(field.attribute);
            abbreviations.uleb(field.form);
        }
        abbreviations.uleb(0);
        abbreviations.uleb(0);
        return code;
    }

    private int intern(String value) {
        int offset = strings.size();
        strings.writeBytes(DwarfOutput.stringBytes(value));
        strings.write(0);
        return offset;
    }

    private void checkCancelled() {
        if (cancelled.getAsBoolean()) throw new CancellationException("DWARF emission cancelled");
    }
}
