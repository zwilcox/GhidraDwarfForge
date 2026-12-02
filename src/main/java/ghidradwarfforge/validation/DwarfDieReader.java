package ghidradwarfforge.validation;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.LinkedHashMap;
import java.util.Map;

/** Walk one compilation or type unit in file order, including the null DIEs ending child lists. */
final class DwarfDieReader {
    private static final int COMPILE_UNIT = 0x11, PARTIAL_UNIT = 0x3c, TYPE_UNIT = 0x41, SKELETON_UNIT = 0x4a;
    private static final int CALL_SITE = 0x48, CALL_SITE_PARAMETER = 0x49;

    @FunctionalInterface
    interface Visitor {
        void entry(int sectionOffset, int depth, int tag, Map<Integer, DwarfValue> attributes) throws IOException;
    }

    static void read(DwarfUnitHeader unit, DwarfAbbreviations abbreviations, Visitor visitor) throws IOException {
        var table = abbreviations.table(unit.abbreviations());
        var entries = unit.entries();
        var parents = new ArrayDeque<Integer>();
        boolean root = false;
        while (entries.remaining() > 0) {
            int offset = entries.position();
            long code = entries.leb(false);
            if (code == 0) {
                entries.require(!parents.isEmpty(), "unexpected null DIE");
                parents.pop();
                visitor.entry(offset, parents.size(), 0, Map.of());
                continue;
            }
            var declaration = table.get(code);
            entries.require(declaration != null, "unknown abbreviation code " + Long.toUnsignedString(code));
            int tag = declaration.tag();
            if (parents.isEmpty()) {
                entries.require(!root && (tag == COMPILE_UNIT || tag == PARTIAL_UNIT || tag == TYPE_UNIT ||
                    tag == SKELETON_UNIT), "invalid root DIE");
                root = true;
            }
            if (tag == CALL_SITE_PARAMETER) {
                entries.require(!parents.isEmpty() && parents.peek() == CALL_SITE, "call-site parameter outside call site");
            }
            var attributes = new LinkedHashMap<Integer, DwarfValue>();
            for (var spec : declaration.attributes()) {
                attributes.put(spec.name(), DwarfValue.read(entries, spec, unit.version(), unit.addressWidth(), unit.offsetWidth()));
            }
            visitor.entry(offset, parents.size(), tag, attributes);
            if (declaration.children()) parents.push(tag);
        }
        entries.require(root && parents.isEmpty(), "missing root or unterminated DIE children");
    }
}
