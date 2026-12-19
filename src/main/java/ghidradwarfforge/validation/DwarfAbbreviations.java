package ghidradwarfforge.validation;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

/** Each unit selects a sequence of abbreviation declarations by section offset. */
final class DwarfAbbreviations {
    record Attribute(int name, int form, long implicitConstant) { }
    record Declaration(int tag, boolean children, List<Attribute> attributes) { }

    private final DwarfInput section;
    private final DwarfBudget budget;
    private final Map<Long, Map<Long, Declaration>> tables = new HashMap<>();

    DwarfAbbreviations(DwarfInput section) { this(section, DwarfBudget.unlimited()); }

    DwarfAbbreviations(DwarfInput section, DwarfBudget budget) {
        this.section = section;
        this.budget = budget;
    }

    Map<Long, Declaration> table(long offset) throws IOException {
        var cached = tables.get(offset);
        if (cached != null) return cached;
        var input = section.at(offset);
        var result = new HashMap<Long, Declaration>();
        for (long number = input.leb(false); number != 0; number = input.leb(false)) {
            // Units can start their tables at successive declarations of one table, parsing it again each time.
            budget.spend(DwarfBudget.ABBREVIATION);
            int tag = input.code();
            int children = input.u8();
            input.require(tag != 0 && children <= 1, "invalid abbreviation tag or children flag");
            var attributes = new ArrayList<Attribute>();
            var names = new HashSet<Integer>();
            for (;;) {
                int name = input.code(), form = input.code();
                if (name == 0 && form == 0) break;
                budget.spend(DwarfBudget.ABBREVIATION);
                input.require(name != 0 && form != 0, "incomplete abbreviation attribute");
                input.require(names.add(name), "duplicate DW_AT attribute in abbreviation");
                long implicit = form == DwarfValue.IMPLICIT_CONST ? input.leb(true) : 0;
                attributes.add(new Attribute(name, form, implicit));
            }
            input.require(result.put(number, new Declaration(tag, children == 1, List.copyOf(attributes))) == null,
                "duplicate abbreviation code");
        }
        tables.put(offset, result);
        return result;
    }
}
