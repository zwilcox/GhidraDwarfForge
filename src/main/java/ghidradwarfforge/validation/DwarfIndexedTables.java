package ghidradwarfforge.validation;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/** DWARF 5 indexed strings and addresses are bounded by the contribution selected by their CU. */
final class DwarfIndexedTables {
    private record Table(DwarfInput values, int width) {}

    private final Map<String, DwarfInput> sections;
    private final Map<String, Map<Long, Table>> tables = new HashMap<>();

    DwarfIndexedTables(Map<String, DwarfInput> sections) { this.sections = sections; }

    DwarfInput section(String name) throws IOException {
        var section = sections.get(name);
        if (section == null) throw new IOException("missing " + name);
        return section;
    }

    void string(DwarfUnitHeader unit, DwarfValue value, long base) throws IOException {
        if (value.indexedString()) {
            long offset = indexed(".debug_str_offsets", unit.version(), unit.offsetWidth(), base, value.value()).relocated(unit.offsetWidth());
            section(".debug_str").at(offset).string();
        }
        else if (value.form() == DwarfValue.STRP || value.form() == DwarfValue.LINE_STRP) {
            section(value.form() == DwarfValue.STRP ? ".debug_str" : ".debug_line_str").at(value.value()).string();
        }
    }

    DwarfCodeAddress address(DwarfUnitHeader unit, DwarfValue value, long base) throws IOException {
        if (value.form() == DwarfValue.ADDR) return DwarfCodeAddress.of(value.addressSection(), value.value());
        if (!value.indexedAddress()) throw new IOException("invalid address form");
        return indexed(".debug_addr", unit.version(), unit.addressWidth(), base, value.value()).codeAddress(unit.addressWidth());
    }

    private DwarfInput indexed(String name, int version, int width, long base, long index) throws IOException {
        DwarfInput entries;
        if (version < 5) {
            entries = section(name).at(base);
        }
        else {
            var contributions = tables.get(name);
            if (contributions == null) {
                contributions = readContributions(name);
                tables.put(name, contributions);
            }
            var table = contributions.get(base);
            if (table == null || table.width() != width) throw new IOException(name + " base or entry width does not match a contribution");
            entries = table.values();
        }
        entries.require(index >= 0 && index < entries.remaining() / width, "index outside " + name + " contribution");
        return entries.at(entries.position() + index * width);
    }

    private Map<Long, Table> readContributions(String name) throws IOException {
        var result = new HashMap<Long, Table>();
        for (var input : section(name).fragments()) {
            while (input.remaining() > 0) {
                var contribution = input.contribution();
                var body = contribution.body();
                body.require(body.integer(2) == 5, "invalid indexed table version");
                int width = contribution.offsetWidth();
                if (name.equals(".debug_addr")) {
                    width = body.u8();
                    body.require(width == 1 || width == 2 || width == 4 || width == 8, "invalid address size");
                    body.require(body.u8() == 0, "segmented address tables unsupported");
                }
                else body.require(body.integer(2) == 0, "nonzero string offsets padding");
                body.require(body.remaining() % width == 0, "truncated indexed table entry");
                result.put((long)body.position(), new Table(body, width));
            }
        }
        return result;
    }
}
