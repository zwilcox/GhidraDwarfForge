package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Map;
import java.util.TreeMap;

/** Read lists within their owning contribution. Address arithmetic retains the exclusive end of the target domain. */
final class DwarfLists {
    private record Contribution(int table, int entries, int end, int addressWidth, int offsetWidth, DwarfInput body) {}

    private final boolean locations;
    private final String name;
    private final DwarfInput legacy;
    private final TreeMap<Integer, Contribution> contributions = new TreeMap<>();

    DwarfLists(Map<String, DwarfInput> sections, boolean locations) throws IOException {
        this.locations = locations;
        name = locations ? ".debug_loclists" : ".debug_rnglists";
        legacy = sections.get(locations ? ".debug_loc" : ".debug_ranges");
        var section = sections.get(name);
        if (section == null) return;
        var input = section.at(0);
        while (input.remaining() > 0) {
            var part = input.contribution();
            var body = part.body();
            body.require(body.integer(2) == 5, "list contribution requires DWARF version 5");
            int width = body.u8();
            body.require(width == 1 || width == 2 || width == 4 || width == 8, "invalid list contribution address size");
            body.require(body.u8() == 0, "segmented list addresses unsupported");
            long count = body.integer(4);
            int table = body.position();
            body.skip(count * part.offsetWidth());
            contributions.put(part.start(), new Contribution(table, body.position(), body.end(), width, part.offsetWidth(), body));
        }
    }

    static boolean isOffset(DwarfUnitHeader unit, DwarfValue value) {
        return value.form() == DwarfValue.SEC_OFFSET || (unit.version() <= 3 &&
            value.form() == (unit.offsetWidth() == 4 ? DwarfValue.DATA4 : DwarfValue.DATA8));
    }

    static boolean isLocation(DwarfUnitHeader unit, int attribute, DwarfValue value) {
        if (value.form() == DwarfValue.LOCLISTX) return true;
        if (!isOffset(unit, value)) return false;
        return switch (attribute) {
            case 0x02, 0x19, 0x2a, 0x38, 0x40, 0x46, 0x48, 0x4a, 0x4d -> true;
            default -> false;
        };
    }

    @FunctionalInterface
    interface Visitor {
        /** Null addresses denote DW_LLE_default_location. */
        void range(BigInteger begin, BigInteger end, DwarfInput expression) throws IOException;
    }

    void read(DwarfUnitHeader unit, DwarfValue value, long base, long initialAddress, long addressBase,
            DwarfIndexedTables tables, Visitor visitor) throws IOException {
        boolean indexed = value.form() == (locations ? DwarfValue.LOCLISTX : DwarfValue.RNGLISTX);
        if (!indexed && !isOffset(unit, value)) throw new IOException("invalid DWARF list offset form");
        if (unit.version() < 5) {
            if (indexed || legacy == null) throw new IOException("missing legacy DWARF list section or invalid list index");
            readEntries(legacy.at(value.value()), unit, initialAddress, addressBase, tables, visitor);
            return;
        }
        long position = indexed ? base : value.value();
        var owner = position < 0 || position > Integer.MAX_VALUE ? null : contributions.floorEntry((int)position);
        if (owner == null || position >= owner.getValue().end()) throw new IOException("list offset outside contributions");
        var part = owner.getValue();
        var body = part.body();
        body.require(part.addressWidth() == unit.addressWidth(), "list contribution address size differs from unit");
        long offset = position;
        if (indexed) {
            long index = value.value();
            int width = part.offsetWidth();
            body.require(base == part.table() && width == unit.offsetWidth() && index >= 0 &&
                index < (part.entries() - part.table()) / width, "invalid DWARF list offset table index or base");
            long relative = body.at(base + index * width).relocated(width);
            body.require(relative >= 0 && relative < part.end() - base, "list offset outside contribution entries");
            offset = base + relative;
        }
        body.require(offset >= part.entries() && offset < part.end(), "list offset outside contribution entries");
        readEntries(body.at(offset), unit, initialAddress, addressBase, tables, visitor);
    }

    private void readEntries(DwarfInput input, DwarfUnitHeader unit, long initialAddress, long addressBase,
            DwarfIndexedTables tables, Visitor visitor) throws IOException {
        int width = unit.addressWidth();
        BigInteger limit = BigInteger.ONE.shiftLeft(width * 8);
        BigInteger sentinel = limit.subtract(BigInteger.ONE);
        BigInteger base = DwarfAddressSpace.unsigned(initialAddress);
        boolean modern = unit.version() >= 5;
        while (input.remaining() > 0) {
            BigInteger begin, end;
            if (!modern) {
                begin = word(input, width);
                end = word(input, width);
                if (begin.signum() == 0 && end.signum() == 0) return;
                if (begin.equals(sentinel)) {
                    base = end;
                    continue;
                }
                begin = base.add(begin);
                end = base.add(end);
            }
            else {
                int op = input.u8();
                if (op == 0) return;
                if (op == 1) {
                    base = indexedAddress(unit, tables, addressBase, input);
                    continue;
                }
                if (op == (locations ? 6 : 5)) {
                    base = word(input, width);
                    continue;
                }
                if (locations && op == 5) {
                    visitor.range(null, null, input.take(input.leb(false)));
                    continue;
                }
                if (op == 2 || op == 3) {
                    begin = indexedAddress(unit, tables, addressBase, input);
                    end = op == 2 ? indexedAddress(unit, tables, addressBase, input) : begin.add(uleb(input));
                }
                else if (op == 4) {
                    begin = base.add(uleb(input));
                    end = base.add(uleb(input));
                }
                else if (op == (locations ? 7 : 6) || op == (locations ? 8 : 7)) {
                    begin = word(input, width);
                    end = op == (locations ? 7 : 6) ? word(input, width) : begin.add(uleb(input));
                }
                else throw new IOException("unknown " + name + " entry 0x" + Integer.toHexString(op));
            }
            DwarfInput expression = locations ? input.take(modern ? input.leb(false) : input.integer(2)) : null;
            if (begin.equals(end)) continue;
            input.require(begin.compareTo(end) < 0 && end.compareTo(limit) <= 0, "list entry outside a valid address range");
            visitor.range(begin, end, expression);
        }
        throw new IOException(name + " list lacks an explicit terminator");
    }

    private static BigInteger indexedAddress(DwarfUnitHeader unit, DwarfIndexedTables tables, long base,
            DwarfInput input) throws IOException {
        return DwarfAddressSpace.unsigned(tables.address(unit, new DwarfValue(DwarfValue.ADDRX, input.leb(false), null), base));
    }

    private static BigInteger word(DwarfInput input, int width) throws IOException {
        return DwarfAddressSpace.unsigned(input.relocated(width));
    }

    private static BigInteger uleb(DwarfInput input) throws IOException {
        return DwarfAddressSpace.unsigned(input.leb(false));
    }
}
