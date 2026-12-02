package ghidradwarfforge.validation;

import static ghidradwarfforge.nativeapi.DwarfConstants.*;

import java.io.IOException;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.Map;

/** Decode both unit sections before resolving references between them. */
final class DwarfUnits {
    record Result(long units, long entries, long attributes, long references, long expressions, long ranges, long locations, long lineRows,
            Map<Long, Integer> compilationUnits) {}

    private final DwarfIndexedTables tables;
    private final DwarfAbbreviations abbreviations;
    private final DwarfReferences references = new DwarfReferences();
    private final Map<Long, Integer> compilationUnits = new HashMap<>();
    private final DwarfLists rangeLists, locationLists;
    private final DwarfAddressSpace addresses;
    private final DwarfLineProgram lines;
    private long units, entries, attributes, expressions, ranges, locations, lineRows;

    private DwarfUnits(Map<String, DwarfInput> sections, DwarfAddressSpace addresses) throws IOException {
        this.addresses = addresses;
        rangeLists = new DwarfLists(sections, false);
        locationLists = new DwarfLists(sections, true);
        tables = new DwarfIndexedTables(sections);
        lines = new DwarfLineProgram(addresses, tables);
        var abbrev = sections.get(".debug_abbrev");
        abbreviations = abbrev == null ? null : new DwarfAbbreviations(abbrev);
    }

    static Result read(Map<String, DwarfInput> sections, DwarfAddressSpace addresses, boolean original) throws IOException {
        var reader = new DwarfUnits(sections, addresses);
        for (var section : DwarfReferences.Section.values()) {
            var bytes = sections.get(section.name);
            if (bytes == null) continue;
            var input = bytes.at(0);
            while (input.remaining() > 0) {
                if (reader.abbreviations == null) throw new IOException("missing .debug_abbrev");
                reader.readUnit(section, DwarfUnitHeader.read(input, section == DwarfReferences.Section.TYPES));
            }
        }
        if (reader.units == 0 && !original) throw new IOException("missing DWARF compilation unit");
        var aranges = sections.get(".debug_aranges");
        if (aranges != null) DwarfAranges.verify(aranges.at(0), reader.compilationUnits, addresses, original);
        return new Result(reader.units, reader.entries, reader.attributes, reader.references.verify(),
            reader.expressions, reader.ranges, reader.locations, reader.lineRows, Map.copyOf(reader.compilationUnits));
    }

    private void readUnit(DwarfReferences.Section section, DwarfUnitHeader unit) throws IOException {
        references.unit(section, unit);
        if (unit.typeDie() < 0) compilationUnits.put((long)unit.offset(), unit.addressWidth());
        int root = unit.entries().position();
        class UnitVisitor implements DwarfDieReader.Visitor {
            long stringBase;
            long addressBase, locationBase, rangeBase, initialAddress;

            @Override
            public void entry(int offset, int tag, Map<Integer, DwarfValue> values) throws IOException {
                if (offset == root) {
                    stringBase = base(values, 0x72);
                    addressBase = values.containsKey(0x73) ? base(values, 0x73) : base(values, 0x2133);
                    locationBase = base(values, 0x8c);
                    rangeBase = base(values, 0x74);
                    var statementList = values.get((int)DW_AT_STMT_LIST);
                    if (statementList != null) {
                        if (!DwarfLists.isOffset(unit, statementList)) throw new IOException("invalid DW_AT_stmt_list form");
                        lineRows += lines.verify(statementList.value(), unit, values.containsKey((int)DW_AT_NAME), stringBase);
                    }
                    if (values.containsKey((int)DW_AT_LOW_PC)) {
                        initialAddress = tables.address(unit, values.get((int)DW_AT_LOW_PC), addressBase);
                    }
                }
                for (var attribute : values.entrySet()) {
                    var value = attribute.getValue();
                    DwarfAttributeChecks.verify(unit, tag, attribute.getKey(), value);
                    tables.string(unit, value, stringBase);
                    if (value.indexedAddress()) tables.address(unit, value, addressBase);
                    if (DwarfExpressions.isExpression(attribute.getKey(), value)) {
                        expressions += DwarfExpressions.verify(value.block(), unit);
                    }
                    else if (DwarfLists.isLocation(unit, attribute.getKey(), value)) {
                        locationLists.read(unit, value, locationBase, initialAddress, addressBase, tables, (begin, end, bytes) -> {
                            if (begin != null && !addresses.containsCode(begin, end, false)) {
                                throw new IOException("location outside a valid .text range");
                            }
                            locations++;
                            expressions += DwarfExpressions.verify(bytes, unit);
                        });
                    }
                }
                var list = values.get((int)DW_AT_RANGES);
                var high = values.get((int)DW_AT_HIGH_PC);
                if (list != null) {
                    rangeLists.read(unit, list, rangeBase, initialAddress, addressBase, tables,
                        (begin, end, ignored) -> checkRange(tag, begin, end));
                }
                else if (high != null) {
                    var low = values.get((int)DW_AT_LOW_PC);
                    if (low == null) throw new IOException("DW_AT_high_pc without DW_AT_low_pc");
                    BigInteger begin = DwarfAddressSpace.unsigned(tables.address(unit, low, addressBase));
                    BigInteger end;
                    if (unit.version() >= 4 && high.constant()) {
                        if ((high.form() == DwarfValue.SDATA || high.form() == DwarfValue.IMPLICIT_CONST) && high.value() < 0) {
                            throw new IOException("negative DW_AT_high_pc offset");
                        }
                        end = begin.add(DwarfAddressSpace.unsigned(high.value()));
                        if (end.compareTo(BigInteger.ONE.shiftLeft(8 * unit.addressWidth())) > 0) {
                            throw new IOException("DW_AT_high_pc overflow");
                        }
                    }
                    else end = DwarfAddressSpace.unsigned(tables.address(unit, high, addressBase));
                    checkRange(tag, begin, end);
                }
                references.entry(section, unit, offset, tag, values);
                if (tag != 0) entries++;
                attributes += values.size();
            }
        }
        DwarfDieReader.read(unit, abbreviations, new UnitVisitor());
        units++;
    }

    private void checkRange(int tag, BigInteger begin, BigInteger end) throws IOException {
        if (begin.compareTo(end) > 0 || (!begin.equals(end) && !addresses.containsCode(begin, end, tag == DW_TAG_COMPILE_UNIT))) {
            throw new IOException("DIE range 0x" + begin.toString(16) + "..0x" + end.toString(16) + " outside a valid .text range");
        }
        ranges++;
    }

    private static long base(Map<Integer, DwarfValue> values, int attribute) throws IOException {
        var value = values.get(attribute);
        if (value == null) return 0;
        if (value.form() != DwarfValue.SEC_OFFSET && value.form() != DwarfValue.DATA4 &&
            value.form() != DwarfValue.DATA8) throw new IOException("invalid DWARF base offset form");
        return value.value();
    }
}
