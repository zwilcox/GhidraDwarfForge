package ghidradwarfforge.validation;

import static ghidradwarfforge.nativeapi.DwarfConstants.*;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Decode both unit sections before resolving references between them. */
final class DwarfUnits {
    record Result(long units, long entries, long attributes, long references, long expressions, long ranges, long locations, long lineRows,
            Map<Long, Integer> compilationUnits) {}

    private record Scope(int depth, int tag, Map<Integer, List<DwarfAddressSpace.Span>> spans) {}

    private record Sibling(int tag, BigInteger end) {}

    private final DwarfIndexedTables tables;
    private final DwarfAbbreviations abbreviations;
    private final DwarfReferences references = new DwarfReferences();
    private final Map<Long, Integer> compilationUnits = new HashMap<>();
    private final DwarfLists rangeLists, locationLists;
    private final DwarfAddressSpace addresses;
    private final DwarfLineProgram lines;
    private long units, entries, attributes, expressions, ranges, locations;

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
            reader.expressions, reader.ranges, reader.locations, reader.lines.rows(), Map.copyOf(reader.compilationUnits));
    }

    private void readUnit(DwarfReferences.Section section, DwarfUnitHeader unit) throws IOException {
        references.unit(section, unit);
        if (unit.typeDie() < 0) compilationUnits.put((long)unit.offset(), unit.addressWidth());
        int root = unit.entries().position();
        class UnitVisitor implements DwarfDieReader.Visitor {
            final ArrayDeque<Scope> scopes = new ArrayDeque<>();
            final Map<Integer, Map<Integer, TreeMap<BigInteger, Sibling>>> siblingRanges = new HashMap<>();
            // Linker folding can leave a CU tuple for each original function. Require
            // one distinct subprogram DIE per occurrence of such a repeated linked range.
            final Map<DwarfAddressSpace.Span, Integer> foldedCuRanges = new HashMap<>();
            DwarfLineProgram.Table fileTable;
            long stringBase;
            long addressBase, locationBase, rangeBase;
            DwarfCodeAddress initialAddress = DwarfCodeAddress.of(0, 0);

            @Override
            public void entry(int offset, int depth, int tag, Map<Integer, DwarfValue> values) throws IOException {
                while (!scopes.isEmpty() && scopes.peek().depth() >= depth) scopes.pop();
                // A null DIE ends this parent's child list, even if the parent has no address ranges.
                if (tag == 0) siblingRanges.remove(depth + 1);
                if (offset == root) {
                    stringBase = base(values, 0x72);
                    addressBase = values.containsKey(0x73) ? base(values, 0x73) : base(values, 0x2133);
                    locationBase = base(values, 0x8c);
                    rangeBase = base(values, 0x74);
                    var statementList = values.get((int)DW_AT_STMT_LIST);
                    if (statementList != null) {
                        if (!DwarfLists.isOffset(unit, statementList)) throw new IOException("invalid DW_AT_stmt_list form");
                        fileTable = lines.verify(statementList.value(), unit, values.containsKey((int)DW_AT_NAME), stringBase);
                    }
                    if (values.containsKey((int)DW_AT_LOW_PC)) {
                        initialAddress = tables.address(unit, values.get((int)DW_AT_LOW_PC), addressBase);
                    }
                }
                for (var attribute : values.entrySet()) {
                    var value = attribute.getValue();
                    DwarfAttributeChecks.verify(unit, tag, attribute.getKey(), value);
                    if (attribute.getKey() == DW_AT_DECL_FILE || attribute.getKey() == 0x58) { // DW_AT_call_file
                        if (!value.constant() || value.value() < 0) throw new IOException("invalid DIE file index form or value");
                        // Split compile units obtain source files from their skeleton. A zero
                        // declaration index in DWARF 2–4 can explicitly mean unspecified.
                        boolean unspecified = value.value() == 0 && (fileTable == null ? unit.version() : fileTable.version()) < 5;
                        if (!(unit.type() == 5 && fileTable == null) && !unspecified &&
                                (fileTable == null || !fileTable.contains(value.value()))) {
                            throw new IOException("DIE references absent file index " + value.value());
                        }
                    }
                    tables.string(unit, value, stringBase);
                    if (value.indexedAddress()) tables.address(unit, value, addressBase);
                    if (DwarfExpressions.isExpression(attribute.getKey(), value)) {
                        expressions += DwarfExpressions.verify(value.block(), unit);
                    }
                    else if (DwarfLists.isLocation(unit, attribute.getKey(), value)) {
                        locationLists.read(unit, value, locationBase, initialAddress, addressBase, tables, (index, begin, end, bytes) -> {
                            if (begin != null && !addresses.containsCode(index, begin, end, false)) {
                                throw new IOException("location outside a valid .text range");
                            }
                            locations++;
                            expressions += DwarfExpressions.verify(bytes, unit);
                        });
                    }
                }
                var list = values.get((int)DW_AT_RANGES);
                var high = values.get((int)DW_AT_HIGH_PC);
                var spans = list != null || high != null ? new HashMap<Integer, ArrayList<DwarfAddressSpace.Span>>() : null;
                if (list != null) {
                    rangeLists.read(unit, list, rangeBase, initialAddress, addressBase, tables,
                        (index, begin, end, ignored) -> scopeRange(tag, index, begin, end, spans));
                }
                else if (high != null) {
                    var low = values.get((int)DW_AT_LOW_PC);
                    if (low == null) throw new IOException("DW_AT_high_pc without DW_AT_low_pc");
                    var begin = tables.address(unit, low, addressBase);
                    DwarfCodeAddress end;
                    if (unit.version() >= 4 && high.constant()) {
                        if ((high.form() == DwarfValue.SDATA || high.form() == DwarfValue.IMPLICIT_CONST) && high.value() < 0) {
                            throw new IOException("negative DW_AT_high_pc offset");
                        }
                        end = begin.plus(DwarfAddressSpace.unsigned(high.value()));
                        if (end.offset().compareTo(BigInteger.ONE.shiftLeft(8 * unit.addressWidth())) > 0) {
                            throw new IOException("DW_AT_high_pc overflow");
                        }
                    }
                    else end = tables.address(unit, high, addressBase);
                    scopeRange(tag, begin.commonSection(end), begin.offset(), end.offset(), spans);
                }
                if (spans != null && !spans.isEmpty()) {
                    var merged = new HashMap<Integer, List<DwarfAddressSpace.Span>>();
                    var siblings = siblingRanges.computeIfAbsent(depth, ignored -> new HashMap<>());
                    for (var entry : spans.entrySet()) {
                        var intervals = scopeIntervals(tag, entry.getKey(), entry.getValue(), foldedCuRanges);
                        merged.put(entry.getKey(), intervals);
                        var inSection = siblings.computeIfAbsent(entry.getKey(), ignored -> new TreeMap<>());
                        for (var span : intervals) checkSibling(inSection, tag, span);
                    }
                    scopes.push(new Scope(depth, tag, merged));
                }
                references.entry(section, unit, offset, tag, values);
                if (tag != 0) entries++;
                attributes += values.size();
            }

            private void scopeRange(int tag, int index, BigInteger begin, BigInteger end,
                    Map<Integer, ArrayList<DwarfAddressSpace.Span>> spans) throws IOException {
                checkRange(tag, index, begin, end);
                if (begin.equals(end)) return;
                Scope parent = scopes.peek();
                // A nested subprogram can have its own out-of-line machine code.
                if (parent != null && !(tag == DW_TAG_SUBPROGRAM && parent.tag() == DW_TAG_SUBPROGRAM) &&
                        !DwarfAddressSpace.contains(parent.spans().getOrDefault(index, List.of()), begin, end)) {
                    throw new IOException("DIE range outside its enclosing scope");
                }
                spans.computeIfAbsent(index, ignored -> new ArrayList<>()).add(new DwarfAddressSpace.Span(begin, end));
            }
        }
        var visitor = new UnitVisitor();
        DwarfDieReader.read(unit, abbreviations, visitor);
        if (!visitor.foldedCuRanges.isEmpty()) {
            throw new IOException("repeated CU range lacks matching subprograms");
        }
        units++;
    }

    private static List<DwarfAddressSpace.Span> scopeIntervals(int tag, int section,
            ArrayList<DwarfAddressSpace.Span> ranges, Map<DwarfAddressSpace.Span, Integer> foldedCuRanges) throws IOException {
        ranges.sort(Comparator.comparing(DwarfAddressSpace.Span::begin));
        DwarfAddressSpace.Span previous = null;
        for (var span : ranges) {
            if (previous != null && span.begin().compareTo(previous.end()) < 0) {
                if (tag != DW_TAG_COMPILE_UNIT || section != 0 || !span.equals(previous)) {
                    throw new IOException("overlapping ranges within a DIE at 0x" + span.begin().toString(16));
                }
                foldedCuRanges.compute(span, (key, count) -> count == null ? 2 : count + 1);
            }
            if (tag == DW_TAG_SUBPROGRAM && section == 0) {
                foldedCuRanges.computeIfPresent(span, (key, count) -> count == 1 ? null : count - 1);
            }
            previous = span;
        }
        return DwarfAddressSpace.mergeSorted(ranges);
    }

    private static void checkSibling(TreeMap<BigInteger, Sibling> siblings, int tag, DwarfAddressSpace.Span span) throws IOException {
        var prior = siblings.lowerEntry(span.end());
        if (prior != null && prior.getValue().end().compareTo(span.begin()) > 0) {
            if (tag == DW_TAG_SUBPROGRAM && prior.getValue().tag() == DW_TAG_SUBPROGRAM &&
                    prior.getKey().equals(span.begin()) && prior.getValue().end().equals(span.end())) return;
            throw new IOException("overlapping sibling DIE ranges at 0x" + span.begin().max(prior.getKey()).toString(16));
        }
        siblings.put(span.begin(), new Sibling(tag, span.end()));
    }

    private void checkRange(int tag, int index, BigInteger begin, BigInteger end) throws IOException {
        if (begin.compareTo(end) > 0 || (!begin.equals(end) && !addresses.containsCode(index, begin, end, tag == DW_TAG_COMPILE_UNIT))) {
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
