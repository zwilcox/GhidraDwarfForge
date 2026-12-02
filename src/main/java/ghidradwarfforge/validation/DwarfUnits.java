package ghidradwarfforge.validation;

import static ghidradwarfforge.nativeapi.DwarfConstants.*;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Decode both unit sections before resolving references between them. */
final class DwarfUnits {
    record Result(long units, long entries, long attributes, long references, long expressions, long ranges, long locations, long lineRows,
            Map<Long, Integer> compilationUnits) {}

    private record Scope(int depth, int tag, List<DwarfAddressSpace.Span> spans, BigInteger clearedEnd) {
        boolean containsCleared(BigInteger begin, BigInteger end) {
            return clearedEnd.signum() > 0 && end.compareTo(clearedEnd) <= 0 && DwarfAddressSpace.contains(spans, begin, end);
        }
    }

    private final DwarfIndexedTables tables;
    private final DwarfAbbreviations abbreviations;
    private final DwarfReferences references = new DwarfReferences();
    private final Map<Long, Integer> compilationUnits = new HashMap<>();
    private final Map<Long, BigInteger> discardedFunctions = new HashMap<>();
    private final boolean allowClearedZero;
    private final DwarfLists rangeLists, locationLists;
    private final DwarfAddressSpace addresses;
    private final DwarfLineProgram lines;
    private long units, entries, attributes, expressions, ranges, locations;

    private DwarfUnits(Map<String, DwarfInput> sections, DwarfAddressSpace addresses, boolean original) throws IOException {
        this.addresses = addresses;
        allowClearedZero = original && !addresses.containsSized(0, 1, true);
        rangeLists = new DwarfLists(sections, false);
        locationLists = new DwarfLists(sections, true);
        tables = new DwarfIndexedTables(sections);
        lines = new DwarfLineProgram(addresses, tables, allowClearedZero);
        var abbrev = sections.get(".debug_abbrev");
        abbreviations = abbrev == null ? null : new DwarfAbbreviations(abbrev);
    }

    static Result read(Map<String, DwarfInput> sections, DwarfAddressSpace addresses, boolean original) throws IOException {
        var reader = new DwarfUnits(sections, addresses, original);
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
        if (aranges != null) DwarfAranges.verify(aranges.at(0), reader.compilationUnits, addresses, original, reader.discardedFunctions);
        return new Result(reader.units, reader.entries, reader.attributes, reader.references.verify(),
            reader.expressions, reader.ranges, reader.locations, reader.lines.rows(), Map.copyOf(reader.compilationUnits));
    }

    private void readUnit(DwarfReferences.Section section, DwarfUnitHeader unit) throws IOException {
        references.unit(section, unit);
        if (unit.typeDie() < 0) compilationUnits.put((long)unit.offset(), unit.addressWidth());
        int root = unit.entries().position();
        class UnitVisitor implements DwarfDieReader.Visitor {
            final ArrayDeque<Scope> scopes = new ArrayDeque<>();
            final Map<Integer, TreeMap<BigInteger, BigInteger>> siblingRanges = new HashMap<>();
            DwarfLineProgram.Table fileTable;
            BigInteger discardedFunctionEnd = BigInteger.ZERO, requiredDiscardedEnd = BigInteger.ZERO;
            long stringBase;
            long addressBase, locationBase, rangeBase, initialAddress;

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
                var list = values.get((int)DW_AT_RANGES);
                var high = values.get((int)DW_AT_HIGH_PC);
                var spans = list != null || high != null ? new ArrayList<DwarfAddressSpace.Span>() : null;
                if (list != null) {
                    rangeLists.read(unit, list, rangeBase, initialAddress, addressBase, tables,
                        (begin, end, ignored) -> scopeRange(tag, begin, end, spans));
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
                    scopeRange(tag, begin, end, spans);
                }
                if (spans != null && !spans.isEmpty()) {
                    var merged = DwarfAddressSpace.merge(spans);
                    BigInteger cleared = scopes.isEmpty() ? BigInteger.ZERO : scopes.peek().clearedEnd();
                    if (tag == DW_TAG_SUBPROGRAM) {
                        cleared = allowClearedZero && merged.getFirst().begin().signum() == 0 ? merged.getFirst().end() : BigInteger.ZERO;
                    }
                    var scope = new Scope(depth, tag, merged, cleared);
                    var siblings = siblingRanges.computeIfAbsent(depth, ignored -> new TreeMap<>());
                    for (var span : merged) {
                        // Discarded sibling functions can all have the same cleared address.
                        if (scope.containsCleared(span.begin(), span.end()) &&
                                !addresses.containsCode(span.begin(), span.end(), false)) continue;
                        // Prior intervals are disjoint. Only the last start below this end could overlap.
                        var prior = siblings.lowerEntry(span.end());
                        if (prior != null && prior.getValue().compareTo(span.begin()) > 0) {
                            throw new IOException("overlapping sibling DIE ranges at 0x" +
                                span.begin().max(prior.getKey()).toString(16));
                        }
                        siblings.put(span.begin(), span.end());
                    }
                    scopes.push(scope);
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
                        locationLists.read(unit, value, locationBase, initialAddress, addressBase, tables, (begin, end, bytes) -> {
                            boolean cleared = begin != null && !scopes.isEmpty() && scopes.peek().containsCleared(begin, end);
                            if (begin != null && !cleared && !addresses.containsCode(begin, end, false)) {
                                throw new IOException("location outside a valid .text range");
                            }
                            if (!cleared) locations++;
                            expressions += DwarfExpressions.verify(bytes, unit);
                        });
                    }
                }
                references.entry(section, unit, offset, tag, values);
                if (tag != 0) entries++;
                attributes += values.size();
            }

            private void scopeRange(int tag, BigInteger begin, BigInteger end,
                    ArrayList<DwarfAddressSpace.Span> spans) throws IOException {
                Scope parent = scopes.peek();
                boolean zero = allowClearedZero && begin.signum() == 0 && end.signum() > 0 &&
                    (tag == DW_TAG_SUBPROGRAM || tag == DW_TAG_COMPILE_UNIT);
                boolean cleared = zero || (begin.compareTo(end) <= 0 && parent != null && parent.containsCleared(begin, end));
                if (zero && tag == DW_TAG_SUBPROGRAM) discardedFunctionEnd = discardedFunctionEnd.max(end);
                if (cleared) requiredDiscardedEnd = requiredDiscardedEnd.max(end);
                else checkRange(tag, begin, end);
                if (begin.equals(end)) return;
                // A nested subprogram can have its own out-of-line machine code.
                if (parent != null && !(zero && parent.tag() == DW_TAG_COMPILE_UNIT) &&
                        !(tag == DW_TAG_SUBPROGRAM && parent.tag() == DW_TAG_SUBPROGRAM) &&
                        !DwarfAddressSpace.contains(parent.spans(), begin, end)) {
                    throw new IOException("DIE range outside its enclosing scope");
                }
                spans.add(new DwarfAddressSpace.Span(begin, end));
            }
        }
        var visitor = new UnitVisitor();
        DwarfDieReader.read(unit, abbreviations, visitor);
        var needed = visitor.requiredDiscardedEnd;
        if (visitor.fileTable != null) needed = needed.max(visitor.fileTable.clearedEnd());
        if (needed.compareTo(visitor.discardedFunctionEnd) > 0) throw new IOException("unmapped original range exceeds discarded function evidence");
        if (visitor.discardedFunctionEnd.signum() > 0 && section == DwarfReferences.Section.INFO) {
            discardedFunctions.put((long)unit.offset(), visitor.discardedFunctionEnd);
        }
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
