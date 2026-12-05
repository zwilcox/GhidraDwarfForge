package ghidradwarfforge.dwarf;

import java.io.ByteArrayOutputStream;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.types.LexicalScopeModel;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionRange;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionSymbol;

/** Deterministic DWARF 5 range lists with explicit bases and compact address operands. */
public final class Dwarf5RangeLists {
    private static final int DW_RLE_END_OF_LIST = 0x00;
    private static final int DW_RLE_OFFSET_PAIR = 0x04;
    private static final int DW_RLE_BASE_ADDRESS = 0x05;
    private static final int DW_RLE_START_END = 0x06;
    private static final int DW_RLE_START_LENGTH = 0x07;

    public record Result(byte[] section, long compilationUnitOffset,
            Map<FunctionSymbol, Long> functionOffsets, Map<LexicalScopeModel.Key, Long> lexicalOffsets) {
        public Result {
            section = section.clone();
            functionOffsets = Map.copyOf(functionOffsets);
            lexicalOffsets = Map.copyOf(lexicalOffsets);
        }

        @Override
        public byte[] section() {
            return section.clone();
        }

        public boolean empty() {
            return section.length == 0;
        }
    }

    private Dwarf5RangeLists() {
    }

    public static Result build(List<FunctionSymbol> functions, int addressBytes,
            ByteOrder order) {
        return build(functions, List.of(), addressBytes, order);
    }

    public static Result build(List<FunctionSymbol> functions, List<LexicalScopeModel> scopes,
            int addressBytes, ByteOrder order) {
        if (!scopes.isEmpty()) {
            var owners = new HashMap<Long, FunctionSymbol>();
            var ambiguous = new HashSet<Long>();
            for (var function : functions) {
                if (owners.putIfAbsent(function.address(), function) != null) ambiguous.add(function.address());
            }
            for (var scope : scopes) {
                var owner = owners.get(scope.functionAddress());
                if (owner == null || ambiguous.contains(scope.functionAddress()) || !owner.ranges().equals(scope.body())) {
                    throw new IllegalArgumentException("lexical ranges refer to a different function body");
                }
            }
        }
        if (addressBytes != 4 && addressBytes != 8) {
            throw new IllegalArgumentException("unsupported address size " + addressBytes);
        }
        if (functions.stream().noneMatch(FunctionSymbol::usesRangeList) &&
                scopes.stream().flatMap(scope -> scope.blocks().stream()).noneMatch(block -> block.ranges().size() > 1)) {
            return new Result(new byte[0], 0, Map.of(), Map.of());
        }

        ByteArrayOutputStream lists = new ByteArrayOutputStream();
        long unitOffset = 12; // DWARF32 length plus the DWARF 5 rnglists header.
        writeList(lists, mergedCompilationUnitRanges(functions), addressBytes, order);

        Map<FunctionSymbol, Long> offsets = new LinkedHashMap<>();
        for (FunctionSymbol function : functions) {
            if (!function.usesRangeList()) {
                continue;
            }
            long offset = Math.addExact(unitOffset, lists.size());
            offsets.put(function, offset);
            writeList(lists, entryFirstRanges(function), addressBytes, order);
        }

        Map<LexicalScopeModel.Key, Long> lexicalOffsets = new LinkedHashMap<>();
        for (var scope : scopes.stream().sorted(Comparator.comparing(LexicalScopeModel::functionAddress, Long::compareUnsigned)).toList()) {
            for (var block : scope.blocks()) {
                if (block.ranges().size() < 2) continue;
                var key = new LexicalScopeModel.Key(scope.functionAddress(), block.id());
                if (lexicalOffsets.put(key, Math.addExact(unitOffset, lists.size())) != null) {
                    throw new IllegalArgumentException("duplicate lexical range identity");
                }
                writeList(lists, block.ranges(), addressBytes, order);
            }
        }

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        writeUnsigned(body, 5, 2, order);
        body.write(addressBytes);
        body.write(0); // segment selector size
        writeUnsigned(body, 0, 4, order); // offset entry count
        body.writeBytes(lists.toByteArray());

        ByteArrayOutputStream section = new ByteArrayOutputStream();
        writeUnsigned(section, body.size(), 4, order);
        section.writeBytes(body.toByteArray());
        return new Result(section.toByteArray(), unitOffset, offsets, lexicalOffsets);
    }

    /**
     * DWARF 5 section 2.17.3 permits any order of nonoverlapping ranges.
     * GDB 15.1 derives the entry from the first range instead of
     * DW_AT_entry_pc. Put the true entry first without adding or losing code:
     * split its containing interval there, then retain all remaining intervals.
     * The extraction model and CU coverage remain in address order.
     */
    private static List<FunctionRange> entryFirstRanges(FunctionSymbol function) {
        List<FunctionRange> result = new ArrayList<>();
        FunctionRange containing = function.ranges().stream()
            .filter(range -> range.contains(function.address())).findFirst().orElseThrow();
        result.add(new FunctionRange(function.address(),
            UnsignedAddress.distance(function.address(), containing.endExclusive())));
        for (FunctionRange range : function.ranges()) {
            if (range.equals(containing)) {
                if (range.address() != function.address()) {
                    result.add(new FunctionRange(range.address(),
                        UnsignedAddress.distance(range.address(), function.address())));
                }
            }
            else {
                result.add(range);
            }
        }
        return List.copyOf(result);
    }

    static List<FunctionRange> mergedCompilationUnitRanges(
            List<FunctionSymbol> functions) {
        List<FunctionRange> ordered = functions.stream()
            .flatMap(function -> function.ranges().stream())
            .sorted(Comparator.comparing(FunctionRange::address, Long::compareUnsigned)
                .thenComparingLong(FunctionRange::size))
            .toList();
        if (ordered.isEmpty()) {
            throw new IllegalArgumentException("at least one function range is required");
        }
        List<FunctionRange> merged = new ArrayList<>();
        long start = ordered.get(0).address();
        long end = ordered.get(0).endExclusive();
        for (int index = 1; index < ordered.size(); index++) {
            FunctionRange range = ordered.get(index);
            if (Long.compareUnsigned(range.address(), end) <= 0) {
                if (Long.compareUnsigned(range.endExclusive(), end) > 0) end = range.endExclusive();
            }
            else {
                merged.add(new FunctionRange(start, UnsignedAddress.distance(start, end)));
                start = range.address();
                end = range.endExclusive();
            }
        }
        merged.add(new FunctionRange(start, UnsignedAddress.distance(start, end)));
        return merged;
    }

    private static void writeList(ByteArrayOutputStream output,
            List<FunctionRange> ranges, int addressBytes, ByteOrder order) {
        long base = -1L;
        for (FunctionRange range : ranges) base = UnsignedAddress.min(base, range.address());
        long saved = -(1 + addressBytes); // Cost of setting the explicit list base.
        for (FunctionRange range : ranges) {
            int absolute = absoluteOperandBytes(range, addressBytes);
            int relative = offsetOperandBytes(range, base, addressBytes);
            saved += Math.max(0, absolute - relative);
        }
        if (saved > 0) {
            output.write(DW_RLE_BASE_ADDRESS);
            writeUnsigned(output, base, addressBytes, order);
        }
        for (FunctionRange range : ranges) {
            int absolute = absoluteOperandBytes(range, addressBytes);
            if (saved > 0 && offsetOperandBytes(range, base, addressBytes) < absolute) {
                output.write(DW_RLE_OFFSET_PAIR);
                DwarfOutput.writeUlebBits(output, range.address() - base);
                DwarfOutput.writeUlebBits(output, range.endExclusive() - base);
            }
            else {
                boolean length = absolute < 2 * addressBytes ||
                    addressBytes == 4 && range.endExclusive() == (1L << 32);
                output.write(length ? DW_RLE_START_LENGTH : DW_RLE_START_END);
                writeUnsigned(output, range.address(), addressBytes, order);
                if (length) DwarfOutput.writeUleb(output, range.size());
                else writeUnsigned(output, range.endExclusive(), addressBytes, order);
            }
        }
        output.write(DW_RLE_END_OF_LIST);
    }

    private static int absoluteOperandBytes(FunctionRange range, int width) {
        if (width == 4 && (range.address() >>> 32 != 0 || Long.compareUnsigned(range.endExclusive(), 1L << 32) > 0)) {
            throw new IllegalArgumentException("range value exceeds serialized width");
        }
        int length = ulebSize(range.size());
        return width + (width == 4 && range.endExclusive() == (1L << 32) ? length : Math.min(width, length));
    }

    private static int offsetOperandBytes(FunctionRange range, long base, int width) {
        // Retain start_length for the ELF32 endpoint one past the last representable address.
        if (width == 4 && range.endExclusive() == (1L << 32)) return Integer.MAX_VALUE;
        return ulebSize(range.address() - base) + ulebSize(range.endExclusive() - base);
    }

    private static int ulebSize(long bits) {
        return Math.max(1, (Long.SIZE - Long.numberOfLeadingZeros(bits) + 6) / 7);
    }

    private static void writeUnsigned(ByteArrayOutputStream output, long value, int width,
            ByteOrder order) {
        if (width < Long.BYTES && value >>> (width * 8) != 0) {
            throw new IllegalArgumentException("range value exceeds serialized width");
        }
        DwarfOutput.writeFixed(output, value, width, order);
    }
}
