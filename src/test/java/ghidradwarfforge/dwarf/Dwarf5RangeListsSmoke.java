package ghidradwarfforge.dwarf;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.List;

import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionRange;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionSymbol;

/** Native-free structural checks for deterministic DWARF 5 range lists. */
public final class Dwarf5RangeListsSmoke {
    private static final FunctionSymbol CONTIGUOUS = new FunctionSymbol("contiguous", 0x1000, 0x10);
    private static final FunctionSymbol SPLIT = new FunctionSymbol("split", 0x2000, List.of(
        new FunctionRange(0x2000, 0x10), new FunctionRange(0x3000, 0x08)));

    private Dwarf5RangeListsSmoke() {
    }

    public static void main(String[] args) {
        RangeListScopeBoundarySmoke.main(args);
        checkDiscontiguousContainment();
        for (var order : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
            for (int width : List.of(4, 8)) {
                checkEncodedRanges(width, order);
            }
            checkLastElf32Byte(order);
        }
        checkContiguousOnly();
        System.out.println("dwarf5-range-lists-smoke=PASS");
    }

    static void checkDiscontiguousContainment() {
        if (SPLIT.contains(0x2800) || !SPLIT.contains(0x200f) || !SPLIT.contains(0x3007)) {
            throw new AssertionError("discontiguous containment includes a gap or loses a range");
        }
    }

    static void checkEncodedRanges(int width, ByteOrder order) {
        var result = Dwarf5RangeLists.build(List.of(CONTIGUOUS, SPLIT), width, order);
        byte[] section = result.section();
        var header = ByteBuffer.wrap(section).order(order);
        long unit = result.compilationUnitOffset(), function = result.functionOffsets().get(SPLIT);
        if (header.getInt() != section.length - 4 || header.getShort() != 5 || header.get() != width ||
                header.get() != 0 || header.getInt() != 0 || unit != 12 || function <= unit) {
            throw new AssertionError("invalid range list header or DIE offset");
        }
        long[][] unitRanges = { { 0x1000, 0x1010 }, { 0x2000, 0x2010 }, { 0x3000, 0x3008 } };
        if (!Arrays.deepEquals(unitRanges, RangeListScopeBoundarySmoke.decode(section, unit, width, order).toArray()) ||
                !Arrays.deepEquals(Arrays.copyOfRange(unitRanges, 1, 3),
                    RangeListScopeBoundarySmoke.decode(section, function, width, order).toArray())) {
            throw new AssertionError("range-list bytes do not describe the expected intervals");
        }
        if (width == 8 && (section[12] != 5 || section[21] != 4 || section.length >= 99)) {
            throw new AssertionError("nearby ELF64 intervals failed to use a smaller base-relative encoding");
        }
    }

    static void checkLastElf32Byte(ByteOrder order) {
        var functions = List.of(SPLIT, new FunctionSymbol("last", 0xffff_fff0L, 16));
        DwarfAddressRanges.build(functions, 4, order);
        var edge = Dwarf5RangeLists.build(functions, 4, order);
        var ranges = RangeListScopeBoundarySmoke.decode(edge.section(), edge.compilationUnitOffset(), 4, order);
        if (!Arrays.equals(ranges.getLast(), new long[] { 0xffff_fff0L, 1L << 32 })) {
            throw new AssertionError("lost final ELF32 byte");
        }
    }

    static void checkContiguousOnly() {
        if (!Dwarf5RangeLists.build(List.of(CONTIGUOUS), 8,
                ByteOrder.LITTLE_ENDIAN).empty()) {
            throw new AssertionError("contiguous-only input should not need .debug_rnglists");
        }
    }
}
