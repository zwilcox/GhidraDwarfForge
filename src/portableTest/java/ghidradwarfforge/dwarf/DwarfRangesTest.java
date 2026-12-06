package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class DwarfRangesTest {
    static List<ByteOrder> byteOrders() {
        return List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN);
    }

    static Stream<Arguments> formats() {
        return byteOrders().stream().flatMap(order ->
            Stream.of(Arguments.of(4, order), Arguments.of(8, order)));
    }

    @ParameterizedTest
    @MethodSource("formats")
    void addressRangeUnion(int width, ByteOrder order) {
        DwarfAddressRangesSmoke.checkUnion(width, order);
    }

    @ParameterizedTest
    @MethodSource("formats")
    void addressRangeBoundaries(int width, ByteOrder order) {
        DwarfAddressRangesSmoke.checkBoundaries(width, order);
    }

    @ParameterizedTest
    @MethodSource("formats")
    void emptyAddressRangeTable(int width, ByteOrder order) {
        DwarfAddressRangesSmoke.checkEmptyModel(width, order);
    }

    @Test
    void addressRangeGoldenBytes() {
        DwarfAddressRangesSmoke.checkGoldenBytes();
    }

    @Test
    void invalidAddressRanges() {
        DwarfAddressRangesSmoke.checkInvalidRanges();
    }

    @ParameterizedTest
    @MethodSource("formats")
    void rangeListEncodesFunctionAndCompilationUnit(int width, ByteOrder order) {
        Dwarf5RangeListsSmoke.checkEncodedRanges(width, order);
    }

    @ParameterizedTest
    @MethodSource("byteOrders")
    void rangeListIncludesLastElf32Byte(ByteOrder order) {
        Dwarf5RangeListsSmoke.checkLastElf32Byte(order);
    }

    @Test
    void gapsInDiscontiguousFunction() {
        Dwarf5RangeListsSmoke.checkDiscontiguousContainment();
    }

    @Test
    void contiguousFunctionNeedsNoRangeList() {
        Dwarf5RangeListsSmoke.checkContiguousOnly();
    }

    @Test
    void lexicalScopeRanges() {
        RangeListScopeBoundarySmoke.main(new String[0]);
    }
}
