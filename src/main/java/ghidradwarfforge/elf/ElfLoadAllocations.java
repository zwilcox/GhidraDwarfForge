package ghidradwarfforge.elf;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.nativeapi.MinimalDwarfSidecarExporter.FunctionSymbol;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Inert section identities for runtime mappings missing from the input section table. */
final class ElfLoadAllocations {
    record Allocation(ElfImage.Section section, long fileSize) {
    }

    private ElfLoadAllocations() {
    }

    record Gap(int segmentIndex, ElfImage.Section section) { }

    /** Recover missing LOAD extents. Executable views precede overlapping data mappings. */
    static List<Gap> sectionTableGaps(ElfImage image, BooleanSupplier cancelled) {
        var executable = new TreeMap<BigInteger, BigInteger>();
        var allocated = new TreeMap<BigInteger, BigInteger>();
        for (var section : image.sections()) {
            checkCancelled(cancelled);
            if (!section.isAllocated() || section.size == 0) continue;
            BigInteger start = unsigned(section.address);
            BigInteger end = start.add(BigInteger.valueOf(section.size));
            cover(allocated, start, end, cancelled);
            if (section.isExecutableAllocation()) cover(executable, start, end, cancelled);
        }
        var result = new ArrayList<Gap>();
        for (boolean code : new boolean[] {true, false}) {
            var covered = code ? executable : allocated;
            for (int index = 0; index < image.segments().size(); index++) {
                checkCancelled(cancelled);
                var segment = image.segments().get(index);
                if (!segment.mapsMemory() || segment.mapsExecutableMemory() != code) continue;
                requireLoadExtent(image, segment, index);
                BigInteger first = unsigned(segment.virtualAddress);
                BigInteger end = first.add(BigInteger.valueOf(segment.memorySize));
                var previous = covered.floorEntry(first);
                BigInteger cursor = previous == null ? first : first.max(previous.getValue());
                while (cursor.compareTo(end) < 0) {
                    checkCancelled(cancelled);
                    var next = covered.ceilingEntry(cursor);
                    BigInteger stop = next == null ? end : end.min(next.getKey());
                    if (cursor.compareTo(stop) < 0) result.add(gap(index, segment, first, cursor, stop));
                    if (stop.equals(end)) break;
                    cursor = next.getValue();
                }
                cover(covered, first, end, cancelled);
                if (code) cover(allocated, first, end, cancelled);
            }
        }
        return result;
    }

    private static Gap gap(int index, ElfImage.Segment segment, BigInteger base, BigInteger start, BigInteger end) {
        var section = new ElfImage.Section();
        section.name = ".forge.load." + index + "." + start.toString(16);
        section.type = 8; // The section describes mapped memory and has no payload of its own.
        section.flags = 2 | ((segment.flags & 2) != 0 ? 1 : 0) | ((segment.flags & 1) != 0 ? 4 : 0);
        section.address = start.longValue();
        long displacement = start.subtract(base).longValueExact();
        section.offset = Math.addExact(segment.offset, Math.min(segment.fileSize, displacement));
        section.size = end.subtract(start).longValueExact();
        section.alignment = 1;
        return new Gap(index, section);
    }

    /** Preserve the existing layout unless an exported function needs a missing executable mapping. */
    static List<ElfImage.Section> neededGaps(ElfImage image, List<FunctionSymbol> functions, BooleanSupplier cancelled) {
        if (functions.isEmpty()) return List.of();
        var gaps = sectionTableGaps(image, cancelled);
        var code = new TreeMap<Long, ElfImage.Section>(Long::compareUnsigned);
        for (var gap : gaps) {
            checkCancelled(cancelled);
            if (gap.section.isExecutableAllocation()) code.put(gap.section.address, gap.section);
        }
        if (code.isEmpty()) return List.of();
        for (var function : functions) {
            for (var range : function.ranges()) {
                checkCancelled(cancelled);
                var entry = code.floorEntry(UnsignedAddress.lastByte(range.address(), range.size()));
                if (entry == null) continue;
                var section = entry.getValue();
                if (Long.compareUnsigned(UnsignedAddress.lastByte(section.address, section.size), range.address()) >= 0) {
                    return gaps.stream().map(Gap::section).toList();
                }
            }
        }
        return List.of();
    }

    private static void cover(TreeMap<BigInteger, BigInteger> covered, BigInteger start, BigInteger end,
            BooleanSupplier cancelled) {
        var left = covered.floorEntry(start);
        if (left != null && left.getValue().compareTo(start) >= 0) {
            if (left.getValue().compareTo(end) >= 0) return;
            start = left.getKey();
            end = end.max(left.getValue());
        }
        var next = covered.ceilingEntry(start);
        while (next != null && next.getKey().compareTo(end) <= 0) {
            checkCancelled(cancelled);
            end = end.max(next.getValue());
            covered.remove(next.getKey());
            next = covered.ceilingEntry(start);
        }
        covered.put(start, end);
    }

    private static BigInteger unsigned(long value) {
        return value < 0 ? BigInteger.valueOf(value & Long.MAX_VALUE).setBit(63) : BigInteger.valueOf(value);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("ELF load allocation inventory cancelled");
    }

    private static void requireLoadExtent(ElfImage image, ElfImage.Segment segment, int index) {
        if (image.is64Bit()) {
            ElfImage.requireAddressExtent(segment.virtualAddress, segment.memorySize, "p_vaddr", index);
        }
        else if (segment.virtualAddress + segment.memorySize > 0x1_0000_0000L) {
            throw new IllegalArgumentException("PT_LOAD virtual range exceeds ELF32 address space at " + index);
        }
    }

    static List<Allocation> read(ElfImage image, BooleanSupplier cancelled) {
        List<Allocation> allocations = new ArrayList<>();
        for (int index = 0; index < image.segments().size(); index++) {
            checkCancelled(cancelled);
            var segment = image.segments().get(index);
            if (segment.type != 1 || segment.memorySize == 0) {
                continue;
            }
            requireLoadExtent(image, segment, index);
            var section = new ElfImage.Section();
            section.originalIndex = allocations.size() + 1;
            section.name = ".forge.load." + index;
            section.type = 8; // Inert SHT_NOBITS metadata, not recovered original sections.
            section.flags = 2 | ((segment.flags & 2) != 0 ? 1 : 0) | ((segment.flags & 1) != 0 ? 4 : 0);
            section.address = segment.virtualAddress;
            section.offset = segment.offset;
            section.size = segment.memorySize;
            // Segment alignment constrains VA/file congruence, not section VA alignment.
            section.alignment = 1;
            allocations.add(new Allocation(section, segment.fileSize));
        }
        return List.copyOf(allocations);
    }
}
