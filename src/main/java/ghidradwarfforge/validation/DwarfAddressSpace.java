package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.HashMap;
import java.util.Map;

/** Address limits derived from allocated ELF sections, including the exclusive end 2^64. */
final class DwarfAddressSpace {
    record Section(long address, long size, boolean executable, int index) {
        Section(long address, long size, boolean executable) { this(address, size, executable, 0); }
    }
    record Span(BigInteger begin, BigInteger end) { }

    private final List<Span> allocations;
    private final List<Span> executable;
    private final Map<Integer, Section> objectSections = new HashMap<>();

    DwarfAddressSpace(int width, List<Section> sections) throws IOException {
        if (width != 4 && width != 8) throw new IOException("invalid ELF address width");
        BigInteger limit = BigInteger.ONE.shiftLeft(8 * width);
        var all = new ArrayList<Span>();
        var code = new ArrayList<Span>();
        for (Section section : sections) {
            if (section.index() != 0) objectSections.put(section.index(), section);
            if (section.size() == 0) continue;
            BigInteger begin = unsigned(section.address());
            BigInteger end = begin.add(unsigned(section.size()));
            if (end.compareTo(limit) > 0) throw new IOException("allocated section address overflow");
            var span = new Span(begin, end);
            all.add(span);
            if (section.executable()) code.add(span);
        }
        allocations = merge(all);
        executable = merge(code);
    }

    boolean containsSized(long address, long length, boolean includeData) {
        BigInteger start = unsigned(address);
        BigInteger end = start.add(unsigned(length));
        return contains(includeData ? allocations : executable, start, end);
    }

    boolean containsCode(BigInteger start, BigInteger end, boolean envelope) {
        if (!envelope) return contains(executable, start, end);
        return !executable.isEmpty() && executable.getFirst().begin().compareTo(start) <= 0 &&
            start.compareTo(executable.getLast().end()) < 0 && end.compareTo(executable.getLast().end()) <= 0;
    }

    boolean containsCode(int section, BigInteger start, BigInteger end, boolean envelope) {
        if (section == 0) return containsCode(start, end, envelope);
        return withinObjectSection(section, start, end, false);
    }

    boolean containsSized(DwarfCodeAddress address, long length, boolean includeData) {
        if (address.section() == 0) return containsSized(address.offset().longValue(), length, includeData);
        return withinObjectSection(address.section(), address.offset(), address.offset().add(unsigned(length)), includeData);
    }

    private boolean withinObjectSection(int section, BigInteger start, BigInteger end, boolean includeData) {
        var allocation = objectSections.get(section);
        if (allocation == null || (!includeData && !allocation.executable())) return false;
        BigInteger size = unsigned(allocation.size());
        return start.signum() >= 0 && start.compareTo(size) < 0 && end.compareTo(size) <= 0;
    }

    static boolean contains(List<Span> spans, BigInteger start, BigInteger end) {
        int low = 0, high = spans.size();
        while (low < high) {
            int mid = (low + high) >>> 1;
            if (spans.get(mid).begin().compareTo(start) <= 0) low = mid + 1;
            else high = mid;
        }
        if (low == 0) return false;
        BigInteger bound = spans.get(low - 1).end();
        return start.compareTo(bound) < 0 && end.compareTo(bound) <= 0;
    }

    static List<Span> merge(ArrayList<Span> ranges) {
        ranges.sort(Comparator.comparing(Span::begin));
        return mergeSorted(ranges);
    }

    static List<Span> mergeSorted(List<Span> ranges) {
        var result = new ArrayList<Span>();
        for (Span span : ranges) {
            if (result.isEmpty() || result.getLast().end().compareTo(span.begin()) < 0) result.add(span);
            else if (result.getLast().end().compareTo(span.end()) < 0) {
                result.set(result.size() - 1, new Span(result.getLast().begin(), span.end()));
            }
        }
        return result;
    }

    static BigInteger unsigned(long bits) {
        return bits < 0 ? BigInteger.valueOf(bits & Long.MAX_VALUE).setBit(63) : BigInteger.valueOf(bits);
    }
}
