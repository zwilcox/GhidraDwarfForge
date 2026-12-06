package ghidradwarfforge.model;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Address is the true entry; body ranges stay sorted by address. The lexical
 * name remains the source/signature/location key. A recorded plain namespace
 * path supplies an analyst-facing display name, not original C++ identity.
 */
public record FunctionSymbol(String name, long address, List<FunctionRange> ranges,
        List<String> namespacePath) {
    public FunctionSymbol(String name, long address, long size) {
        this(name, address, List.of(new FunctionRange(address, size)), List.of());
    }

    public FunctionSymbol(String name, long address, List<FunctionRange> ranges) {
        this(name, address, ranges, List.of());
    }

    public FunctionSymbol {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("function name is required");
        }
        if (namespacePath == null || namespacePath.stream().anyMatch(
                part -> part == null || part.isBlank())) {
            throw new IllegalArgumentException("invalid function namespace path for " + name);
        }
        namespacePath = List.copyOf(namespacePath);
        if (ranges == null || ranges.isEmpty()) {
            throw new IllegalArgumentException("function ranges are required for " + name);
        }
        ranges = List.copyOf(ranges);
        long previousEnd = 0;
        for (FunctionRange range : ranges) {
            if (Long.compareUnsigned(range.address(), previousEnd) < 0) {
                throw new IllegalArgumentException(
                    "function ranges overlap or are unsorted for " + name);
            }
            previousEnd = range.endExclusive();
        }
        if (ranges.stream().noneMatch(range -> range.contains(address))) {
            throw new IllegalArgumentException(
                "function entry is outside its body ranges for " + name);
        }
    }

    public String qualifiedDisplayName() {
        return namespacePath.isEmpty() ? name : String.join("::", namespacePath) +
            "::" + name;
    }

    /**
     * Ghidra permits literal delimiters in names. Preserve their spelling,
     * but never silently flatten distinct recorded identities to one name.
     * Same-path/name functions at different addresses remain valid duplicates.
     */
    public static void validateDisplayNames(List<FunctionSymbol> functions) {
        Map<String, FunctionSymbol> identities = new HashMap<>();
        for (FunctionSymbol function : functions) {
            FunctionSymbol previous = identities.putIfAbsent(
                function.qualifiedDisplayName(), function);
            if (previous != null && (!previous.name().equals(function.name()) ||
                    !previous.namespacePath().equals(function.namespacePath()))) {
                throw new IllegalArgumentException("ambiguous qualified function display " +
                    "name '" + function.qualifiedDisplayName() + "': namespace " +
                    previous.namespacePath() + " / lexical name '" + previous.name() +
                    "' conflicts with namespace " + function.namespacePath() +
                    " / lexical name '" + function.name() + "'");
            }
        }
    }

    public boolean contiguous() {
        return ranges.size() == 1;
    }

    public boolean usesRangeList() {
        // A contiguous interior entry also needs entry-first intervals for
        // consumers that do not interpret DW_AT_entry_pc.
        return !contiguous() || address != ranges.get(0).address();
    }

    public long size() {
        if (!contiguous()) {
            throw new IllegalStateException("discontiguous function has no single size: " + name);
        }
        return ranges.get(0).size();
    }

    public boolean contains(long candidate) {
        return ranges.stream().anyMatch(range -> range.contains(candidate));
    }
}
