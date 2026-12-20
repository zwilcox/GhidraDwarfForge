package ghidradwarfforge.validation;

import java.io.IOException;
import java.util.Map;

/**
 * The work one check may do, in proportion to the bytes it reads. Small references can reach one abbreviation
 * table, list, expression or line table many times, so crafted input could otherwise cost quadratic time and
 * the memory of everything parsed on the way.
 */
final class DwarfBudget {
    /** Work units per input byte. Measured compiler output and Forge exports used less than one. */
    static final long PER_BYTE = 16;
    /** Parsed abbreviations stay cached, so each also holds memory until the check ends. */
    static final long ABBREVIATION = 8;
    /** Work units allowed for any input, so that small files never meet the limit. */
    static final long BASE = 1L << 20;

    private long remaining;

    DwarfBudget(long limit) {
        if (limit < 0) throw new IllegalArgumentException("negative DWARF work budget");
        remaining = limit;
    }

    static DwarfBudget forSections(Map<String, DwarfInput> sections) {
        long bytes = 0;
        for (var section : sections.values()) bytes += section.end();
        // Loaded sections fit in memory, so this cannot overflow.
        return new DwarfBudget(Math.addExact(BASE, Math.multiplyExact(PER_BYTE, bytes)));
    }

    static DwarfBudget unlimited() {
        return new DwarfBudget(Long.MAX_VALUE);
    }

    void spend(long units) throws IOException {
        if (units < 0 || units > remaining) throw new IOException("DWARF check exceeds its work budget");
        remaining -= units;
    }

    long remaining() {
        return remaining;
    }
}
