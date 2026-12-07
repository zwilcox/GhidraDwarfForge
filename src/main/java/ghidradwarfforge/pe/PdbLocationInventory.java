package ghidradwarfforge.pe;

import java.util.ArrayList;
import java.util.List;
import ghidradwarfforge.pdb.PdbContent;

/** Counts logical variable intervals once, even when several CodeView records describe their pieces. */
public record PdbLocationInventory(int emitted, int lowered, int unavailable, List<Omission> omissions) {
    public static final PdbLocationInventory EMPTY = new PdbLocationInventory(0, 0, 0, List.of());

    public record Omission(String function, String ownerAddress, String block, String variable, String kind,
            String start, String end, String reason, String detail, String evidence) { }

    public PdbLocationInventory {
        omissions = List.copyOf(omissions);
        if (emitted < 0 || lowered < 0 || lowered > emitted || unavailable != omissions.size()) {
            throw new IllegalArgumentException("Inconsistent CodeView variable location counts");
        }
    }

    static final class Builder {
        private int emitted;
        private int lowered;
        private final List<Omission> omissions = new ArrayList<>();

        void add(String function, long entry, String block, String variable, PdbLocalPlan local) {
            for (var interval : local.intervals()) {
                if (interval.emitted()) {
                    emitted = Math.incrementExact(emitted);
                    if (interval.lowered()) lowered = Math.incrementExact(lowered);
                }
                else {
                    omit(function, entry, block, variable, local.local().parameter(), interval.range(),
                        interval.reason(), interval.detail(), interval.evidence());
                }
            }
        }

        void staticObject() {
            emitted = Math.incrementExact(emitted);
        }

        void omit(String function, long entry, String block, String name, boolean parameter, PdbContent.Range range,
                String reason, String detail, String evidence) {
            omissions.add(new Omission(function, address(entry), block, name, parameter ? "parameter" : "local",
                address(range.start()), address(range.end()), reason, detail, evidence));
        }

        PdbLocationInventory finish() {
            return new PdbLocationInventory(emitted, lowered, omissions.size(), omissions);
        }

        private static String address(long value) {
            return "0x" + Long.toUnsignedString(value, 16);
        }
    }
}
