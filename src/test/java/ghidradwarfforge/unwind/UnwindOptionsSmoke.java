package ghidradwarfforge.unwind;

import java.util.List;
import java.util.Map;
import ghidradwarfforge.elf.ElfRelocatedPointers;

public final class UnwindOptionsSmoke {
    public static void main(String[] args) {
        optionBounds();
        require(UnwindOptions.parse(Map.of()).mode() == UnwindOptions.Mode.OFF);
        require(UnwindOptions.parse(Map.of("synthesize-unwind", "strict")).condition(8, 0, List.of()).equals(UnwindStackSeparation.NONE));
        for (var options : List.of(
                Map.of("synthesize-unwind", "yes"),
                Map.of("synthesize-unwind", "conditioned"),
                Map.of("unwind-stack-separation", "100:200"),
                Map.of("synthesize-unwind", "strict", "unwind-stack-separation", "100:200"),
                Map.of("synthesize-unwind", "strict", "unwind-relocated-pointers", "fixed"),
                Map.of("unwind-relocated-pointers", "yes"))) {
            reject(() -> UnwindOptions.parse(options));
        }
        for (String range : List.of("", "100", "100:ff", "100:200,", "-1:2", "0x:2", "1:10000000000000000")) {
            reject(() -> UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned", "unwind-stack-separation", range)));
        }
        var options = UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned",
            "unwind-stack-separation", "0x100:11f,110:127,200:207", "unwind-relocated-pointers", "fixed"));
        var pointers = List.of(new ElfRelocatedPointers.Pointer(0x108, 0x200, 0, 0, "unused"));
        var condition = options.condition(8, 0x1000, pointers);
        require(condition.regions().equals(List.of(new UnwindStackSeparation.Region(0x1100, 0x1127),
            new UnwindStackSeparation.Region(0x1200, 0x1207))));
        require(condition.fixedPointers().equals(List.of(new UnwindStackSeparation.Pointer(0x1108, 0x1200))));
        require(condition.readPointer(new UnwindFlow.Constant(0x1108, 8), 8).value() == 0x1200);
        require(!UnwindStackSeparation.NONE.admits(condition));
        require(condition.basis().contains("throughout execution"));
        var large = UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned", "unwind-stack-separation", "ffffffff:100000001"));
        reject(() -> large.condition(4, 0, List.of()));
        for (int width : List.of(4, 8)) checkBoundaryRebase(width);
        System.out.println("unwind-options-smoke=PASS");
    }

    private static void require(boolean value) { if (!value) throw new AssertionError(); }

    private static void checkBoundaryRebase(int width) {
        int bits = width * Byte.SIZE;
        long limit = -1L >>> (Long.SIZE - bits);
        long midpoint = 1L << (bits - 1);
        var original = new UnwindStackSeparation.Region(midpoint - 16, midpoint + 15);
        var options = new UnwindOptions(UnwindOptions.Mode.CONDITIONED, List.of(original), true);
        var condition = options.condition(width, midpoint, List.of());
        require(condition.regions().equals(List.of(new UnwindStackSeparation.Region(0, 15),
            new UnwindStackSeparation.Region(limit - 15, limit))));
        require(condition.elfRegions(midpoint).equals(options.ranges()));
        require(condition.permits(new UnwindFlow.Constant(8, width), 8));
        require(condition.permits(new UnwindFlow.Constant(limit - 7, width), 8));
        require(!condition.permits(new UnwindFlow.Constant(limit - 1, width), 4));
        require(!condition.permits(new UnwindFlow.Constant(15, width), 2));
        reject(() -> options.condition(width, midpoint,
            List.of(new ElfRelocatedPointers.Pointer(midpoint - 1, 0, 0, 0, "split pointer"))));
        var fixed = options.condition(width, midpoint,
            List.of(new ElfRelocatedPointers.Pointer(midpoint, 0, 0, 0, "fixed low address")));
        reject(() -> fixed.requireCompatibleStore(new UnwindFlow.Constant(limit - 1, width), 4));
        // Adjacent linked intervals were separate choices, even when their images touch opposite limits.
        var separate = new UnwindOptions(UnwindOptions.Mode.CONDITIONED, List.of(
            new UnwindStackSeparation.Region(original.first(), midpoint - 1),
            new UnwindStackSeparation.Region(midpoint, original.last())), false);
        require(separate.condition(width, midpoint, List.of()).elfRegions(midpoint).equals(separate.ranges()));
    }

    private static void optionBounds() {
        var ranges = new java.util.ArrayList<UnwindStackSeparation.Region>();
        var text = new java.util.ArrayList<String>();
        for (int index = 0; index < 64; index++) {
            long start = index * 16L;
            ranges.add(new UnwindStackSeparation.Region(start, start + 7));
            text.add(Long.toHexString(start) + ":" + Long.toHexString(start + 7));
        }
        var exact = new UnwindOptions(UnwindOptions.Mode.CONDITIONED, ranges, false);
        var parsed = UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned",
            "unwind-stack-separation", String.join(",", text)));
        require(parsed.equals(exact));
        require(exact.condition(4, 0, List.of()).regions().equals(ranges));
        ranges.add(new UnwindStackSeparation.Region(0x1000, 0x1007));
        reject(() -> new UnwindOptions(UnwindOptions.Mode.CONDITIONED, ranges, false));
        reject(() -> UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned",
            "unwind-stack-separation", String.join(",", text) + ",1000:1007")));
        reject(() -> UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned",
            "unwind-stack-separation", "0".repeat(4097))));
        ranges.clear();
        require(exact.ranges().size() == 64);
        reject(() -> exact.condition(8, 0, List.of(new ElfRelocatedPointers.Pointer(0, 0, 0, 0, "unapproved"))));
        for (var mode : List.of(UnwindOptions.Mode.OFF, UnwindOptions.Mode.STRICT)) {
            reject(() -> new UnwindOptions(mode, List.of(), true));
        }
        var merged = UnwindOptions.parse(Map.of("synthesize-unwind", "conditioned",
            "unwind-stack-separation", "8000000000000010:8000000000000017,100:1ff,110:11f,100:1ff"));
        require(merged.condition(8, 0x1000, List.of()).regions().equals(List.of(
            new UnwindStackSeparation.Region(0x1100, 0x11ff),
            new UnwindStackSeparation.Region(0x8000000000001010L, 0x8000000000001017L))));
        require(!merged.condition(8, 0, List.of()).basis().contains("pointer retains"));
        var fixed = new UnwindOptions(UnwindOptions.Mode.CONDITIONED,
            List.of(new UnwindStackSeparation.Region(0x100, 0x1ff)), true);
        long boundary = Long.MAX_VALUE - 3;
        var crossing = fixed.condition(8, 0, List.of(new ElfRelocatedPointers.Pointer(boundary, -1L, 0, 0, "crossing")));
        require(crossing.regions().contains(new UnwindStackSeparation.Region(boundary, boundary + 7)) &&
            crossing.fixedPointers().contains(new UnwindStackSeparation.Pointer(boundary, -1L)));
        var sorted = fixed.condition(8, 0x1000, List.of(
            new ElfRelocatedPointers.Pointer(0x180, 0x300, 0, 0, "last"),
            new ElfRelocatedPointers.Pointer(0x110, 0x200, 0, 0, "first")));
        require(sorted.fixedPointers().equals(List.of(new UnwindStackSeparation.Pointer(0x1110, 0x1200),
            new UnwindStackSeparation.Pointer(0x1180, 0x1300))));
    }

    private static void reject(Runnable body) {
        try { body.run(); }
        catch (IllegalArgumentException expected) { return; }
        throw new AssertionError("invalid condition accepted");
    }
}
