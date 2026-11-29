package ghidradwarfforge.elf;

/** Locate instruction bytes for an isolated DWARF emission test on a linked fixture. */
public final class FixtureTextRange {
    private static final long ALLOCATED_EXECUTABLE = 0x2 | 0x4;

    private FixtureTextRange() { }

    public static long start(ElfImage image, int length) {
        for (var section : image.sections()) {
            if (section.name.equals(".text") && (section.flags & ALLOCATED_EXECUTABLE) == ALLOCATED_EXECUTABLE
                    && section.size >= length) {
                return section.address;
            }
        }
        throw new IllegalArgumentException("fixture needs " + length + " executable bytes in .text");
    }
}
