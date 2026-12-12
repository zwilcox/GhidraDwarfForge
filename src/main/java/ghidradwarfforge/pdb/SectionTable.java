package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Places preferred virtual addresses in the original section table. An address becomes an
 * RVA by subtracting the preferred image base, then a one-based section number and a
 * zero-based offset in the one section that contains it.
 */
final class SectionTable {
    private static final long ADDRESS_SPACE = 0x100000000L;

    /** A CodeView address. */
    record Location(int section, long offset) {
    }

    private final long imageBase;
    private final List<PdbSection> sections;

    /**
     * Sections may not overlap, so every address has at most one section, and none may end
     * past the top of the 64-bit address space, so an address below the image base, which
     * wraps to a large RVA, is in no section.
     */
    SectionTable(long imageBase, List<PdbSection> sections) {
        this.imageBase = imageBase;
        this.sections = List.copyOf(sections);
        for (PdbSection section : this.sections) {
            if (imageBase != 0 && Long.compareUnsigned(section.rva() + section.extent(), -imageBase) > 0) {
                throw new IllegalArgumentException(
                    String.format("section at RVA 0x%x ends past the top of the address space", section.rva()));
            }
        }
        List<PdbSection> ordered = new ArrayList<>(this.sections);
        ordered.removeIf(section -> section.extent() == 0);
        ordered.sort(Comparator.comparingLong(PdbSection::rva));
        for (int index = 1; index < ordered.size(); index++) {
            PdbSection previous = ordered.get(index - 1);
            if (ordered.get(index).rva() < previous.rva() + previous.extent()) {
                throw new IllegalArgumentException(
                    String.format("sections overlap at RVA 0x%x", ordered.get(index).rva()));
            }
        }
    }

    /** The location of one byte. */
    Location locate(long address) {
        return locate(address, 1);
    }

    /**
     * The location of the half-open range [address, address + length), which must lie in one
     * section. A range may end exactly at the end of its section.
     */
    Location locate(long address, long length) {
        if (length < 1 || length > ADDRESS_SPACE) {
            throw new IllegalArgumentException("range length out of range: " + length);
        }
        long rva = address - imageBase;
        if (Long.compareUnsigned(rva, ADDRESS_SPACE) >= 0) {
            throw new IllegalArgumentException(
                String.format("address 0x%s is outside the image", Long.toUnsignedString(address, 16)));
        }
        for (int index = 0; index < sections.size(); index++) {
            PdbSection section = sections.get(index);
            long offset = rva - section.rva();
            if (offset >= 0 && offset < section.extent()) {
                if (length > section.extent() - offset) {
                    throw new IllegalArgumentException(String.format("range at 0x%s runs past the end of section %d",
                        Long.toUnsignedString(address, 16), index + 1));
                }
                return new Location(index + 1, offset);
            }
        }
        throw new IllegalArgumentException(
            String.format("address 0x%s is in no section", Long.toUnsignedString(address, 16)));
    }
}
