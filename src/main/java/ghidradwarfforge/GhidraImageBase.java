package ghidradwarfforge;

import ghidra.app.util.opinion.ElfLoader;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;

/** The original ELF image base and translations to and from the program address space. */
public final class GhidraImageBase {
    private GhidraImageBase() {
    }

    public static long toElfAddress(Address address, long rebaseDelta) {
        return AddressNormalizer.toElfAddress(address.getOffset(), rebaseDelta, address.getAddressSpace().getSize());
    }

    public static Address toGhidraAddress(AddressSpace space, long elfAddress, long rebaseDelta) {
        return space.getAddress(AddressNormalizer.toGhidraAddress(elfAddress, rebaseDelta, space.getSize()));
    }

    /**
     * ElfProgramBuilder maps ELF addresses by adding the current program base
     * minus the recorded import base. Ghidra 12.2's DIEContainer reads the same
     * property for compiler DWARF that needs a base fixup. ElfHeader selects
     * the import base from the first 20 program headers.
     */
    public static long originalImageBase(Program program) {
        final Long recorded;
        try {
            recorded = ElfLoader.getElfOriginalImageBase(program);
        }
        catch (IllegalArgumentException invalid) {
            throw new IllegalStateException("Ghidra's ELF original image-base metadata is invalid; " +
                "cannot establish address translation", invalid);
        }
        if (recorded == null) {
            throw new IllegalStateException("Ghidra's ELF original image-base metadata is missing; " +
                "cannot establish address translation");
        }
        return recorded.longValue();
    }
}
