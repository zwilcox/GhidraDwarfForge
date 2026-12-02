package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;

/** A linked address or an offset in one ELF object section. Zero is the unqualified section index. */
record DwarfCodeAddress(int section, BigInteger offset) {
    static DwarfCodeAddress of(int section, long bits) {
        return new DwarfCodeAddress(section, DwarfAddressSpace.unsigned(bits));
    }

    DwarfCodeAddress plus(BigInteger length) {
        return new DwarfCodeAddress(section, offset.add(length));
    }

    int commonSection(DwarfCodeAddress other) throws IOException {
        if (section != 0 && other.section != 0 && section != other.section) {
            throw new IOException("range endpoints reference different ELF sections");
        }
        return section == 0 ? other.section : section;
    }
}
