package ghidradwarfforge;

/** Modular translation between the loaded program and the preferred image address space. Extent sizes are checked separately. */
public final class AddressNormalizer {
    private AddressNormalizer() {
    }

    public static long rebaseDelta(long ghidraImageBase, long preferredImageBase) {
        return ghidraImageBase - preferredImageBase;
    }

    /** 64-bit compatibility overload. Use the width-aware overload for a target address. */
    public static long toGhidraAddress(long preferredAddress, long rebaseDelta) {
        return toGhidraAddress(preferredAddress, rebaseDelta, Long.SIZE);
    }

    /** 64-bit compatibility overload. Use the width-aware overload for a target address. */
    public static long toElfAddress(long ghidraAddress, long rebaseDelta) {
        return toElfAddress(ghidraAddress, rebaseDelta, Long.SIZE);
    }

    /** Map an address in the image's preferred (ELF or PE) space to the loaded program. */
    public static long toGhidraAddress(long preferredAddress, long rebaseDelta, int addressBits) {
        if (addressBits < 1 || addressBits > Long.SIZE) {
            throw new IllegalArgumentException("invalid target address width");
        }
        long mask = -1L >>> (Long.SIZE - addressBits);
        // A legitimate delta is the difference of two image bases in this space.
        if ((preferredAddress & ~mask) != 0 || (addressBits < Long.SIZE && (rebaseDelta < -mask || rebaseDelta > mask))) {
            throw new ArithmeticException("address or rebase delta exceeds target width");
        }
        return (preferredAddress + rebaseDelta) & mask;
    }

    /** Normalize a Ghidra address at the target width, preserving unsigned high addresses. */
    public static long toPreferredAddress(long ghidraAddress, long rebaseDelta, int addressBits) {
        return toGhidraAddress(ghidraAddress, -rebaseDelta, addressBits);
    }

    public static long toElfAddress(long ghidraAddress, long rebaseDelta, int addressBits) {
        return toPreferredAddress(ghidraAddress, rebaseDelta, addressBits);
    }

    public static long toElfExclusiveEnd(long ghidraEnd, long rebaseDelta, int addressBits) {
        return UnsignedAddress.endExclusive(toElfAddress(ghidraEnd - 1, rebaseDelta, addressBits), 1);
    }

}
