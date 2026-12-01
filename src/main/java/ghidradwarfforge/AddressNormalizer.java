package ghidradwarfforge;

/** Inverse of the ELF loader's modular target-address translation. Extent sizes are checked separately. */
public final class AddressNormalizer {
    private AddressNormalizer() {
    }

    public static long rebaseDelta(long ghidraImageBase, long elfImageBase) {
        return ghidraImageBase - elfImageBase;
    }

    public static long toGhidraAddress(long elfAddress, long rebaseDelta) {
        return elfAddress + rebaseDelta;
    }

    public static long toElfAddress(long ghidraAddress, long rebaseDelta) {
        return ghidraAddress - rebaseDelta;
    }

    public static long toGhidraAddress(long elfAddress, long rebaseDelta, int addressBits) {
        if (addressBits < 1 || addressBits > Long.SIZE) {
            throw new IllegalArgumentException("invalid target address width");
        }
        long mask = -1L >>> (Long.SIZE - addressBits);
        // A legitimate delta is the difference of two image bases in this space.
        if ((elfAddress & ~mask) != 0 || (addressBits < Long.SIZE && (rebaseDelta < -mask || rebaseDelta > mask))) {
            throw new ArithmeticException("address or rebase delta exceeds target width");
        }
        return (elfAddress + rebaseDelta) & mask;
    }

    public static long toElfAddress(long ghidraAddress, long rebaseDelta, int addressBits) {
        return toGhidraAddress(ghidraAddress, -rebaseDelta, addressBits);
    }

    public static long toElfExclusiveEnd(long ghidraEnd, long rebaseDelta, int addressBits) {
        return UnsignedAddress.endExclusive(toElfAddress(ghidraEnd - 1, rebaseDelta, addressBits), 1);
    }

}
