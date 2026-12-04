package ghidradwarfforge;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.function.LongSupplier;

/** Checks rebasing and unsigned ELF address arithmetic against exact integer results. */
public final class AddressNormalizerSmoke {
    private AddressNormalizerSmoke() {
    }

    public static void main(String[] args) {
        long delta32 = AddressNormalizer.rebaseDelta(0xffff0000L, 0x10000L);
        assertEquals(0x20000L, AddressNormalizer.toGhidraAddress(0x40000L, delta32, 32));
        assertEquals(0x40000L, AddressNormalizer.toElfAddress(0x20000L, delta32, 32));
        assertEquals(0x100000000L, AddressNormalizer.toElfExclusiveEnd(0x20000L, 0x20000L, 32));
        assertEquals(0x2000000L,
            AddressNormalizer.rebaseDelta(0x2400000L, 0x400000L));
        assertEquals(0x401136L,
            AddressNormalizer.toElfAddress(0x2401136L, 0x2000000L, Long.SIZE));
        assertEquals(-0x100000L,
            AddressNormalizer.rebaseDelta(0x300000L, 0x400000L));
        assertEquals(0x401136L,
            AddressNormalizer.toElfAddress(0x301136L, -0x100000L, Long.SIZE));
        assertEquals(Long.MIN_VALUE, AddressNormalizer.rebaseDelta(Long.MAX_VALUE, -1));
        // The two public 64-bit compatibility methods must still wrap across bit 63.
        assertEquals(Long.MAX_VALUE, AddressNormalizer.toElfAddress(Long.MIN_VALUE, 1));
        long kernel = 0xffffffff81000000L;
        assertEquals(kernel + 0x123, AddressNormalizer.toElfAddress(0x401123L,
            AddressNormalizer.rebaseDelta(0x401000L, kernel), Long.SIZE));
        assertEquals(Long.MIN_VALUE, AddressNormalizer.toGhidraAddress(Long.MAX_VALUE, 1));
        assertEquals(0x401123L, AddressNormalizer.toGhidraAddress(kernel + 0x123,
            AddressNormalizer.rebaseDelta(0x401000L, kernel), Long.SIZE));
        checkRebaseWidths();
        checkUnsignedArithmetic();
        System.out.println("address-normalizer-smoke=PASS");
    }

    private static void checkRebaseWidths() {
        for (int width : new int[] {1, 16, 32}) {
            long maximum = (1L << width) - 1;
            assertEquals(0, AddressNormalizer.toGhidraAddress(maximum, 1, width));
            assertEquals(maximum, AddressNormalizer.toElfAddress(0, 1, width));
            assertEquals(maximum, AddressNormalizer.toGhidraAddress(0, maximum, width));
            assertEquals(0, AddressNormalizer.toGhidraAddress(maximum, -maximum, width));
            for (long delta : new long[] {maximum + 1, -maximum - 1}) {
                try {
                    AddressNormalizer.toGhidraAddress(0, delta, width);
                    throw new AssertionError("accepted out-of-width rebase delta " + delta);
                }
                catch (ArithmeticException expected) {
                    // Only differences between representable bases are admissible.
                }
            }
        }
        for (int width : new int[] {0, 65}) {
            try {
                AddressNormalizer.toGhidraAddress(0, 0, width);
                throw new AssertionError("accepted invalid target address width " + width);
            }
            catch (IllegalArgumentException expected) {
                // Invalid widths must fail before computing a shifted mask.
            }
        }
    }

    private static void checkUnsignedArithmetic() {
        BigInteger addressLimit = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
        BigInteger countLimit = BigInteger.valueOf(Long.MAX_VALUE);
        long[] words = {0, 1, 0xffff_fffeL, 0xffff_ffffL, 0x1_0000_0000L,
            Long.MAX_VALUE - 1, Long.MAX_VALUE, Long.MIN_VALUE,
            Long.MIN_VALUE + 1, 0xffff_ffff_8100_0000L, -2, -1};
        for (long base : words) {
            BigInteger original = new BigInteger(Long.toUnsignedString(base));
            for (long word : words) {
                BigInteger unsigned = new BigInteger(Long.toUnsignedString(word));
                checkBounded(unsigned.subtract(original), countLimit,
                    () -> UnsignedAddress.distance(base, word));
                checkBounded(original.add(unsigned), addressLimit,
                    () -> UnsignedAddress.addDisplacement(base, word, false));
                checkBounded(original.add(BigInteger.valueOf(word)), addressLimit,
                    () -> UnsignedAddress.addDisplacement(base, word, true));
            }
        }
        checkByteExtents(words, addressLimit);
    }

    private record Extent(long address, long size, BigInteger start, BigInteger end) {}

    private static void checkByteExtents(long[] addresses, BigInteger addressLimit) {
        List<Extent> bounded = new ArrayList<>();
        // Empty extents and the last byte of each address space are valid inputs
        // to the predicates. A DWARF end_sequence address must itself fit.
        long[] sizes = {-1, 0, 1, 2, 3, 8, Long.MAX_VALUE};
        BigInteger invalid = BigInteger.valueOf(-1);
        for (long address : addresses) {
            BigInteger start = new BigInteger(Long.toUnsignedString(address));
            for (long size : sizes) {
                BigInteger end = start.add(BigInteger.valueOf(size));
                BigInteger last = end.subtract(BigInteger.ONE);
                checkBounded(size < 0 ? invalid : end, addressLimit,
                    () -> UnsignedAddress.addOffset(address, size));
                checkBounded(size <= 0 ? invalid : last, addressLimit,
                    () -> UnsignedAddress.lastByte(address, size));
                checkBounded(size <= 0 ? invalid : end, addressLimit,
                    () -> UnsignedAddress.endExclusive(address, size));
                for (int width : new int[] {2, 4, 8}) {
                    boolean fits = (width == 4 || width == 8) && size > 0 &&
                        last.bitLength() <= Byte.SIZE * width;
                    if (UnsignedAddress.fitsObject(address, size, width) != fits) {
                        throw new AssertionError("ELF object width " + width + " at " + start + " size " + size);
                    }
                }
                if (size >= 0 && last.compareTo(addressLimit) <= 0) {
                    bounded.add(new Extent(address, size, start, end));
                }
            }
        }

        for (Extent first : bounded) {
            for (Extent second : bounded) {
                boolean nonempty = first.size > 0 && second.size > 0;
                boolean contained = nonempty && first.start.compareTo(second.start) <= 0 &&
                    second.end.compareTo(first.end) <= 0;
                boolean overlap = nonempty && first.start.compareTo(second.end) < 0 &&
                    second.start.compareTo(first.end) < 0;
                if (UnsignedAddress.contains(first.address, first.size, second.address, second.size) != contained) {
                    throw new AssertionError("incorrect containment for " + first + " and " + second);
                }
                if (UnsignedAddress.overlaps(first.address, first.size, second.address, second.size) != overlap) {
                    throw new AssertionError("incorrect overlap for " + first + " and " + second);
                }
            }
        }
    }

    private static void checkBounded(BigInteger expected, BigInteger limit, LongSupplier operation) {
        boolean representable = expected.signum() >= 0 && expected.compareTo(limit) <= 0;
        long actual;
        try {
            actual = operation.getAsLong();
        }
        catch (IllegalArgumentException rejected) {
            if (representable) throw new AssertionError("rejected representable result " + expected, rejected);
            return;
        }
        if (!representable) throw new AssertionError("accepted out-of-range result " + expected);
        assertEquals(expected.longValue(), actual);
    }

    private static void assertEquals(long expected, long actual) {
        if (expected != actual) {
            throw new AssertionError("expected 0x" + Long.toHexString(expected) +
                " but found 0x" + Long.toHexString(actual));
        }
    }

}
