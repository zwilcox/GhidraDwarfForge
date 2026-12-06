package ghidradwarfforge.model;

import ghidradwarfforge.UnsignedAddress;

/** One half-open body range of an exported function in original ELF addresses. */
public record FunctionRange(long address, long size) {
    public FunctionRange {
        UnsignedAddress.endExclusive(address, size);
    }

    public long endExclusive() {
        return address + size; // The constructor checked the exclusive endpoint.
    }

    public boolean contains(long candidate) {
        return Long.compareUnsigned(candidate - address, size) < 0;
    }
}
