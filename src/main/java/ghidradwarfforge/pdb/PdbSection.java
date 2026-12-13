package ghidradwarfforge.pdb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * One section of the original image: its 40-byte COFF section header, copied unchanged into
 * the PDB, and the checked RVA and virtual extent used to place addresses in it. CodeView
 * section numbers are one-based positions in the original section table.
 */
public final class PdbSection {
    public static final int HEADER_SIZE = 40;
    private static final long ADDRESS_SPACE = 0x100000000L;

    private final byte[] header;
    private final long rva;
    private final long extent;

    /**
     * @param header the section's COFF header as the image records it
     * @param rva the section's relative virtual address, which must match the header
     * @param extent the number of bytes the section occupies when loaded
     */
    public PdbSection(byte[] header, long rva, long extent) {
        if (header == null || header.length != HEADER_SIZE) {
            throw new IllegalArgumentException("a COFF section header is 40 bytes");
        }
        if (rva < 0 || rva >= ADDRESS_SPACE || extent < 0 || extent > ADDRESS_SPACE - rva) {
            throw new IllegalArgumentException("section RVA or extent out of range: " + rva + ", " + extent);
        }
        this.header = header.clone();
        if (rva != Integer.toUnsignedLong(fields().getInt(12))) {
            throw new IllegalArgumentException("section RVA does not match its header: " + rva);
        }
        this.rva = rva;
        this.extent = extent;
    }

    public byte[] header() {
        return header.clone();
    }

    public long rva() {
        return rva;
    }

    public long extent() {
        return extent;
    }

    long characteristics() {
        return Integer.toUnsignedLong(fields().getInt(36));
    }

    private ByteBuffer fields() {
        return ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
    }
}
