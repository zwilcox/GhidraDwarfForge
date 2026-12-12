package ghidradwarfforge.pdb;

/**
 * The PDB string hash: {@code LHashPbCb} in Microsoft's reference implementation and
 * {@code hashStringV1} in LLVM. The named stream map, the {@code /names} table and the
 * symbol hash tables place their entries with it. Type records that are not named
 * definitions are hashed with {@link #bufferV8}.
 */
final class PdbHash {
    private static final int[] CRC_TABLE = new int[256];

    static {
        for (int value = 0; value < 256; value++) {
            int crc = value;
            for (int bit = 0; bit < 8; bit++) {
                crc = (crc & 1) != 0 ? (crc >>> 1) ^ 0xEDB88320 : crc >>> 1;
            }
            CRC_TABLE[value] = crc;
        }
    }

    private PdbHash() {
    }

    /** LLVM's {@code hashBufferV8}: the reflected CRC-32, started from 0 and not inverted at the end. */
    static int bufferV8(byte[] bytes) {
        int crc = 0;
        for (byte value : bytes) {
            crc = (crc >>> 8) ^ CRC_TABLE[(crc ^ value) & 0xff];
        }
        return crc;
    }

    static int stringV1(byte[] bytes) {
        int result = 0;
        int whole = bytes.length & ~3;
        for (int index = 0; index < whole; index += 4) {
            result ^= (bytes[index] & 0xff) | (bytes[index + 1] & 0xff) << 8
                | (bytes[index + 2] & 0xff) << 16 | (bytes[index + 3] & 0xff) << 24;
        }
        int index = whole;
        if (bytes.length - index >= 2) {
            result ^= (bytes[index] & 0xff) | (bytes[index + 1] & 0xff) << 8;
            index += 2;
        }
        if (index < bytes.length) {
            result ^= bytes[index] & 0xff;
        }
        result |= 0x20202020;
        result ^= result >>> 11;
        return result ^ (result >>> 16);
    }
}
