package ghidradwarfforge.pdb;

/**
 * The PDB string hash: {@code LHashPbCb} in Microsoft's reference implementation and
 * {@code hashStringV1} in LLVM. The named stream map, the {@code /names} table and the
 * symbol hash tables place their entries with it.
 */
final class PdbHash {
    private PdbHash() {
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
