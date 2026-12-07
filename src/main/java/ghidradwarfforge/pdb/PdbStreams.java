package ghidradwarfforge.pdb;

/** Encoders for the PDB info stream and the empty TPI and IPI streams. */
final class PdbStreams {
    static final long PDB_VERSION_VC70 = 20000404L;
    static final long FEATURE_VC140 = 20140508L;
    static final long TYPE_STREAM_VERSION_V80 = 20040203L;
    static final int TYPE_STREAM_HEADER_SIZE = 56;
    static final int FIRST_TYPE_INDEX = 0x1000;
    static final int TYPE_HASH_BUCKETS = 0x3ffff;
    static final int NO_STREAM = 0xffff;

    private PdbStreams() {
    }

    static byte[] info(PdbIdentity identity, NamedStreamMap named) {
        var output = new LittleEndianOutput().u32(PDB_VERSION_VC70).u32(identity.signature()).u32(identity.age())
            .bytes(identity.guid());
        named.encode(output);
        // The reference writes a zero niMac word between the map and the feature codes.
        return output.u32(0).u32(FEATURE_VC140).toByteArray();
    }

    /** A TPI or IPI stream with no records and no hash stream. */
    static byte[] emptyTypes() {
        var output = new LittleEndianOutput().u32(TYPE_STREAM_VERSION_V80).u32(TYPE_STREAM_HEADER_SIZE)
            .u32(FIRST_TYPE_INDEX).u32(FIRST_TYPE_INDEX).u32(0).u16(NO_STREAM).u16(NO_STREAM).u32(4)
            .u32(TYPE_HASH_BUCKETS);
        for (int field = 0; field < 6; field++) {
            output.u32(0);
        }
        return output.toByteArray();
    }
}
