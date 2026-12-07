package ghidradwarfforge.pdb;

/** Encoders for the fixed PDB streams: the PDB info stream, and the TPI, IPI and DBI headers. */
final class PdbStreams {
    static final long PDB_VERSION_VC70 = 20000404L;
    static final long FEATURE_VC140 = 20140508L;
    static final long TYPE_STREAM_VERSION_V80 = 20040203L;
    static final int TYPE_STREAM_HEADER_SIZE = 56;
    static final int FIRST_TYPE_INDEX = 0x1000;
    static final int TYPE_HASH_BUCKETS = 0x3ffff;
    static final long DBI_VERSION_V70 = 19990903L;
    static final long SECTION_CONTRIBUTIONS_V60 = 0xf12eba2dL;
    /** The new-format flag with toolchain version 14.11, as lld writes it. */
    static final int DBI_BUILD_NUMBER = 0x8e0b;
    static final int NO_STREAM = 0xffff;
    static final int OPTIONAL_DEBUG_STREAMS = 11;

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

    /** A DBI stream with no modules, contributions, sections, sources or symbol streams. */
    static byte[] emptyDbi(PdbIdentity identity, int machine) {
        if (machine < 0 || machine > 0xffff) {
            throw new IllegalArgumentException("COFF machine out of range: " + machine);
        }
        byte[] editAndContinueNames = new PdbStringTable().encode();
        var output = new LittleEndianOutput().u32(0xffffffffL).u32(DBI_VERSION_V70).u32(identity.age())
            .u16(NO_STREAM).u16(DBI_BUILD_NUMBER).u16(NO_STREAM).u16(0).u16(NO_STREAM).u16(0)
            .u32(0).u32(4).u32(4).u32(4).u32(0).u32(0).u32(2 * OPTIONAL_DEBUG_STREAMS)
            .u32(editAndContinueNames.length).u16(0).u16(machine).u32(0);
        output.u32(SECTION_CONTRIBUTIONS_V60);
        output.u16(0).u16(0);
        output.u16(0).u16(0);
        output.bytes(editAndContinueNames);
        for (int stream = 0; stream < OPTIONAL_DEBUG_STREAMS; stream++) {
            output.u16(NO_STREAM);
        }
        return output.toByteArray();
    }
}
