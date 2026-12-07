package ghidradwarfforge.pdb;

import java.util.List;

/**
 * Writes PDB files. M1 writes the container and the fixed streams with no content.
 *
 * <p>The stream numbers are fixed: 0 is the empty old directory, 1 the PDB info stream,
 * 2 TPI, 3 DBI, 4 IPI, 5 {@code /LinkInfo} and 6 {@code /names}. The output depends only on
 * the arguments.
 */
public final class PdbWriter {
    static final int PDB_STREAM = 1;
    static final int TPI_STREAM = 2;
    static final int DBI_STREAM = 3;
    static final int IPI_STREAM = 4;
    static final int LINK_INFO_STREAM = 5;
    static final int NAMES_STREAM = 6;

    private PdbWriter() {
    }

    /** Returns a PDB with the given identity and COFF machine and no types, symbols or sources. */
    public static byte[] writeEmpty(PdbIdentity identity, int machine) {
        var named = new NamedStreamMap().put("/LinkInfo", LINK_INFO_STREAM).put("/names", NAMES_STREAM);
        return MsfWriter.write(List.of(new byte[0], PdbStreams.info(identity, named), PdbStreams.emptyTypes(),
            PdbStreams.emptyDbi(identity, machine), PdbStreams.emptyTypes(), new byte[0],
            new PdbStringTable().encode()));
    }
}
