package ghidradwarfforge.pdb;

import java.util.Arrays;
import java.util.HexFormat;

/**
 * The values a debugger matches between an image and its PDB.
 *
 * <p>An RSDS record matches on the GUID and age, and an NB10 record on the signature and age.
 * The GUID is given as its 16 CodeView wire bytes, with the first three fields little-endian.
 * The age and signature are unsigned 32-bit values. The caller chooses all three; the writer
 * never derives one from the clock.
 */
public final class PdbIdentity {
    private static final long U32_MAX = 0xffffffffL;

    private final byte[] guid;
    private final long age;
    private final long signature;

    public PdbIdentity(byte[] guid, long age, long signature) {
        if (guid == null || guid.length != 16) {
            throw new IllegalArgumentException("a PDB GUID is 16 bytes");
        }
        if (age < 0 || age > U32_MAX) {
            throw new IllegalArgumentException("PDB age out of range: " + age);
        }
        if (signature < 0 || signature > U32_MAX) {
            throw new IllegalArgumentException("PDB signature out of range: " + signature);
        }
        this.guid = guid.clone();
        this.age = age;
        this.signature = signature;
    }

    public byte[] guid() {
        return guid.clone();
    }

    public long age() {
        return age;
    }

    public long signature() {
        return signature;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PdbIdentity identity && Arrays.equals(guid, identity.guid) && age == identity.age
            && signature == identity.signature;
    }

    @Override
    public int hashCode() {
        return 31 * (31 * Arrays.hashCode(guid) + Long.hashCode(age)) + Long.hashCode(signature);
    }

    @Override
    public String toString() {
        return "PdbIdentity[guid=" + HexFormat.of().formatHex(guid) + ", age=" + age + ", signature=" + signature + "]";
    }
}
