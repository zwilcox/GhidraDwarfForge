package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.output.FileDigests;
import ghidradwarfforge.pdb.PdbWriter;

/** Identifies an intact Forge PDB and its published source before replacement. */
final class PdbOwnership {
    private static final byte[] MAGIC = "GhidraDwarfForge\0PDB\0v1\0".getBytes(StandardCharsets.US_ASCII);
    private static final int HASH_BYTES = 32;
    private static final int SOURCE_HASH = MAGIC.length + HASH_BYTES;
    private static final int SEAL = SOURCE_HASH + HASH_BYTES;
    private static final int SIZE = SEAL + HASH_BYTES;

    private PdbOwnership() { }

    static byte[] marker(String imageSha256, String sourceSha256) {
        return ByteBuffer.allocate(SIZE).put(MAGIC).put(hashBytes(imageSha256)).put(hashBytes(sourceSha256)).array();
    }

    /** Only the publisher's private stage is opened for writing. */
    static void sealStage(Path stage, String imageSha256, String sourceSha256, BooleanSupplier cancelled)
            throws IOException {
        byte[] expected = marker(imageSha256, sourceSha256);
        try (var file = FileChannel.open(stage, LinkOption.NOFOLLOW_LINKS, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            long offset = new PdbOwnershipStream(file, cancelled).locate(PdbWriter.OWNERSHIP_STREAM, SIZE);
            if (!Arrays.equals(readMarker(file, offset), expected)) throw new IOException("Unexpected staged PDB marker");
            var seal = ByteBuffer.wrap(hashWithZeroSeal(file, offset + SEAL, cancelled, null));
            while (seal.hasRemaining()) {
                check(cancelled);
                if (file.write(seal, offset + SEAL + seal.position()) <= 0) throw new IOException("Short PDB seal write");
            }
        }
    }

    /** Verify the same bytes as the publisher's snapshot before authorizing replacement under its lock. */
    static void verify(Path existing, String previousSourceSha256, String previousPdbSha256,
            BooleanSupplier cancelled) throws IOException {
        byte[] source = hashBytes(previousSourceSha256);
        try (var file = FileChannel.open(existing, LinkOption.NOFOLLOW_LINKS, StandardOpenOption.READ)) {
            long offset = new PdbOwnershipStream(file, cancelled).locate(PdbWriter.OWNERSHIP_STREAM, SIZE);
            byte[] stored = readMarker(file, offset);
            if (!Arrays.equals(MAGIC, 0, MAGIC.length, stored, 0, MAGIC.length) ||
                    !Arrays.equals(source, 0, HASH_BYTES, stored, SOURCE_HASH, SEAL)) {
                throw new IOException("PDB ownership marker does not identify the published Forge source");
            }
            MessageDigest observed = FileDigests.newSha256();
            byte[] computed = hashWithZeroSeal(file, offset + SEAL, cancelled, observed);
            if (!Arrays.equals(stored, SEAL, SIZE, computed, 0, HASH_BYTES) ||
                    !MessageDigest.isEqual(observed.digest(), hashBytes(previousPdbSha256))) {
                throw new IOException("PDB differs from its sealed Forge generation or publication snapshot");
            }
        }
    }

    private static byte[] readMarker(FileChannel file, long offset) throws IOException {
        ByteBuffer data = ByteBuffer.allocate(SIZE);
        while (data.hasRemaining()) {
            if (file.read(data, offset + data.position()) <= 0) throw new IOException("Truncated PDB ownership marker");
        }
        return data.array();
    }

    private static byte[] hashWithZeroSeal(FileChannel file, long sealOffset, BooleanSupplier cancelled,
            MessageDigest observed) throws IOException {
        MessageDigest normalized = FileDigests.newSha256();
        ByteBuffer chunk = ByteBuffer.allocate(64 * 1024);
        long pos = 0;
        long size = file.size();
        while (pos < size) {
            check(cancelled);
            chunk.clear().limit((int) Math.min(chunk.capacity(), size - pos));
            int count = file.read(chunk, pos);
            if (count <= 0) throw new IOException("PDB changed while checking ownership");
            byte[] bytes = chunk.array();
            if (observed != null) observed.update(bytes, 0, count);
            long start = Math.max(pos, sealOffset);
            long end = Math.min(pos + count, sealOffset + HASH_BYTES);
            if (start < end) Arrays.fill(bytes, (int) (start - pos), (int) (end - pos), (byte) 0);
            normalized.update(bytes, 0, count);
            pos += count;
        }
        check(cancelled);
        if (file.size() != size) throw new IOException("PDB changed while checking ownership");
        return normalized.digest();
    }

    private static byte[] hashBytes(String sha256) {
        if (sha256 == null || sha256.length() != 2 * HASH_BYTES) throw new IllegalArgumentException("Expected SHA-256");
        return HexFormat.of().parseHex(sha256);
    }

    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("PDB ownership check cancelled");
    }
}
