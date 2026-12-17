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
    private static final byte[] PATH_MAGIC = "GhidraDwarfForge\0PDB\0v2\0".getBytes(StandardCharsets.US_ASCII);
    private static final int HASH_BYTES = 32;
    private static final int IMAGE_HASH = MAGIC.length;
    private static final int SOURCE_HASH = MAGIC.length + HASH_BYTES;
    private static final int SEAL = SOURCE_HASH + HASH_BYTES;
    private static final int SIZE = SEAL + HASH_BYTES;
    private static final int PATH_SIZE = SIZE + HASH_BYTES;

    private PdbOwnership() { }

    static byte[] marker(String imageSha256, String sourceSha256) {
        return ByteBuffer.allocate(SIZE).put(MAGIC).put(hashBytes(imageSha256)).put(hashBytes(sourceSha256)).array();
    }

    static byte[] marker(String imageSha256, String sourceSha256, Path inputPath) throws IOException {
        byte[] bytes = Arrays.copyOf(marker(imageSha256, sourceSha256), PATH_SIZE);
        System.arraycopy(PATH_MAGIC, 0, bytes, 0, PATH_MAGIC.length);
        System.arraycopy(pathHash(inputPath), 0, bytes, SIZE, HASH_BYTES);
        return bytes;
    }

    /** Only the publisher's private stage is opened for writing. */
    static void sealStage(Path stage, String imageSha256, String sourceSha256, BooleanSupplier cancelled)
            throws IOException {
        sealStage(stage, marker(imageSha256, sourceSha256), cancelled);
    }

    static void sealStage(Path stage, byte[] expected, BooleanSupplier cancelled) throws IOException {
        try (var file = FileChannel.open(stage, LinkOption.NOFOLLOW_LINKS, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            var marker = new PdbOwnershipStream(file, cancelled).locate(PdbWriter.OWNERSHIP_STREAM);
            long offset = marker.offset();
            if (marker.size() != expected.length || !Arrays.equals(readMarker(file, offset, marker.size()), expected)) {
                throw new IOException("Unexpected staged PDB marker");
            }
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
        verify(existing, previousSourceSha256, previousPdbSha256, null, null, cancelled);
    }

    static void verify(Path existing, String previousSourceSha256, String previousPdbSha256,
            Path inputPath, String inputImageSha256, BooleanSupplier cancelled) throws IOException {
        byte[] source = hashBytes(previousSourceSha256);
        try (var file = FileChannel.open(existing, LinkOption.NOFOLLOW_LINKS, StandardOpenOption.READ)) {
            var streams = new PdbOwnershipStream(file, cancelled);
            var marker = streams.locate(PdbWriter.OWNERSHIP_STREAM);
            long offset = marker.offset();
            boolean pathBound = marker.size() == PATH_SIZE;
            if (!pathBound && marker.size() != SIZE) throw new IOException("PDB has no valid Forge ownership stream");
            byte[] magic = pathBound ? PATH_MAGIC : MAGIC;
            byte[] stored = readMarker(file, offset, marker.size());
            if (!Arrays.equals(magic, 0, magic.length, stored, 0, magic.length) ||
                    !Arrays.equals(source, 0, HASH_BYTES, stored, SOURCE_HASH, SEAL)) {
                throw new IOException("PDB ownership marker does not identify the published Forge source");
            }
            MessageDigest observed = FileDigests.newSha256();
            byte[] computed = hashWithZeroSeal(file, offset + SEAL, cancelled, observed);
            if (!Arrays.equals(stored, SEAL, SIZE, computed, 0, HASH_BYTES) ||
                    !MessageDigest.isEqual(observed.digest(), hashBytes(previousPdbSha256))) {
                throw new IOException("PDB differs from its sealed Forge generation or publication snapshot");
            }
            if (inputPath != null) {
                if (pathBound) {
                    if (!Arrays.equals(stored, SIZE, PATH_SIZE, pathHash(inputPath), 0, HASH_BYTES)) {
                        throw new IOException("PDB belongs to a different PE module path. Choose a separate output path.");
                    }
                }
                else if (!Arrays.equals(stored, IMAGE_HASH, SOURCE_HASH, hashBytes(inputImageSha256), 0, HASH_BYTES) ||
                        !streams.matchesModule(inputPath.getFileName().toString())) {
                    throw new IOException("Legacy PDB ownership cannot identify this PE input. Choose a separate output path.");
                }
            }
        }
    }

    private static byte[] pathHash(Path inputPath) throws IOException {
        Path entry = inputPath.toRealPath(LinkOption.NOFOLLOW_LINKS);
        return FileDigests.newSha256().digest(entry.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] readMarker(FileChannel file, long offset, int size) throws IOException {
        ByteBuffer data = ByteBuffer.allocate(size);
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
