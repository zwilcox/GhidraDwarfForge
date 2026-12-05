package ghidradwarfforge.elf;

import ghidradwarfforge.output.FileDigests;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** Hashes captured ELF bytes or a positional range on a caller-owned channel. */
final class ElfRangeDigest {
    private final FileChannel input;
    private final Runnable checkCancelled;
    private final ByteBuffer buffer = ByteBuffer.allocate(64 * 1024);

    ElfRangeDigest(FileChannel input, Runnable checkCancelled) {
        this.input = input;
        this.checkCancelled = checkCancelled;
    }

    /** Hash bytes already captured from an ELF, polling at each 32 KiB boundary. */
    static String sha256(byte[] bytes, Runnable checkCancelled) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        }
        catch (NoSuchAlgorithmException impossible) {
            throw new AssertionError(impossible);
        }
        for (int offset = 0; offset < bytes.length;) {
            checkCancelled.run();
            int count = Math.min(32 * 1024, bytes.length - offset);
            digest.update(bytes, offset, count);
            offset += count;
        }
        return HexFormat.of().formatHex(digest.digest());
    }

    String sha256(long offset, long size) throws IOException {
        if (offset < 0 || size < 0 || size > Long.MAX_VALUE - offset) {
            throw new IllegalArgumentException("ELF digest range exceeds file offsets");
        }
        var digest = FileDigests.newSha256();
        long end = offset + size;
        for (long position = offset; position < end;) {
            checkCancelled.run();
            buffer.clear().limit((int) Math.min(buffer.capacity(), end - position));
            int count = input.read(buffer, position);
            if (count <= 0) {
                throw new IOException("incomplete ELF digest range at file offset " + position);
            }
            digest.update(buffer.flip());
            position += count;
        }
        return HexFormat.of().formatHex(digest.digest());
    }
}
