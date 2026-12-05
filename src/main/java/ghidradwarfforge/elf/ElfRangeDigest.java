package ghidradwarfforge.elf;

import ghidradwarfforge.output.FileDigests;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.HexFormat;

/** Hashes file-backed ranges on a caller-owned ELF channel without changing its position. */
final class ElfRangeDigest {
    private final FileChannel input;
    private final Runnable checkCancelled;
    private final ByteBuffer buffer = ByteBuffer.allocate(64 * 1024);

    ElfRangeDigest(FileChannel input, Runnable checkCancelled) {
        this.input = input;
        this.checkCancelled = checkCancelled;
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
