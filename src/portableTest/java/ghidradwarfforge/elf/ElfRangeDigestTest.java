package ghidradwarfforge.elf;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ElfRangeDigestTest {
    private static final String EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    private static final String ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String A_65537 = "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430";

    @TempDir Path directory;

    @Test
    void capturedBytesIncludeThePartialLastChunkAndHonorCancellation() {
        byte[] bytes = new byte[65537];
        Arrays.fill(bytes, (byte) 'a');
        var polls = new AtomicInteger();
        assertThrows(CancellationException.class, () -> ElfRangeDigest.sha256(bytes, () -> {
            if (polls.incrementAndGet() == 2) throw new CancellationException();
        }));
        polls.set(0);
        assertEquals(A_65537, ElfRangeDigest.sha256(bytes, polls::incrementAndGet));
        assertEquals(3, polls.get());
        assertEquals(EMPTY, ElfRangeDigest.sha256(new byte[0], polls::incrementAndGet));
        assertEquals(3, polls.get());
    }

    @Test
    void digestsOnlyTheSelectedBytesAfterCancellation() throws Exception {
        byte[] bytes = new byte[65539];
        Arrays.fill(bytes, 1, bytes.length - 1, (byte) 'a');
        Path file = Files.write(directory.resolve("range"), bytes);
        var polls = new AtomicInteger();
        try (var channel = FileChannel.open(file)) {
            channel.position(7);
            var digest = new ElfRangeDigest(channel, () -> {
                if (polls.incrementAndGet() == 2) throw new CancellationException();
            });
            assertThrows(CancellationException.class, () -> digest.sha256(1, 65537));
            assertEquals(A_65537, digest.sha256(1, 65537));
            assertEquals(7L, channel.position());
        }
    }

    @Test
    void rejectsInvalidAndTruncatedRangesAndCanBeReused() throws Exception {
        Path file = Files.writeString(directory.resolve("range"), "xabc");
        try (var channel = FileChannel.open(file)) {
            var digest = new ElfRangeDigest(channel, () -> {});
            assertThrows(IllegalArgumentException.class, () -> digest.sha256(-1, 0));
            assertThrows(IllegalArgumentException.class, () -> digest.sha256(0, -1));
            assertThrows(IllegalArgumentException.class, () -> digest.sha256(Long.MAX_VALUE, 1));
            assertThrows(IOException.class, () -> digest.sha256(1, 4));
            assertEquals(EMPTY, digest.sha256(channel.size(), 0));
            assertEquals(ABC, digest.sha256(1, 3));
            assertEquals(0L, channel.position());
        }
    }
}
