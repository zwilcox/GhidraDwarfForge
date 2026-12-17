package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/** Locates Forge's ownership stream in the MSF layout produced by the Java writer. */
final class PdbOwnershipStream {
    private static final byte[] MSF_MAGIC =
        "Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0".getBytes(StandardCharsets.US_ASCII);
    private static final int BLOCK = 4096;
    private final FileChannel file;
    private final int blockCount;
    private final ByteBuffer directory;
    private final BooleanSupplier cancelled;

    PdbOwnershipStream(FileChannel file, BooleanSupplier cancelled) throws IOException {
        this.file = file;
        this.cancelled = cancelled;
        ByteBuffer superblock = read(0, 56);
        byte[] magic = new byte[MSF_MAGIC.length];
        superblock.get(magic);
        require(Arrays.equals(magic, MSF_MAGIC) && superblock.getInt(32) == BLOCK);
        blockCount = superblock.getInt(40);
        require(blockCount >= 4 && (long) blockCount * BLOCK == file.size());
        int directorySize = superblock.getInt(44);
        require(directorySize >= 4 && directorySize % 4 == 0 && directorySize <= BLOCK / 4 * BLOCK);
        ByteBuffer blockMap = read(blockOffset(superblock.getInt(52)), blocks(directorySize) * 4);
        directory = ByteBuffer.allocate(directorySize).order(ByteOrder.LITTLE_ENDIAN);
        while (directory.hasRemaining()) {
            checkCancelled();
            directory.put(read(blockOffset(blockMap.getInt()), Math.min(BLOCK, directory.remaining())));
        }
        directory.flip();
    }

    /** A marker smaller than one block occupies one physical extent, regardless of its stream number. */
    record Marker(long offset, int size) { }

    Marker locate(String name) throws IOException {
        Stream info = stream(1);
        require(info.word(0) == 20000404); // VC70 PDB info stream version
        int namesSize = info.word(28);
        int namesStart = 32;
        require(namesSize >= 0 && namesSize <= info.size - namesStart);
        int pos = namesStart + namesSize;
        int entries = info.word(pos);
        int capacity = info.word(pos + 4);
        require(entries > 0 && entries <= capacity);
        pos += 8;
        for (int vector = 0; vector < 2; vector++) {
            int words = info.word(pos);
            require(words >= 0 && words <= (info.size - pos - 4) / 4);
            pos += 4 + words * 4;
        }
        require(entries <= (info.size - pos) / 8);
        int match = -1;
        byte[] expected = (name + "\0").getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < entries; i++, pos += 8) {
            checkCancelled();
            int offset = info.word(pos);
            require(offset >= 0 && offset < namesSize);
            if (expected.length <= namesSize - offset &&
                    (offset == 0 || info.at(namesStart + offset - 1) == 0) &&
                    info.matches(namesStart + offset, expected)) {
                require(match == -1);
                match = info.word(pos + 4);
                require(match > 1);
            }
        }
        require(match > 1);
        Stream marker = stream(match);
        require(marker.size > 0 && marker.size <= BLOCK);
        return new Marker(marker.blockAt(0), marker.size);
    }

    /** The PE backend records the input filename as the first and only DBI module name. */
    boolean matchesModule(String moduleName) throws IOException {
        final int dbiHeaderBytes = 64;
        final int moduleHeaderBytes = 64;
        Stream dbi = stream(3);
        require(dbi.word(0) == -1 && dbi.word(4) == 19990903);
        int moduleBytes = dbi.word(24);
        require(moduleBytes > moduleHeaderBytes && moduleBytes <= dbi.size - dbiHeaderBytes);
        byte[] expected = (moduleName + "\0").getBytes(StandardCharsets.UTF_8);
        return expected.length <= moduleBytes - moduleHeaderBytes &&
            dbi.matches(dbiHeaderBytes + moduleHeaderBytes, expected);
    }

    private Stream stream(int index) throws IOException {
        int count = directory.getInt(0);
        require(index >= 0 && index < count && count <= (directory.limit() - 4) / 4);
        int cursor = 4 + count * 4;
        for (int i = 0; i <= index; i++) {
            checkCancelled();
            int size = directory.getInt(4 + i * 4);
            require(size >= -1);
            int n = size == -1 ? 0 : blocks(size);
            require(n <= (directory.limit() - cursor) / 4);
            if (i == index) {
                require(size >= 0);
                return new Stream(size, cursor);
            }
            cursor += n * 4;
        }
        throw new IOException("Missing MSF stream");
    }

    private final class Stream {
        private final int size;
        private final int pageList;
        private int cachedPage = -1;
        private ByteBuffer cached;

        Stream(int size, int pageList) {
            this.size = size;
            this.pageList = pageList;
        }

        long blockAt(int page) throws IOException {
            return blockOffset(directory.getInt(pageList + page * 4));
        }

        byte at(int offset) throws IOException {
            require(offset >= 0 && offset < size);
            int page = offset / BLOCK;
            if (page != cachedPage) {
                cached = read(blockAt(page), BLOCK);
                cachedPage = page;
            }
            return cached.get(offset % BLOCK);
        }

        int word(int pos) throws IOException {
            require(pos >= 0 && pos <= size - 4);
            return Byte.toUnsignedInt(at(pos)) | (Byte.toUnsignedInt(at(pos + 1)) << 8) |
                (Byte.toUnsignedInt(at(pos + 2)) << 16) | (at(pos + 3) << 24);
        }

        boolean matches(int pos, byte[] expected) throws IOException {
            for (byte value : expected) {
                if (at(pos++) != value) return false;
            }
            return true;
        }
    }

    private ByteBuffer read(long offset, int size) throws IOException {
        ByteBuffer data = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        while (data.hasRemaining()) {
            checkCancelled();
            if (file.read(data, offset + data.position()) <= 0) throw new IOException("Truncated MSF file");
        }
        return data.flip();
    }

    private long blockOffset(int page) throws IOException {
        require(page >= 3 && page < blockCount && page % BLOCK != 1 && page % BLOCK != 2);
        return (long) page * BLOCK;
    }

    private static int blocks(int bytes) {
        return (int) (((long) bytes + BLOCK - 1) / BLOCK);
    }

    private void checkCancelled() {
        if (cancelled.getAsBoolean()) throw new java.util.concurrent.CancellationException("PDB ownership check cancelled");
    }

    private static void require(boolean valid) throws IOException {
        if (!valid) throw new IOException("PDB has no valid Forge ownership stream");
    }
}
