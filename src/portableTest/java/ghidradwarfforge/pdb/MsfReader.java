package ghidradwarfforge.pdb;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** An independent MSF 7.00 reader for checking the writer's output. */
final class MsfReader {
    final ByteBuffer file;
    final int blockSize;
    final int freePageMapBlock;
    final int blockCount;
    final int directoryBytes;
    final int blockMap;
    final List<int[]> streamBlocks = new ArrayList<>();
    final List<byte[]> streams = new ArrayList<>();

    MsfReader(byte[] bytes) {
        file = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        byte[] magic = Arrays.copyOf(bytes, 32);
        if (!Arrays.equals(magic, MsfWriter.MAGIC)) {
            throw new IllegalArgumentException("not an MSF 7.00 file");
        }
        blockSize = file.getInt(32);
        freePageMapBlock = file.getInt(36);
        blockCount = file.getInt(40);
        directoryBytes = file.getInt(44);
        blockMap = file.getInt(52);
        if ((long) blockCount * blockSize != bytes.length) {
            throw new IllegalArgumentException("file size is not the block count times the block size");
        }
        int[] directoryBlocks = new int[(directoryBytes + blockSize - 1) / blockSize];
        for (int index = 0; index < directoryBlocks.length; index++) {
            directoryBlocks[index] = file.getInt(blockMap * blockSize + 4 * index);
        }
        ByteBuffer directory = ByteBuffer.wrap(gather(directoryBlocks, directoryBytes)).order(ByteOrder.LITTLE_ENDIAN);
        int count = directory.getInt();
        int[] sizes = new int[count];
        for (int stream = 0; stream < count; stream++) {
            sizes[stream] = directory.getInt();
        }
        for (int size : sizes) {
            int[] blocks = new int[(size + blockSize - 1) / blockSize];
            for (int index = 0; index < blocks.length; index++) {
                blocks[index] = directory.getInt();
            }
            streamBlocks.add(blocks);
            streams.add(gather(blocks, size));
        }
        if (directory.hasRemaining()) {
            throw new IllegalArgumentException("stream directory has trailing bytes");
        }
    }

    private byte[] gather(int[] blocks, int size) {
        var output = new ByteArrayOutputStream();
        for (int block : blocks) {
            if (block <= 0 || block >= blockCount) {
                throw new IllegalArgumentException("block " + block + " is outside the file");
            }
            output.write(file.array(), block * blockSize, Math.min(blockSize, size - output.size()));
        }
        return output.toByteArray();
    }

    /** Whether the active free page map marks the block free. */
    boolean free(int block) {
        int mapByte = block / 8;
        int position = (mapByte / blockSize * blockSize + freePageMapBlock) * blockSize + mapByte % blockSize;
        return (file.get(position) >> (block % 8) & 1) != 0;
    }

    ByteBuffer stream(int index) {
        return ByteBuffer.wrap(streams.get(index)).order(ByteOrder.LITTLE_ENDIAN);
    }
}
