package ghidradwarfforge.pdb;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Lays out streams in an MSF 7.00 container with 4096-byte blocks.
 *
 * <p>Block 0 holds the superblock. Blocks 1 and 2 hold the two free page maps, and so does
 * the pair at the same position in every later interval of 4096 blocks. Block 3 holds the
 * block map, the list of the stream directory's blocks. The streams follow in stream order,
 * then the directory. Every block in the file is in use, so the active map marks only blocks
 * past the end as free, and the inactive map is all ones.
 */
final class MsfWriter {
    static final int BLOCK_SIZE = 4096;
    static final int FREE_PAGE_MAP_BLOCK = 1;
    static final byte[] MAGIC = "Microsoft C/C++ MSF 7.00\r\n\u001aDS\0\0\0".getBytes(StandardCharsets.ISO_8859_1);

    private int next;

    private MsfWriter() {
    }

    static byte[] write(List<byte[]> streams) {
        return new MsfWriter().layout(streams);
    }

    private byte[] layout(List<byte[]> streams) {
        next = 3;
        int blockMap = allocate();
        List<int[]> streamBlocks = new ArrayList<>();
        long directoryBytes = 4L + 4L * streams.size();
        for (byte[] stream : streams) {
            int[] blocks = allocate(stream.length);
            streamBlocks.add(blocks);
            directoryBytes += 4L * blocks.length;
        }
        if (directoryBytes > (long) BLOCK_SIZE / 4 * BLOCK_SIZE) {
            throw new IllegalArgumentException("stream directory exceeds one block of block numbers");
        }
        int[] directoryBlocks = allocate((int) directoryBytes);
        int blockCount = next;

        ByteBuffer file = ByteBuffer.allocate(fileBytes(blockCount)).order(ByteOrder.LITTLE_ENDIAN);
        file.put(MAGIC).putInt(BLOCK_SIZE).putInt(FREE_PAGE_MAP_BLOCK).putInt(blockCount)
            .putInt((int) directoryBytes).putInt(0).putInt(blockMap);
        file.position(blockMap * BLOCK_SIZE);
        Arrays.stream(directoryBlocks).forEach(file::putInt);

        var directory = new LittleEndianOutput().u32(streams.size());
        streams.forEach(stream -> directory.u32(stream.length));
        streamBlocks.forEach(blocks -> Arrays.stream(blocks).forEach(directory::u32));
        place(file, directory.toByteArray(), directoryBlocks);
        for (int stream = 0; stream < streams.size(); stream++) {
            place(file, streams.get(stream), streamBlocks.get(stream));
        }
        writeFreePageMaps(file, blockCount);
        return file.array();
    }

    /** The file is built in one array, so it must fit in 2 GiB. */
    static int fileBytes(int blocks) {
        if (blocks > Integer.MAX_VALUE / BLOCK_SIZE) {
            throw new IllegalArgumentException("PDB needs " + blocks + " blocks of " + BLOCK_SIZE +
                " bytes, more than the 2 GiB this writer can build");
        }
        return blocks * BLOCK_SIZE;
    }

    private int allocate() {
        while (isFreePageMapBlock(next)) {
            next++;
        }
        return next++;
    }

    private int[] allocate(int bytes) {
        int[] blocks = new int[(int) ((bytes + (long) BLOCK_SIZE - 1) / BLOCK_SIZE)];
        for (int index = 0; index < blocks.length; index++) {
            blocks[index] = allocate();
        }
        return blocks;
    }

    private static boolean isFreePageMapBlock(int block) {
        int position = block % BLOCK_SIZE;
        return position == 1 || position == 2;
    }

    private static void place(ByteBuffer file, byte[] data, int[] blocks) {
        for (int index = 0; index < blocks.length; index++) {
            int start = index * BLOCK_SIZE;
            file.put(blocks[index] * BLOCK_SIZE, data, start, Math.min(BLOCK_SIZE, data.length - start));
        }
    }

    /** The active map is the concatenation of each interval's first map block; a set bit is a free block. */
    private static void writeFreePageMaps(ByteBuffer file, int blockCount) {
        byte[] ones = new byte[BLOCK_SIZE];
        Arrays.fill(ones, (byte) 0xff);
        for (int block = 1; block < blockCount; block += BLOCK_SIZE) {
            file.put(block * BLOCK_SIZE, ones);
            if (block + 1 < blockCount) {
                file.put((block + 1) * BLOCK_SIZE, ones);
            }
        }
        for (int block = 0; block < blockCount; block++) {
            int bit = block % 8;
            int mapByte = block / 8;
            int position = (mapByte / BLOCK_SIZE * BLOCK_SIZE + FREE_PAGE_MAP_BLOCK) * BLOCK_SIZE + mapByte % BLOCK_SIZE;
            file.put(position, (byte) (file.get(position) & ~(1 << bit)));
        }
    }
}
