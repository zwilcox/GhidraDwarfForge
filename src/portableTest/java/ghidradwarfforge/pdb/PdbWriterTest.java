package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PdbWriterTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final byte[] GUID = HEX.parseHex("13487ed8c01b44e64c4c44205044422e");
    private static final PdbIdentity IDENTITY = new PdbIdentity(GUID, 1, 0xd87e4813L);

    /** A PDB with the given identity and COFF machine and no sections, modules or symbols. */
    private static byte[] writeEmpty(PdbIdentity identity, int machine) {
        return PdbWriter.write(new PdbContent(identity, machine, 0, List.of(), List.of(), List.of()));
    }

    /** The PDB info stream lld 18.1.3 wrote for the #262 prototype fixture, with /names as stream 13. */
    private static final String LLD_INFO_STREAM = "942e310113487ed80100000013487ed8c01b44e64c4c44205044422e11000000"
        + "2f4c696e6b496e666f002f6e616d65730002000000040000000100000006000000000000000a0000000d00000000000000"
        + "0500000000000000dc513301";

    @Test
    void infoStreamMatchesLld() {
        var named = new NamedStreamMap().put("/LinkInfo", 5).put("/names", 13);
        assertEquals(LLD_INFO_STREAM, HEX.formatHex(PdbStreams.info(IDENTITY, named)));
    }

    @ParameterizedTest
    @CsvSource({
        "'',20240400", "a,20240441", "ab,20244649", "abc,2024460a", "abcd,646f8a62", "abcde,646f8a27",
        "/names,6d6cfc21", "/LinkInfo,282209ed", "fixture.dbg.c,7474820f"
    })
    void stringHash(String value, String expected) {
        assertEquals(Integer.parseUnsignedInt(expected, 16), PdbHash.stringV1(value.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void stringHashUsesUnsignedBytes() {
        assertEquals(0x20240480, PdbHash.stringV1(new byte[] {(byte) 0x80}));
        assertEquals(0x20248490, PdbHash.stringV1(new byte[] {(byte) 0x80, (byte) 0x80}));
        assertEquals(0xa0b41400, PdbHash.stringV1(new byte[] {(byte) 0x80, (byte) 0x80, (byte) 0x80, (byte) 0x80}));
    }

    @ParameterizedTest
    @CsvSource({"0,1", "1,2", "2,4", "3,4", "4,7", "5,7", "6,11", "9,17"})
    void stringTableBucketCount(int strings, int buckets) {
        assertEquals(buckets, PdbStringTable.bucketCount(strings));
    }

    @Test
    void stringTableFindsEveryStringFromItsHash() {
        var table = new PdbStringTable();
        List<String> values = List.of("fixture.dbg.c", "C:\\src\\probe.c", "/b/x.c", "a", "b", "c", "d", "e", "f");
        List<Integer> offsets = new ArrayList<>();
        values.forEach(value -> offsets.add(table.add(value)));
        assertEquals(offsets.get(1), table.add("C:\\src\\probe.c"));
        ByteBuffer encoded = ByteBuffer.wrap(table.encode()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        assertEquals((int) PdbStringTable.SIGNATURE, encoded.getInt());
        assertEquals(PdbStringTable.HASH_VERSION, encoded.getInt());
        int size = encoded.getInt();
        byte[] strings = new byte[size];
        encoded.get(strings);
        assertEquals(0, strings[0]);
        int bucketCount = encoded.getInt();
        int[] buckets = new int[bucketCount];
        for (int index = 0; index < bucketCount; index++) {
            buckets[index] = encoded.getInt();
        }
        assertEquals(values.size(), encoded.getInt());
        assertFalse(encoded.hasRemaining());
        assertEquals(PdbStringTable.bucketCount(values.size()), bucketCount);
        for (int index = 0; index < values.size(); index++) {
            int offset = offsets.get(index);
            assertEquals(values.get(index), cString(strings, offset));
            int hash = PdbHash.stringV1(values.get(index).getBytes(StandardCharsets.UTF_8));
            int slot = Integer.remainderUnsigned(hash, bucketCount);
            while (buckets[slot] != offset) {
                assertNotEquals(0, buckets[slot], values.get(index) + " is not reachable from its hash");
                slot = (slot + 1) % bucketCount;
            }
        }
        assertEquals(values.size(), Arrays.stream(buckets).filter(bucket -> bucket != 0).count());
    }

    @Test
    void stringTableRejectsEmptyAndEmbeddedNul() {
        var table = new PdbStringTable();
        assertThrows(IllegalArgumentException.class, () -> table.add(""));
        assertThrows(IllegalArgumentException.class, () -> table.add("a\0b"));
    }

    @Test
    void namedStreamMapRejectsInvalidEntries() {
        var map = new NamedStreamMap().put("/names", 6);
        assertThrows(IllegalArgumentException.class, () -> map.put("/names", 7));
        assertThrows(IllegalArgumentException.class, () -> map.put("", 7));
        assertThrows(IllegalArgumentException.class, () -> map.put("/x\0", 7));
        assertThrows(IllegalArgumentException.class, () -> map.put("/x", -1));
        assertThrows(IllegalArgumentException.class, () -> map.put("/x", 0xffff));
    }

    @Test
    void namedStreamMapReachesEveryNameAcrossSeveralWords() {
        var map = new NamedStreamMap();
        List<String> names = new ArrayList<>();
        for (int index = 0; index < 40; index++) {
            names.add("/stream" + index);
            map.put(names.get(index), 100 + index);
        }
        var output = new LittleEndianOutput();
        map.encode(output);
        ByteBuffer encoded = ByteBuffer.wrap(output.toByteArray()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        byte[] strings = new byte[encoded.getInt()];
        encoded.get(strings);
        assertEquals(names.size(), encoded.getInt());
        int capacity = encoded.getInt();
        // 1, 2, 4, 6, 10, 14, 20, 28, 38, 52, then 70 once 35 names are present.
        assertEquals(70, capacity);
        int[] present = new int[encoded.getInt()];
        for (int word = 0; word < present.length; word++) {
            present[word] = encoded.getInt();
        }
        assertEquals(0, encoded.getInt());
        int[][] buckets = new int[capacity][];
        for (int bucket = 0; bucket < capacity; bucket++) {
            if (bucket / 32 < present.length && (present[bucket / 32] >>> (bucket % 32) & 1) != 0) {
                buckets[bucket] = new int[] {encoded.getInt(), encoded.getInt()};
            }
        }
        assertFalse(encoded.hasRemaining());
        assertTrue(present.length >= 2);
        for (int index = 0; index < names.size(); index++) {
            byte[] name = names.get(index).getBytes(StandardCharsets.UTF_8);
            int bucket = (PdbHash.stringV1(name) & 0xffff) % capacity;
            while (buckets[bucket] == null || !names.get(index).equals(cString(strings, buckets[bucket][0]))) {
                assertTrue(buckets[bucket] != null, names.get(index) + " is not reachable from its hash");
                bucket = (bucket + 1) % capacity;
            }
            assertEquals(100 + index, buckets[bucket][1]);
        }
    }

    @Test
    void msfRejectsAFileOverTwoGibibytesByName() {
        int largest = Integer.MAX_VALUE / MsfWriter.BLOCK_SIZE;
        assertEquals(2_147_479_552, assertDoesNotThrow(() -> MsfWriter.fileBytes(largest)));
        var tooLarge = assertThrows(IllegalArgumentException.class, () -> MsfWriter.fileBytes(largest + 1));
        assertEquals("PDB needs 524288 blocks of 4096 bytes, more than the 2 GiB this writer can build", tooLarge.getMessage());
    }

    @Test
    void msfRejectsADirectoryLargerThanOneBlockMap() {
        List<byte[]> streams = java.util.Collections.nCopies(MsfWriter.BLOCK_SIZE / 4 * MsfWriter.BLOCK_SIZE / 4, new byte[0]);
        assertThrows(IllegalArgumentException.class, () -> MsfWriter.write(streams));
        MsfWriter.write(streams.subList(1, streams.size()));
    }

    @Test
    void emptyPdbHasTheFixedStreams() {
        var msf = new MsfReader(writeEmpty(IDENTITY, 0x8664));
        assertEquals(MsfWriter.BLOCK_SIZE, msf.blockSize);
        assertEquals(1, msf.freePageMapBlock);
        assertEquals(3, msf.blockMap);
        assertEquals(List.of(0, 93, 56, 143, 56, 0, 25, 16, 44, 0, 0), msf.streams.stream().map(stream -> stream.length).toList());

        var named = new NamedStreamMap().put("/LinkInfo", 5).put("/names", 6);
        assertArrayEquals(PdbStreams.info(IDENTITY, named), msf.streams.get(PdbWriter.PDB_STREAM));
        ByteBuffer info = msf.stream(PdbWriter.PDB_STREAM);
        assertEquals(PdbStreams.PDB_VERSION_VC70, Integer.toUnsignedLong(info.getInt()));
        assertEquals(IDENTITY.signature(), Integer.toUnsignedLong(info.getInt()));
        assertEquals(IDENTITY.age(), Integer.toUnsignedLong(info.getInt()));
        byte[] guid = new byte[16];
        info.get(guid);
        assertArrayEquals(GUID, guid);

        ByteBuffer dbi = msf.stream(PdbWriter.DBI_STREAM);
        assertEquals(-1, dbi.getInt(0));
        assertEquals(DbiStream.VERSION_V70, Integer.toUnsignedLong(dbi.getInt(4)));
        assertEquals(IDENTITY.age(), Integer.toUnsignedLong(dbi.getInt(8)));
        assertEquals(DbiStream.BUILD_NUMBER, Short.toUnsignedInt(dbi.getShort(14)));
        assertEquals(0x8664, Short.toUnsignedInt(dbi.getShort(58)));
        int substreams = 0;
        for (int field : new int[] {24, 28, 32, 36, 40, 48, 52}) {
            substreams += dbi.getInt(field);
        }
        assertEquals(msf.streams.get(PdbWriter.DBI_STREAM).length, 64 + substreams);
        assertEquals(DbiStream.SECTION_CONTRIBUTIONS_V60, Integer.toUnsignedLong(dbi.getInt(64)));

        for (int stream : new int[] {PdbWriter.TPI_STREAM, PdbWriter.IPI_STREAM}) {
            ByteBuffer types = msf.stream(stream);
            assertEquals(PdbStreams.TYPE_STREAM_VERSION_V80, Integer.toUnsignedLong(types.getInt(0)));
            assertEquals(PdbStreams.TYPE_STREAM_HEADER_SIZE, types.getInt(4));
            assertEquals(PdbStreams.FIRST_TYPE_INDEX, types.getInt(8));
            assertEquals(PdbStreams.FIRST_TYPE_INDEX, types.getInt(12));
            assertEquals(PdbStreams.NO_STREAM, Short.toUnsignedInt(types.getShort(20)));
        }
        assertEquals((int) PdbStringTable.SIGNATURE, msf.stream(PdbWriter.NAMES_STREAM).getInt(0));
    }

    @Test
    void writesTheSuppliedAgeAndMachine() {
        var identity = new PdbIdentity(GUID, 0xfffffffeL, 0x80000001L);
        var msf = new MsfReader(writeEmpty(identity, 0xaa64));
        assertEquals(0xfffffffe, msf.stream(PdbWriter.PDB_STREAM).getInt(8));
        assertEquals(0x80000001, msf.stream(PdbWriter.PDB_STREAM).getInt(4));
        assertEquals(0xfffffffe, msf.stream(PdbWriter.DBI_STREAM).getInt(8));
        assertEquals(0xaa64, Short.toUnsignedInt(msf.stream(PdbWriter.DBI_STREAM).getShort(58)));
        assertThrows(IllegalArgumentException.class, () -> writeEmpty(identity, 0x10000));
        assertThrows(IllegalArgumentException.class, () -> writeEmpty(identity, -1));
    }

    @Test
    void sameInputGivesTheSameBytes() {
        byte[] first = writeEmpty(IDENTITY, 0x8664);
        byte[] second = writeEmpty(new PdbIdentity(GUID.clone(), 1, 0xd87e4813L), 0x8664);
        assertArrayEquals(first, second);
        assertFalse(Arrays.equals(first, writeEmpty(new PdbIdentity(GUID, 2, 0xd87e4813L), 0x8664)));
    }

    @Test
    void identityValidatesAndCopies() {
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(new byte[15], 1, 0));
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(null, 1, 0));
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(GUID, -1, 0));
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(GUID, 0x100000000L, 0));
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(GUID, 1, -1));
        assertThrows(IllegalArgumentException.class, () -> new PdbIdentity(GUID, 1, 0x100000000L));
        byte[] guid = GUID.clone();
        var identity = new PdbIdentity(guid, 1, 0);
        guid[0] = 0;
        identity.guid()[1] = 0;
        assertArrayEquals(GUID, identity.guid());
        assertEquals(new PdbIdentity(GUID, 1, 0), identity);
        assertEquals(new PdbIdentity(GUID, 1, 0).hashCode(), identity.hashCode());
        assertNotEquals(new PdbIdentity(GUID, 1, 1), identity);
        assertTrue(identity.toString().contains("13487ed8c01b44e6"));
    }

    @Test
    void largeStreamsSkipEveryIntervalsFreePageMapBlocks() {
        int blocks = 2 * MsfWriter.BLOCK_SIZE + 10;
        byte[] large = new byte[blocks * MsfWriter.BLOCK_SIZE - 7];
        for (int index = 0; index < large.length; index++) {
            large[index] = (byte) (index * 31 + index / MsfWriter.BLOCK_SIZE);
        }
        byte[] small = "tail".getBytes(StandardCharsets.US_ASCII);
        var msf = new MsfReader(MsfWriter.write(List.of(new byte[0], large, small)));
        assertArrayEquals(large, msf.streams.get(1));
        assertArrayEquals(small, msf.streams.get(2));
        for (int[] streamBlocks : msf.streamBlocks) {
            for (int block : streamBlocks) {
                int position = block % MsfWriter.BLOCK_SIZE;
                assertFalse(position == 1 || position == 2, "stream data in free page map block " + block);
            }
        }
        assertTrue(msf.blockCount > 2 * MsfWriter.BLOCK_SIZE + 2);
        for (int block = 0; block < msf.blockCount; block++) {
            assertFalse(msf.free(block), "block " + block + " is marked free");
        }
        for (int block = msf.blockCount; block < (msf.blockCount + 7) / 8 * 8; block++) {
            assertTrue(msf.free(block), "block " + block + " past the end is not marked free");
        }
        int alternate = (MsfWriter.BLOCK_SIZE + 2) * MsfWriter.BLOCK_SIZE;
        for (int offset = 0; offset < MsfWriter.BLOCK_SIZE; offset++) {
            assertEquals((byte) 0xff, msf.file.get(alternate + offset));
        }
    }

    @Test
    void llvmPdbutilReadsTheEmptyPdb(@TempDir Path directory) throws IOException, InterruptedException {
        Path pdb = directory.resolve("empty.pdb");
        Files.write(pdb, writeEmpty(IDENTITY, 0x8664));
        String output = pdbutil("dump", "-summary", "-streams", "-string-table", "-modules", "-files", "-types", "-ids",
            "-globals", "-publics", pdb.toString());
        assertTrue(output.contains("GUID: {D87E4813-1BC0-E644-4C4C-44205044422E}"), brief(output));
        assertTrue(output.contains("Age: 1"), brief(output));
        assertTrue(output.matches("(?s).*Stream +1 \\( *93 bytes\\): \\[PDB Stream\\].*"), brief(output));
        assertTrue(output.matches("(?s).*Stream +6 \\( *25 bytes\\): \\[Named Stream \"/names\"\\].*"), brief(output));
        assertTrue(output.matches("(?s).*Stream +8 \\( *44 bytes\\): \\[Public Symbol Hash\\].*"), brief(output));
        assertFalse(output.toLowerCase(Locale.ROOT).contains("error"), brief(output));
    }

    /**
     * Runs llvm-pdbutil and returns its combined output, requiring a zero exit status. The
     * calling test is skipped when the tool is missing, except on hosted Linux runners.
     */
    static String pdbutil(String... arguments) throws IOException, InterruptedException {
        Optional<String> tool = findPdbutil();
        boolean required = "true".equals(System.getenv("GITHUB_ACTIONS"))
            && System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("linux");
        if (required) {
            assertTrue(tool.isPresent(), "llvm-pdbutil is required on hosted Linux runners");
        }
        Assumptions.assumeTrue(tool.isPresent(), "llvm-pdbutil is not installed");
        List<String> command = new ArrayList<>(List.of(tool.get()));
        command.addAll(List.of(arguments));
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(60, TimeUnit.SECONDS));
        assertEquals(0, process.exitValue(), brief(output));
        return output;
    }

    /** Keeps tool output in a failure message short enough for the mutation check's log limit. */
    static String brief(String output) {
        return output.length() <= 1500 ? output : output.substring(0, 1500) + "\n[" + output.length() + " characters]";
    }

    private static Optional<String> findPdbutil() {
        String configured = System.getProperty("forge.llvmPdbutil");
        if (configured != null) {
            return Optional.of(configured);
        }
        for (String name : List.of("llvm-pdbutil-18", "llvm-pdbutil")) {
            for (String entry : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator)) {
                if (!entry.isEmpty() && Files.isExecutable(Path.of(entry, name))) {
                    return Optional.of(Path.of(entry, name).toString());
                }
            }
        }
        return Optional.empty();
    }

    private static String cString(byte[] bytes, int offset) {
        int end = offset;
        while (bytes[end] != 0) {
            end++;
        }
        return new String(bytes, offset, end - offset, StandardCharsets.UTF_8);
    }
}
