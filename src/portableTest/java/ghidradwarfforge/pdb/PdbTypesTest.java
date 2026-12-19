package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Type records, checked against PDBs that clang and lld-link wrote for
 * {@code src/test/pdb/types/types.c}. Their layouts are in the {@code .layout} files beside it.
 */
class PdbTypesTest {
    static final Path REFERENCE = Path.of("src/test/pdb/types");
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("13487ed8c01b44e64c4c44205044422e"), 1, 0xd87e4813L);
    private static final Pattern RECORD = Pattern.compile(
        "^\\s+0x([0-9A-F]+) \\| (LF_\\w+) \\[size = \\d+(?:, hash = 0x[0-9A-F]+)?\\](?: `(.*)`)?$", Pattern.MULTILINE);

    @TempDir
    static Path directory;
    /** The reference model's PDBs, written once: for x86-64 and for x86. */
    private static byte[] x64;
    private static byte[] x86;
    private static RuntimeException referenceFailure;

    @BeforeAll
    static void writeReferences() {
        try {
            x64 = write(referenceModel(8), 0x8664);
            x86 = write(referenceModel(4), 0x14c);
        } catch (RuntimeException failure) {
            // referenceModelIsWritten reports it once, and the tests that need the PDBs are skipped.
            referenceFailure = failure;
        }
    }

    /** The reference model's PDB for x86-64 or x86, skipping the calling test if it could not be written. */
    private static byte[] reference(boolean wide) {
        Assumptions.assumeTrue(referenceFailure == null, "the reference model was not written");
        return wide ? x64 : x86;
    }

    @Test
    void referenceModelIsWritten() {
        assertNull(referenceFailure, () -> "the reference model was not written: " + referenceFailure);
    }

    /** The types of {@code types.c} as a Ghidra-derived model would give them, for one pointer size. */
    static PdbTypes referenceModel(int pointerSize) {
        int pointer = pointerSize;
        List<PdbTypes.Type> types = new ArrayList<>(List.of(
            new PdbTypes.Void("void"),
            new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("uint", "unsigned int", 4, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Base("char", "char", 1, PdbTypes.Encoding.SIGNED_CHAR),
            new PdbTypes.Base("schar", "signed char", 1, PdbTypes.Encoding.SIGNED_CHAR),
            new PdbTypes.Base("uchar", "unsigned char", 1, PdbTypes.Encoding.UNSIGNED_CHAR),
            new PdbTypes.Base("short", "short", 2, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("ushort", "unsigned short", 2, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Base("long", "long", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("ulong", "unsigned long", 4, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Base("longlong", "long long", 8, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("ulonglong", "unsigned long long", 8, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Base("bool", "_Bool", 1, PdbTypes.Encoding.BOOLEAN),
            new PdbTypes.Base("float", "float", 4, PdbTypes.Encoding.FLOAT),
            new PdbTypes.Base("double", "double", 8, PdbTypes.Encoding.FLOAT),
            new PdbTypes.Typedef("count_t", "count_t", "uint"),
            new PdbTypes.Enum("color", "color", 4, true, false, List.of(new PdbTypes.Enumerator("RED", -2),
                new PdbTypes.Enumerator("GREEN", 7), new PdbTypes.Enumerator("BLUE", 0x12345678))),
            new PdbTypes.Pointer("node*", pointer, PdbTypes.PointerKind.POINTER, "node"),
            new PdbTypes.Aggregate("node", "node", 2L * pointer, false, false, List.of(
                new PdbTypes.Member("value", "int", 0), new PdbTypes.Member("next", "node*", pointer))),
            new PdbTypes.Pointer("left*", pointer, PdbTypes.PointerKind.POINTER, "left"),
            new PdbTypes.Pointer("right*", pointer, PdbTypes.PointerKind.POINTER, "right"),
            new PdbTypes.Aggregate("right", "right", 2L * pointer, false, false, List.of(
                new PdbTypes.Member("peer", "left*", 0), new PdbTypes.Member("tag", "short", pointer))),
            new PdbTypes.Aggregate("left", "left", 2L * pointer, false, false, List.of(
                new PdbTypes.Member("peer", "right*", 0), new PdbTypes.Member("tag", "char", pointer))),
            new PdbTypes.Aggregate("flags", "flags", 8, false, false, List.of(
                new PdbTypes.Member("low", "uint", 0, 3, 0), new PdbTypes.Member("mid", "uint", 0, 9, 3),
                new PdbTypes.Member("high", "int", 0, 20, 12), new PdbTypes.Member("last", "uchar", 4, 1, 0))),
            new PdbTypes.Aggregate("holder::union", "holder::<anonymous union>", 4, true, false, List.of(
                new PdbTypes.Member("as_int", "int", 0), new PdbTypes.Member("as_float", "float", 0))),
            new PdbTypes.Aggregate("holder::struct", "holder::<anonymous struct>", 2, false, false, List.of(
                new PdbTypes.Member("x", "char", 0), new PdbTypes.Member("y", "char", 1))),
            new PdbTypes.Aggregate("holder", "holder", 16, false, false, List.of(
                new PdbTypes.Member("before", "int", 0), new PdbTypes.Member("", "holder::union", 4),
                new PdbTypes.Member("", "holder::struct", 8), new PdbTypes.Member("after", "int", 12))),
            new PdbTypes.Qualified("const volatile double", true, true, false, "double"),
            new PdbTypes.Array("double[4]", 32, "const volatile double", 4),
            new PdbTypes.Array("double[3][4]", 96, "double[4]", 3),
            new PdbTypes.Aggregate("grid", "grid", 104, false, false, List.of(
                new PdbTypes.Member("cells", "double[3][4]", 0), new PdbTypes.Member("count", "count_t", 96),
                new PdbTypes.Member("tint", "color", 100))),
            new PdbTypes.Procedure("callback", "int", List.of("node*"), true, PdbTypes.CallingConvention.DEFAULT),
            new PdbTypes.Pointer("callback*", pointer, PdbTypes.PointerKind.POINTER, "callback"),
            new PdbTypes.Typedef("callback_t", "callback_t", "callback*"),
            new PdbTypes.Array("uchar[8]", 8, "uchar", 8),
            new PdbTypes.Aggregate("number", "number", 8, true, false, List.of(
                new PdbTypes.Member("i", "int", 0), new PdbTypes.Member("f", "float", 0),
                new PdbTypes.Member("d", "double", 0), new PdbTypes.Member("bytes", "uchar[8]", 0))),
            new PdbTypes.Array("node[2]", 4L * pointer, "node", 2),
            new PdbTypes.Pointer("int*", pointer, PdbTypes.PointerKind.POINTER, "int"),
            new PdbTypes.Qualified("const int", true, false, false, "int"),
            new PdbTypes.Pointer("const int*", pointer, PdbTypes.PointerKind.POINTER, "const int"),
            new PdbTypes.Qualified("int* const", true, false, false, "int*"),
            new PdbTypes.Pointer("void*", pointer, PdbTypes.PointerKind.POINTER, "void")));
        long at = 8 + 4L * pointer;
        List<PdbTypes.Member> mixed = new ArrayList<>(List.of(new PdbTypes.Member("value", "number", 0),
            new PdbTypes.Member("nodes", "node[2]", 8)));
        for (String[] member : new String[][] {{"plain", "int*"}, {"to_const", "const int*"},
                {"const_pointer", "int* const"}, {"opaque", "void*"}}) {
            mixed.add(new PdbTypes.Member(member[0], member[1], at));
            at += pointer;
        }
        long[] offsets = pointer == 8 ? new long[] {72, 73, 74, 76, 80, 84, 88, 96, 104, 108, 112}
            : new long[] {40, 41, 42, 44, 48, 52, 56, 64, 72, 76, 80};
        String[][] scalars = {{"sc", "schar"}, {"uc", "uchar"}, {"s", "short"}, {"us", "ushort"}, {"l", "long"},
            {"ul", "ulong"}, {"ll", "longlong"}, {"ull", "ulonglong"}, {"flag", "bool"}, {"single", "float"},
            {"twice", "double"}};
        for (int index = 0; index < scalars.length; index++) {
            mixed.add(new PdbTypes.Member(scalars[index][0], scalars[index][1], offsets[index]));
        }
        types.add(new PdbTypes.Aggregate("mixed", "mixed", pointer == 8 ? 120 : 88, false, false, mixed));
        types.add(new PdbTypes.Aggregate("wide", "wide", 8800, false, false, IntStream.range(0, 2200)
            .mapToObj(index -> new PdbTypes.Member(String.format("wide_member_with_a_long_name_%04d", index), "int",
                4L * index)).toList()));
        types.add(new PdbTypes.Aggregate("use_scope_a::scoped", "use_scope_a::scoped", 4, false, true,
            List.of(new PdbTypes.Member("a", "int", 0))));
        types.add(new PdbTypes.Aggregate("use_scope_b::scoped", "use_scope_b::scoped", 16, false, true,
            List.of(new PdbTypes.Member("b", "double", 0), new PdbTypes.Member("c", "char", 8))));
        return new PdbTypes(types);
    }

    static byte[] write(PdbTypes types, int machine) {
        return PdbWriter.write(new PdbContent(IDENTITY, machine, 0x140000000L, List.of(), List.of(), List.of(), types));
    }

    private static Path file(byte[] pdb, String name) throws IOException {
        return Files.write(directory.resolve(name), pdb);
    }

    @ParameterizedTest
    @ValueSource(strings = {"x86_64", "i686"})
    void layoutsMatchClangsReferencePdb(String target) throws Exception {
        boolean wide = target.equals("x86_64");
        Path pdb = file(reference(wide), target + ".pdb");
        String expected = Files.readString(REFERENCE.resolve("types-" + target + ".layout"));
        TypeLayouts.assertSameLayouts(expected, TypeLayouts.layoutsOf(pdb.toString()));
    }

    @Test
    void pdbutilReadsTypesAndIdsWithoutErrors() throws Exception {
        Path pdb = file(reference(true), "types.pdb");
        String dump = PdbWriterTest.pdbutil("dump", "-types", "-ids", "-type-extras", "-type-data", "-id-data",
            pdb.toString());
        assertTrue(dump.contains("Types (TPI Stream)") && dump.contains("Types (IPI Stream)"),
            () -> "pdbutil printed no type streams: " + dump.substring(0, Math.min(300, dump.length())));
        for (String bad : List.of("error", "Error", "invalid", "corrupt", "unknown")) {
            assertTrue(!dump.contains(bad), "pdbutil reported " + bad);
        }
    }

    /** Records with no type index in them, which this writer and clang must encode identically. */
    @ParameterizedTest
    @ValueSource(strings = {
        "1a0005150000800000000000000000000000000000006e6f646500f1", // forward reference to node
        "0a000512750000000300f2f1", // unsigned : 3 at bit 0
        "0a000512750000000903f2f1", // unsigned : 9 at bit 3
        "0a00051274000000140cf2f1", // int : 20 at bit 12
        "0a000512200000000100f2f1", // unsigned char : 1 at bit 0
        "0a000110410000000300f2f1", // const volatile double
        "0a000110740000000100f2f1", // const int
        "0a000210740000000c040100", // int *const, 64-bit
        "0e0003152000000023000000080000f1", // unsigned char[8], 64-bit index type
    })
    void indexFreeRecordsMatchClangByteForByte(String record) {
        List<String> ours = typeRecords(reference(true)).stream().map(HEX::formatHex).toList();
        assertTrue(ours.contains(record), record + " is missing");
    }

    @Test
    void thirtyTwoBitIndexFreeRecordsMatchClang() {
        List<String> ours = typeRecords(reference(false)).stream().map(HEX::formatHex).toList();
        // unsigned char[8] with a 32-bit index type, and int *const as a 32-bit pointer.
        for (String record : List.of("0e0003152000000022000000080000f1", "0a00021074000000" + "0a840000")) {
            assertTrue(ours.contains(record), record + " is missing");
        }
    }

    /** Definitions whose only type index is their field list, which clang numbers differently. */
    @ParameterizedTest
    @ValueSource(strings = {
        "x86_64 node 1a000515020000001b100000000000000000000010006e6f646500f1",
        "x86_64 flags 1a000515040000002510000000000000000000000800666c61677300",
        "x86_64 wide 1a0005159808000031100000000000000000000060227769646500f1",
        "x86_64 number 16000615040000043d10000008006e756d62657200f3f2f1",
        "x86_64 use_scope_b::scoped 2a0005150200000106100000000000000000000010007573655f73636f70655f623a3a73636f70656400f2f1",
        "i686 node 1a000515020000001b100000000000000000000008006e6f646500f1",
    })
    void definitionsMatchClangApartFromTheirFieldList(String reference) {
        String[] parts = reference.split(" ");
        boolean wide = parts[0].equals("x86_64");
        String expected = withoutFieldList(parts[2]);
        List<String> ours = typeRecords(reference(wide)).stream()
            .filter(record -> (record[6] & 0x80) == 0).map(record -> withoutFieldList(HEX.formatHex(record))).toList();
        assertTrue(ours.contains(expected), parts[1] + " differs from clang's " + parts[2]);
    }

    /** A structure or union record with its field list index, bytes 8 to 11, zeroed. */
    private static String withoutFieldList(String record) {
        return record.substring(0, 16) + "00000000" + record.substring(24);
    }

    @Test
    void indexOffsetsMarkTheFirstRecordAndEachEightKilobyteCrossing() {
        byte[] pdb = reference(true);
        List<byte[]> records = typeRecords(pdb);
        var reader = new MsfReader(pdb);
        ByteBuffer tpi = reader.stream(PdbWriter.TPI_STREAM).order(ByteOrder.LITTLE_ENDIAN);
        // TPI header: hash stream number at 20; hash values, then index offsets, as (offset, length) at 32 and 40.
        ByteBuffer hashes = reader.stream(tpi.getShort(20) & 0xFFFF).order(ByteOrder.LITTLE_ENDIAN);
        int offsetsAt = tpi.getInt(40);
        int offsetsLength = tpi.getInt(44);
        assertEquals(4L * records.size(), tpi.getInt(36), "one bucket per record");
        int hashesAt = tpi.getInt(32);
        for (int index = 0; index < records.size(); index++) {
            long bucket = Integer.toUnsignedLong(hashes.getInt(hashesAt + 4 * index));
            assertEquals(Integer.remainderUnsigned(TypeStream.hash(records.get(index)), PdbStreams.TYPE_HASH_BUCKETS),
                bucket, "bucket of record " + index);
        }
        List<String> expected = new ArrayList<>();
        long before = 0;
        for (int index = 0; index < records.size(); index++) {
            long after = before + records.get(index).length;
            if (index == 0 || after / 8192 > before / 8192) {
                expected.add((0x1000 + index) + "@" + before);
            }
            before = after;
        }
        List<String> actual = new ArrayList<>();
        for (int at = offsetsAt; at < offsetsAt + offsetsLength; at += 8) {
            actual.add(hashes.getInt(at) + "@" + hashes.getInt(at + 4));
        }
        assertEquals(expected, actual);
        assertTrue(actual.size() > 2, "wide's field list crosses several 8 KB boundaries");
    }

    static Stream<Arguments> referenceHashes() {
        return Stream.of(
            // From types-x86_64.pdb: an argument list, hashed by its bytes.
            Arguments.of("0600011200000000", 0x32484),
            // A forward reference, by its bytes, and a definition, by its name.
            Arguments.of("1a0005150000800000000000000000000000000000006e6f646500f1", 0x8CE4),
            Arguments.of("1a000515020000001b100000000000000000000010006e6f646500f1", 0xBFE5),
            // A scoped forward reference and definition without unique names, by their bytes.
            Arguments.of("2a0005150000800100000000000000000000000000007573655f73636f70655f613a3a73636f70656400f2f1",
                0x6EA3),
            Arguments.of("2a0005150100000103100000000000000000000004007573655f73636f70655f613a3a73636f70656400f2f1",
                0xA9C7),
            Arguments.of("0a000512750000000300f2f1", 0x15D84),
            // An enum and a union definition, by name.
            Arguments.of("1600071503000000740000002c100000636f6c6f7200f2f1", 0x209B5),
            Arguments.of("16000615040000043d10000008006e756d62657200f3f2f1", 0x12186),
            // From unique.cpp's PDB: a scoped forward reference with a unique name, by its bytes.
            Arguments.of("460005150000800300000000000000000000000000007573655f6c6f63616c3a3a6c6f63616c002e3f41556c6f63"
                + "616c403f313f3f7573655f6c6f63616c4040594148585a4000f1", 0xB321),
            // A scoped definition with a unique name, by its unique name.
            Arguments.of("460005150100000303100000000000000000000004007573655f6c6f63616c3a3a6c6f63616c002e3f41556c6f63"
                + "616c403f313f3f7573655f6c6f63616c4040594148585a4000f1", 0x332B1),
            // Unscoped definitions with unique names, by their names.
            Arguments.of("26000515020000020a1000000000000000000000080070616972002e3f415570616972404000f2f1", 0x37AD4),
            Arguments.of("1e00061502000006121000000400626f7468002e3f4154626f7468404000f2f1", 0x123B4));
    }

    @ParameterizedTest
    @MethodSource("referenceHashes")
    void hashesMatchTheReferencePdbs(String record, int bucket) {
        assertEquals(bucket, Integer.remainderUnsigned(TypeStream.hash(HEX.parseHex(record)),
            PdbStreams.TYPE_HASH_BUCKETS));
    }

    @Test
    void anonymousDefinitionWithAUniqueNameIsHashedByItsBytes() {
        for (String name : List.of("<unnamed-tag>", "__unnamed", "outer::<unnamed-tag>", "outer::__unnamed")) {
            byte[] record = TypeRecords.aggregate(false, 1, 0, 0x1000, 4, name, ".?AU" + name + "@@");
            assertEquals(PdbHash.bufferV8(record), TypeStream.hash(record), name);
            byte[] plain = TypeRecords.aggregate(false, 1, 0, 0x1000, 4, name);
            assertEquals(PdbHash.stringV1(name.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                TypeStream.hash(plain), name);
        }
    }

    @Test
    void everyForwardReferenceResolvesToItsOwnDefinition() throws Exception {
        Path pdb = file(write(withSharedNames(referenceModel(8)), 0x8664), "shared.pdb");
        String dump = PdbWriterTest.pdbutil("dump", "-types", pdb.toString());
        Map<Integer, String> names = new HashMap<>();
        Map<Integer, String> texts = new HashMap<>();
        Matcher record = RECORD.matcher(dump);
        List<Integer> starts = new ArrayList<>();
        List<Integer> indices = new ArrayList<>();
        while (record.find()) {
            starts.add(record.start());
            indices.add(Integer.parseInt(record.group(1), 16));
            names.put(indices.get(indices.size() - 1), record.group(3));
        }
        starts.add(dump.length());
        for (int at = 0; at < indices.size(); at++) {
            texts.put(indices.get(at), dump.substring(starts.get(at), starts.get(at + 1)));
        }
        int forwards = 0;
        for (Map.Entry<Integer, String> entry : texts.entrySet()) {
            String text = entry.getValue();
            if (!text.contains("forward ref")) {
                continue;
            }
            forwards++;
            // pdbutil writes "->" to a later definition and "<-" to an earlier one, "=" when unresolved.
            Matcher target = Pattern.compile("forward ref \\((?:->|<-) 0x([0-9A-F]+)\\)").matcher(text);
            assertTrue(target.find(), "unresolved forward reference: " + text);
            int definition = Integer.parseInt(target.group(1), 16);
            assertEquals(names.get(entry.getKey()), names.get(definition));
            assertEquals(uniqueName(text), uniqueName(texts.get(definition)), text);
            assertTrue(!texts.get(definition).contains("forward ref"));
        }
        // node, left, right and the two pairs.
        assertEquals(5, forwards);
    }

    /** Adds two pairs named alike with different layouts, each behind a pointer, to a model. */
    private static PdbTypes withSharedNames(PdbTypes model) {
        List<PdbTypes.Type> types = new ArrayList<>(model.types());
        types.add(new PdbTypes.Aggregate("first/pair", "pair", 8, false, false,
            List.of(new PdbTypes.Member("a", "int", 0), new PdbTypes.Member("b", "int", 4))));
        types.add(new PdbTypes.Aggregate("second/pair", "pair", 8, false, false,
            List.of(new PdbTypes.Member("c", "double", 0))));
        types.add(new PdbTypes.Pointer("first/pair*", 8, PdbTypes.PointerKind.POINTER, "first/pair"));
        types.add(new PdbTypes.Pointer("second/pair*", 8, PdbTypes.PointerKind.POINTER, "second/pair"));
        types.add(new PdbTypes.Aggregate("pairs", "pairs", 16, false, false, List.of(
            new PdbTypes.Member("one", "first/pair*", 0), new PdbTypes.Member("two", "second/pair*", 8))));
        return new PdbTypes(types);
    }

    private static String uniqueName(String text) {
        Matcher matcher = Pattern.compile("unique name: `(.*)`").matcher(text);
        return matcher.find() ? matcher.group(1) : null;
    }

    @Test
    void sameNamedTypesKeepTheirOwnLayouts() throws Exception {
        Path pdb = file(write(withSharedNames(referenceModel(8)), 0x8664), "shared.pdb");
        String layouts = TypeLayouts.layoutsOf(pdb.toString());
        TypeLayouts.assertListed(layouts, "struct pair [first/pair] = 8 {a@0 t74; b@4 t74}");
        TypeLayouts.assertListed(layouts, "struct pair [second/pair] = 8 {c@0 t41}");
        TypeLayouts.assertListed(layouts, "struct pairs = 16 {one@0 * struct pair [first/pair]; two@8 * struct pair "
            + "[second/pair]}");
        TypeLayouts.assertListed(layouts, "udt pair = struct pair [first/pair] | struct pair [second/pair]");
        // A name no other type shares gets no unique name, as in clang's C output.
        TypeLayouts.assertListed(layouts, "struct node = 16 {");
    }

    @Test
    void longFieldListsContinueWithinTheRecordLimit() {
        List<byte[]> records = typeRecords(reference(true));
        int continued = 0;
        for (byte[] record : records) {
            assertTrue(record.length <= TypeRecords.MAX_RECORD, "record of " + record.length + " bytes");
            ByteBuffer buffer = ByteBuffer.wrap(record).order(ByteOrder.LITTLE_ENDIAN);
            if ((buffer.getShort(2) & 0xFFFF) == TypeRecords.LF_FIELDLIST
                    && HEX.formatHex(record).contains("04140000")) {
                continued++;
            }
        }
        assertTrue(continued >= 1, "wide's field list has no continuation");
    }

    @Test
    void enumeratorsAreReadInTheirEnumerationsSizeAndSignedness() throws Exception {
        var model = new PdbTypes(List.of(
            new PdbTypes.Enum("wide", "wide", 8, false, false, List.of(new PdbTypes.Enumerator("TOP", Long.MIN_VALUE),
                new PdbTypes.Enumerator("ALL", -1), new PdbTypes.Enumerator("SHORT", 0x8000))),
            new PdbTypes.Enum("word", "word", 4, false, false, List.of(new PdbTypes.Enumerator("ONES", -1),
                new PdbTypes.Enumerator("HIGH", 0x8000_0000L))),
            new PdbTypes.Enum("tiny", "tiny", 1, true, false, List.of(new PdbTypes.Enumerator("BYTE", 0xFF),
                new PdbTypes.Enumerator("LOW", -128))),
            new PdbTypes.Enum("quad", "quad", 8, true, false,
                List.of(new PdbTypes.Enumerator("MIN", Long.MIN_VALUE))),
            new PdbTypes.Enum("long", "long", 4, true, false, List.of(new PdbTypes.Enumerator("SHORT_LEAF", -129),
                new PdbTypes.Enumerator("LONG_LEAF", -40000)))));
        String dump = PdbWriterTest.pdbutil("dump", "-types", file(write(model, 0x8664), "enumerators.pdb").toString());
        // clang 16 gives TOP, ALL, SHORT, ONES and HIGH these values; a signed enumeration keeps its sign.
        for (String expected : List.of("TOP = 9223372036854775808", "ALL = 18446744073709551615", "SHORT = 32768",
                "ONES = 4294967295", "HIGH = 2147483648", "BYTE = -1", "LOW = -128", "MIN = -9223372036854775808",
                "SHORT_LEAF = -129", "LONG_LEAF = -40000")) {
            assertTrue(dump.contains("- LF_ENUMERATE [" + expected + "]"), expected + " in\n" + dump);
        }
    }

    @Test
    void aStructureMayPointToAnArrayOfItselfInAnyOrder() throws Exception {
        // struct S { S (*p)[2]; }, with the structure, the array or the pointer first.
        var structure = new PdbTypes.Aggregate("S", "S", 8, false, false, List.of(new PdbTypes.Member("p", "S(*)[2]", 0)));
        var array = new PdbTypes.Array("S[2]", 16, "S", 2);
        var pointer = new PdbTypes.Pointer("S(*)[2]", 8, PdbTypes.PointerKind.POINTER, "S[2]");
        List<List<PdbTypes.Type>> orders = List.of(List.of(structure, array, pointer),
            List.of(array, structure, pointer), List.of(pointer, array, structure));
        for (int order = 0; order < orders.size(); order++) {
            var types = new PdbTypes(orders.get(order));
            byte[] written = assertDoesNotThrow(() -> write(types, 0x8664), "order " + order);
            Path pdb = file(written, "pointer-to-array-" + order + ".pdb");
            TypeLayouts.assertListed(TypeLayouts.layoutsOf(pdb.toString()), "struct S = 8 {p@0 * [16]struct S}");
        }
    }

    @Test
    void aPointerToACompleteArrayUsesThatArray() {
        var model = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Aggregate("node", "node", 4, false, false, List.of(new PdbTypes.Member("v", "int", 0))),
            new PdbTypes.Array("node[2]", 8, "node", 2),
            new PdbTypes.Pointer("node(*)[2]", 8, PdbTypes.PointerKind.POINTER, "node[2]")));
        // Field list, definition, array and pointer: no second array through a forward reference.
        assertEquals(4, new TypeTable(model, 8).typeRecords().size());
    }

    @Test
    void baseTypesUseCodeViewsSimpleTypes() {
        record Simple(PdbTypes.Encoding encoding, String name, int size, int expected) {
        }
        // LLVM's SimpleTypeKind values; -1 means CodeView has no base type of that encoding and size.
        var boolean8 = PdbTypes.Encoding.BOOLEAN;
        var real = PdbTypes.Encoding.FLOAT;
        var character = PdbTypes.Encoding.CHARACTER;
        var signed = PdbTypes.Encoding.SIGNED;
        var unsigned = PdbTypes.Encoding.UNSIGNED;
        List<Simple> cases = List.of(new Simple(boolean8, "bool", 1, 0x30), new Simple(boolean8, "bool16", 2, 0x31),
            new Simple(boolean8, "bool32", 4, 0x32), new Simple(boolean8, "bool64", 8, 0x33),
            new Simple(boolean8, "bool24", 3, -1),
            new Simple(real, "half", 2, 0x46), new Simple(real, "float", 4, 0x40), new Simple(real, "double", 8, 0x41),
            new Simple(real, "float80", 10, 0x42), new Simple(real, "float128", 16, 0x43),
            new Simple(real, "float24", 3, -1),
            new Simple(PdbTypes.Encoding.SIGNED_CHAR, "char", 1, 0x70),
            new Simple(PdbTypes.Encoding.SIGNED_CHAR, "signed char", 1, 0x10),
            new Simple(PdbTypes.Encoding.SIGNED_CHAR, "char16", 2, -1),
            new Simple(PdbTypes.Encoding.UNSIGNED_CHAR, "unsigned char", 1, 0x20),
            new Simple(PdbTypes.Encoding.UNSIGNED_CHAR, "uchar16", 2, -1),
            new Simple(character, "char8_t", 1, 0x7c), new Simple(character, "wchar_t", 2, 0x71),
            new Simple(character, "char16_t", 2, 0x7a), new Simple(character, "char32_t", 4, 0x7b),
            new Simple(character, "char64", 8, -1),
            new Simple(signed, "int8_t", 1, 0x10), new Simple(signed, "short", 2, 0x11),
            new Simple(signed, "int", 4, 0x74), new Simple(signed, "long", 4, 0x12),
            new Simple(signed, "signed long int", 4, 0x12), new Simple(signed, "long signed int", 4, 0x12),
            new Simple(signed, "long long", 8, 0x13), new Simple(signed, "__int128", 16, 0x78),
            new Simple(signed, "int24", 3, -1),
            new Simple(unsigned, "uint8_t", 1, 0x20), new Simple(unsigned, "unsigned short", 2, 0x21),
            new Simple(unsigned, "unsigned int", 4, 0x75), new Simple(unsigned, "unsigned long", 4, 0x22),
            new Simple(unsigned, "ulong", 4, 0x22), new Simple(unsigned, "long unsigned int", 4, 0x22),
            new Simple(unsigned, "unsigned long long", 8, 0x23), new Simple(unsigned, "unsigned __int128", 16, 0x79),
            new Simple(unsigned, "uint24", 3, -1),
            new Simple(PdbTypes.Encoding.ADDRESS, "address", 8, 0x23),
            new Simple(PdbTypes.Encoding.ADDRESS, "address32", 4, 0x75));
        for (Simple simple : cases) {
            var base = new PdbTypes.Base("key", simple.name(), simple.size(), simple.encoding());
            assertEquals(simple.expected(), TypeTable.simple(base), simple.toString());
        }
    }

    @Test
    void aBaseTypeWithoutASimpleTypeIsAnOpaqueStructure() throws Exception {
        var model = new PdbTypes(List.of(new PdbTypes.Base("int24", "int24", 3, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Aggregate("holder", "holder", 4, false, false,
                List.of(new PdbTypes.Member("value", "int24", 0)))));
        String layouts = TypeLayouts.layoutsOf(file(write(model, 0x8664), "int24.pdb").toString());
        TypeLayouts.assertListed(layouts, "struct int24 = 3 {}");
        TypeLayouts.assertListed(layouts, "struct holder = 4 {value@0 struct int24}");
    }

    @Test
    void pointerRecordsCarryTheirModeQualifiersAndSize() {
        var pointer = PdbTypes.PointerKind.POINTER;
        var model = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Aggregate("node", "node", 4, false, false, List.of(new PdbTypes.Member("v", "int", 0))),
            new PdbTypes.Pointer("int&", 8, PdbTypes.PointerKind.LVALUE_REFERENCE, "int"),
            new PdbTypes.Pointer("node*", 4, pointer, "node"),
            new PdbTypes.Qualified("node* const volatile restrict", true, true, true, "node*"),
            new PdbTypes.Qualified("node* volatile", false, true, false, "node*"),
            new PdbTypes.Qualified("node* restrict", false, false, true, "node*"),
            new PdbTypes.Qualified("node* unqualified", false, false, false, "node*"),
            new PdbTypes.Pointer("int*", 8, pointer, "int"),
            new PdbTypes.Pointer("int**", 8, pointer, "int*"),
            new PdbTypes.Qualified("volatile int", false, true, false, "int"),
            new PdbTypes.Qualified("restrict int", false, false, true, "int")));
        var table = new TypeTable(model, 8);
        // LF_POINTER attributes: kind in bits 0-4 (0x0a 32-bit, 0x0c 64-bit), mode in bits 5-7
        // (1 for an lvalue reference), volatile bit 9, const bit 10, restrict bit 12, size from bit 13.
        assertEquals(List.of(TypeRecords.LF_POINTER, 0x74, 0x0c | 1 << 5 | 8 << 13), fields(table, "int&"));
        int node = fields(table, "node*").get(1);
        assertEquals(List.of(TypeRecords.LF_POINTER, node, 0x0a | 4 << 13), fields(table, "node*"));
        assertEquals(List.of(TypeRecords.LF_POINTER, node, 0x0a | 1 << 9 | 1 << 10 | 1 << 12 | 4 << 13),
            fields(table, "node* const volatile restrict"));
        assertEquals(List.of(TypeRecords.LF_POINTER, node, 0x0a | 1 << 9 | 4 << 13), fields(table, "node* volatile"));
        assertEquals(List.of(TypeRecords.LF_POINTER, node, 0x0a | 1 << 12 | 4 << 13), fields(table, "node* restrict"));
        assertEquals(table.index("node*"), table.index("node* unqualified"));
        // A plain pointer to a base type is a simple type; a pointer to that needs a record.
        assertEquals(0x0674, table.index("int*"));
        assertEquals(List.of(TypeRecords.LF_POINTER, 0x0674, 0x0c | 8 << 13), fields(table, "int**"));
        // LF_MODIFIER: modifiers are const bit 0 and volatile bit 1; restrict alone qualifies nothing.
        assertEquals(List.of(TypeRecords.LF_MODIFIER, 0x74, 2), fields(table, "volatile int"));
        assertEquals(0x74, table.index("restrict int"));
    }

    @Test
    void proceduresRecordTheirCallingConvention() {
        var conventions = Map.of(PdbTypes.CallingConvention.DEFAULT, 0x00, PdbTypes.CallingConvention.CDECL, 0x00,
            PdbTypes.CallingConvention.FASTCALL, 0x04, PdbTypes.CallingConvention.STDCALL, 0x07,
            PdbTypes.CallingConvention.THISCALL, 0x0b, PdbTypes.CallingConvention.VECTORCALL, 0x18);
        List<PdbTypes.Type> types = new ArrayList<>(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED)));
        conventions.keySet().forEach(convention -> types.add(new PdbTypes.Procedure(convention.name(), "int",
            List.of("int"), false, convention)));
        var table = new TypeTable(new PdbTypes(types), 8);
        conventions.forEach((convention, code) -> {
            ByteBuffer record = ByteBuffer.wrap(record(table, convention.name())).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals(TypeRecords.LF_PROCEDURE, record.getShort(2) & 0xFFFF, convention.name());
            assertEquals(code, record.get(8) & 0xFF, convention.name());
        });
    }

    @Test
    void aSignatureThatReachesItselfThroughAPointerPointsToVoidThere() {
        // f returns a pointer to f: CodeView records refer only to earlier ones, so that pointer is void *.
        var model = new PdbTypes(List.of(
            new PdbTypes.Procedure("f", "f*", List.of(), false, PdbTypes.CallingConvention.DEFAULT),
            new PdbTypes.Pointer("f*", 8, PdbTypes.PointerKind.POINTER, "f")));
        var table = new TypeTable(model, 8);
        ByteBuffer record = ByteBuffer.wrap(record(table, "f")).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(TypeTable.T_VOID | TypeTable.MODE_POINTER_64, record.getInt(4));
    }

    @Test
    void enumsUseTheBaseTypeOfTheirSizeAndSignedness() {
        Map<String, Integer> expected = new HashMap<>();
        List<PdbTypes.Type> types = new ArrayList<>();
        int[] sizes = {1, 2, 4, 8};
        int[] signedTypes = {0x10, 0x11, 0x74, 0x13};
        int[] unsignedTypes = {0x20, 0x21, 0x75, 0x23};
        for (int i = 0; i < sizes.length; i++) {
            for (boolean isSigned : List.of(true, false)) {
                String key = (isSigned ? "s" : "u") + sizes[i];
                types.add(new PdbTypes.Enum(key, key, sizes[i], isSigned, false,
                    List.of(new PdbTypes.Enumerator("ONE", 1))));
                expected.put(key, isSigned ? signedTypes[i] : unsignedTypes[i]);
            }
        }
        types.add(new PdbTypes.Enum("f::local", "f::local", 4, true, true, List.of(new PdbTypes.Enumerator("A", 0))));
        var table = new TypeTable(new PdbTypes(types), 8);
        expected.forEach((key, underlying) -> {
            ByteBuffer record = ByteBuffer.wrap(record(table, key)).order(ByteOrder.LITTLE_ENDIAN);
            assertEquals(TypeRecords.LF_ENUM, record.getShort(2) & 0xFFFF, key);
            assertEquals(0, record.getShort(6) & 0xFFFF, key);
            assertEquals(underlying, record.getInt(8), key);
        });
        ByteBuffer scoped = ByteBuffer.wrap(record(table, "f::local")).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(TypeRecords.PROPERTY_SCOPED, scoped.getShort(6) & 0xFFFF);
    }

    @Test
    void pointersToOpaqueOrScopedTypesUseForwardReferences() throws Exception {
        var model = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Opaque("handle", "handle", 16),
            new PdbTypes.Aggregate("f::local", "f::local", 4, false, true, List.of(new PdbTypes.Member("v", "int", 0))),
            new PdbTypes.Pointer("handle*", 8, PdbTypes.PointerKind.POINTER, "handle"),
            new PdbTypes.Pointer("local*", 8, PdbTypes.PointerKind.POINTER, "f::local")));
        var table = new TypeTable(model, 8);
        for (var entry : Map.of("handle*", TypeRecords.PROPERTY_FORWARD_REFERENCE,
                "local*", TypeRecords.PROPERTY_FORWARD_REFERENCE | TypeRecords.PROPERTY_SCOPED).entrySet()) {
            int referent = fields(table, entry.getKey()).get(1);
            ByteBuffer forward = ByteBuffer.wrap(table.typeRecords().get(referent - TypeTable.FIRST_INDEX))
                .order(ByteOrder.LITTLE_ENDIAN);
            assertEquals(TypeRecords.LF_STRUCTURE, forward.getShort(2) & 0xFFFF, entry.getKey());
            assertEquals(entry.getValue(), forward.getShort(6) & 0xFFFF & ~TypeRecords.PROPERTY_UNIQUE_NAME,
                entry.getKey());
        }
        String layouts = TypeLayouts.layoutsOf(file(write(model, 0x8664), "opaque.pdb").toString());
        TypeLayouts.assertListed(layouts, "struct handle = 16 {}");
    }

    @Test
    void aDeclaredStructureIsOnlyAForwardReferenceAndAnEmptyArrayHasNoSize() throws Exception {
        // struct placeholder; typedef struct placeholder placeholder_t; struct packet { int count; char data[0]; };
        var model = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("char", "char", 1, PdbTypes.Encoding.SIGNED_CHAR),
            new PdbTypes.Aggregate("placeholder", "placeholder", 0, false, false, List.of(), null, true),
            new PdbTypes.Typedef("placeholder_t", "placeholder_t", "placeholder"),
            new PdbTypes.Pointer("placeholder*", 8, PdbTypes.PointerKind.POINTER, "placeholder"),
            new PdbTypes.Array("char[0]", 0, "char", 0),
            new PdbTypes.Aggregate("packet", "packet", 4, false, false,
                List.of(new PdbTypes.Member("count", "int", 0), new PdbTypes.Member("data", "char[0]", 4)))));
        var table = new TypeTable(model, 8);
        int forward = table.index("placeholder");
        ByteBuffer record = ByteBuffer.wrap(record(table, "placeholder")).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(TypeRecords.LF_STRUCTURE, record.getShort(2) & 0xFFFF);
        assertEquals(TypeRecords.PROPERTY_FORWARD_REFERENCE, record.getShort(6) & 0xFFFF);
        assertEquals(forward, fields(table, "placeholder*").get(1));
        assertEquals(forward, table.index("placeholder_t"));
        assertEquals(List.of("placeholder_t", "packet"), table.udts().stream().map(TypeTable.Udt::name).toList());
        Path pdb = file(write(model, 0x8664), "declared.pdb");
        String dump = PdbWriterTest.pdbutil("dump", "-types", pdb.toString());
        Matcher named = RECORD.matcher(dump);
        List<String> placeholders = new ArrayList<>();
        while (named.find()) {
            if ("placeholder".equals(named.group(3))) placeholders.add(named.group(2));
        }
        // pdbutil names a forward reference's definition, or itself when there is none.
        assertEquals(List.of("LF_STRUCTURE"), placeholders, dump);
        assertTrue(dump.contains(String.format("options: forward ref (= 0x%04X), sizeof 0", forward)), dump);
        String layouts = TypeLayouts.layoutsOf(pdb.toString());
        TypeLayouts.assertListed(layouts, "struct packet = 4 {count@0 t74; data@4 [0]t70}");
        TypeLayouts.assertListed(layouts, "udt placeholder_t = struct placeholder");
    }

    @Test
    void typedefCyclesAndFlattenedOffsetsPastFourGigabytesAreRejected() {
        var cycle = new PdbTypes(List.of(new PdbTypes.Pointer("a*", 8, PdbTypes.PointerKind.POINTER, "a"),
            new PdbTypes.Typedef("a", "a", "b"), new PdbTypes.Typedef("b", "b", "a")));
        var error = assertThrows(IllegalArgumentException.class, () -> new TypeTable(cycle, 8));
        assertTrue(error.getMessage().contains("refers to itself"), error.getMessage());
        var far = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Aggregate("inner", "inner", 0x40, false, false, List.of(new PdbTypes.Member("x", "int", 0x20))),
            new PdbTypes.Aggregate("outer", "outer", 0x1_0000_0030L, false, false,
                List.of(new PdbTypes.Member("", "inner", 0xFFFF_FFF0L)))));
        error = assertThrows(IllegalArgumentException.class, () -> new TypeTable(far, 8));
        assertTrue(error.getMessage().contains("past 4 GB"), error.getMessage());
    }

    @Test
    void aVeryLongTypedefChainFailsWithADiagnosticInsteadOfOverflowingTheStack() {
        // The reported case: 12,000 typedefs, each naming the next, end in a four-byte signed integer.
        var error = assertThrows(IllegalArgumentException.class, () -> write(chain(12_000, PdbTypesTest::typedef), 0x8664));
        assertTrue(error.getMessage().contains("nests more than " + TypeTable.MAX_NESTING + " types deep"),
            error.getMessage());
    }

    @Test
    void everyRecursiveTypeShapeStopsAtTheNestingBoundWithinHalfTheDefaultStack() throws Exception {
        // Each shape recurses through a different path: typedefs, pointers, qualifiers, named members,
        // unnamed members and arrays behind a pointer. Lengthen each chain until the bound rejects it,
        // on half of HotSpot's default stack, so a shape that outgrows the stack first fails here. At
        // the bound the deepest shapes need under 300 KB, interpreted or compiled.
        Map<String, BiFunction<Integer, String, PdbTypes.Type>> shapes = new LinkedHashMap<>();
        shapes.put("typedef", PdbTypesTest::typedef);
        shapes.put("pointer", (level, next) -> new PdbTypes.Pointer("t" + level, 8, PdbTypes.PointerKind.POINTER, next));
        shapes.put("qualifier", (level, next) -> new PdbTypes.Qualified("t" + level, true, false, false, next));
        shapes.put("member", (level, next) -> new PdbTypes.Aggregate("t" + level, "t" + level, 4, false, false,
            List.of(new PdbTypes.Member("m", next, 0))));
        shapes.put("unnamed member", (level, next) -> new PdbTypes.Aggregate("t" + level, "t" + level, 4, false, false,
            List.of(new PdbTypes.Member(next.equals("int") ? "m" : "", next, 0))));
        shapes.put("array", (level, next) -> level == 0
            ? new PdbTypes.Pointer("t0", 8, PdbTypes.PointerKind.POINTER, next)
            : new PdbTypes.Array("t" + level, 4, next, 1));
        // The bound counts the types being built at once, the final integer included. A named member
        // level counts its structure and its member list; an unnamed member level only its list.
        int most = TypeTable.MAX_NESTING;
        var deepestByShape = Map.of("typedef", most - 1, "pointer", most - 1, "qualifier", most - 1, "member", (most - 1) / 2,
            "unnamed member", most - 2, "array", most - 1);
        for (var shape : shapes.entrySet()) {
            int deepest = onSmallStack(() -> {
                for (int count = 1; ; count++) {
                    try {
                        new TypeTable(chain(count, shape.getValue()), 8);
                    }
                    catch (IllegalArgumentException expected) {
                        assertTrue(expected.getMessage().contains("nests more than " + TypeTable.MAX_NESTING + " types deep"),
                            shape.getKey() + ": " + expected.getMessage());
                        return count - 1;
                    }
                }
            });
            assertEquals(deepestByShape.get(shape.getKey()), deepest, shape.getKey());
        }
        // A short cycle is still a cycle, and a structure may still point to itself.
        var error = assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(
            new PdbTypes.Aggregate("a", "a", 4, false, false, List.of(new PdbTypes.Member("b", "b", 0))),
            new PdbTypes.Aggregate("b", "b", 4, false, false, List.of(new PdbTypes.Member("a", "a", 0))))), 8));
        assertTrue(error.getMessage().contains("contains itself by value"), error.getMessage());
        assertDoesNotThrow(() -> new TypeTable(new PdbTypes(List.of(
            new PdbTypes.Aggregate("node", "node", 8, false, false, List.of(new PdbTypes.Member("next", "node*", 0))),
            new PdbTypes.Pointer("node*", 8, PdbTypes.PointerKind.POINTER, "node"))), 8));
    }

    private static PdbTypes.Type typedef(int level, String next) {
        return new PdbTypes.Typedef("t" + level, "t" + level, next);
    }

    /** {@code count} types t0, t1, ... each built on the next, ending in a four-byte signed integer. */
    private static PdbTypes chain(int count, BiFunction<Integer, String, PdbTypes.Type> level) {
        var types = new ArrayList<PdbTypes.Type>();
        for (int index = 0; index < count; index++) {
            types.add(level.apply(index, index + 1 < count ? "t" + (index + 1) : "int"));
        }
        types.add(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED));
        return new PdbTypes(types);
    }

    /** Runs {@code action} on a thread with half of HotSpot's default one-megabyte stack. */
    private static <T> T onSmallStack(java.util.concurrent.Callable<T> action) throws Exception {
        var result = new java.util.concurrent.atomic.AtomicReference<T>();
        var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var thread = new Thread(null, () -> {
            try { result.set(action.call()); }
            catch (Throwable thrown) { failure.set(thrown); }
        }, "small-stack", 512 * 1024);
        thread.start();
        thread.join();
        if (failure.get() != null) throw new AssertionError(failure.get());
        return result.get();
    }

    @Test
    void definitionsWithWideSizesAreHashedByTheirName() {
        // The size before the name may be a numeric leaf of 2, 4 or 8 bytes.
        for (long size : List.of(0x8000L, 0x1_0000L, 0x1_0000_0000L)) {
            byte[] definition = TypeRecords.aggregate(false, 0, 0, 0x1000, size, "wide");
            assertEquals(PdbHash.stringV1("wide".getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                TypeStream.hash(definition), "size " + size);
        }
    }

    @Test
    void malformedTypesAreRejected() {
        var integer = new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED);
        List<org.junit.jupiter.api.function.Executable> malformed = List.of(
            () -> new PdbTypes(List.of(integer, integer)),
            () -> new PdbTypes(List.of(new PdbTypes.Typedef("t", "t", "missing"))),
            () -> new PdbTypes.Base("b", "b", 0, PdbTypes.Encoding.SIGNED),
            () -> new PdbTypes.Base("", "b", 4, PdbTypes.Encoding.SIGNED),
            () -> new PdbTypes.Base(null, "b", 4, PdbTypes.Encoding.SIGNED),
            () -> new PdbTypes.Base("b\0", "b", 4, PdbTypes.Encoding.SIGNED),
            () -> new PdbTypes.Pointer("p", 2, PdbTypes.PointerKind.POINTER, "int"),
            () -> new PdbTypes.Array("a", -1, "int", 1),
            () -> new PdbTypes.Array("a", 4, "int", -1),
            () -> new PdbTypes.Enum("e", "e", 3, true, false, List.of()),
            () -> new PdbTypes.Member(null, "int", 0),
            () -> new PdbTypes.Member("m\0", "int", 0),
            () -> new PdbTypes.Member("m", "int", -1),
            () -> new PdbTypes.Member("m", "int", 0x1_0000_0000L),
            () -> new PdbTypes.Member("m", "int", 0, -1, 0),
            () -> new PdbTypes.Member("m", "int", 0, 0x100, 0),
            () -> new PdbTypes.Member("m", "int", 0, 1, -1),
            () -> new PdbTypes.Member("m", "int", 0, 1, 0x100),
            () -> new PdbTypes.Member("m", "int", 0, 0, 1),
            () -> new PdbTypes.Aggregate("s", "s", -1, false, false, List.of()),
            () -> new PdbTypes.Opaque("o", "o", -1),
            () -> new PdbTypes.Aggregate("s", "s", 1, false, false, List.of(), null, true),
            () -> new PdbTypes.Aggregate("s", "s", 0, false, false, List.of(new PdbTypes.Member("m", "int", 0)), null, true));
        for (int i = 0; i < malformed.size(); i++) {
            assertThrows(IllegalArgumentException.class, malformed.get(i), "case " + i);
        }
    }

    private static byte[] record(TypeTable table, String key) {
        return table.typeRecords().get(table.index(key) - TypeTable.FIRST_INDEX);
    }

    /** A pointer's or modifier's kind, referent and attributes. */
    private static List<Integer> fields(TypeTable table, String key) {
        ByteBuffer record = ByteBuffer.wrap(record(table, key)).order(ByteOrder.LITTLE_ENDIAN);
        int kind = record.getShort(2) & 0xFFFF;
        int attributes = kind == TypeRecords.LF_MODIFIER ? record.getShort(8) & 0xFFFF : record.getInt(8);
        return List.of(kind, record.getInt(4), attributes);
    }

    @Test
    void identicalRecordsShareAnIndex() {
        var model = new PdbTypes(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Aggregate("node", "node", 4, false, false, List.of(new PdbTypes.Member("v", "int", 0))),
            new PdbTypes.Pointer("p1", 8, PdbTypes.PointerKind.POINTER, "node"),
            new PdbTypes.Pointer("p2", 8, PdbTypes.PointerKind.POINTER, "node"),
            new PdbTypes.Procedure("f1", "int", List.of("p1"), false, PdbTypes.CallingConvention.DEFAULT),
            new PdbTypes.Procedure("f2", "int", List.of("p2"), false, PdbTypes.CallingConvention.DEFAULT)));
        var table = new TypeTable(model, 8);
        assertEquals(table.index("p1"), table.index("p2"));
        assertEquals(table.index("f1"), table.index("f2"));
        // Forward reference, pointer, argument list, procedure, field list and definition.
        assertEquals(6, table.typeRecords().size());
    }

    @Test
    void unnamedMembersAreFlattenedAndTheirTypesOmitted() {
        var table = new TypeTable(referenceModel(8), 8);
        List<String> names = table.udts().stream().map(TypeTable.Udt::name).toList();
        assertTrue(names.contains("holder"));
        assertTrue(names.stream().noneMatch(name -> name.startsWith("holder::")), names.toString());
        assertTrue(names.stream().noneMatch(name -> name.startsWith("use_scope_")), names.toString());
        assertTrue(!names.contains("color"), "clang gives enums no S_UDT");
    }

    @Test
    void anUnnamedMemberReferencedElsewhereIsStillDefined() throws Exception {
        List<PdbTypes.Type> types = new ArrayList<>(referenceModel(8).types());
        types.add(new PdbTypes.Pointer("holder::union*", 8, PdbTypes.PointerKind.POINTER, "holder::union"));
        types.add(new PdbTypes.Aggregate("user", "user", 8, false, false,
            List.of(new PdbTypes.Member("part", "holder::union*", 0))));
        Path pdb = file(write(new PdbTypes(types), 0x8664), "embedded.pdb");
        String layouts = TypeLayouts.layoutsOf(pdb.toString());
        TypeLayouts.assertListed(layouts, "union holder::<anonymous union> = 4 {as_int@0 t74; as_float@0 t40}");
        TypeLayouts.assertListed(layouts, "struct user = 8 {part@0 * union holder::<anonymous union>}");
    }

    @Test
    void rejectsTypesThatContainThemselvesOrUnnamedNonAggregates() {
        var integer = new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED);
        assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(
            new PdbTypes.Aggregate("a", "a", 4, false, false, List.of(new PdbTypes.Member("self", "a", 0))))), 8));
        assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(integer,
            new PdbTypes.Aggregate("a", "a", 4, false, false, List.of(new PdbTypes.Member("", "b", 0))),
            new PdbTypes.Aggregate("b", "b", 4, false, false, List.of(new PdbTypes.Member("", "a", 0))),
            new PdbTypes.Aggregate("c", "c", 4, false, false, List.of(new PdbTypes.Member("x", "a", 0))))), 8));
        assertThrows(IllegalArgumentException.class, () -> new PdbTypes(List.of(integer,
            new PdbTypes.Aggregate("a", "a", 4, false, false, List.of(new PdbTypes.Member("", "int", 0))))));
        // An array of itself, whether held by value or behind a pointer.
        var pointer = new PdbTypes.Pointer("self*", 8, PdbTypes.PointerKind.POINTER, "self");
        var self = new PdbTypes.Array("self", 8, "self", 1);
        assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(self)), 8));
        assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(pointer, self)), 8));
        assertThrows(IllegalArgumentException.class, () -> new TypeTable(new PdbTypes(List.of(
            new PdbTypes.Aggregate("a", "a", 8, false, false, List.of(new PdbTypes.Member("cells", "a[1]", 0))),
            new PdbTypes.Array("a[1]", 8, "a", 1))), 8));
        var union = new PdbTypes.Aggregate("u", "u", 4, true, false, List.of(new PdbTypes.Member("i", "int", 0)));
        assertThrows(IllegalArgumentException.class, () -> new PdbTypes(List.of(integer, union,
            new PdbTypes.Aggregate("a", "a", 4, false, false, List.of(new PdbTypes.Member("", "u", 0, 3, 0))))));
    }

    @Test
    void functionsAndVariablesReferToTheirTypes() throws Exception {
        long base = 0x140000000L;
        assertDoesNotThrow(() -> new PdbContent.Local("", "int", true), "an unnamed parameter is rejected");
        List<PdbTypes.Type> types = new ArrayList<>(referenceModel(8).types());
        types.add(new PdbTypes.Procedure("entry_t", "int", List.of("node*", "left*"), false,
            PdbTypes.CallingConvention.DEFAULT));
        types.add(new PdbTypes.Typedef("entry_alias", "entry_alias", "entry_t"));
        var model = new PdbTypes(types);
        List<PdbSection> sections = List.of(PdbSymbolsTest.section(".text", 0x1000, 0x100, 0x60000020L),
            PdbSymbolsTest.section(".data", 0x3000, 0x100, 0xc0000040L));
        var module = new PdbContent.Module("types.obj", "types.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("entry", true, base + 0x1000, 0x10, "entry_alias",
                    new PdbContent.Scope(List.of(new PdbContent.Local("first", "node*", true),
                        new PdbContent.Local("second", "left*", true), new PdbContent.Local("", "int", true),
                        new PdbContent.Local("count", "int", false),
                        new PdbContent.Local("untyped", null, false)))),
                new PdbContent.Procedure("helper", false, base + 0x1010, 0x10, "callback")),
            List.of(new PdbContent.Data("table", true, base + 0x3000, "grid")));
        Path pdb = file(PdbWriter.write(new PdbContent(IDENTITY, 0x8664, base, sections, List.of(module), List.of(),
            model)), "functions.pdb");
        String symbols = PdbWriterTest.pdbutil("dump", "-symbols", "-globals", pdb.toString());
        String ids = PdbWriterTest.pdbutil("dump", "-ids", pdb.toString());
        assertTrue(Pattern.compile("S_GPROC32 \\[size = \\d+\\] `entry`\\s+parent = 0, end = \\d+, addr = 0001:0000, "
            + "code size = 16\\s+type = `0x([0-9A-F]+) \\(int \\(node\\*, left\\*\\)\\)`").matcher(symbols).find(),
            "entry's S_GPROC32 does not name its procedure type");
        // The variables lie between the procedure record and the S_END it points to, without locations.
        Matcher variables = Pattern.compile("S_GPROC32 \\[size = \\d+\\] `entry`\\s+parent = 0, end = (\\d+),.*\\n.*\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `first`\\s+type=0x[0-9A-F]+ \\(node\\*\\), flags = param\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `second`\\s+type=0x[0-9A-F]+ \\(left\\*\\), flags = param\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = 12\\] ``\\s+type=0x0074 \\(int\\), flags = param\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `count`\\s+type=0x0074 \\(int\\), flags = none\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `untyped`\\s+type=<no type>, flags = none\\n"
            + "\\s+(\\d+) \\| S_END ").matcher(symbols);
        assertTrue(variables.find(), "entry's variables are not S_LOCAL records before its S_END:\n" + symbols);
        assertEquals(variables.group(1), variables.group(2), "entry's end does not point to its S_END");
        assertTrue(Pattern.compile("S_LPROC32 \\[size = \\d+\\] `helper`[^`]+type = `0x[0-9A-F]+ \\(int \\(node\\*, "
            + "<no type>\\)\\)`").matcher(symbols).find(),
            "helper's S_LPROC32 does not name the callback type");
        assertTrue(Pattern.compile("S_GDATA32 \\[size = \\d+\\] `table`\\s+type = 0x[0-9A-F]+ \\(grid\\), "
            + "addr = 0002:0000").matcher(symbols).find(),
            "table's S_GDATA32 does not name grid");
        assertTrue(Pattern.compile("LF_FUNC_ID \\[size = \\d+\\]\\s+name = entry, type = 0x[0-9A-F]+, parent scope = "
            + "<no type>").matcher(ids).find(), "no LF_FUNC_ID for entry");
        assertTrue(Pattern.compile("LF_FUNC_ID \\[size = \\d+\\]\\s+name = helper, ").matcher(ids).find(), "no LF_FUNC_ID for helper");
        assertTrue(symbols.contains("S_UDT [size = 20] `entry_alias`"), "no S_UDT for entry_alias");
        // The module's build information names the producer and the object, through string ids.
        Matcher build = Pattern.compile("0x([0-9A-F]+) \\| LF_BUILDINFO \\[size = \\d+\\]\\s+0x[0-9A-F]+: ``\\s+"
            + "0x[0-9A-F]+: `GhidraDwarfForge`\\s+0x[0-9A-F]+: `types.obj`\\s+0x[0-9A-F]+: ``\\s+0x[0-9A-F]+: ``")
            .matcher(ids);
        assertTrue(build.find(), "no LF_BUILDINFO naming the producer and object");
        String modules = PdbWriterTest.pdbutil("dump", "-modules", "-symbols", pdb.toString());
        assertTrue(modules.contains("S_BUILDINFO [size = 8] BuildId = `0x" + build.group(1) + "`"),
            "the module's S_BUILDINFO does not refer to its LF_BUILDINFO");
        // The two empty arguments share one string id.
        assertEquals(1, Pattern.compile("LF_STRING_ID \\[size = \\d+\\] ID: <no type>, String: *$", Pattern.MULTILINE)
            .matcher(ids).results().count(), "empty string ids");

        var integerTyped = new PdbContent.Module("m", "m", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, base + 0x1000, 1, "int")), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, base, sections, List.of(integerTyped), List.of(), model));
        var unknownProcedure = new PdbContent.Module("m", "m", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, base + 0x1000, 1, "nope")), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, base, sections, List.of(unknownProcedure), List.of(), model));
        var unknownVariable = new PdbContent.Module("m", "m", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, base + 0x1000, 1, "callback",
                new PdbContent.Scope(List.of(new PdbContent.Local("v", "nope", true))))), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, base, sections, List.of(unknownVariable), List.of(), model));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent.Procedure("f", true, base + 0x1000, 1, "callback", (PdbContent.Scope) null));
        // Only a parameter may be unnamed, as clang writes one.
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Local("", "int", false));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Local(null, "int", true));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Local("a\0b", "int", true));
        var unknownData = new PdbContent.Module("m", "m", PdbContent.Language.C, List.of(),
            List.of(new PdbContent.Data("v", true, base + 0x3000, "nope")));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, base, sections, List.of(unknownData), List.of(), model));
    }

    @Test
    void recordsOverTheLengthLimitAreRejected() {
        String name = "n".repeat(TypeRecords.MAX_RECORD);
        var huge = new PdbTypes(List.of(new PdbTypes.Aggregate(name, name, 0, false, false, List.of())));
        // The name's S_UDT is too long as well, so check that the type record is what's rejected.
        var error = assertThrows(IllegalArgumentException.class, () -> write(huge, 0x8664));
        assertTrue(error.getMessage().startsWith("a type record"), error.getMessage());
        // The longest name that fits: the structure record's fixed fields take 22 bytes and the terminator one.
        String longest = "n".repeat(TypeRecords.MAX_RECORD - 23);
        var fits = new PdbTypes(List.of(new PdbTypes.Aggregate(longest, longest, 0, false, false, List.of())));
        assertTrue(typeRecords(write(fits, 0x8664)).stream().anyMatch(record -> record.length == TypeRecords.MAX_RECORD));
    }

    @Test
    void layoutReaderNamesEveryArgument() {
        // Rows as llvm-pdbutil 18 prints them: primitives carry their name, and <no type> ends a variadic list.
        String dump = String.join("\n",
            "  0x1000 | LF_ARGLIST [size = 8]",
            "  0x1001 | LF_PROCEDURE [size = 16]",
            "           return type = 0x0074 (int), # args = 0, param list = 0x1000",
            "           calling conv = cdecl, options = None",
            "  0x1002 | LF_ARGLIST [size = 16]",
            "           <no type>: ``",
            "  0x1003 | LF_PROCEDURE [size = 16]",
            "           return type = 0x0003 (void), # args = 1, param list = 0x1002",
            "           calling conv = cdecl, options = None",
            "  0x1004 | LF_POINTER [size = 12]",
            "           referent = 0x0074, mode = pointer, opts = None, kind = ptr64",
            "  0x1005 | LF_ARGLIST [size = 28]",
            "           0x0074 (int): `int`",
            "           0x0041 (double): `double`",
            "           0x1004: `int*`",
            "           0x0603 (void*): `void*`",
            "           <no type>: ``",
            "  0x1006 | LF_PROCEDURE [size = 16]",
            "           return type = 0x0041 (double), # args = 5, param list = 0x1005",
            "           calling conv = cdecl, options = None",
            "  0x1007 | LF_ARGLIST [size = 12]",
            "           0x0074 (int): `int`",
            "           0x0074 (int): `int`",
            "  0x1008 | LF_PROCEDURE [size = 16]",
            "           return type = 0x0074 (int), # args = 2, param list = 0x1007",
            "           calling conv = cdecl, options = None",
            "  0x1009 | LF_ARGLIST [size = 12]",
            "           0x0074 (int): `int`",
            "           0x0041 (double): `double`",
            "  0x100A | LF_PROCEDURE [size = 16]",
            "           return type = 0x0074 (int), # args = 2, param list = 0x1009",
            "           calling conv = cdecl, options = None",
            "  0x100B | LF_ARGLIST [size = 8]",
            "           something else",
            "  0x100C | LF_PROCEDURE [size = 16]",
            "           return type = 0x0074 (int), # args = 1, param list = 0x100B",
            "           calling conv = cdecl, options = None");
        var layouts = new TypeLayouts(dump);
        assertEquals("fn() cdecl -> t74", layouts.describe(0x1001));
        assertEquals("fn(...) cdecl -> t03", layouts.describe(0x1003));
        assertEquals("fn(t74, t41, * t74, *t03, ...) cdecl -> t41", layouts.describe(0x1006));
        assertNotEquals(layouts.describe(0x1008), layouts.describe(0x100A), "int and double arguments differ");
        assertThrows(AssertionError.class, () -> layouts.describe(0x100C));
    }

    @Test
    void outputIsDeterministic() {
        byte[] first = write(withSharedNames(referenceModel(8)), 0x8664);
        assertArrayEquals(first, write(withSharedNames(referenceModel(8)), 0x8664));
        assertFalse(Arrays.equals(first, reference(false)), "different models give the same bytes");
    }

    /** The records of the TPI stream of a PDB this writer wrote. */
    static List<byte[]> typeRecords(byte[] pdb) {
        ByteBuffer tpi = new MsfReader(pdb).stream(PdbWriter.TPI_STREAM).order(ByteOrder.LITTLE_ENDIAN);
        int header = tpi.getInt(4);
        int length = tpi.getInt(16);
        List<byte[]> records = new ArrayList<>();
        for (int at = header; at < header + length;) {
            int size = (tpi.getShort(at) & 0xFFFF) + 2;
            byte[] record = new byte[size];
            tpi.get(at, record);
            records.add(record);
            at += size;
        }
        return records;
    }
}
