package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.CancellationException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PdbSymbolsTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("13487ed8c01b44e64c4c44205044422e"), 1, 0xd87e4813L);
    private static final long BASE = 0x140000000L;
    private static final long CODE = 0x60000020L;
    private static final long CONSTANTS = 0x40000040L;
    private static final long DATA = 0xc0000040L;

    /** The first 124 bytes of lld 18.1.3's symbol record stream for the #262 fixture. */
    private static final String LLD_SYMBOLS = "12000e1102000000000000000100656e747279001e000e1100000000000000000300"
        + "676c6f62616c5f636f756e746572000000001200251100000000540000000100656e747279001200271100000000e00000000100"
        + "7363616c65001e000d1174000000000000000300676c6f62616c5f636f756e74657200000000";
    /** lld's globals stream for entry, scale, global_counter, GREEN and point; {n} is n zero bytes. */
    private static final String LLD_GLOBALS = "ffffffff1a092ff12800000018020000350000000100000049000000010000007d000000"
        + "010000008d000000010000005d00000001{92}08{20}40{269}004000000000000000000000000000000020{37}01{84}0c00000018"
        + "0000002400000030000000";
    /** lld's publics stream for entry and global_counter. */
    private static final String LLD_PUBLICS = "2c02000008{23}ffffffff1a092ff1100000000c020000010000000100000015000000"
        + "01{92}08{345}01{84}0c0000000000000014000000";
    /** lld's section map for the fixture's .text, .rdata and .data. */
    private static final String LLD_SECTION_MAP = "040004000d01000000000100ffffffff00000000860000000901000000000200"
        + "ffffffff000000006c0000000b01000000000300ffffffff00000000040000000802000000000400ffffffff00000000ffffffff";

    // Names chosen to share globals hash buckets: g1684, g8614, g9604, forge_fn0 and forge_fn20 share
    // one bucket at three lengths; Upper_Case and upper_case differ only in case.
    private static final PdbContent.Module FIXTURE = new PdbContent.Module("fixture.obj", "fixture.obj",
        PdbContent.Language.C,
        List.of(new PdbContent.Procedure("entry", true, BASE + 0x1000, 0x40, null),
            new PdbContent.Procedure("scale", false, BASE + 0x1040, 0x20, null),
            new PdbContent.Procedure("forge_fn0", true, BASE + 0x1060, 4, null),
            new PdbContent.Procedure("g1684", false, BASE + 0x1064, 4, null)),
        List.of(new PdbContent.Data("global_counter", true, BASE + 0x3000, "int"),
            new PdbContent.Data("Upper_Case", false, BASE + 0x3004, "uchar")));
    private static final PdbContent.Module OTHER = new PdbContent.Module("other.obj", "C:\\obj\\other.obj",
        PdbContent.Language.CXX,
        List.of(new PdbContent.Procedure("forge_fn20", true, BASE + 0x1068, 4, null),
            new PdbContent.Procedure("g8614", true, BASE + 0x106c, 4, null),
            new PdbContent.Procedure("g9604", false, BASE + 0x1080, 0x180, null),
            new PdbContent.Procedure("scale", false, BASE + 0x1070, 0x10, null)),
        List.of(new PdbContent.Data("upper_case", true, BASE + 0x3008, "uchar")));
    private static final PdbTypes BASE_TYPES = new PdbTypes(List.of(
        new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
        new PdbTypes.Base("uchar", "unsigned char", 1, PdbTypes.Encoding.UNSIGNED_CHAR)));
    private static final List<PdbContent.Public> PUBLICS = List.of(
        new PdbContent.Public("upper_case", BASE + 0x3008, false),
        new PdbContent.Public("entry", BASE + 0x1000, true),
        new PdbContent.Public("global_counter", BASE + 0x3000, false),
        new PdbContent.Public("forge_fn20", BASE + 0x1068, true),
        new PdbContent.Public("forge_fn0", BASE + 0x1060, true),
        new PdbContent.Public("g8614", BASE + 0x106c, true));

    @Test
    void symbolRecordsMatchLld() {
        byte[] lld = HEX.parseHex(LLD_SYMBOLS);
        var entry = new PdbContent.Procedure("entry", true, BASE, 1, null);
        var scale = new PdbContent.Procedure("scale", false, BASE, 1, null);
        assertArrayEquals(Arrays.copyOfRange(lld, 0, 20),
            SymbolRecords.publicSymbol(new PdbContent.Public("entry", BASE, true), new SectionTable.Location(1, 0)));
        assertArrayEquals(Arrays.copyOfRange(lld, 20, 52), SymbolRecords.publicSymbol(
            new PdbContent.Public("global_counter", BASE, false), new SectionTable.Location(3, 0)));
        assertArrayEquals(Arrays.copyOfRange(lld, 52, 72), SymbolRecords.procedureReference(entry, 84, 1));
        assertArrayEquals(Arrays.copyOfRange(lld, 72, 92), SymbolRecords.procedureReference(scale, 224, 1));
        assertArrayEquals(Arrays.copyOfRange(lld, 92, 124), SymbolRecords.data(
            new PdbContent.Data("global_counter", true, BASE, "int"), 0x74, new SectionTable.Location(3, 0)));
    }

    @Test
    void globalsAndPublicsHashesMatchLld() {
        List<GlobalSymbolHash.Entry> globals = List.of(new GlobalSymbolHash.Entry("entry", 52),
            new GlobalSymbolHash.Entry("scale", 72), new GlobalSymbolHash.Entry("global_counter", 92),
            new GlobalSymbolHash.Entry("GREEN", 124), new GlobalSymbolHash.Entry("point", 140));
        assertEquals(expand(LLD_GLOBALS), HEX.formatHex(GlobalSymbolHash.encode(globals)));
        List<PublicsStream.Entry> publics = List.of(
            new PublicsStream.Entry("global_counter", new SectionTable.Location(3, 0), 20),
            new PublicsStream.Entry("entry", new SectionTable.Location(1, 0), 0));
        assertEquals(expand(LLD_PUBLICS), HEX.formatHex(PublicsStream.encode(publics)));
    }

    @Test
    void sectionMapMatchesLld() {
        List<PdbSection> sections = List.of(section(".text", 0x1000, 0x86, CODE),
            section(".rdata", 0x2000, 0x6c, CONSTANTS), section(".data", 0x3000, 4, DATA));
        byte[] dbi = DbiStream.encode(IDENTITY, 0x8664, sections, List.of(), List.of(),
            new DbiStream.Streams(7, 8, 9, 10, DbiStream.NO_STREAM));
        ByteBuffer header = ByteBuffer.wrap(dbi).order(ByteOrder.LITTLE_ENDIAN);
        int start = 64 + header.getInt(24) + header.getInt(28);
        assertEquals(LLD_SECTION_MAP, HEX.formatHex(Arrays.copyOfRange(dbi, start, start + header.getInt(32))));
    }

    @Test
    void contractVectorPlacesRebasedAddressesInTheirSection() {
        var table = new SectionTable(BASE, List.of(section(".text", 0x1000, 0x100, CODE),
            section(".data", 0x3000, 0x10, DATA)));
        assertEquals(new SectionTable.Location(1, 0x20), table.locate(BASE + 0x1020));
        assertEquals(new SectionTable.Location(1, 0x40), table.locate(BASE + 0x1040, 0x10));
        assertEquals(new SectionTable.Location(1, 0xf0), table.locate(BASE + 0x10f0, 0x10));
        assertEquals(new SectionTable.Location(2, 0xf), table.locate(BASE + 0x300f));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE + 0x10f0, 0x11));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE + 0x1100));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE + 0xfff));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE - 1));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE + 0x100001000L));
        assertThrows(IllegalArgumentException.class, () -> table.locate(BASE + 0x1000, 0));
    }

    @Test
    void sectionTableHandlesUnsignedBasesAndRejectsOverlaps() {
        long high = 0xffff800000000000L;
        var table = new SectionTable(high, List.of(section(".empty", 0x1000, 0, CODE), section(".text", 0x1000, 8, CODE)));
        assertEquals(new SectionTable.Location(2, 4), table.locate(high + 0x1004));
        assertThrows(IllegalArgumentException.class, () -> table.locate(0x1004));
        assertThrows(IllegalArgumentException.class, () -> new SectionTable(0,
            List.of(section(".a", 0x1000, 0x101, CODE), section(".b", 0x1100, 0x10, CODE))));
        new SectionTable(0, List.of(section(".b", 0x1100, 0x10, CODE), section(".a", 0x1000, 0x100, CODE)));

        // With this base, the image ends at the top of the address space after RVA 0xfffff000.
        long top = 0xffffffff00001000L;
        assertThrows(IllegalArgumentException.class,
            () -> new SectionTable(top, List.of(section(".over", 0xfffff000L, 1, CODE))));
        var last = new SectionTable(top, List.of(section(".top", 0xffffe000L, 0x1000, CODE)));
        assertEquals(new SectionTable.Location(1, 0xfff), last.locate(0xffffffffffffffffL));
        assertThrows(IllegalArgumentException.class, () -> last.locate(0));
        assertThrows(IllegalArgumentException.class, () -> last.locate(top - 1));
    }

    @Test
    void namesCompareByLengthThenWithoutCaseThenAsUnsignedBytes() {
        assertTrue(GlobalSymbolHash.compareNames(bytes("zz"), bytes("aaa")) < 0);
        assertTrue(GlobalSymbolHash.compareNames(bytes("B"), bytes("a")) > 0);
        assertTrue(GlobalSymbolHash.compareNames(bytes("Zeta"), bytes("alfa")) > 0);
        assertEquals(0, GlobalSymbolHash.compareNames(bytes("Upper_Case"), bytes("upper_case")));
        assertTrue(GlobalSymbolHash.compareNames(new byte[] {(byte) 0xc3, (byte) 0xa9}, bytes("AB")) > 0);
        assertTrue(GlobalSymbolHash.compareNames(new byte[] {(byte) 0xc3, 'B'}, new byte[] {(byte) 0xc3, 'a'}) < 0);
    }

    @Test
    void recordsLongerThanTheCodeViewLimitAreRejected() {
        // S_PUB32 holds 15 bytes besides the name, so a 65,265-byte name fills 0xff00 exactly.
        var section = List.of(section(".text", 0x1000, 0x200, CODE));
        var longest = new PdbContent.Public("p".repeat(65265), BASE + 0x1000, true);
        byte[] pdb = PdbWriter.write(new PdbContent(IDENTITY, 0x8664, BASE, section, List.of(), List.of(longest)));
        var reader = new Reader(pdb);
        assertEquals(0xff00 - 2, Short.toUnsignedInt(reader.symbols.getShort(0)));
        assertEquals(longest.name(), cString(reader.symbols, 14));
        var over = new PdbContent.Public("p".repeat(65266), BASE + 0x1000, true);
        assertThrows(IllegalArgumentException.class,
            () -> PdbWriter.write(new PdbContent(IDENTITY, 0x8664, BASE, section, List.of(), List.of(over))));
        var module = new PdbContent.Module("long.obj", "long.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f".repeat(65536), true, BASE + 0x1000, 4, null)), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> PdbWriter.write(new PdbContent(IDENTITY, 0x8664, BASE, section, List.of(module), List.of())));
    }

    @Test
    void everyStreamNumberStaysBelowTheNoStreamValue() {
        // Modules take streams 11 to 65530, which leaves 65531 to 65534 for the TPI and IPI hash
        // streams, the frame data stream and an ownership stream.
        assertEquals(65520, PdbContent.MAX_MODULES);
        var module = new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(), List.of());
        assertEquals(PdbContent.MAX_MODULES, new PdbContent(IDENTITY, 0x8664, BASE, List.of(),
            Collections.nCopies(PdbContent.MAX_MODULES, module), List.of()).modules().size());
        assertThrows(IllegalArgumentException.class, () -> new PdbContent(IDENTITY, 0x8664, BASE, List.of(),
            Collections.nCopies(PdbContent.MAX_MODULES + 1, module), List.of()));
    }

    @Test
    void withoutCyclesTheSearchFindsEveryName() {
        // Bxx and bxx are equal without case, and Cé falls between them by bytes. Bxx, Cé, bxx
        // lets the search reach all three; LLVM's record order, bxx first, would hide Cé.
        List<GlobalSymbolHash.Entry> bucket = List.of(entry("cxx", 0), entry("Cé", 16), entry("bxx", 32),
            entry("Bxx", 48), entry("Cé", 64), entry("zz", 80), entry("ééé", 96), entry("Aé", 112));
        assertEquals(List.of("zz@80", "Aé@112", "Bxx@48", "Cé@16", "Cé@64", "bxx@32", "cxx@0", "ééé@96"),
            GlobalSymbolHash.order(bucket).stream().map(entry -> entry.name() + "@" + entry.offset()).toList());
        List<String> names = GlobalSymbolHash.order(bucket).stream().map(GlobalSymbolHash.Entry::name).toList();
        names.forEach(name -> assertTrue(referenceFinds(names, name), name));

        // zé is above Bxx and axx by bytes, and goes after both although axx sorts first.
        List<String> inverted = GlobalSymbolHash.order(List.of(entry("zé", 0), entry("Bxx", 16), entry("axx", 32)))
            .stream().map(GlobalSymbolHash.Entry::name).toList();
        assertEquals(List.of("axx", "Bxx", "zé"), inverted);
        inverted.forEach(name -> assertTrue(referenceFinds(inverted, name), name));
    }

    @Test
    void cyclicNamesHideOnlyNamesNoOrderCanExpose() {
        // In the reference comparison azkkvkbo < Bjscwfzj < Zépjvvz < azkkvkbo, so whatever the
        // order, the search stops before one of them.
        List<String> cycle = List.of("azkkvkbo", "Bjscwfzj", "Zépjvvz");
        cycle.forEach(name -> assertEquals(60, bucketOf(name), name));
        for (List<String> permutation : List.of(List.of(0, 1, 2), List.of(0, 2, 1), List.of(1, 0, 2),
                List.of(1, 2, 0), List.of(2, 0, 1), List.of(2, 1, 0)).stream()
                .map(indices -> indices.stream().map(cycle::get).toList()).toList()) {
            assertTrue(permutation.stream().anyMatch(name -> !referenceFinds(permutation, name)), permutation.toString());
        }
        List<String> ordered = GlobalSymbolHash.order(List.of(entry("Zépjvvz", 0), entry("Bjscwfzj", 16),
            entry("azkkvkbo", 32))).stream().map(GlobalSymbolHash.Entry::name).toList();
        assertEquals(cycle, ordered);
        assertEquals(List.of(true, true, false), cycle.stream().map(name -> referenceFinds(ordered, name)).toList());
    }

    @Test
    void mixedBucketsSortWithoutBreakingTheComparatorContract() {
        // Sorting this bucket with the reference comparison made Java's sort throw.
        List<String> names = mixedBucket();
        List<String> ascii = names.stream().filter(PdbSymbolsTest::ascii).toList();
        List<String> other = names.stream().filter(name -> !ascii(name)).toList();
        List<GlobalSymbolHash.Entry> entries = new ArrayList<>();
        for (String name : names) {
            entries.add(entry(name, 16L * entries.size()));
        }
        ByteBuffer hash = ByteBuffer.wrap(GlobalSymbolHash.encode(entries)).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(8 * names.size(), hash.getInt(8));
        List<String> bucket = new ArrayList<>();
        for (int record = 0; record < names.size(); record++) {
            bucket.add(names.get((hash.getInt(16 + 8 * record) - 1) / 16));
        }
        assertEquals(names.stream().sorted().toList(), bucket.stream().sorted().toList());
        ascii.forEach(name -> assertTrue(referenceFinds(bucket, name), name));
        int hidden = 0;
        for (String name : other) {
            if (!referenceFinds(bucket, name)) {
                hidden++;
                // Some pair of ASCII names forms a cycle with this name.
                assertTrue(ascii.stream().anyMatch(above -> referenceCompare(name, above) < 0 && ascii.stream()
                    .anyMatch(below -> referenceCompare(below, name) < 0 && referenceCompare(above, below) < 0)), name);
            }
        }
        assertTrue(hidden > 0 && hidden < other.size(), Integer.toString(hidden));
    }

    @Test
    void llvmPdbutilFindsEveryNameInAMixedBucket(@TempDir Path directory) throws IOException, InterruptedException {
        List<String> names = new ArrayList<>(List.of("azkkvkbo", "Bjscwfzj", "Zépjvvz"));
        names.addAll(mixedBucket());
        List<PdbContent.Data> data = new ArrayList<>();
        for (String name : names) {
            data.add(new PdbContent.Data(name, true, BASE + 0x3000 + 4L * data.size()));
        }
        var module = new PdbContent.Module("mixed.obj", "mixed.obj", PdbContent.Language.C, List.of(), data);
        byte[] bytes = PdbWriter.write(new PdbContent(IDENTITY, 0x8664, BASE,
            List.of(section(".data", 0x3000, 0x200, DATA)), List.of(module), List.of()));
        var pdb = new Reader(bytes);
        List<List<Integer>> buckets = pdb.buckets(pdb.globals);
        assertEquals(1, buckets.size());
        List<String> bucket = buckets.get(0).stream().map(offset -> cString(pdb.symbols, offset + 14)).toList();
        names.stream().filter(PdbSymbolsTest::ascii).forEach(name -> assertTrue(referenceFinds(bucket, name), name));

        // A UTF-8 response file keeps the names intact whatever the JVM's locale.
        Path file = directory.resolve("mixed.pdb");
        Files.write(file, bytes);
        Path lookups = directory.resolve("lookups.rsp");
        Files.writeString(lookups, String.join("\n", names.stream().map(name -> "-global-name=" + name).toList()),
            StandardCharsets.UTF_8);
        String output = PdbWriterTest.pdbutil("dump", "-globals", "@" + lookups, file.toString());
        Matcher matcher = Pattern.compile("Global Name `([^`]+)`\\n((?:(?!    Global Name).*\\n)*)").matcher(output);
        List<String> found = new ArrayList<>();
        while (matcher.find()) {
            String name = matcher.group(1);
            long count = matcher.group(2).lines().filter(line -> line.endsWith("] `" + name + "`")).count();
            found.add(name + "=" + count);
        }
        assertEquals(names.stream().map(name -> name + "=1").toList(), found, PdbWriterTest.brief(output));
    }

    @Test
    void untypedSymbolsNeedNoTypeArgument() {
        // Callers without type information use these; they stay valid when the type argument changes.
        assertEquals(new PdbContent.Procedure("f", true, BASE, 1, null), new PdbContent.Procedure("f", true, BASE, 1));
        assertEquals(new PdbContent.Data("v", false, BASE, null), new PdbContent.Data("v", false, BASE));
    }

    @Test
    void sectionsAndContentValidateTheirInputs() {
        byte[] header = section(".text", 0x1000, 0x10, CODE).header();
        assertThrows(IllegalArgumentException.class, () -> new PdbSection(new byte[39], 0x1000, 0x10));
        assertThrows(IllegalArgumentException.class, () -> new PdbSection(header, 0x2000, 0x10));
        assertThrows(IllegalArgumentException.class, () -> new PdbSection(header, 0x1000, 0x100000000L - 0xfff));
        assertThrows(IllegalArgumentException.class, () -> new PdbSection(header, 0x1000, -1));
        var section = new PdbSection(header, 0x1000, 0x10);
        header[0] = 0;
        section.header()[1] = 0;
        assertEquals(".text", new String(section.header(), 0, 5, StandardCharsets.US_ASCII));

        List<PdbSection> sections = List.of(section);
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Procedure("", true, BASE, 1, null));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Procedure("a\0b", true, BASE, 1, null));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Module("m", "m", null, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Public(null, BASE, false));
        var outside = new PdbContent.Module("m", "m", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, BASE + 0x1008, 9, null)), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, BASE, sections, List.of(outside), List.of()));
        var data = new PdbContent.Module("m", "m", PdbContent.Language.C, List.of(),
            List.of(new PdbContent.Data("v", true, BASE + 0x1010, null)));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x8664, BASE, sections, List.of(data), List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent(IDENTITY, 0x8664, BASE, sections, List.of(),
            List.of(new PdbContent.Public("p", BASE + 0x1010, false))));
        var empty = new PdbContent.Module("m", "m", PdbContent.Language.C, List.of(), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x9041, BASE, sections, List.of(empty), List.of()));
        new PdbContent(IDENTITY, 0x9041, BASE, sections, List.of(), List.of());
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(null, 0x8664, BASE, sections, List.of(), List.of()));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent(IDENTITY, 0x10000, BASE, sections, List.of(), List.of()));
    }

    @Test
    void onlyAmd64CompileRecordsNameClang() {
        // WinDbg trusts a by-value aggregate parameter's records only from a module whose S_COMPILE3 version string
        // has the word "clang". The evidence is x64's, so every other machine keeps the plain producer.
        for (int machine : SymbolRecords.CPU_TYPES.keySet()) {
            ByteBuffer record = ByteBuffer.wrap(SymbolRecords.compile(PdbContent.Language.C, machine))
                .order(ByteOrder.LITTLE_ENDIAN);
            assertEquals(SymbolRecords.S_COMPILE3, kind(record, 0));
            assertEquals(machine == 0x8664 ? "GhidraDwarfForge CodeView compatible with clang" : "GhidraDwarfForge",
                cString(record, 26), "machine 0x" + Integer.toHexString(machine));
        }
        // LF_BUILDINFO names the producer GhidraDwarfForge, on AMD64 too.
        ByteBuffer ipi = new Reader(PdbWriter.write(content(0x8664))).stream(PdbWriter.IPI_STREAM);
        List<String> strings = new ArrayList<>();
        for (int offset = ipi.getInt(4); offset < ipi.limit(); offset += 2 + Short.toUnsignedInt(ipi.getShort(offset))) {
            if (Short.toUnsignedInt(ipi.getShort(offset + 2)) == TypeRecords.LF_STRING_ID) {
                strings.add(cString(ipi, offset + 8));
            }
        }
        assertTrue(strings.contains("GhidraDwarfForge"), strings.toString());
        assertFalse(strings.contains(SymbolRecords.AMD64_COMPILER), strings.toString());
    }

    @Test
    void everySymbolIsListedAndFoundByName() {
        var pdb = new Reader(PdbWriter.write(content(0x8664)));
        assertEquals(List.of("fixture.obj", "other.obj"), pdb.modules.stream().map(Module::name).toList());
        ByteBuffer headers = pdb.stream(pdb.sectionHeaderStream);
        assertEquals(PdbWriter.SECTION_HEADERS_STREAM, pdb.sectionHeaderStream);
        assertEquals(3 * PdbSection.HEADER_SIZE, headers.limit());
        for (int index = 0; index < 3; index++) {
            byte[] header = new byte[PdbSection.HEADER_SIZE];
            headers.get(index * PdbSection.HEADER_SIZE, header);
            assertArrayEquals(content(0x8664).sections().get(index).header(), header);
        }
        assertEquals(List.of("fixture.obj", "C:\\obj\\other.obj"), pdb.modules.stream().map(Module::object).toList());
        List<PdbContent.Module> modules = List.of(FIXTURE, OTHER);
        for (int index = 0; index < modules.size(); index++) {
            Module module = pdb.modules.get(index);
            ByteBuffer stream = pdb.stream(module.stream());
            assertEquals(PdbWriter.MODULE_SIGNATURE_C13, stream.getInt(0));
            assertEquals(SymbolRecords.S_OBJNAME, kind(stream, 4));
            int compile = 4 + recordLength(stream, 4);
            assertEquals(SymbolRecords.S_COMPILE3, kind(stream, compile));
            assertEquals(modules.get(index).language().code, stream.getInt(compile + 4));
            assertEquals(0xd0, Short.toUnsignedInt(stream.getShort(compile + 8)));
            // WinDbg trusts by-value aggregate parameters only when "clang" is a word of this string.
            assertEquals("GhidraDwarfForge CodeView compatible with clang", cString(stream, compile + 26));
            assertEquals(0, stream.getInt(module.symbolBytes()), "global references follow the symbols");
            assertEquals(module.symbolBytes() + 4, stream.limit());

            for (PdbContent.Procedure procedure : modules.get(index).procedures()) {
                List<Integer> found = pdb.lookup(pdb.globals, procedure.name());
                int number = index + 1;
                List<Integer> references = found.stream().filter(offset -> pdb.symbols.getShort(offset + 12) == number)
                    .toList();
                assertEquals(1, references.size(), procedure.name());
                int reference = references.get(0);
                assertEquals(procedure.global() ? SymbolRecords.S_PROCREF : SymbolRecords.S_LPROCREF,
                    kind(pdb.symbols, reference));
                int record = pdb.symbols.getInt(reference + 8);
                assertEquals(procedure.global() ? SymbolRecords.S_GPROC32 : SymbolRecords.S_LPROC32, kind(stream, record));
                assertEquals(procedure.name(), cString(stream, record + 39));
                int end = stream.getInt(record + SymbolRecords.PROCEDURE_END_FIELD);
                assertEquals(record + recordLength(stream, record), end);
                assertEquals(SymbolRecords.S_END, kind(stream, end));
                assertEquals(procedure.length(), Integer.toUnsignedLong(stream.getInt(record + 16)));
                assertEquals(procedure.address() - BASE - 0x1000, Integer.toUnsignedLong(stream.getInt(record + 32)));
                assertEquals(1, stream.getShort(record + 36));
            }
            for (PdbContent.Data data : modules.get(index).data()) {
                List<Integer> found = pdb.lookup(pdb.globals, data.name());
                assertEquals(1, found.size(), data.name());
                int record = found.get(0);
                assertEquals(data.global() ? SymbolRecords.S_GDATA32 : SymbolRecords.S_LDATA32, kind(pdb.symbols, record));
                assertEquals(data.type().equals("int") ? 0x74 : 0x20, pdb.symbols.getInt(record + 4));
                assertEquals(data.address() - BASE - 0x3000, pdb.symbols.getInt(record + 8));
                assertEquals(3, pdb.symbols.getShort(record + 12));
                byte[] bytes = recordBytes(pdb.symbols, record);
                assertEquals(!data.global(), contains(stream, bytes), data.name() + " in the module stream");
            }
        }
        assertEquals(2, pdb.lookup(pdb.globals, "scale").size());
        assertEquals(List.of(), pdb.lookup(pdb.globals, "SCALE"));
        assertEquals(List.of(), pdb.lookup(pdb.globals, "missing"));

        for (PdbContent.Public symbol : PUBLICS) {
            List<Integer> found = pdb.lookup(pdb.publicsHash, symbol.name());
            assertEquals(1, found.size(), symbol.name());
            int record = found.get(0);
            assertEquals(SymbolRecords.S_PUB32, kind(pdb.symbols, record));
            assertEquals(symbol.function() ? SymbolRecords.PUBLIC_FUNCTION : 0, pdb.symbols.getInt(record + 4));
            long rva = symbol.address() - BASE;
            assertEquals(rva & 0xfff, pdb.symbols.getInt(record + 8));
            assertEquals(rva >>> 12 == 1 ? 1 : 3, pdb.symbols.getShort(record + 12));
        }
    }

    @Test
    void bucketsAndMapsAreInTheReferenceOrder() {
        var pdb = new Reader(PdbWriter.write(content(0x8664)));
        for (ByteBuffer hash : List.of(pdb.globals, pdb.publicsHash)) {
            int buckets = 0;
            for (List<Integer> bucket : pdb.buckets(hash)) {
                for (int index = 1; index < bucket.size(); index++) {
                    byte[] previous = cString(pdb.symbols, bucket.get(index - 1) + 14).getBytes(StandardCharsets.UTF_8);
                    byte[] next = cString(pdb.symbols, bucket.get(index) + 14).getBytes(StandardCharsets.UTF_8);
                    int order = GlobalSymbolHash.compareNames(previous, next);
                    assertTrue(order < 0 || order == 0 && bucket.get(index - 1) < bucket.get(index));
                }
                buckets++;
            }
            assertTrue(buckets > 0);
        }
        List<Integer> shared = pdb.buckets(pdb.globals).stream().filter(bucket -> bucket.size() == 5).findFirst()
            .orElseThrow();
        assertEquals(List.of("g1684", "g8614", "g9604", "forge_fn0", "forge_fn20"),
            shared.stream().map(offset -> cString(pdb.symbols, offset + 14)).toList());
        assertEquals(List.of("Upper_Case", "upper_case"), pdb.buckets(pdb.globals).stream()
            .map(bucket -> bucket.stream().map(offset -> cString(pdb.symbols, offset + 14)).toList())
            .filter(names -> names.contains("upper_case")).findFirst().orElseThrow());
        assertEquals(List.of("scale", "scale"), pdb.buckets(pdb.globals).stream()
            .map(bucket -> bucket.stream().map(offset -> cString(pdb.symbols, offset + 14)).toList())
            .filter(names -> names.contains("scale")).findFirst().orElseThrow());

        List<long[]> addresses = new ArrayList<>();
        for (int offset : pdb.addressMap) {
            addresses.add(new long[] {pdb.symbols.getShort(offset + 12), Integer.toUnsignedLong(pdb.symbols.getInt(offset + 8))});
        }
        assertEquals(PUBLICS.size(), addresses.size());
        for (int index = 1; index < addresses.size(); index++) {
            assertTrue(Arrays.compare(addresses.get(index - 1), addresses.get(index)) < 0);
        }

        assertEquals(DbiStream.SECTION_CONTRIBUTIONS_V60, Integer.toUnsignedLong(pdb.contributions.getInt(0)));
        long previous = -1;
        List<Integer> moduleOrder = new ArrayList<>();
        for (int at = 4; at < pdb.contributions.limit(); at += 28) {
            long position = (long) pdb.contributions.getShort(at) << 32 | Integer.toUnsignedLong(pdb.contributions.getInt(at + 4));
            assertTrue(position > previous);
            previous = position;
            assertEquals(CODE, Integer.toUnsignedLong(pdb.contributions.getInt(at + 12)));
            moduleOrder.add((int) pdb.contributions.getShort(at + 16));
        }
        assertEquals(List.of(0, 0, 0, 0, 1, 1, 1, 1), moduleOrder);
        assertEquals(List.of(0x1000, 0x1068), pdb.modules.stream().map(module -> 0x1000 + module.firstOffset()).toList());
    }

    @Test
    void sameContentGivesTheSameBytes() {
        byte[] first = PdbWriter.write(content(0x8664));
        assertArrayEquals(first, PdbWriter.write(content(0x8664)));
        assertFalse(Arrays.equals(first, PdbWriter.write(content(0xaa64))));
    }

    @Test
    void cancellationIsCheckedBeforeEachUnitOfWork() {
        int[] checks = {0};
        byte[] written = PdbWriter.write(content(0x8664), () -> {
            checks[0]++;
            return false;
        });
        assertArrayEquals(PdbWriter.write(content(0x8664)), written);
        assertEquals(2 + 2 + 8, checks[0], "start, each of the two modules and eight procedures, and assembly");
        for (int stop = 1; stop <= 12; stop++) {
            int[] calls = {0};
            int at = stop;
            assertThrows(CancellationException.class, () -> PdbWriter.write(content(0x8664), () -> ++calls[0] == at));
            assertEquals(stop, calls[0]);
        }
    }

    @Test
    void ownershipMarkerIsTheLastNamedStreamAndChangesNoOtherStream() {
        byte[] plain = PdbWriter.write(content(0x8664));
        assertArrayEquals(plain, PdbWriter.write(content(0x8664), () -> false, null));
        byte[] marker = HEX.parseHex("464f524745303031" + "a5".repeat(56));
        byte[] owned = PdbWriter.write(content(0x8664), () -> false, marker);
        var before = new MsfReader(plain);
        var after = new MsfReader(owned);
        int ownership = before.streams.size();
        assertEquals(ownership + 1, after.streams.size());
        assertArrayEquals(marker, after.streams.get(ownership));
        for (int stream = 0; stream < ownership; stream++) {
            if (stream != PdbWriter.PDB_STREAM) {
                assertArrayEquals(before.streams.get(stream), after.streams.get(stream), "stream " + stream);
            }
        }
        var named = new NamedStreamMap().put("/LinkInfo", PdbWriter.LINK_INFO_STREAM)
            .put("/names", PdbWriter.NAMES_STREAM).put(PdbWriter.OWNERSHIP_STREAM, ownership);
        assertArrayEquals(PdbStreams.info(IDENTITY, named), after.streams.get(PdbWriter.PDB_STREAM));
    }

    @Test
    void ownershipMarkerIsCopiedOnEntryAndMayBeEmpty() {
        byte[] marker = {1, 2, 3, 4};
        byte[] written = PdbWriter.write(content(0x8664), () -> {
            marker[0] = 9;
            return false;
        }, marker);
        var msf = new MsfReader(written);
        assertArrayEquals(new byte[] {1, 2, 3, 4}, msf.streams.get(msf.streams.size() - 1));

        var empty = new MsfReader(PdbWriter.write(content(0x8664), () -> false, new byte[0]));
        int plainStreams = new MsfReader(PdbWriter.write(content(0x8664))).streams.size();
        assertEquals(plainStreams + 1, empty.streams.size());
        assertEquals(0, empty.streams.get(plainStreams).length);
    }

    @Test
    void ownershipMarkerCanBeSealedInPlace() {
        byte[] owned = PdbWriter.write(content(0x8664), () -> false, new byte[64]);
        var msf = new MsfReader(owned);
        int stream = msf.streams.size() - 1;
        int[] blocks = msf.streamBlocks.get(stream);
        byte[] sealed = owned.clone();
        for (int index = 32; index < 64; index++) {
            sealed[blocks[index / msf.blockSize] * msf.blockSize + index % msf.blockSize] = (byte) index;
        }
        var reread = new MsfReader(sealed);
        assertEquals(msf.streams.size(), reread.streams.size());
        for (int other = 0; other < stream; other++) {
            assertArrayEquals(msf.streamBlocks.get(other), reread.streamBlocks.get(other), "blocks of stream " + other);
            assertArrayEquals(msf.streams.get(other), reread.streams.get(other), "stream " + other);
        }
        byte[] marker = reread.streams.get(stream);
        assertEquals(64, marker.length);
        for (int index = 0; index < 64; index++) {
            assertEquals(index < 32 ? 0 : index, marker[index]);
        }
    }

    @Test
    void llvmPdbutilFindsTheOwnershipStreamByName(@TempDir Path directory) throws IOException, InterruptedException {
        byte[] owned = PdbWriter.write(content(0x8664), () -> false, HEX.parseHex("464f524745303031a5a5a5a5"));
        Path pdb = directory.resolve("owned.pdb");
        Files.write(pdb, owned);
        int stream = new MsfReader(owned).streams.size() - 1;
        String all = PdbWriterTest.pdbutil("dump", "-all", pdb.toString());
        assertFalse(all.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt|unknown).*"), PdbWriterTest.brief(all));
        String streams = PdbWriterTest.pdbutil("dump", "-streams", pdb.toString());
        assertTrue(Pattern.compile("Stream " + stream + " \\(\\s*12 bytes\\): \\[Named Stream \""
            + Pattern.quote(PdbWriter.OWNERSHIP_STREAM) + "\"\\]").matcher(streams).find(), PdbWriterTest.brief(streams));
        String bytes = PdbWriterTest.pdbutil("bytes", "-stream-data=" + stream, pdb.toString());
        assertTrue(bytes.contains("464F5247 45303031 A5A5A5A5"), PdbWriterTest.brief(bytes));
    }

    @Test
    void llvmPdbutilListsAndFindsEverySymbol(@TempDir Path directory) throws IOException, InterruptedException {
        Path pdb = directory.resolve("symbols.pdb");
        Files.write(pdb, PdbWriter.write(content(0x8664)));
        String output = PdbWriterTest.pdbutil("dump", "-all", pdb.toString());
        assertFalse(output.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt|unknown).*"),
            PdbWriterTest.brief(output));
        for (PdbContent.Module module : List.of(FIXTURE, OTHER)) {
            assertTrue(output.contains("`" + module.name() + "`"), module.name());
            for (PdbContent.Procedure procedure : module.procedures()) {
                String kind = procedure.global() ? "S_GPROC32" : "S_LPROC32";
                assertTrue(listed(output, kind, procedure.name()), procedure.name());
            }
            for (PdbContent.Data data : module.data()) {
                assertTrue(listed(output, data.global() ? "S_GDATA32" : "S_LDATA32", data.name()), data.name());
            }
        }
        assertTrue(output.contains("language = c\n") && output.contains("language = c++\n"),
            PdbWriterTest.brief(output));

        List<String> arguments = new ArrayList<>(List.of("dump", "-globals"));
        List<String> names = List.of("entry", "scale", "forge_fn0", "g1684", "forge_fn20", "g8614", "g9604",
            "global_counter", "Upper_Case", "upper_case", "missing");
        names.forEach(name -> arguments.add("-global-name=" + name));
        arguments.add(pdb.toString());
        String lookups = PdbWriterTest.pdbutil(arguments.toArray(String[]::new));
        Matcher matcher = Pattern.compile("Global Name `([^`]+)`\\n((?:(?!    Global Name).*\\n)*)").matcher(lookups);
        List<String> found = new ArrayList<>();
        while (matcher.find()) {
            String name = matcher.group(1);
            long count = matcher.group(2).lines().filter(line -> line.endsWith("] `" + name + "`")).count();
            found.add(name + "=" + count);
        }
        assertEquals(List.of("entry=1", "scale=2", "forge_fn0=1", "g1684=1", "forge_fn20=1", "g8614=1", "g9604=1",
            "global_counter=1", "Upper_Case=1", "upper_case=1", "missing=0"), found, PdbWriterTest.brief(lookups));
    }

    @Test
    void llvmPdbutilNamesEveryMachinesProcessor(@TempDir Path directory) throws IOException, InterruptedException {
        List<String> expected = List.of("014c=intel pentium 3", "8664=intel x86-x64", "aa64=arm64", "01c4=arm nt",
            "0166=mips", "01f0=powerpc 601", "01a6=sh4");
        List<String> actual = new ArrayList<>();
        for (String entry : expected) {
            int machine = Integer.parseInt(entry.substring(0, 4), 16);
            Path pdb = directory.resolve(entry.substring(0, 4) + ".pdb");
            Files.write(pdb, PdbWriter.write(content(machine)));
            Matcher matcher = Pattern.compile("machine = ([^,]+),").matcher(PdbWriterTest.pdbutil("dump", "-symbols",
                pdb.toString()));
            assertTrue(matcher.find());
            actual.add(entry.substring(0, 4) + "=" + matcher.group(1));
        }
        assertEquals(expected, actual);
        assertEquals(expected.size(), SymbolRecords.CPU_TYPES.size());
    }

    private static boolean listed(String output, String kind, String name) {
        return Pattern.compile(kind + " \\[size = \\d+\\] `" + Pattern.quote(name) + "`").matcher(output).find();
    }

    private static PdbContent content(int machine) {
        List<PdbSection> sections = List.of(section(".text", 0x1000, 0x200, CODE),
            section(".rdata", 0x2000, 0x100, CONSTANTS), section(".data", 0x3000, 0x10, DATA));
        return new PdbContent(IDENTITY, machine, BASE, sections, List.of(FIXTURE, OTHER), PUBLICS, BASE_TYPES);
    }

    static PdbSection section(String name, long rva, long size, long characteristics) {
        var header = ByteBuffer.allocate(PdbSection.HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        header.put(Arrays.copyOf(name.getBytes(StandardCharsets.US_ASCII), 8));
        header.putInt((int) size).putInt((int) rva).putInt(0x200).putInt(0x400);
        header.putInt(36, (int) characteristics);
        return new PdbSection(header.array(), rva, size);
    }

    private static byte[] bytes(String value) {
        return value.getBytes(StandardCharsets.UTF_8);
    }

    private static String expand(String golden) {
        return Pattern.compile("\\{(\\d+)\\}").matcher(golden)
            .replaceAll(match -> "00".repeat(Integer.parseInt(match.group(1))));
    }

    private static int kind(ByteBuffer buffer, int offset) {
        return Short.toUnsignedInt(buffer.getShort(offset + 2));
    }

    private static int recordLength(ByteBuffer buffer, int offset) {
        return Short.toUnsignedInt(buffer.getShort(offset)) + 2;
    }

    private static byte[] recordBytes(ByteBuffer buffer, int offset) {
        byte[] bytes = new byte[recordLength(buffer, offset)];
        buffer.get(offset, bytes);
        return bytes;
    }

    private static boolean contains(ByteBuffer stream, byte[] record) {
        for (int at = 4; at + 4 <= stream.limit() - 4; at += recordLength(stream, at)) {
            if (Arrays.equals(record, recordBytes(stream, at))) {
                return true;
            }
        }
        return false;
    }

    @Test
    void ordersHomogeneousHashBucketsWithoutChangingTies() {
        assertEquals(List.of(entry("B", 5), entry("aa", 7), entry("ZZ", 3), entry("zz", 1)),
            GlobalSymbolHash.order(List.of(entry("zz", 1), entry("ZZ", 3), entry("aa", 7), entry("B", 5))));
        assertEquals(List.of(entry("à", 1), entry("à", 5), entry("é", 3), entry("λ", 7)),
            GlobalSymbolHash.order(List.of(entry("λ", 7), entry("à", 5), entry("é", 3), entry("à", 1))));
    }

    private static GlobalSymbolHash.Entry entry(String name, long offset) {
        return new GlobalSymbolHash.Entry(name, offset);
    }

    /**
     * 32 ASCII and 32 other names of eight bytes that all fall in bucket 60, in an order that
     * made Java's sort report a broken comparator.
     */
    private static List<String> mixedBucket() {
        List<String> ascii = new ArrayList<>();
        List<String> other = new ArrayList<>();
        for (long n = 0; ascii.size() < 32 || other.size() < 32; n++) {
            String plain = letters(n * 7919, 8);
            String accented = letters(n * 7919, 1) + "é" + letters(n * 7919 / 52, 5);
            if (ascii.size() < 32 && bucketOf(plain) == 60) {
                ascii.add(plain);
            }
            if (other.size() < 32 && bucketOf(accented) == 60) {
                other.add(accented);
            }
        }
        List<String> names = new ArrayList<>(ascii);
        names.addAll(other);
        Collections.shuffle(names, new Random(38));
        return names;
    }

    private static boolean ascii(String name) {
        return name.chars().allMatch(c -> c < 0x80);
    }

    private static int bucketOf(String name) {
        return Integer.remainderUnsigned(PdbHash.stringV1(name.getBytes(StandardCharsets.UTF_8)),
            GlobalSymbolHash.BUCKETS);
    }

    private static String letters(long value, int count) {
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        var output = new StringBuilder();
        for (int index = 0; index < count; index++) {
            output.append(alphabet.charAt((int) (value % alphabet.length())));
            value /= alphabet.length();
        }
        return output.toString();
    }

    /**
     * The reference reader's name comparison, {@code caseInsensitiveComparePchPchCchCch} in
     * Microsoft's gsi.cpp: by length, then without case when both names are ASCII, else by bytes.
     */
    private static int referenceCompare(String record, String wanted) {
        byte[] left = record.getBytes(StandardCharsets.UTF_8);
        byte[] right = wanted.getBytes(StandardCharsets.UTF_8);
        if (left.length != right.length) {
            return Integer.compare(left.length, right.length);
        }
        if (ascii(record) && ascii(wanted)) {
            return record.toLowerCase(Locale.ROOT).compareTo(wanted.toLowerCase(Locale.ROOT));
        }
        return Arrays.compareUnsigned(left, right);
    }

    /** Whether gsi.cpp's bucket search, which stops at the first record above the name, finds it. */
    private static boolean referenceFinds(List<String> bucket, String wanted) {
        for (String record : bucket) {
            int order = referenceCompare(record, wanted);
            if (order >= 0) {
                return order == 0;
            }
        }
        return false;
    }

    private static String cString(ByteBuffer buffer, int offset) {
        int end = offset;
        while (buffer.get(end) != 0) {
            end++;
        }
        byte[] bytes = new byte[end - offset];
        buffer.get(offset, bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /** A module's DBI entry. */
    private record Module(String name, String object, int stream, int symbolBytes, int firstOffset) {
    }

    /** Reads the DBI, symbol and hash streams independently of the writer. */
    private static final class Reader {
        final MsfReader msf;
        final List<Module> modules = new ArrayList<>();
        final ByteBuffer symbols;
        final ByteBuffer globals;
        final ByteBuffer publicsHash;
        final List<Integer> addressMap = new ArrayList<>();
        final ByteBuffer contributions;
        final int sectionHeaderStream;

        Reader(byte[] bytes) {
            msf = new MsfReader(bytes);
            ByteBuffer dbi = msf.stream(PdbWriter.DBI_STREAM);
            symbols = stream(Short.toUnsignedInt(dbi.getShort(20)));
            globals = stream(Short.toUnsignedInt(dbi.getShort(12)));
            ByteBuffer publics = stream(Short.toUnsignedInt(dbi.getShort(16)));
            int hashBytes = publics.getInt(0);
            publicsHash = publics.slice(28, hashBytes).order(ByteOrder.LITTLE_ENDIAN);
            for (int at = 28 + hashBytes; at < 28 + hashBytes + publics.getInt(4); at += 4) {
                addressMap.add(publics.getInt(at));
            }
            int moduleBytes = dbi.getInt(24);
            for (int at = 64; at < 64 + moduleBytes;) {
                int stream = Short.toUnsignedInt(dbi.getShort(at + 34));
                int symbolBytes = dbi.getInt(at + 36);
                String name = cString(dbi, at + 64);
                int objectAt = at + 64 + name.getBytes(StandardCharsets.UTF_8).length + 1;
                String object = cString(dbi, objectAt);
                modules.add(new Module(name, object, stream, symbolBytes, dbi.getInt(at + 8)));
                at = (objectAt + object.getBytes(StandardCharsets.UTF_8).length + 1 + 3) & ~3;
            }
            contributions = dbi.slice(64 + moduleBytes, dbi.getInt(28)).order(ByteOrder.LITTLE_ENDIAN);
            int optional = dbi.limit() - dbi.getInt(48);
            sectionHeaderStream = Short.toUnsignedInt(dbi.getShort(optional + 2 * DbiStream.SECTION_HEADER_SLOT));
        }

        ByteBuffer stream(int index) {
            return msf.stream(index);
        }

        /** The record offsets in each non-empty bucket, as the reference search walks them. */
        List<List<Integer>> buckets(ByteBuffer hash) {
            int records = hash.getInt(8) / 8;
            List<Integer> starts = new ArrayList<>();
            int bitmap = 16 + hash.getInt(8);
            int startsAt = bitmap + 4 * ((GlobalSymbolHash.BUCKETS + 32) / 32);
            for (int bucket = 0; bucket < GlobalSymbolHash.BUCKETS; bucket++) {
                if ((hash.getInt(bitmap + 4 * (bucket / 32)) >>> (bucket % 32) & 1) != 0) {
                    starts.add(hash.getInt(startsAt + 4 * starts.size()) / GlobalSymbolHash.BUCKET_START_UNIT);
                }
            }
            assertEquals(hash.limit(), startsAt + 4 * starts.size());
            starts.add(records);
            List<List<Integer>> buckets = new ArrayList<>();
            for (int index = 0; index + 1 < starts.size(); index++) {
                List<Integer> bucket = new ArrayList<>();
                for (int record = starts.get(index); record < starts.get(index + 1); record++) {
                    assertEquals(1, hash.getInt(16 + 8 * record + 4));
                    bucket.add(hash.getInt(16 + 8 * record) - 1);
                }
                buckets.add(bucket);
            }
            return buckets;
        }

        /** The offsets of the records named {@code name}, found through the name's hash bucket. */
        List<Integer> lookup(ByteBuffer hash, String name) {
            int bucket = Integer.remainderUnsigned(PdbHash.stringV1(name.getBytes(StandardCharsets.UTF_8)),
                GlobalSymbolHash.BUCKETS);
            int bitmap = 16 + hash.getInt(8);
            int compressed = 0;
            for (int earlier = 0; earlier < bucket; earlier++) {
                compressed += hash.getInt(bitmap + 4 * (earlier / 32)) >>> (earlier % 32) & 1;
            }
            if ((hash.getInt(bitmap + 4 * (bucket / 32)) >>> (bucket % 32) & 1) == 0) {
                return List.of();
            }
            return buckets(hash).get(compressed).stream().filter(offset -> name.equals(cString(symbols, offset + 14)))
                .toList();
        }
    }
}
