package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.concurrent.CancellationException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PdbLinesTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("13487ed8c01b44e64c4c44205044422e"), 1, 0xd87e4813L);
    private static final long BASE = 0x140000000L;
    private static final long CODE = 0x60000020L;
    private static final long TEXT = BASE + 0x1000;

    /**
     * lld 18.1.3's line and file checksum subsections for src/test/pdb/lines/lines.c, built as
     * its header describes. Each checksum entry starts with the file name's offset in lld's
     * {@code /names}: 0x02, 0x71 and 0xe7.
     */
    private static final String LLD_LINES = "f20000004800000000000000010000004b00000000000000060000003c00000000000000110000000800000012000000"
        + "1000000013000000260000001400000032000000130000004200000015000000f2000000580000005000000001000000"
        + "3700000000000000020000001c0000000000000019000000040000001a00000018000000010000001400000012000000"
        + "0200000000000000020000001c0000001d0000001c0000002c0000001d000000f2000000280000009000000001000000"
        + "0e00000030000000020000001c00000000000000030000000500000004000000f40000004800000002000000100164f9"
        + "949d6208e7c4e72df7e191da66f10000710000001001deffb278fa6802dad801ed92a0b89eb10000e70000001001d40e"
        + "32a82d6cac5fa5d561f3e7b2954e0000";
    private static final int[] LLD_NAME_FIELDS = {0x130 - 0x48, 0x130 - 0x48 + 24, 0x130 - 0x48 + 48};

    /** lines.c as lld laid it out: sum, entry and twice, with clang's line rows as ranges. */
    private static PdbContent.Module reference() {
        var source = new PdbContent.SourceFile("lines.c", PdbContent.ChecksumKind.MD5,
            HEX.parseHex("64f9949d6208e7c4e72df7e191da66f1"));
        var step = new PdbContent.SourceFile("lines-step.h", PdbContent.ChecksumKind.MD5,
            HEX.parseHex("deffb278fa6802dad801ed92a0b89eb1"));
        var part = new PdbContent.SourceFile("lines-part.h", PdbContent.ChecksumKind.MD5,
            HEX.parseHex("d40e32a82d6cac5fa5d561f3e7b2954e"));
        List<PdbContent.Line> lines = List.of(line("lines.c", 17, 0x00, 0x08), line("lines.c", 18, 0x08, 0x10),
            line("lines.c", 19, 0x10, 0x26), line("lines.c", 20, 0x26, 0x32), line("lines.c", 19, 0x32, 0x42),
            line("lines.c", 21, 0x42, 0x4b), line("lines.c", 25, 0x50, 0x54), line("lines.c", 26, 0x54, 0x62),
            line("lines-step.h", 2, 0x62, 0x6d), line("lines.c", 28, 0x6d, 0x7c), line("lines.c", 29, 0x7c, 0x87),
            line("lines-part.h", 3, 0x90, 0x95), line("lines-part.h", 4, 0x95, 0x9e));
        return new PdbContent.Module("lines.obj", "lines.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("sum", true, TEXT, 0x4b), new PdbContent.Procedure("entry", true,
                TEXT + 0x50, 0x37), new PdbContent.Procedure("twice", false, TEXT + 0x90, 0xe)),
            List.of(), List.of(source, step, part), lines);
    }

    /**
     * Two modules whose lines leave gaps. f's body continues in a separated part after the
     * other functions; k's separated part comes just before its entry. g has no lines, as a
     * function that failed to decompile would. Rows are per instruction, as an exporter
     * passes them, so several rows of one line are contiguous. In b.obj, line 3 of b.c is
     * followed by line 3 of a.h, which stays a separate entry.
     */
    private static List<PdbContent.Module> gaps() {
        var a = new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, sha(1));
        var header = new PdbContent.SourceFile("a.h", PdbContent.ChecksumKind.SHA256, sha(2));
        var unused = new PdbContent.SourceFile("unused.h", PdbContent.ChecksumKind.NONE, new byte[0]);
        var b = new PdbContent.SourceFile("b.c", PdbContent.ChecksumKind.SHA1, Arrays.copyOf(sha(3), 20));
        var first = new PdbContent.Module("a.obj", "a.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, TEXT, 0x20, null, List.of(range(0xc0, 0xd0))),
                new PdbContent.Procedure("g", false, TEXT + 0x20, 0x10)),
            List.of(), List.of(a, header, unused),
            List.of(line("a.c", 10, 0x00, 0x03), line("a.c", 10, 0x03, 0x08), line("a.c", 11, 0x08, 0x0c),
                line("a.c", 12, 0x10, 0x14), line("a.h", 3, 0x14, 0x18), line("a.c", 12, 0x18, 0x1c),
                line("a.c", 12, 0x1c, 0x20), line("a.c", 12, 0xc0, 0xc4), line("a.c", 14, 0xc4, 0xd0)));
        var second = new PdbContent.Module("b.obj", "b.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("h", true, TEXT + 0x40, 0x40),
                new PdbContent.Procedure("k", false, TEXT + 0x90, 0x10, null, List.of(range(0x80, 0x90)))),
            List.of(), List.of(b, header),
            // Listed out of order: the writer sorts lines by address.
            List.of(line("b.c", 2, 0x60, 0x80), line("b.c", 3, 0x40, 0x50), line("a.h", 3, 0x50, 0x60),
                line("b.c", 5, 0x80, 0x88), line("b.c", 6, 0x90, 0xa0)));
        return List.of(first, second);
    }

    private static byte[] sha(int seed) {
        byte[] digest = new byte[32];
        for (int index = 0; index < digest.length; index++) {
            digest[index] = (byte) (seed * 0x31 + index);
        }
        return digest;
    }

    private static PdbContent.Line line(String file, int number, long start, long end) {
        return new PdbContent.Line(file, number, TEXT + start, TEXT + end);
    }

    private static PdbContent.Range range(long start, long end) {
        return new PdbContent.Range(TEXT + start, TEXT + end);
    }

    private static PdbContent content(List<PdbContent.Module> modules, long size) {
        return new PdbContent(IDENTITY, 0x8664, BASE, List.of(PdbSymbolsTest.section(".text", 0x1000, size, CODE)),
            modules, List.of());
    }

    @Test
    void lineRecordsMatchLld() {
        var pdb = new Reader(PdbWriter.write(content(List.of(reference()), 0x9e)));
        byte[] lld = HEX.parseHex(LLD_LINES);
        byte[] ours = pdb.lineBytes(0);
        assertEquals(lld.length, ours.length);
        List<String> names = new ArrayList<>();
        for (int field : LLD_NAME_FIELDS) {
            names.add(pdb.name(ByteBuffer.wrap(ours).order(ByteOrder.LITTLE_ENDIAN).getInt(field)));
            System.arraycopy(lld, field, ours, field, 4);
        }
        assertArrayEquals(lld, ours, "apart from the name offsets");
        assertEquals(List.of("lines.c", "lines-step.h", "lines-part.h"), names);
    }

    @Test
    void llvmPdbutilListsExactlyTheModelsLines(@TempDir Path directory) throws IOException, InterruptedException {
        Path pdb = directory.resolve("lines.pdb");
        Files.write(pdb, PdbWriter.write(content(gaps(), 0x100)));
        String output = PdbWriterTest.pdbutil("dump", "-l", pdb.toString());
        List<String> blocks = new ArrayList<>();
        String file = null;
        Matcher header = Pattern.compile("^  (\\w{4}):(\\w{8})-(\\w{8}), line/addr entries = (\\d+)$").matcher("");
        Matcher entry = Pattern.compile("(\\d+) (\\w{8}) !").matcher("");
        for (String row : output.lines().toList()) {
            if (row.startsWith("Mod ")) {
                blocks.add(row.substring(0, row.indexOf(" |")));
            } else if (!row.isBlank() && !row.startsWith(" ") && !row.startsWith("=") && !row.contains("Lines")) {
                file = row.substring(0, row.indexOf(" ("));
            } else if (header.reset(row).matches()) {
                StringBuilder block = new StringBuilder(file + " " + header.group(1) + ":" + header.group(2) + "-"
                    + header.group(3));
                blocks.add(block.toString());
            } else if (entry.reset(row).find()) {
                StringBuilder block = new StringBuilder(blocks.remove(blocks.size() - 1));
                entry.reset(row);
                while (entry.find()) {
                    block.append(" ").append(entry.group(1)).append("@").append(entry.group(2));
                }
                blocks.add(block.toString());
            }
        }
        assertEquals(List.of("Mod 0000",
            "a.c 0001:00000000-0000000C 10@00000000 11@00000008",
            "a.c 0001:00000010-00000020 12@00000010",
            "a.h 0001:00000010-00000020 3@00000014",
            "a.c 0001:00000010-00000020 12@00000018",
            "a.c 0001:000000C0-000000D0 12@000000C0 14@000000C4",
            "Mod 0001",
            "b.c 0001:00000040-00000080 3@00000040",
            "a.h 0001:00000040-00000080 3@00000050",
            "b.c 0001:00000040-00000080 2@00000060",
            "b.c 0001:00000080-00000088 5@00000080",
            "b.c 0001:00000090-000000A0 6@00000090"), blocks, PdbWriterTest.brief(output));
        assertFalse(output.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt|unknown).*"),
            PdbWriterTest.brief(output));
    }

    @Test
    void everyAddressFindsTheModelsLineAndNoOther() {
        List<PdbContent.Module> modules = gaps();
        var pdb = new Reader(PdbWriter.write(content(modules, 0x100)));
        List<String> mismatches = new ArrayList<>();
        int mapped = 0;
        for (long offset = 0; offset < 0x100; offset++) {
            String expected = "none";
            for (PdbContent.Module module : modules) {
                for (PdbContent.Line line : module.lines()) {
                    if (line.start() <= TEXT + offset && TEXT + offset < line.end()) {
                        expected = line.file() + ":" + line.number();
                    }
                }
            }
            mapped += expected.equals("none") ? 0 : 1;
            String found = pdb.lineAt(1, offset);
            if (!expected.equals(found) && mismatches.size() < 4) {
                mismatches.add(String.format("0x%x: %s, expected %s", offset, found, expected));
            }
        }
        assertEquals(List.of(), mismatches);
        assertEquals(0x0c + 0x10 + 0x10 + 0x40 + 0x08 + 0x10, mapped);
    }

    @Test
    void onlyMappedLinesHaveRecords() {
        var pdb = new Reader(PdbWriter.write(content(gaps(), 0x100)));
        var numbers = new TreeSet<String>();
        for (int module = 0; module < 2; module++) {
            pdb.entries(module).forEach(entry -> numbers.add(entry.file() + ":" + entry.number()));
        }
        assertEquals("[a.c:10, a.c:11, a.c:12, a.c:14, a.h:3, b.c:2, b.c:3, b.c:5, b.c:6]", numbers.toString());
        assertEquals(List.of("a.c", "a.h", "unused.h", "b.c", "a.h"), pdb.checksumNames());
    }

    @Test
    void separatedCodeFollowsItsProcedure(@TempDir Path directory) throws IOException, InterruptedException {
        byte[] bytes = PdbWriter.write(content(gaps(), 0x100));
        var pdb = new Reader(bytes);
        ByteBuffer stream = pdb.moduleStream(0);
        int procedure = 4;
        while (Short.toUnsignedInt(stream.getShort(procedure + 2)) != SymbolRecords.S_GPROC32) {
            procedure += 2 + Short.toUnsignedInt(stream.getShort(procedure));
        }
        int procedureEnd = procedure + 2 + Short.toUnsignedInt(stream.getShort(procedure));
        assertEquals(SymbolRecords.S_END, Short.toUnsignedInt(stream.getShort(procedureEnd + 2)));
        assertEquals(procedureEnd, stream.getInt(procedure + SymbolRecords.PROCEDURE_END_FIELD), "procedure end");
        int separated = procedureEnd + 4;
        assertEquals(SymbolRecords.S_SEPCODE, Short.toUnsignedInt(stream.getShort(separated + 2)));
        assertEquals(0, stream.getInt(separated + 4), "parent");
        assertEquals(separated + 32, stream.getInt(separated + 8), "end");
        assertEquals(SymbolRecords.S_END, Short.toUnsignedInt(stream.getShort(separated + 34)));
        assertNotEquals(SymbolRecords.S_END, Short.toUnsignedInt(stream.getShort(separated + 38)));
        // length, flags, offset, parent offset, section, parent section
        assertEquals(List.of(0x10, 0, 0xc0, 0, 1, 1), List.of(stream.getInt(separated + 12),
            stream.getInt(separated + 16), stream.getInt(separated + 20), stream.getInt(separated + 24),
            (int) stream.getShort(separated + 28), (int) stream.getShort(separated + 30)));

        Path pdbFile = directory.resolve("separated.pdb");
        Files.write(pdbFile, bytes);
        String symbols = PdbWriterTest.pdbutil("dump", "-symbols", pdbFile.toString());
        // llvm-pdbutil 18 names S_SEPCODE without decoding it, so it checks only the order.
        String nesting = String.format("(?s).*S_GPROC32 \\[size = \\d+\\] `f`\\s+parent = 0, end = %d, addr = 0001:0000, "
            + "code size = 32.*\\s%d \\| S_END \\[size = 4\\]\\s+%d \\| S_SEPCODE \\[size = 32\\]\\s+%d \\| S_END .*",
            procedureEnd, procedureEnd, separated, separated + 32);
        assertTrue(symbols.matches(nesting), PdbWriterTest.brief(symbols));
        assertEquals(2, symbols.split("S_SEPCODE", -1).length - 1);
        assertFalse(symbols.toLowerCase(Locale.ROOT).matches("(?s).*(error|invalid|corrupt).*"),
            PdbWriterTest.brief(symbols));
    }

    @Test
    void variablesPrecedeSeparatedCode(@TempDir Path directory) throws IOException, InterruptedException {
        var scope = new PdbContent.Scope(List.of(new PdbContent.Local("count", null, true),
            new PdbContent.Local("", null, true), new PdbContent.Local("total", null, false)));
        var module = new PdbContent.Module("a.obj", "a.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("k", false, TEXT + 0x10, 0x10, null, List.of(range(0, 0x10)), scope)),
            List.of());
        Path pdbFile = directory.resolve("variables.pdb");
        Files.write(pdbFile, PdbWriter.write(content(List.of(module), 0x20)));
        String symbols = PdbWriterTest.pdbutil("dump", "-symbols", pdbFile.toString());
        Matcher nesting = Pattern.compile("S_LPROC32 \\[size = \\d+\\] `k`\\s+parent = 0, end = (\\d+),.*\\n.*\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `count`\\s+type=<no type>, flags = param\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] ``\\s+type=<no type>, flags = param\\n"
            + "\\s+\\d+ \\| S_LOCAL \\[size = \\d+\\] `total`\\s+type=<no type>, flags = none\\n"
            + "\\s+(\\d+) \\| S_END \\[size = 4\\]\\s+\\d+ \\| S_SEPCODE \\[size = 32\\]\\s+\\d+ \\| S_END ")
            .matcher(symbols);
        assertTrue(nesting.find(), PdbWriterTest.brief(symbols));
        assertEquals(nesting.group(1), nesting.group(2), "k's end does not point to its own S_END");
    }

    @Test
    void separatedCodeHasASectionContribution() {
        var pdb = new Reader(PdbWriter.write(content(gaps(), 0x100)));
        assertEquals(List.of("0x0+0x20:0", "0x20+0x10:0", "0x40+0x40:1", "0x80+0x10:1", "0x90+0x10:1",
            "0xc0+0x10:0"), pdb.contributions());
    }

    @Test
    void llvmPdbutilListsEachModulesFiles(@TempDir Path directory) throws IOException, InterruptedException {
        Path pdb = directory.resolve("files.pdb");
        Files.write(pdb, PdbWriter.write(content(gaps(), 0x100)));
        String output = PdbWriterTest.pdbutil("dump", "-files", pdb.toString());
        List<String> files = output.lines().filter(row -> row.startsWith("Mod ") || row.startsWith("- "))
            .map(row -> row.startsWith("Mod ") ? row.substring(0, 8) : row.substring(row.lastIndexOf(' ') + 1))
            .toList();
        assertEquals(List.of("Mod 0000", "a.c", "a.h", "unused.h", "Mod 0001", "b.c", "a.h"), files,
            PdbWriterTest.brief(output));
        String checksums = output.lines().filter(row -> row.startsWith("- ")).map(row -> row.substring(2,
            row.lastIndexOf(' '))).toList().toString();
        assertTrue(checksums.contains("(SHA-256: " + HEX.formatHex(sha(1)).toUpperCase(Locale.ROOT) + ")"), checksums);
        assertTrue(checksums.contains("(SHA-1: " + HEX.formatHex(Arrays.copyOf(sha(3), 20)).toUpperCase(Locale.ROOT)
            + ")"), checksums);
    }

    @Test
    void dbiFileInfoListsEachModulesFilesOnce() {
        var pdb = new Reader(PdbWriter.write(content(gaps(), 0x100)));
        assertEquals(List.of(List.of("a.c", "a.h", "unused.h"), List.of("b.c", "a.h")), pdb.fileInfo());
        assertEquals(List.of(3, 2), pdb.moduleFileCounts());
    }

    @Test
    void modulesWithoutFilesHaveNoLineInformation() {
        var module = new PdbContent.Module("plain.obj", "plain.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, TEXT, 0x10)), List.of());
        var pdb = new Reader(PdbWriter.write(content(List.of(module), 0x100)));
        assertEquals(0, pdb.lineBytes(0).length);
        assertEquals(List.of(List.of()), pdb.fileInfo());
    }

    @Test
    void filesWithoutLinesAreStillListed() {
        var file = new PdbContent.SourceFile("failed.c", PdbContent.ChecksumKind.SHA256, sha(6));
        var module = new PdbContent.Module("failed.obj", "failed.obj", PdbContent.Language.C,
            List.of(new PdbContent.Procedure("f", true, TEXT, 0x10)), List.of(), List.of(file), List.of());
        var pdb = new Reader(PdbWriter.write(content(List.of(module), 0x100)));
        assertEquals(List.of("failed.c"), pdb.checksumNames());
        assertEquals(List.of(), pdb.entries(0));
        assertEquals(List.of(List.of("failed.c")), pdb.fileInfo());
    }

    @Test
    void contentRejectsLinesItCannotRecord() {
        var file = new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.NONE, new byte[0]);
        var procedure = new PdbContent.Procedure("f", true, TEXT, 0x10, null, List.of(range(0x20, 0x30)));
        List<List<PdbContent.Line>> rejected = List.of(
            List.of(line("b.c", 1, 0x0, 0x4)),
            List.of(line("a.c", 1, 0x0, 0x8), line("a.c", 2, 0x4, 0x8)),
            List.of(line("a.c", 1, 0xc, 0x14)),
            List.of(line("a.c", 1, 0x10, 0x14)),
            List.of(line("a.c", 1, 0x1c, 0x24)));
        for (List<PdbContent.Line> lines : rejected) {
            var module = new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(procedure), List.of(),
                List.of(file), lines);
            assertThrows(IllegalArgumentException.class, () -> content(List.of(module), 0x100), lines.toString());
        }
        var accepted = new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(procedure), List.of(),
            List.of(file), List.of(line("a.c", 1, 0x0, 0x10), line("a.c", 1, 0x20, 0x30)));
        assertDoesNotThrow(() -> content(List.of(accepted), 0x100));

        assertThrows(IllegalArgumentException.class, () -> line("a.c", 0, 0x0, 0x4));
        assertThrows(IllegalArgumentException.class, () -> line("a.c", PdbContent.Line.LAST_LINE + 1, 0x0, 0x4));
        assertThrows(IllegalArgumentException.class, () -> line("a.c", 1, 0x4, 0x4));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.Line("a.c", 1, -1, 0));
        assertDoesNotThrow(() -> line("a.c", PdbContent.Line.LAST_LINE, 0x0, 0x4));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, new byte[31]));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.MD5, new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> new PdbContent.SourceFile("a.c", null, new byte[0]));
        assertThrows(IllegalArgumentException.class,
            () -> new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(), List.of(),
                List.of(file, file), List.of()));
        var overlapping = new PdbContent.Procedure("f", true, TEXT, 0x10, null, List.of(range(0x8, 0x18)));
        assertThrows(IllegalArgumentException.class, () -> content(List.of(new PdbContent.Module("m.obj", "m.obj",
            PdbContent.Language.C, List.of(overlapping), List.of())), 0x100));
        var second = new PdbContent.Procedure("g", true, TEXT + 0xc, 0x10, null);
        var separatedIntoFirst = new PdbContent.Procedure("g", true, TEXT + 0x40, 0x10, null,
            List.of(range(0x28, 0x38)));
        for (PdbContent.Procedure other : List.of(second, separatedIntoFirst)) {
            var module = new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(procedure, other),
                List.of());
            var error = assertThrows(IllegalArgumentException.class, () -> content(List.of(module), 0x100));
            assertTrue(error.getMessage().startsWith("the ranges of "), error.getMessage());
        }
        var later = new PdbContent.Procedure("h", true, TEXT + 0x40, 0x10, null);
        var before = new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C, List.of(later), List.of(),
            List.of(file), List.of(line("a.c", 1, 0x0, 0x4)));
        assertThrows(IllegalArgumentException.class, () -> content(List.of(before), 0x100), "before every range");
        var touching = new PdbContent.Procedure("g", true, TEXT + 0x10, 0x10, null, List.of(range(0x30, 0x40)));
        assertDoesNotThrow(() -> content(List.of(new PdbContent.Module("m.obj", "m.obj", PdbContent.Language.C,
            List.of(touching, procedure), List.of(), List.of(file), List.of(line("a.c", 1, 0x10, 0x20),
            line("a.c", 2, 0x20, 0x30), line("a.c", 3, 0x30, 0x40)))), 0x100));
        var outside = new PdbContent.Procedure("f", true, TEXT, 0x10, null, List.of(range(0xf8, 0x108)));
        assertThrows(IllegalArgumentException.class, () -> content(List.of(new PdbContent.Module("m.obj", "m.obj",
            PdbContent.Language.C, List.of(outside), List.of())), 0x100));
    }

    @Test
    void cancellationIsCheckedForEachProcedureLineAndRun() {
        int[] checks = {0};
        byte[] written = PdbWriter.write(content(gaps(), 0x100), () -> {
            checks[0]++;
            return false;
        });
        assertArrayEquals(PdbWriter.write(content(gaps(), 0x100)), written);
        // Start, two modules, four procedures, 14 lines in six runs, and assembly.
        int expected = 1 + 2 + 4 + 14 + 6 + 1;
        assertEquals(expected, checks[0]);
        for (int stop = 1; stop <= expected; stop++) {
            int[] calls = {0};
            int at = stop;
            assertThrows(CancellationException.class,
                () -> PdbWriter.write(content(gaps(), 0x100), () -> ++calls[0] == at));
            assertEquals(stop, calls[0]);
        }
    }

    /**
     * 100,000 procedures with four lines each. When each line's range was found by searching
     * every range, half as many took over 10 s to check and write on a developer machine; walking
     * the sorted ranges and lines together takes well under a second for all of them.
     */
    @Test
    void lineWorkGrowsLinearlyWithTheModule() {
        int count = 100_000;
        var file = new PdbContent.SourceFile("big.c", PdbContent.ChecksumKind.NONE, new byte[0]);
        List<PdbContent.Procedure> procedures = new ArrayList<>();
        List<PdbContent.Line> lines = new ArrayList<>();
        for (int index = 0; index < count; index++) {
            long start = 0x10L * index;
            procedures.add(new PdbContent.Procedure("f" + index, true, TEXT + start, 0x10, null));
            for (int part = 0; part < 4; part++) {
                lines.add(line("big.c", 1 + 4 * index + part, start + 4 * part, start + 4 * part + 4));
            }
        }
        var module = new PdbContent.Module("big.obj", "big.obj", PdbContent.Language.C, procedures, List.of(),
            List.of(file), lines);
        byte[] written = assertTimeoutPreemptively(Duration.ofSeconds(10),
            () -> PdbWriter.write(content(List.of(module), 0x10L * count)));
        // Each procedure's four lines are one run: a subsection header, the lines header, one
        // file block header and four entries. The checksum subsection follows.
        int run = 8 + LineRecords.LINES_HEADER + LineRecords.BLOCK_HEADER + 4 * LineRecords.LINE_ENTRY;
        assertEquals(count * run + 8 + 8, new Reader(written).modules.get(0)[2], "C13 bytes");
    }

    @Test
    void sourceFilesKeepTheirOwnChecksum() {
        byte[] digest = sha(4);
        var file = new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, digest);
        digest[0] ^= 1;
        file.checksum()[1] ^= 1;
        assertArrayEquals(sha(4), file.checksum());
        assertEquals(file, new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, sha(4)));
        assertEquals(file.hashCode(), new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, sha(4))
            .hashCode());
        assertFalse(file.equals(new PdbContent.SourceFile("a.c", PdbContent.ChecksumKind.SHA256, sha(5))));
        assertTrue(file.toString().contains(HEX.formatHex(sha(4))));
    }

    @Test
    void outputIsDeterministic() {
        assertArrayEquals(PdbWriter.write(content(gaps(), 0x100)), PdbWriter.write(content(gaps(), 0x100)));
    }

    /** Reads the DBI, {@code /names} and module streams independently of the writer. */
    private static final class Reader {
        final MsfReader msf;
        final ByteBuffer dbi;
        final List<int[]> modules = new ArrayList<>();
        final int contributionsAt;
        final int contributionBytes;

        Reader(byte[] bytes) {
            msf = new MsfReader(bytes);
            dbi = msf.stream(PdbWriter.DBI_STREAM);
            int moduleBytes = dbi.getInt(24);
            for (int at = 64; at < 64 + moduleBytes;) {
                // stream, symbol bytes, C13 bytes, file count
                modules.add(new int[] {Short.toUnsignedInt(dbi.getShort(at + 34)), dbi.getInt(at + 36),
                    dbi.getInt(at + 44), Short.toUnsignedInt(dbi.getShort(at + 48))});
                int name = at + 64;
                while (dbi.get(name) != 0) {
                    name++;
                }
                int object = name + 1;
                while (dbi.get(object) != 0) {
                    object++;
                }
                at = (object + 1 + 3) & ~3;
            }
            contributionsAt = 64 + moduleBytes;
            contributionBytes = dbi.getInt(28);
        }

        ByteBuffer moduleStream(int module) {
            return msf.stream(modules.get(module)[0]);
        }

        byte[] lineBytes(int module) {
            int[] info = modules.get(module);
            ByteBuffer stream = moduleStream(module);
            assertEquals(info[1] + info[2] + 4, stream.limit(), "symbols, lines and the global references");
            byte[] lines = new byte[info[2]];
            stream.get(info[1], lines);
            return lines;
        }

        String name(int offset) {
            ByteBuffer names = msf.stream(PdbWriter.NAMES_STREAM);
            assertTrue(offset > 0 && offset < names.getInt(8), "name offset " + offset + " is outside /names");
            return cString(names, 12 + offset);
        }

        /** Each subsection of a module's line information, as kind and data. */
        List<ByteBuffer> subsections(int module, int kind) {
            ByteBuffer lines = ByteBuffer.wrap(lineBytes(module)).order(ByteOrder.LITTLE_ENDIAN);
            List<ByteBuffer> found = new ArrayList<>();
            for (int at = 0; at < lines.limit(); at += 8 + ((lines.getInt(at + 4) + 3) & ~3)) {
                if (lines.getInt(at) == kind) {
                    found.add(lines.slice(at + 8, lines.getInt(at + 4)).order(ByteOrder.LITTLE_ENDIAN));
                }
            }
            return found;
        }

        String fileAt(int module, int checksumOffset) {
            return name(subsections(module, LineRecords.DEBUG_S_FILECHKSMS).get(0).getInt(checksumOffset));
        }

        List<String> checksumNames() {
            List<String> names = new ArrayList<>();
            for (int module = 0; module < modules.size(); module++) {
                for (ByteBuffer checksums : subsections(module, LineRecords.DEBUG_S_FILECHKSMS)) {
                    for (int at = 0; at < checksums.limit(); at = (at + 6 + checksums.get(at + 4) + 3) & ~3) {
                        names.add(name(checksums.getInt(at)));
                    }
                }
            }
            return names;
        }

        record Entry(String file, int number, int section, long subsectionStart, long subsectionEnd, long offset) {
        }

        List<Entry> entries(int module) {
            List<Entry> entries = new ArrayList<>();
            for (ByteBuffer lines : subsections(module, LineRecords.DEBUG_S_LINES)) {
                long start = Integer.toUnsignedLong(lines.getInt(0));
                int section = Short.toUnsignedInt(lines.getShort(4));
                long end = start + Integer.toUnsignedLong(lines.getInt(8));
                for (int block = 12; block < lines.limit(); block += lines.getInt(block + 8)) {
                    String file = fileAt(module, lines.getInt(block));
                    for (int index = 0; index < lines.getInt(block + 4); index++) {
                        int entry = block + 12 + 8 * index;
                        entries.add(new Entry(file, lines.getInt(entry + 4) & 0xffffff, section, start, end,
                            start + Integer.toUnsignedLong(lines.getInt(entry))));
                    }
                }
            }
            return entries;
        }

        /** The module whose section contribution holds the address, as a debugger finds it. */
        int moduleAt(int section, long offset) {
            for (int at = contributionsAt + 4; at < contributionsAt + contributionBytes; at += 28) {
                long start = Integer.toUnsignedLong(dbi.getInt(at + 4));
                if (dbi.getShort(at) == section && start <= offset && offset < start + dbi.getInt(at + 8)) {
                    return dbi.getShort(at + 16);
                }
            }
            return -1;
        }

        List<String> contributions() {
            List<String> found = new ArrayList<>();
            for (int at = contributionsAt + 4; at < contributionsAt + contributionBytes; at += 28) {
                found.add(String.format("0x%x+0x%x:%d", dbi.getInt(at + 4), dbi.getInt(at + 8), dbi.getShort(at + 16)));
            }
            return found;
        }

        /** The file and line of an address: the last entry at or before it in the subsection holding it. */
        String lineAt(int section, long offset) {
            int module = moduleAt(section, offset);
            if (module < 0) {
                return "none";
            }
            Entry best = null;
            for (Entry entry : entries(module)) {
                if (entry.section() == section && entry.subsectionStart() <= offset && offset < entry.subsectionEnd()
                    && entry.offset() <= offset && (best == null || entry.offset() >= best.offset())) {
                    best = entry;
                }
            }
            return best == null ? "none" : best.file() + ":" + best.number();
        }

        List<List<String>> fileInfo() {
            int at = contributionsAt + contributionBytes + dbi.getInt(32);
            int count = Short.toUnsignedInt(dbi.getShort(at));
            int references = 0;
            for (int module = 0; module < count; module++) {
                assertEquals(references, Short.toUnsignedInt(dbi.getShort(at + 4 + 2 * module)), "first index");
                references += Short.toUnsignedInt(dbi.getShort(at + 4 + 2 * count + 2 * module));
            }
            int offsets = at + 4 + 4 * count;
            int names = offsets + 4 * references;
            List<List<String>> files = new ArrayList<>();
            int reference = 0;
            for (int module = 0; module < count; module++) {
                List<String> moduleFiles = new ArrayList<>();
                for (int file = 0; file < Short.toUnsignedInt(dbi.getShort(at + 4 + 2 * count + 2 * module)); file++) {
                    moduleFiles.add(cString(dbi, names + dbi.getInt(offsets + 4 * reference++)));
                }
                files.add(moduleFiles);
            }
            return files;
        }

        List<Integer> moduleFileCounts() {
            return modules.stream().map(info -> info[3]).toList();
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
    }
}
