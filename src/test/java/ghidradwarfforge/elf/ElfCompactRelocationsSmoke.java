package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Read compact relocations through the object reader, including a deliberately nonzero symbol value. */
public final class ElfCompactRelocationsSmoke {
    public static void main(String[] args) throws Exception {
        Path file = Files.createTempFile("forge-compact-relocations-", ".o");
        try {
            for (boolean wide : new boolean[] {false, true}) {
                for (var order : new ByteOrder[] {ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN}) {
                    var explicit = read(file, wide, order, 30, 15, 2, 2, 0x7d, 0xc5, 2, 0x7f, 8, 10, 0x7f);
                    var expected = Map.of(4, new ElfValidationSections.Relocation(197, 2, 4),
                        164, new ElfValidationSections.Relocation(105, 1, 4),
                        order == ByteOrder.BIG_ENDIAN ? 170 : 168, new ElfValidationSections.Relocation(105, 1, 2));
                    if (!expected.equals(explicit)) throw new AssertionError("incorrect CREL explicit addends: " + explicit);
                    var implicit = read(file, wide, order, 17, 7, 1, 2, 12);
                    var relocated = new ElfValidationSections.Relocation(100, 1, 4);
                    if (!Map.of(2, relocated, 8, relocated).equals(implicit)) throw new AssertionError("incorrect CREL implicit addends");
                    if (!read(file, wide, order, 0).isEmpty()) throw new AssertionError("nonempty table");
                }
            }
            checkBufferLimits(file);
            reject(file, "truncated CREL LEB128");
            reject(file, "truncated CREL relocation table", 16, 0);
            reject(file, "truncated CREL relocation", 16, 1, 1);
            reject(file, "truncated CREL LEB128", 8, 0x80);
            reject(file, "oversized CREL LEB128", 8, 1, 128, 128, 128, 128, 128, 128, 128, 128, 128, 1);
            reject(file, "oversized CREL offset delta", 8, 128, 128, 128, 128, 128, 128, 128, 128, 128, 128, 1);
            reject(file, "symbol outside section", 8, 2, 2);
            reject(file, "multiple ELF debug relocations", 16, 3, 1, 2, 0);
            reject(file, "multiple ELF debug relocations", 16, 3, 1, 2, 8); // Second field starts within the first.
            reject(file, "trailing CREL relocation bytes", 0, 0);
            System.out.println("java-compact-elf-relocations=PASS explicit=true implicit=true malformed=10");
        }
        finally {
            Files.delete(file);
        }
    }

    private static void checkBufferLimits(Path file) throws IOException {
        read(file, true, ByteOrder.LITTLE_ENDIAN, 0);
        var image = ElfImage.read(file);
        // 512 bytes of DWARF, 72 of symbols, 12 of extended indices and one CREL byte.
        ElfValidationSections.read(image, 512, 597);
        rejectLimit(image, 511, 597, ".debug_info exceeds checker section limit");
        rejectLimit(image, 512, 583, ".symtab exceeds aggregate");
        rejectLimit(image, 512, 595, ".symtab_shndx exceeds aggregate");
        rejectLimit(image, 512, 596, ".crel.debug_info exceeds aggregate");

        // A retired entry can retain its old name and metadata. It owns no section contents.
        var bytes = ByteBuffer.wrap(Files.readAllBytes(file)).order(ByteOrder.LITTLE_ENDIAN);
        int info = 1200 + 3 * 64;
        int retired = 1200 + 5 * 64;
        bytes.putInt(retired, bytes.getInt(info)).putInt(retired + 4, 0);
        bytes.putLong(retired + 8, 0xa02).putLong(retired + 32, 512);
        Files.write(file, bytes.array());
        var contents = ElfValidationSections.read(ElfImage.read(file), 512, 585);
        if (contents.sections().size() != 1 || contents.sections().get(".debug_info").length != 512) {
            throw new AssertionError("inactive section interfered with its live namesake");
        }
    }

    private static void rejectLimit(ElfImage image, int sectionLimit, int totalLimit, String reason) throws IOException {
        try {
            ElfValidationSections.read(image, sectionLimit, totalLimit);
            throw new AssertionError("accepted input outside buffer limit: " + reason);
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains(reason)) throw new AssertionError("expected " + reason, expected);
        }
    }

    private static void reject(Path file, String reason, int... encoded) throws Exception {
        try {
            read(file, true, ByteOrder.LITTLE_ENDIAN, encoded);
            throw new AssertionError("accepted malformed table: " + reason);
        }
        catch (IOException expected) {
            if (!expected.getMessage().contains(reason)) throw new AssertionError("expected " + reason, expected);
        }
    }

    private static Map<Integer, ElfValidationSections.Relocation> read(Path file, boolean wide, ByteOrder order, int... encoded)
            throws IOException {
        var data = ByteBuffer.allocate(1600).order(order);
        data.put(new byte[]{0x7f, 'E', 'L', 'F', (byte)(wide ? 2 : 1), (byte)(order == ByteOrder.LITTLE_ENDIAN ? 1 : 2), 1});
        data.position(16).putShort((short)1).putShort((short)8).putInt(1);
        if (wide) data.putLong(0).putLong(0).putLong(1200);
        else data.putInt(0).putInt(0).putInt(1200);
        data.putInt(0).putShort((short)(wide ? 64 : 52)).putShort((short)0).putShort((short)0)
            .putShort((short)(wide ? 64 : 40)).putShort((short)6).putShort((short)1);
        String names = "\0.shstrtab\0.symtab\0.debug_info\0.crel.debug_info\0.symtab_shndx\0";
        data.position(64).put(names.getBytes(StandardCharsets.US_ASCII));
        int stride = wide ? 24 : 16;
        for (int index = 1; index <= 2; index++) {
            data.putShort(192 + index * stride + (wide ? 6 : 14), (short)(index == 1 ? 1 : 0xffff));
            data.position(192 + index * stride + (wide ? 8 : 4));
            if (wide) data.putLong(index * 100L);
            else data.putInt(index * 100);
        }
        data.position(900);
        for (int value : encoded) data.put((byte)value);
        data.putInt(1000 + 2 * 4, 2); // SHN_XINDEX for the second symbol.
        data.position(1200 + (wide ? 64 : 40));
        section(data, wide, 1, 3, 64, names.length(), 0, 0, 0);
        section(data, wide, names.indexOf(".symtab"), 2, 192, 3 * stride, 1, 3, stride);
        section(data, wide, names.indexOf(".debug_info"), 1, 320, 512, 0, 0, 0);
        section(data, wide, names.indexOf(".crel"), 0x40000014, 900, encoded.length, 2, 3, 0);
        section(data, wide, names.indexOf(".symtab_shndx"), 18, 1000, 12, 2, 0, 4);
        Files.write(file, data.array());
        return ElfValidationSections.read(ElfImage.read(file)).relocations().get(".debug_info");
    }

    private static void section(ByteBuffer data, boolean wide, int name, int type, int offset, int size,
            int link, int info, int entrySize) {
        data.putInt(name).putInt(type);
        if (wide) data.putLong(0).putLong(0).putLong(offset).putLong(size);
        else data.putInt(0).putInt(0).putInt(offset).putInt(size);
        data.putInt(link).putInt(info);
        if (wide) data.putLong(1).putLong(entrySize);
        else data.putInt(1).putInt(entrySize);
    }
}
