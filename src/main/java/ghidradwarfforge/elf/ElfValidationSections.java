package ghidradwarfforge.elf;

import io.airlift.compress.zstd.ZstdInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/** Acquire the ELF sections consumed by the independent checker, retaining target byte order. */
public final class ElfValidationSections {
    private static final Set<String> CONSUMED = Set.of(".debug_abbrev", ".debug_addr", ".debug_aranges",
        ".debug_frame", ".debug_info", ".debug_line", ".debug_line_str", ".debug_loc", ".debug_loclists",
        ".debug_ranges", ".debug_rnglists", ".debug_str", ".debug_str_offsets", ".debug_types", ".eh_frame");

    private ElfValidationSections() {}

    public record Relocation(long addend, boolean implicit, int symbolSection, int width) {}
    public record Contents(Map<String, byte[]> sections, Map<String, NavigableMap<Integer, Relocation>> relocations) {}

    public static Contents read(ElfImage image) throws IOException {
        checkHeader(image);
        var names = new HashSet<String>();
        var bytes = new HashMap<String, byte[]>();
        var indices = new HashMap<Integer, String>();
        try (var file = FileChannel.open(image.sourcePath(), StandardOpenOption.READ)) {
            image.requireUnchanged(file);
            for (var section : image.sections()) {
                String name = section.name;
                boolean gnu = name.startsWith(".zdebug_");
                if (gnu) name = ".debug_" + name.substring(8);
                if ((name.startsWith(".debug_") || name.equals(".eh_frame")) && !names.add(name)) {
                    throw new IOException("duplicate DWARF section " + name);
                }
                if (!CONSUMED.contains(name)) continue;
                byte[] stored = sectionData(file, section);
                byte[] plain = decode(image, section, gnu, stored);
                bytes.put(name, plain);
                if (name.startsWith(".debug_") && !name.equals(".debug_frame")) indices.put(section.originalIndex, name);
            }
            Map<String, NavigableMap<Integer, Relocation>> relocations = image.type() == 1 ?
                ElfDebugRelocations.read(image, file, indices, bytes) : Map.of();
            image.requireUnchanged(file);
            return new Contents(bytes, relocations);
        }
    }

    public static void requireUnchanged(ElfImage image) throws IOException {
        try (var file = FileChannel.open(image.sourcePath(), StandardOpenOption.READ)) {
            image.requireUnchanged(file);
        }
    }

    private static void checkHeader(ElfImage image) throws IOException {
        boolean wide = image.is64Bit();
        var header = ByteBuffer.wrap(image.headerBytes()).order(image.byteOrder());
        int ehsize = Short.toUnsignedInt(header.getShort(wide ? 52 : 40));
        int phnum = Short.toUnsignedInt(header.getShort(wide ? 56 : 44));
        int shnum = Short.toUnsignedInt(header.getShort(wide ? 60 : 48));
        int shstrndx = Short.toUnsignedInt(header.getShort(wide ? 62 : 50));
        if (ehsize != (wide ? 64 : 52) || (phnum != 0 && Short.toUnsignedInt(header.getShort(wide ? 54 : 42)) != (wide ? 56 : 32)) ||
            (!image.sections().isEmpty() && Short.toUnsignedInt(header.getShort(wide ? 58 : 46)) != (wide ? 64 : 40))) {
            throw new IOException("inconsistent ELF header or table entry size");
        }
        if (!image.sections().isEmpty()) {
            var zero = image.sections().getFirst();
            if (zero.flags != 0 || zero.address != 0 || zero.offset != 0 || zero.alignment != 0 || zero.entrySize != 0 ||
                (shnum != 0 && zero.size != 0) || (shstrndx != 0xffff && zero.link != 0) || (phnum != 0xffff && zero.info != 0)) {
                throw new IOException("invalid ELF extended section-zero fields");
            }
        }
    }

    static byte[] sectionData(FileChannel file, ElfImage.Section section) throws IOException {
        if (section.type == ElfImage.SHT_NOBITS) return new byte[0];
        if (section.size > Integer.MAX_VALUE - 8) throw new IOException("ELF section exceeds Java array limit");
        byte[] bytes = new byte[(int)section.size];
        var buffer = ByteBuffer.wrap(bytes);
        while (buffer.hasRemaining()) {
            if (file.read(buffer, section.offset + buffer.position()) <= 0) throw new IOException("truncated ELF section " + section.name);
        }
        return bytes;
    }

    private static byte[] decode(ElfImage image, ElfImage.Section section, boolean gnu, byte[] stored) throws IOException {
        boolean compressed = (section.flags & 0x800) != 0;
        if (!compressed && !gnu) return stored;
        if (compressed && gnu) throw new IOException("ambiguous ELF debug section compression");
        int header = !gnu && image.is64Bit() ? 24 : 12;
        if (stored.length < header) throw new IOException("truncated compressed ELF section header");
        var buffer = ByteBuffer.wrap(stored).order(gnu ? ByteOrder.BIG_ENDIAN : image.byteOrder());
        int type;
        long length;
        if (gnu) {
            if (buffer.getInt() != 0x5a4c4942) throw new IOException("missing GNU ZLIB header");
            type = 1;
            length = buffer.getLong();
        }
        else {
            type = buffer.getInt();
            if (image.is64Bit() && buffer.getInt() != 0) throw new IOException("nonzero ELF compression reserved field");
            length = image.is64Bit() ? buffer.getLong() : Integer.toUnsignedLong(buffer.getInt());
            long alignment = image.is64Bit() ? buffer.getLong() : Integer.toUnsignedLong(buffer.getInt());
            if (alignment < 0 || (alignment & (alignment - 1)) != 0) throw new IOException("invalid compressed section alignment");
        }
        if (length < 0 || length > Integer.MAX_VALUE - 8) throw new IOException("decoded DWARF section exceeds Java array limit");
        var output = new ByteArrayOutputStream((int)Math.min(length, 8192));
        byte[] chunk = new byte[8192];
        if (type == 1) {
            var inflater = new Inflater();
            try {
                inflater.setInput(stored, header, stored.length - header);
                while (!inflater.finished()) {
                    int count = inflater.inflate(chunk);
                    if (count == 0 && !inflater.finished()) throw new IOException("incomplete zlib debug section");
                    append(output, chunk, count, length);
                }
                if (inflater.getRemaining() != 0) throw new IOException("trailing zlib debug section data");
            }
            catch (DataFormatException ex) { throw new IOException("invalid zlib debug section", ex); }
            finally { inflater.end(); }
        }
        else if (type == 2) {
            try (var stream = new ZstdInputStream(new ByteArrayInputStream(stored, header, stored.length - header))) {
                for (int count; (count = stream.read(chunk)) != -1;) append(output, chunk, count, length);
            }
        }
        else throw new IOException("unknown ELF compression type " + Integer.toUnsignedString(type));
        if (output.size() != length) throw new IOException("compressed ELF section size mismatch");
        return output.toByteArray();
    }

    private static void append(ByteArrayOutputStream output, byte[] chunk, int count, long expected) throws IOException {
        if (count > expected - output.size()) throw new IOException("compressed ELF data exceeds its declared size");
        output.write(chunk, 0, count);
    }
}
