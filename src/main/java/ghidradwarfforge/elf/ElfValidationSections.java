package ghidradwarfforge.elf;

import io.airlift.compress.MalformedInputException;
import io.airlift.compress.zstd.ZstdDecompressor;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

/**
 * Acquire sections for the independent checker. Each stored, decoded or joined buffer is
 * limited to 64 MiB. Together they may consume up to 256 MiB or one quarter of the Java
 * heap, whichever is smaller. These limits apply to section buffers during one check.
 */
public final class ElfValidationSections {
    private static final Set<String> CONSUMED = Set.of(".debug_abbrev", ".debug_addr", ".debug_aranges",
        ".debug_frame", ".debug_info", ".debug_line", ".debug_line_str", ".debug_loc", ".debug_loclists",
        ".debug_ranges", ".debug_rnglists", ".debug_str", ".debug_str_offsets", ".debug_types", ".eh_frame");

    private ElfValidationSections() {}

    /**
     * A relocated debug field. A variable-length field, such as a RISC-V ULEB128 difference, keeps its
     * span for overlap checks but has no fixed-width value, so fixed-width reads refuse it.
     */
    public record Relocation(long value, int symbolSection, int width, boolean relative, boolean unresolved,
            boolean variableLength) {
        public Relocation(long value, int symbolSection, int width) {
            this(value, symbolSection, width, false, false);
        }

        public Relocation(long value, int symbolSection, int width, boolean relative, boolean unresolved) {
            this(value, symbolSection, width, relative, unresolved, false);
        }

        /** A variable-length field the linker rewrote in place. */
        public static Relocation variableLength(int width) {
            return new Relocation(0, 0, width, false, false, true);
        }
    }
    public record Fragment(int sectionIndex, int groupIndex, int start, int end, long address) {}
    public record Contents(Map<String, byte[]> sections, Map<String, NavigableMap<Integer, Relocation>> relocations,
            Map<String, NavigableMap<Integer, Fragment>> fragments) {}

    public static Contents read(ElfImage image) throws IOException {
        return read(image, ElfImage.MAX_TABLE_BYTES,
            Math.min(4L * ElfImage.MAX_TABLE_BYTES, Runtime.getRuntime().maxMemory() / 4));
    }

    static Contents read(ElfImage image, int sectionLimit, long totalLimit) throws IOException {
        checkHeader(image);
        try (var file = FileChannel.open(image.sourcePath(), StandardOpenOption.READ)) {
            image.requireUnchanged(file);
            var buffers = new SectionBuffers(image, file, sectionLimit, totalLimit);
            var contributions = new ElfDebugContributions(image, buffers);
            for (var section : image.sections()) {
                if (section.isInactive()) continue;
                String name = section.name;
                boolean gnu = name.startsWith(".zdebug_");
                if (gnu) name = ".debug_" + name.substring(8);
                if (name.startsWith(".debug_") || name.equals(".eh_frame")) contributions.checkName(section.originalIndex, name);
                if (!CONSUMED.contains(name)) continue;
                byte[] stored = buffers.read(section);
                byte[] plain = decode(image, section, gnu, stored, buffers);
                contributions.add(section, name, plain);
            }
            Map<String, NavigableMap<Integer, Relocation>> relocations = image.type() == 1 ?
                ElfDebugRelocations.read(image, buffers, contributions) : Map.of();
            image.requireUnchanged(file);
            return new Contents(contributions.bytes(), relocations, contributions.fragments());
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

    /** Cumulative stored, decompressed and joined section bytes for a single validation. */
    static final class SectionBuffers {
        private final ElfImage image;
        private final FileChannel file;
        private final int sectionLimit;
        private long remaining;

        SectionBuffers(ElfImage image, FileChannel file, int sectionLimit, long totalLimit) {
            this.image = image;
            this.file = file;
            this.sectionLimit = sectionLimit;
            this.remaining = totalLimit;
        }

        int reserve(long size, String description) throws IOException {
            if (size < 0 || size > sectionLimit) {
                throw new IOException(description + " exceeds checker section limit of " + sectionLimit + " bytes");
            }
            if (size > remaining) throw new IOException(description + " exceeds aggregate checker section buffer limit");
            remaining -= size;
            return (int)size;
        }

        byte[] read(ElfImage.Section section) throws IOException {
            if (section.isInactive() || section.type == ElfImage.SHT_NOBITS) return new byte[0];
            String description = "ELF section " + section.name;
            reserve(section.size, description);
            return image.readRange(file, section.offset, section.size, sectionLimit, description);
        }
    }

    private static byte[] decode(ElfImage image, ElfImage.Section section, boolean gnu, byte[] stored,
            SectionBuffers buffers) throws IOException {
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
        if (type != 1 && type != 2) throw new IOException("unknown ELF compression type " + Integer.toUnsignedString(type));
        byte[] output = new byte[buffers.reserve(length, "decoded section " + section.name)];
        int count = 0;
        if (type == 1) {
            var inflater = new Inflater();
            try {
                inflater.setInput(stored, header, stored.length - header);
                byte[] overflow = new byte[1];
                while (!inflater.finished()) {
                    int produced;
                    if (count == output.length) {
                        produced = inflater.inflate(overflow);
                        if (produced != 0) throw new IOException("compressed ELF data exceeds its declared size");
                    }
                    else produced = inflater.inflate(output, count, output.length - count);
                    if (produced == 0 && !inflater.finished()) throw new IOException("incomplete zlib debug section");
                    count += produced;
                }
                if (inflater.getRemaining() != 0) throw new IOException("trailing zlib debug section data");
            }
            catch (DataFormatException ex) { throw new IOException("invalid zlib debug section", ex); }
            finally { inflater.end(); }
        }
        else {
            if (stored.length == header) throw new IOException("missing zstd debug section frame");
            // The decoder skips input validation for a zero-capacity output buffer.
            byte[] destination = output.length == 0 ? new byte[1] : output;
            try {
                count = new ZstdDecompressor().decompress(stored, header, stored.length - header,
                    destination, 0, destination.length);
            }
            catch (MalformedInputException ex) {
                throw new IOException("invalid zstd debug section: " + ex.getMessage(), ex);
            }
        }
        if (count != output.length) throw new IOException("compressed ELF section size mismatch");
        return output;
    }
}
