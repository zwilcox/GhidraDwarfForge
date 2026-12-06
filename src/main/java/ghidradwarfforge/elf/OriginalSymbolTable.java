package ghidradwarfforge.elf;

import static ghidradwarfforge.elf.ElfImage.SHN_LORESERVE;
import static ghidradwarfforge.elf.ElfImage.SHN_XINDEX;
import static ghidradwarfforge.elf.ElfImage.SHT_STRTAB;
import static ghidradwarfforge.elf.ElfImage.SHT_SYMTAB;
import static ghidradwarfforge.elf.ElfImage.SHT_SYMTAB_SHNDX;

import ghidradwarfforge.elf.ElfImage.Section;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/** Validated ELF symbol records, strings and extended section indices before local symbols are added. */
record OriginalSymbolTable(Section table, Section strings, Section indices, int count, int locals,
        byte[] records, byte[] names, byte[] extended, Set<ByteBuffer> existingNames, boolean synthesized) {
    static final int MAX_SYMBOLS = 262144;

    enum OriginalObjectMatch { ABSENT, MATCH, CONFLICT }

    /** Compare requested identities with the exact static inventory (or its dynamic mirror). */
    static Map<String, OriginalObjectMatch> originalObjectMatches(ElfImage image,
            List<ElfLocalObjectSymbol> objects, BooleanSupplier cancelled) throws IOException {
        var result = new HashMap<String, OriginalObjectMatch>();
        var wanted = new HashMap<ByteBuffer, ElfLocalObjectSymbol>();
        for (var object : objects) {
            result.put(object.name(), OriginalObjectMatch.ABSENT);
            wanted.put(ByteBuffer.wrap(object.name().getBytes(StandardCharsets.UTF_8)), object);
        }
        int width = image.is64Bit() ? 24 : 16;
        var input = read(image, image.sections(), width, cancelled);
        var existing = new HashSet<ByteBuffer>();
        if (input != null) {
            matchObjects(image, input.records(), input.names(), input.extended(), wanted, result, cancelled);
            existing.addAll(input.existingNames());
        }
        if (input != null && !input.synthesized()) {
            var dynamic = DynamicSymbolMirror.read(image, cancelled);
            if (dynamic != null) {
                matchObjects(image, dynamic.records(), dynamic.names(), dynamic.indices(), wanted, result, cancelled);
                existing.addAll(dynamic.existingNames());
            }
        }
        for (var entry : wanted.entrySet()) {
            if (existing.contains(entry.getKey()) && result.get(entry.getValue().name()) == OriginalObjectMatch.ABSENT) {
                result.put(entry.getValue().name(), OriginalObjectMatch.CONFLICT);
            }
        }
        return Map.copyOf(result);
    }

    private static void matchObjects(ElfImage image, byte[] records, byte[] names, byte[] extended,
            Map<ByteBuffer, ElfLocalObjectSymbol> wanted, Map<String, OriginalObjectMatch> result,
            BooleanSupplier cancelled) {
        int width = image.is64Bit() ? 24 : 16;
        var rows = ByteBuffer.wrap(records).order(image.byteOrder());
        var indices = extended == null ? null : ByteBuffer.wrap(extended).order(image.byteOrder());
        var decoded = new HashMap<Integer, ElfLocalObjectSymbol>();
        for (int index = 0; index < records.length / width; index++) {
            checkCancelled(cancelled);
            int at = index * width, start = rows.getInt(at);
            // Bounds and framing were validated by read/DynamicSymbolMirror.
            // Cache repeated offsets to preserve that reader's aggregate name bound.
            if (!decoded.containsKey(start)) {
                int end = start;
                while (names[end] != 0) {
                    if ((end & 1023) == 0) checkCancelled(cancelled);
                    end++;
                }
                decoded.put(start, wanted.get(ByteBuffer.wrap(names, start, end - start)));
            }
            var object = decoded.get(start);
            if (object == null) continue;
            int type = Byte.toUnsignedInt(records[at + (image.is64Bit() ? 4 : 12)]) & 15;
            long section = Short.toUnsignedInt(rows.getShort(at + (image.is64Bit() ? 6 : 14)));
            if (section == SHN_XINDEX) section = Integer.toUnsignedLong(indices.getInt(index * 4));
            long value = image.is64Bit() ? rows.getLong(at + 8) : Integer.toUnsignedLong(rows.getInt(at + 4));
            long size = image.is64Bit() ? rows.getLong(at + 16) : Integer.toUnsignedLong(rows.getInt(at + 8));
            boolean equal = type == 1 && value == object.value() && size == object.size() && section == object.sectionIndex();
            result.merge(object.name(), equal ? OriginalObjectMatch.MATCH : OriginalObjectMatch.CONFLICT,
                (old, current) -> old == OriginalObjectMatch.CONFLICT ? old : current);
        }
    }

    /** Read only the symbol metadata needed for a lossless local insertion. */
    static OriginalSymbolTable read(ElfImage image, List<Section> sections,
            int width, BooleanSupplier cancelled) throws IOException {
        Section table = null;
        for (Section section : sections) {
            checkCancelled(cancelled);
            if (section.type == SHT_SYMTAB) {
                if (table != null) {
                    throw new IllegalArgumentException("multiple static symbol tables cannot be merged");
                }
                table = section;
            }
        }
        if (table == null) {
            for (Section section : sections) {
                if (section.name.equals(".symtab") || section.name.equals(".strtab") ||
                        section.name.equals(".symtab_shndx")) {
                    throw new IllegalArgumentException("local function symbols conflict with existing sections");
                }
            }
            DynamicSymbolMirror.Snapshot mirror = DynamicSymbolMirror.read(image, cancelled);
            if (mirror == null) {
                return null;
            }
            return new OriginalSymbolTable(null, null, null, mirror.records().length / width,
                mirror.locals(), mirror.records(), mirror.names(), mirror.indices(),
                mirror.existingNames(), true);
        }
        int tableIndex = sections.indexOf(table);
        if (table.entrySize != width || table.size < width || table.size % width != 0 ||
                table.size / width > MAX_SYMBOLS || table.info < 1 || table.info > table.size / width ||
                table.flags != 0 || table.address != 0 || table.link <= 0 || table.link >= image.sections().size()) {
            throw new IllegalArgumentException("unsupported static symbol table metadata");
        }
        Section strings = sections.get((int) table.link);
        if (strings.type != SHT_STRTAB || strings.flags != 0 || strings.address != 0 ||
                strings.size < 1 || strings.size > ElfImage.MAX_NAME_TABLE_BYTES ||
                strings.offset != image.sections().get((int) table.link).offset) {
            throw new IllegalArgumentException("unsupported static symbol string table");
        }
        int count = (int) (table.size / width);
        Section indices = null;
        for (Section section : sections) {
            checkCancelled(cancelled);
            if (section.link != tableIndex) {
                continue;
            }
            if (section.type != SHT_SYMTAB_SHNDX || indices != null || section.flags != 0 ||
                    section.address != 0 || section.entrySize != 4 || section.info != 0 || section.size != count * 4L) {
                throw new IllegalArgumentException("unsupported dependent symbol-index section: " + section.name);
            }
            indices = section;
        }
        byte[] records = image.sectionData(table);
        byte[] names = image.sectionData(strings);
        byte[] extended = indices == null ? null : image.sectionData(indices);
        ByteBuffer values = ByteBuffer.wrap(records).order(image.byteOrder());
        ByteBuffer extra = extended == null ? null : ByteBuffer.wrap(extended).order(image.byteOrder());
        if (names[0] != 0 || names[names.length - 1] != 0) {
            throw new IllegalArgumentException("static symbol strings lack boundary terminators");
        }
        for (int i = 0; i < width; i++) {
            if (records[i] != 0) {
                throw new IllegalArgumentException("static null symbol is not zero");
            }
        }
        Map<Integer, ByteBuffer> decoded = new HashMap<>();
        Set<ByteBuffer> existingNames = new HashSet<>();
        long nameBytes = 0;
        for (int index = 0; index < count; index++) {
            checkCancelled(cancelled);
            int record = index * width;
            long name = Integer.toUnsignedLong(values.getInt(record));
            int info = Byte.toUnsignedInt(records[record + (image.is64Bit() ? 4 : 12)]);
            int section = Short.toUnsignedInt(values.getShort(record + (image.is64Bit() ? 6 : 14)));
            if (((info >>> 4) == 0) != (index < table.info) || name >= names.length ||
                    (section < SHN_LORESERVE && section >= image.sections().size())) {
                throw new IllegalArgumentException("invalid static symbol name, binding order or section");
            }
            long extendedIndex = extra == null ? 0 : Integer.toUnsignedLong(extra.getInt(index * 4));
            if (section == SHN_XINDEX ? extra == null || extendedIndex == 0 || extendedIndex >= image.sections().size()
                    : extendedIndex != 0) {
                throw new IllegalArgumentException("invalid extended static symbol index");
            }
            int nameIndex = (int) name;
            ByteBuffer key = decoded.get(nameIndex);
            if (key == null) {
                int end = nameIndex;
                while (end < names.length && names[end] != 0 && end - nameIndex <= ElfImage.MAX_NAME_BYTES) {
                    if ((end & 1023) == 0) {
                        checkCancelled(cancelled);
                    }
                    end++;
                }
                if (end == names.length || end - nameIndex > ElfImage.MAX_NAME_BYTES ||
                        (nameBytes += end - nameIndex) > ElfImage.MAX_NAME_TABLE_BYTES) {
                    throw new IllegalArgumentException("static symbol names exceed supported bounds");
                }
                // ELF names are bytes, not necessarily UTF-8. Compare exact bytes
                // without replacing malformed sequences or claiming a source encoding.
                key = ByteBuffer.wrap(names, nameIndex, end - nameIndex).asReadOnlyBuffer();
                decoded.put(nameIndex, key);
                existingNames.add(key);
            }
        }
        return new OriginalSymbolTable(table, strings, indices, count, (int) table.info,
            records, names, extended, existingNames, false);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("ELF sidecar publication cancelled");
        }
    }
}
