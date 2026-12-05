package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.UnsignedAddress;

/** Bounded PT_DYNAMIC inventory. No count is inferred from adjacent pointers or relocations. */
final class SectionlessDynamicSymbols {
    private static final int MAX_SYMBOLS = 262144;
    private static final long MAX_READ_BYTES = 128L * 1024 * 1024;
    private static final long GNU_HASH = 0x6ffffef5L;
    private static final long VERSYM = 0x6ffffff0L;
    private static final long VERDEF = 0x6ffffffcL;
    private static final long VERDEFNUM = 0x6ffffffdL;
    private static final long VERNEED = 0x6ffffffeL;
    private static final long VERNEEDNUM = 0x6fffffffL;
    private static final Set<Long> POINTERS = Set.of(4L, 5L, 6L, 34L, GNU_HASH, VERSYM, VERDEF, VERNEED);
    private static final Set<Long> SINGLETONS = Set.of(4L, 5L, 6L, 10L, 11L, 34L,
        GNU_HASH, VERSYM, VERDEF, VERDEFNUM, VERNEED, VERNEEDNUM, MipsDynamicSymbols.DT_MIPS_SYMTABNO);

    private SectionlessDynamicSymbols() {
    }

    record RawSymbol(long value, long size, int info, int other, int section) { }

    record ExtendedSections(ByteBuffer indices, Long mappedAddress) {
        boolean defines(ElfImage image, int symbolIndex, RawSymbol symbol) {
            if (image.sections().isEmpty()) {
                // The original section numbering survives in the dynamic table;
                // the caller verifies the COPY destination against the load map.
                return true;
            }
            long index = Integer.toUnsignedLong(indices.getInt(symbolIndex * 4));
            var section = image.sections().get((int) index);
            return section.type != 0 && section.isAllocated() && symbol.size() <= section.size &&
                Long.compareUnsigned(symbol.value(), section.address) >= 0 &&
                Long.compareUnsigned(symbol.value() - section.address, section.size - symbol.size()) <= 0;
        }
    }

    /** Read the companion of this original dynamic symbol table, with or without section headers. */
    static ExtendedSections extendedSections(ElfImage image, List<RawSymbol> symbols, long symbolAddress,
            Long taggedAddress, BooleanSupplier cancelled) throws IOException {
        long size = symbols.size() * 4L;
        Long mappedAddress = taggedAddress;
        ElfImage.Section companion = null;
        if (!image.sections().isEmpty()) {
            int dynsym = -1;
            for (var section : image.sections()) {
                checkCancelled(cancelled);
                if (section.type == 11 && section.address == symbolAddress) {
                    require(dynsym < 0, "ambiguous extended dynamic symbol table");
                    dynsym = section.originalIndex;
                }
            }
            require(dynsym >= 0, "extended dynamic symbols lack their named symbol table");
            for (var section : image.sections()) {
                checkCancelled(cancelled);
                if (section.type == 18 && section.link == dynsym) {
                    require(companion == null, "duplicate dynamic extended section-index table");
                    companion = section;
                }
            }
            require(companion != null && companion.entrySize == 4 && companion.size == size &&
                companion.info == 0 && (companion.flags & 0x800) == 0, "invalid dynamic extended section-index table");
            if (taggedAddress != null) {
                require(companion.isAllocated() && companion.address == taggedAddress,
                    "dynamic extended section-index tag and section disagree");
            }
            if (companion.isAllocated()) mappedAddress = companion.address;
        }
        require(companion != null || mappedAddress != null, "missing dynamic extended section-index table");
        ByteBuffer indices;
        if (mappedAddress != null) {
            try (Reader reader = new Reader(image, cancelled)) {
                if (companion != null) {
                    require(reader.locate(mappedAddress, size) == companion.offset,
                        "dynamic extended section-index file mapping disagrees");
                }
                indices = reader.buffer(mappedAddress, size);
                reader.verify();
            }
        }
        else {
            indices = ByteBuffer.wrap(image.sectionData(companion)).order(image.byteOrder());
        }
        for (int index = 0; index < symbols.size(); index++) {
            checkCancelled(cancelled);
            long escaped = Integer.toUnsignedLong(indices.getInt(index * 4));
            require(symbols.get(index).section() == 0xffff
                ? escaped >= 0xff00 && (image.sections().isEmpty() || escaped < image.sections().size())
                : escaped == 0, "invalid dynamic extended section index for relocation symbol");
        }
        return new ExtendedSections(indices, mappedAddress);
    }

    /** Original records for relocation qualification; never remap symbol indices. */
    static List<RawSymbol> originalRecords(ElfImage image, BooleanSupplier cancelled) throws IOException {
        ElfImage.Segment dynamic = null;
        for (var segment : image.segments()) {
            checkCancelled(cancelled);
            if (segment.type == 2) {
                require(dynamic == null, "multiple PT_DYNAMIC inventories"); dynamic = segment;
            }
        }
        require(dynamic != null, "symbolic relocation has no PT_DYNAMIC");
        try (Reader reader = new Reader(image, cancelled)) {
            var tags = tags(reader, dynamic);
            int width = image.is64Bit() ? 24 : 16;
            require(tags.containsKey(6L) && tags.containsKey(11L) && tags.get(11L) == width,
                "invalid dynamic symbol record metadata");
            int count = count(reader, tags, true);
            var data = reader.buffer(tags.get(6L), (long) count * width);
            var records = new ArrayList<RawSymbol>();
            for (int index = 0; index < count; index++) {
                checkCancelled(cancelled);
                int at = index * width;
                int info = Byte.toUnsignedInt(data.get(at + (image.is64Bit() ? 4 : 12)));
                int other = Byte.toUnsignedInt(data.get(at + (image.is64Bit() ? 5 : 13)));
                int section = Short.toUnsignedInt(data.getShort(at + (image.is64Bit() ? 6 : 14)));
                long value = image.is64Bit() ? data.getLong(at + 8) : Integer.toUnsignedLong(data.getInt(at + 4));
                long size = image.is64Bit() ? data.getLong(at + 16) : Integer.toUnsignedLong(data.getInt(at + 8));
                require(size >= 0, "dynamic symbol size exceeds the supported byte count");
                records.add(new RawSymbol(value, size, info, other, section));
            }
            reader.verify();
            return List.copyOf(records);
        }
    }

    static DynamicSymbolMirror.Input read(ElfImage image, BooleanSupplier cancelled) throws IOException {
        checkCancelled(cancelled);
        ElfImage.Segment dynamic = null;
        for (var segment : image.segments()) {
            checkCancelled(cancelled);
            if (segment.type == 2) {
                require(dynamic == null, "multiple PT_DYNAMIC inventories");
                dynamic = segment;
            }
        }
        if (dynamic == null) {
            return null;
        }
        try (Reader reader = new Reader(image, cancelled)) {
            var tags = tags(reader, dynamic);
            int width = image.is64Bit() ? 24 : 16;
            require(tags.keySet().containsAll(Set.of(5L, 6L, 10L, 11L)) && tags.get(11L) == width &&
                tags.get(10L) > 0 && tags.get(10L) <= ElfImage.MAX_NAME_TABLE_BYTES,
                "unsupported PT_DYNAMIC symbol/string framing");
            int count = count(reader, tags);
            byte[] records = reader.bytes(tags.get(6L), (long) count * width);
            byte[] names = reader.bytes(tags.get(5L), tags.get(10L));
            ByteBuffer rows = ByteBuffer.wrap(records).order(image.byteOrder());
            ByteBuffer originalIndices = tags.containsKey(34L) ? reader.buffer(tags.get(34L), count * 4L) : null;
            ByteBuffer indices = ByteBuffer.allocate(count * 4).order(image.byteOrder());
            boolean hasExtended = false;
            int locals = 0;
            boolean nonlocal = false;
            for (int index = 0; index < count; index++) {
                checkCancelled(cancelled);
                int offset = index * width;
                int info = Byte.toUnsignedInt(records[offset + (image.is64Bit() ? 4 : 12)]);
                boolean local = (info >>> 4) == 0;
                require(!local || !nonlocal, "PT_DYNAMIC local symbol follows a nonlocal symbol");
                if (local) {
                    locals++;
                }
                nonlocal |= !local;
                int field = offset + (image.is64Bit() ? 6 : 14);
                int section = Short.toUnsignedInt(rows.getShort(field));
                long escaped = originalIndices == null ? 0 : Integer.toUnsignedLong(originalIndices.getInt(index * 4));
                require(section == 0xffff ? escaped > 0 : escaped == 0,
                    "invalid PT_DYNAMIC extended section index");
                require(section == 0 || (info & 15) != 6,
                    "defined PT_DYNAMIC TLS symbol requires a TLS-relative allocation policy");
                if (section == 0 || section == 0xfff1 || section == 0xfff2) {
                    continue;
                }
                require(section < 0xff00 || section == 0xffff, "unsupported PT_DYNAMIC reserved section index");
                long value = image.is64Bit() ? rows.getLong(offset + 8) : Integer.toUnsignedLong(rows.getInt(offset + 4));
                long size = image.is64Bit() ? rows.getLong(offset + 16) : Integer.toUnsignedLong(rows.getInt(offset + 8));
                long address = Arm32SymbolValues.allocationAddress(image, info & 15, value);
                int allocation = reader.definition(address, size);
                if (allocation >= 0xff00) {
                    rows.putShort(field, (short) 0xffff);
                    indices.putInt(index * 4, allocation);
                    hasExtended = true;
                }
                else {
                    rows.putShort(field, (short) allocation);
                }
            }
            byte[] versions = tags.containsKey(VERSYM) ? reader.bytes(tags.get(VERSYM), count * 2L) : null;
            require(tags.containsKey(VERDEF) == tags.containsKey(VERDEFNUM), "incomplete PT_DYNAMIC version-table pair");
            byte[] definitions = null;
            long definitionCount = 0;
            if (tags.containsKey(VERDEF)) {
                require(versions != null, "PT_DYNAMIC definitions lack symbol versions");
                definitionCount = tags.get(VERDEFNUM);
                definitions = versionExtent(reader, tags.get(VERDEF), definitionCount, false);
            }
            require(tags.containsKey(VERNEED) == tags.containsKey(VERNEEDNUM), "incomplete PT_DYNAMIC version-requirement pair");
            byte[] requirements = null;
            long requirementCount = 0;
            if (tags.containsKey(VERNEED)) {
                require(versions != null, "PT_DYNAMIC requirements lack symbol versions");
                requirementCount = tags.get(VERNEEDNUM);
                requirements = versionExtent(reader, tags.get(VERNEED), requirementCount, true);
            }
            reader.verify();
            return new DynamicSymbolMirror.Input(locals, records, names, hasExtended ? indices.array() : null,
                versions, definitions, definitionCount, requirements, requirementCount, reader.allocations.size() + 1);
        }
    }

    private static Map<Long, Long> tags(Reader reader, ElfImage.Segment dynamic) throws IOException {
        int width = reader.image.is64Bit() ? 16 : 8;
        require(dynamic.fileSize >= width && dynamic.fileSize <= ElfImage.MAX_NAME_TABLE_BYTES &&
            dynamic.fileSize % width == 0, "unsupported PT_DYNAMIC framing");
        require(reader.locate(dynamic.virtualAddress, dynamic.fileSize) == dynamic.offset,
            "PT_DYNAMIC file and virtual mappings disagree");
        ByteBuffer bytes = reader.buffer(dynamic.virtualAddress, dynamic.fileSize);
        Map<Long, Long> tags = new HashMap<>();
        for (int at = 0; at < bytes.limit(); at += width) {
            checkCancelled(reader.cancelled);
            long tag = reader.image.is64Bit() ? bytes.getLong(at) : Integer.toUnsignedLong(bytes.getInt(at));
            long value = reader.image.is64Bit() ? bytes.getLong(at + 8) : Integer.toUnsignedLong(bytes.getInt(at + 4));
            if (tag == 0) {
                return tags;
            }
            if (SINGLETONS.contains(tag)) {
                require((POINTERS.contains(tag) || value >= 0) && tags.putIfAbsent(tag, value) == null, "invalid or duplicate PT_DYNAMIC metadata tag");
            }
        }
        throw new IllegalArgumentException("unterminated PT_DYNAMIC inventory");
    }

    private static int count(Reader reader, Map<Long, Long> tags) throws IOException {
        return count(reader, tags, false);
    }

    private static int count(Reader reader, Map<Long, Long> tags, boolean named) throws IOException {
        List<Long> counts = new ArrayList<>();
        if (named) {
            boolean seen = false;
            for (var section : reader.image.sections()) {
                checkCancelled(reader.cancelled);
                if (section.type != 11) continue;
                require(!seen, "multiple dynamic symbol sections"); seen = true;
                long width = reader.image.is64Bit() ? 24 : 16;
                require(section.address == tags.get(6L) && section.entrySize == width &&
                    section.size > 0 && section.size % width == 0 && section.size / width <= MAX_SYMBOLS &&
                    (section.flags & 0x802) == 2 && reader.locate(section.address, section.size) == section.offset,
                    "dynamic symbol section and tags disagree");
                counts.add(section.size / width);
            }
        }
        if (tags.containsKey(4L)) {
            long address = tags.get(4L);
            ByteBuffer header = reader.buffer(address, 8);
            long buckets = Integer.toUnsignedLong(header.getInt(0));
            long count = Integer.toUnsignedLong(header.getInt(4));
            require(buckets > 0 && buckets <= MAX_SYMBOLS && count > 0 && count <= MAX_SYMBOLS,
                "PT_DYNAMIC SysV hash exceeds limits");
            ByteBuffer values = reader.buffer(UnsignedAddress.addOffset(address, 8), (buckets + count) * 4);
            while (values.hasRemaining()) {
                checkCancelled(reader.cancelled);
                require(Integer.toUnsignedLong(values.getInt()) < count, "PT_DYNAMIC SysV hash index exceeds count");
            }
            counts.add(count);
        }
        Long mips = MipsDynamicSymbols.count(reader.image, tags);
        if (mips != null) {
            counts.add(mips);
        }
        if (tags.containsKey(GNU_HASH)) {
            // Variable-length version tables share this reader's I/O budget.
            // In that path read only proven chain words so unused lookahead
            // cannot make a previously admissible table exceed the budget.
            boolean allowLookahead = named || !(tags.containsKey(VERDEF) || tags.containsKey(VERNEED));
            long independentCount = counts.isEmpty() ? 0 : counts.getFirst();
            long gnu = gnuCount(reader, tags.get(GNU_HASH), independentCount, allowLookahead);
            if (gnu != 0) {
                counts.add(gnu);
            }
        }
        require(!counts.isEmpty(), "complete PT_DYNAMIC symbol count unavailable; empty GNU hash is not a count");
        long count = counts.getFirst();
        require(count > 0 && count <= MAX_SYMBOLS, "PT_DYNAMIC symbol count exceeds limits");
        for (long observed : counts) {
            require(count == observed, "PT_DYNAMIC symbol count sources disagree");
        }
        return (int) count;
    }

    private static long gnuCount(Reader reader, long address, long independentCount,
            boolean allowLookahead) throws IOException {
        ByteBuffer header = reader.buffer(address, 16);
        long bucketCount = Integer.toUnsignedLong(header.getInt(0));
        long first = Integer.toUnsignedLong(header.getInt(4));
        long bloom = Integer.toUnsignedLong(header.getInt(8));
        long shift = Integer.toUnsignedLong(header.getInt(12));
        require(bucketCount > 0 && bucketCount <= MAX_SYMBOLS && first > 0 && first <= MAX_SYMBOLS &&
            bloom > 0 && bloom <= MAX_SYMBOLS && (bloom & (bloom - 1)) == 0 && shift < 32,
            "unsupported PT_DYNAMIC GNU hash framing");
        long bloomSize = bloom * (reader.image.is64Bit() ? 8 : 4);
        long bucketsAddress = UnsignedAddress.addOffset(address, 16 + bloomSize);
        reader.locate(address, 16 + bloomSize); // Prove the complete header/bloom extent exists.
        ByteBuffer buckets = reader.buffer(bucketsAddress, bucketCount * 4);
        List<Long> starts = new ArrayList<>();
        while (buckets.hasRemaining()) {
            checkCancelled(reader.cancelled);
            long start = Integer.toUnsignedLong(buckets.getInt());
            if (start != 0) {
                require(start >= first && start < MAX_SYMBOLS, "GNU bucket outside symbol bounds");
                starts.add(start);
            }
        }
        if (starts.isEmpty()) {
            return 0;
        }
        starts.sort(Long::compare);
        long cursor = first;
        long lastStart = starts.getLast();
        long requiredEnd = Math.max(lastStart + 1, independentCount);
        ByteBuffer words = ByteBuffer.allocate(0);
        long chains = UnsignedAddress.addOffset(bucketsAddress, bucketCount * 4);
        for (long start : starts) {
            checkCancelled(reader.cancelled);
            require(start == cursor, "PT_DYNAMIC GNU chains overlap or leave a gap");
            while (true) {
                checkCancelled(reader.cancelled);
                require(cursor < MAX_SYMBOLS, "PT_DYNAMIC GNU chain exceeds symbol budget");
                if (!words.hasRemaining()) {
                    // A count from another table bounds a valid chain. The
                    // terminal bits below still determine the GNU count itself.
                    long wanted = Math.max(1, requiredEnd - cursor);
                    if (allowLookahead && cursor > lastStart) {
                        wanted = Math.max(wanted, cursor - lastStart + 1);
                    }
                    long wordCount = Math.min(Math.min(wanted, 4096), MAX_SYMBOLS - cursor);
                    words = reader.chainWindow(UnsignedAddress.addOffset(chains, (cursor - first) * 4), wordCount);
                }
                int value = words.getInt();
                cursor++;
                if ((value & 1) != 0) {
                    break;
                }
            }
        }
        return cursor;
    }

    /** Determine only a bounded extent here; shared decoding validates names and semantics. */
    private static byte[] versionExtent(Reader reader, long address, long count, boolean requirements) throws IOException {
        int headerWidth = requirements ? 16 : 20;
        int auxiliaryWidth = requirements ? 16 : 8;
        int countOffset = requirements ? 2 : 6;
        int auxiliaryOffset = requirements ? 8 : 12;
        int nextOffset = requirements ? 12 : 16;
        require(count > 0 && count <= MAX_SYMBOLS, "PT_DYNAMIC version-table count exceeds limits");
        long cursor = 0;
        long end = 0;
        long totalAux = 0;
        for (long index = 0; index < count; index++) {
            checkCancelled(reader.cancelled);
            require(cursor <= ElfImage.MAX_TABLE_BYTES - headerWidth, "PT_DYNAMIC version-table extent exceeds limits");
            ByteBuffer header = reader.buffer(UnsignedAddress.addOffset(address, cursor), headerWidth);
            int members = Short.toUnsignedInt(header.getShort(countOffset));
            long auxiliary = Integer.toUnsignedLong(header.getInt(auxiliaryOffset));
            long next = Integer.toUnsignedLong(header.getInt(nextOffset));
            require(members > 0 && (totalAux += members) <= MAX_SYMBOLS && auxiliary >= headerWidth &&
                auxiliary <= ElfImage.MAX_TABLE_BYTES - cursor - auxiliaryWidth &&
                (index + 1 == count) == (next == 0), "invalid PT_DYNAMIC version-table chain");
            long aux = cursor + auxiliary;
            long boundary = next == 0 ? ElfImage.MAX_TABLE_BYTES : add(cursor, next);
            require(boundary <= ElfImage.MAX_TABLE_BYTES && boundary >= aux + auxiliaryWidth,
                "PT_DYNAMIC version-table chain overlaps");
            for (int member = 0; member < members; member++) {
                checkCancelled(reader.cancelled);
                require(aux <= boundary - auxiliaryWidth, "PT_DYNAMIC version auxiliary exceeds table");
                ByteBuffer row = reader.buffer(UnsignedAddress.addOffset(address, aux), auxiliaryWidth);
                long following = Integer.toUnsignedLong(row.getInt(auxiliaryWidth - 4));
                require((member + 1 == members) == (following == 0), "invalid PT_DYNAMIC version auxiliary count");
                end = Math.max(end, aux + auxiliaryWidth);
                if (following != 0) {
                    require(following >= auxiliaryWidth && following <= boundary - aux - auxiliaryWidth,
                        "invalid PT_DYNAMIC version auxiliary chain");
                    aux += following;
                }
            }
            if (next != 0) {
                cursor += next;
            }
        }
        return reader.bytes(address, end);
    }

    private static final class Reader implements AutoCloseable {
        private final ElfImage image;
        private final BooleanSupplier cancelled;
        private final List<ElfLoadAllocations.Allocation> allocations;
        private final FileChannel channel;
        private long comparisons;
        private long bytesRead;

        private Reader(ElfImage image, BooleanSupplier cancelled) throws IOException {
            this.image = image;
            this.cancelled = cancelled;
            allocations = ElfLoadAllocations.read(image, cancelled);
            channel = FileChannel.open(image.sourcePath(), StandardOpenOption.READ);
            try {
                verify();
            }
            catch (IOException | RuntimeException failure) {
                channel.close();
                throw failure;
            }
        }

        private void comparison() {
            checkCancelled(cancelled);
            require(++comparisons <= 16L * 1024 * 1024, "PT_DYNAMIC allocation comparison budget exceeded");
        }

        private record Mapping(long offset, long available) { }

        private long locate(long address, long size) {
            return mapping(address, size, size).offset();
        }

        // Validate the required bytes and bound optional lookahead at the first
        // change of mapping. A following load may overlap only the lookahead.
        private Mapping mapping(long address, long size, long available) {
            require(size <= ElfImage.MAX_TABLE_BYTES && UnsignedAddress.fitsObject(address, size, image.is64Bit() ? 8 : 4),
                "unsupported PT_DYNAMIC virtual read extent");
            ElfLoadAllocations.Allocation selected = null;
            for (var allocation : allocations) {
                comparison();
                var section = allocation.section();
                if (UnsignedAddress.overlaps(address, size, section.address, section.size)) {
                    require(selected == null, "ambiguous PT_DYNAMIC load mapping");
                    selected = allocation;
                }
                else if (available > size && UnsignedAddress.overlaps(address, available, section.address, section.size)) {
                    available = section.address - address;
                }
            }
            require(selected != null && UnsignedAddress.contains(selected.section().address, selected.fileSize(), address, size),
                "PT_DYNAMIC metadata is not uniquely file backed");
            long delta = address - selected.section().address;
            return new Mapping(add(selected.section().offset, delta), Math.min(available, selected.fileSize() - delta));
        }

        private byte[] bytes(long address, long size) throws IOException {
            return readAt(locate(address, size), size);
        }

        private ByteBuffer chainWindow(long address, long wordCount) throws IOException {
            var mapped = mapping(address, 4, wordCount * 4);
            long size = Math.min(mapped.available(), MAX_READ_BYTES - bytesRead) / 4 * 4;
            require(size >= 4, "PT_DYNAMIC read budget exceeded");
            return ByteBuffer.wrap(readAt(mapped.offset(), size)).order(image.byteOrder());
        }

        private byte[] readAt(long offset, long size) throws IOException {
            require(size <= MAX_READ_BYTES - bytesRead, "PT_DYNAMIC read budget exceeded");
            bytesRead += size;
            ByteBuffer bytes = ByteBuffer.allocate((int) size);
            while (bytes.hasRemaining()) {
                checkCancelled(cancelled);
                // Bound each I/O operation, including large string/definition reads.
                int limit = bytes.limit();
                bytes.limit(Math.min(limit, bytes.position() + 65536));
                int read = channel.read(bytes, offset + bytes.position());
                bytes.limit(limit);
                if (read <= 0) {
                    throw new IOException("PT_DYNAMIC source ended or stopped making progress");
                }
            }
            return bytes.array();
        }

        private ByteBuffer buffer(long address, long size) throws IOException {
            return ByteBuffer.wrap(bytes(address, size)).order(image.byteOrder());
        }

        private int definition(long address, long size) {
            require(size >= 0 && (size == 0 || UnsignedAddress.fitsObject(address, size, image.is64Bit() ? 8 : 4)),
                "PT_DYNAMIC definition exceeds its address or size bounds");
            int selected = 0;
            for (var allocation : allocations) {
                comparison();
                var section = allocation.section();
                long occupied = size == 0 ? 1 : size;
                if (UnsignedAddress.overlaps(address, occupied, section.address, section.size)) {
                    require(selected == 0, "PT_DYNAMIC definition has overlapping load allocations");
                    require(UnsignedAddress.contains(section.address, section.size, address, occupied),
                        "PT_DYNAMIC definition crosses load allocations");
                    selected = section.originalIndex;
                }
            }
            // A zero-sized end marker may describe the exact end of an allocation.
            if (selected == 0 && size == 0) {
                for (var allocation : allocations) {
                    comparison();
                    var section = allocation.section();
                    if (Long.compareUnsigned(address, section.address) > 0 && address - section.address == section.size) {
                        require(selected == 0, "PT_DYNAMIC end marker has ambiguous allocations");
                        selected = section.originalIndex;
                    }
                }
            }
            require(selected != 0, "PT_DYNAMIC definition has no complete load allocation");
            return selected;
        }

        private void verify() throws IOException {
            checkCancelled(cancelled);
            image.requireUnchanged(channel);
        }

        @Override
        public void close() throws IOException {
            channel.close();
        }
    }

    private static long add(long value, long increment) {
        require(value >= 0 && increment >= 0 && increment <= Long.MAX_VALUE - value,
            "PT_DYNAMIC address/extent overflows supported range");
        return value + increment;
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("PT_DYNAMIC symbol inventory cancelled");
        }
    }
}
