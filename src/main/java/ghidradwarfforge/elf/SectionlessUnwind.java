package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.unwind.OriginalFrameRanges;

/** Exposes original, table-proven unwind records; never creates call-frame instructions. */
final class SectionlessUnwind {
    private static final long PT_GNU_EH_FRAME = 0x6474e550L;
    private static final int MAX_RECORDS = 262144;

    record Discovery(ElfImage.Section section, Map<Long, Long> initialLocations) {
        Discovery { initialLocations = Map.copyOf(initialLocations); }
    }

    private SectionlessUnwind() {
    }

    static ElfImage.Section find(ElfImage image, BooleanSupplier cancelled,
            Consumer<String> diagnostic) throws IOException {
        checkCancelled(cancelled);
        if (!image.sections().isEmpty()) {
            return null;
        }
        return fromProgramHeaders(image, cancelled, diagnostic);
    }

    /** Same discovery proof, also available for cross-checking a named frame source. */
    static ElfImage.Section fromProgramHeaders(ElfImage image, BooleanSupplier cancelled,
            Consumer<String> diagnostic) throws IOException {
        Discovery discovery = inventoryFromProgramHeaders(image, cancelled, diagnostic);
        return discovery == null ? null : discovery.section();
    }

    static Discovery inventoryFromProgramHeaders(ElfImage image, BooleanSupplier cancelled,
            Consumer<String> diagnostic) throws IOException {
        checkCancelled(cancelled);
        try {
            ElfImage.Segment header = null;
            for (var segment : image.segments()) {
                checkCancelled(cancelled);
                if (segment.type == PT_GNU_EH_FRAME) {
                    require(header == null, "multiple PT_GNU_EH_FRAME headers");
                    header = segment;
                }
            }
            if (header == null) {
                return null;
            }
            try (Reader reader = new Reader(image, cancelled)) {
                var section = read(reader, header);
                image.requireUnchanged(reader.channel);
                return section;
            }
        }
        catch (IllegalArgumentException unsupported) {
            diagnostic.accept("Omitted original .eh_frame: " + unsupported.getMessage());
            return null;
        }
    }

    private static Discovery read(Reader reader, ElfImage.Segment header) throws IOException {
        require(header.fileSize >= 4 && header.fileSize <= ElfImage.MAX_NAME_TABLE_BYTES,
            "unsupported PT_GNU_EH_FRAME size");
        require(reader.locate(header.virtualAddress, header.fileSize) == header.offset,
            "PT_GNU_EH_FRAME file and virtual mappings disagree");
        ByteBuffer bytes = reader.bytes(header.virtualAddress, (int) header.fileSize);
        require(Byte.toUnsignedInt(bytes.get()) == 1, "unsupported unwind header version");
        int pointerEncoding = Byte.toUnsignedInt(bytes.get());
        int countEncoding = Byte.toUnsignedInt(bytes.get());
        int tableEncoding = Byte.toUnsignedInt(bytes.get());
        require((countEncoding & 0xf0) == 0, "unwind count has no bounded absolute encoding");
        long start = encoded(reader, bytes, header.virtualAddress, pointerEncoding);
        long count = encoded(reader, bytes, header.virtualAddress, countEncoding);
        require(count > 0 && count <= MAX_RECORDS, "unwind search-table count outside supported bounds");
        Set<Long> referenced = new HashSet<>();
        var initialLocations = new LinkedHashMap<Long, Long>();
        long lastPc = 0;
        long lastFdeOffset = 0;
        for (long index = 0; index < count; index++) {
            checkCancelled(reader.cancelled);
            long initialLocation = encoded(reader, bytes, header.virtualAddress, tableEncoding);
            long fde = encoded(reader, bytes, header.virtualAddress, tableEncoding);
            require((index == 0 || Long.compareUnsigned(initialLocation, lastPc) > 0) && referenced.add(fde),
                "unordered or duplicate unwind search-table entry");
            lastPc = initialLocation;
            initialLocations.put(fde, initialLocation);
            require(Long.compareUnsigned(fde, start) >= 0 && Long.compareUnsigned(fde - start, ElfImage.MAX_TABLE_BYTES - 8) <= 0,
                "unwind FDE outside bounded frame extent");
            lastFdeOffset = Math.max(lastFdeOffset, fde - start);
        }
        // Records cannot overlap. The indexed FDE with the greatest address
        // ends the candidate extent, even when the index lists FDEs out of order.
        // The walk below must still find every indexed FDE at a record boundary.
        long size = lastFdeOffset + recordSize(reader, start + lastFdeOffset);
        require(size <= ElfImage.MAX_TABLE_BYTES, "unwind frame extent exceeds budget");
        long offset = reader.locate(start, size);
        validateRecords(reader, start, size, initialLocations);
        var result = new ElfImage.Section();
        result.name = ".eh_frame";
        result.type = 1;
        result.flags = 2;
        result.address = start;
        result.offset = offset;
        result.size = size;
        result.alignment = 1;
        return new Discovery(result, initialLocations);
    }

    private static long recordSize(Reader reader, long address) throws IOException {
        int initialLength = reader.bytes(address, 4).getInt();
        if (initialLength != -1) return 4 + length(initialLength);
        long body = reader.bytes(address, 12).getLong(4);
        require(body >= 4 && body <= ElfImage.MAX_TABLE_BYTES - 12, "invalid extended unwind record length");
        return 12 + body;
    }

    private static void validateRecords(Reader reader, long start, long size, Map<Long, Long> initialLocations)
            throws IOException {
        Set<Long> cies = new HashSet<>();
        Set<Long> fdes = new HashSet<>();
        long position = 0;
        long windowStart = 0;
        ByteBuffer window = ByteBuffer.allocate(0);
        int records = 0;
        while (position < size) {
            long cursor = start + position;
            checkCancelled(reader.cancelled);
            require(++records <= MAX_RECORDS, "unwind record count exceeds budget");
            require(size - position >= 8, "truncated unwind record header");
            // A record needs at most nine header bytes, including the CIE version.
            if (position + 9 > windowStart + window.limit()) {
                windowStart = position;
                window = reader.bytes(cursor, (int) Math.min(size - position, 16 * 1024));
            }
            int at = (int) (position - windowStart);
            int initialLength = window.getInt(at);
            if (initialLength == -1) {
                // Both extended EH layouts must agree with the independent search index.
                var inventory = OriginalFrameRanges.read(reader.bytes(start, (int) size).array(),
                    reader.image.byteOrder(), reader.image.is64Bit() ? 8 : 4, OriginalFrameRanges.Format.EH_FRAME,
                    start, reader.image.machine(), reader.cancelled);
                require(inventory.frames().size() == initialLocations.size(), "extended unwind search-table count disagrees");
                for (var frame : inventory.frames()) {
                    checkCancelled(reader.cancelled);
                    Long indexed = initialLocations.get(start + frame.offset());
                    require(indexed != null && indexed == frame.address(), "extended unwind search-table entry disagrees");
                }
                return;
            }
            long length = length(initialLength);
            require(length <= size - position - 4, "unwind record crosses proven extent");
            long identity = Integer.toUnsignedLong(window.getInt(at + 4));
            if (identity == 0) {
                require(length >= 9, "truncated unwind CIE");
                int version = Byte.toUnsignedInt(window.get(at + 8));
                require(version == 1 || version == 3 || version == 4, "unsupported unwind CIE version");
                require(version != 4 || length >= 11, "truncated version-4 unwind CIE");
                cies.add(cursor);
            }
            else {
                require(length >= 6, "truncated unwind FDE");
                require(identity <= position + 4 && cies.contains(cursor + 4 - identity),
                    "unwind FDE does not reference an earlier complete CIE");
                require(fdes.add(cursor), "duplicate unwind record");
            }
            position += 4 + length;
        }
        require(position == size && fdes.equals(initialLocations.keySet()), "unwind records disagree with search-table boundaries");
    }

    private static long length(int value) {
        long length = Integer.toUnsignedLong(value);
        require(length >= 4 && length < 0xfffffff0L && length <= ElfImage.MAX_TABLE_BYTES,
            "unsupported, terminated or excessive unwind record length");
        return length;
    }

    private static long encoded(Reader reader, ByteBuffer bytes, long base, int encoding) {
        checkCancelled(reader.cancelled);
        int form = encoding & 15;
        int width = switch (form) {
            case 0 -> reader.image.is64Bit() ? 8 : 4;
            case 2, 10 -> 2;
            case 3, 11 -> 4;
            case 4, 12 -> 8;
            default -> throw new IllegalArgumentException("unsupported unwind pointer encoding " + encoding);
        };
        int application = encoding & 0xf0;
        require(application == 0 || application == 0x10 || application == 0x30,
            "unsupported indirect or relative unwind pointer encoding " + encoding);
        require(bytes.remaining() >= width, "truncated encoded unwind field");
        long field = base + bytes.position();
        long value = switch (form) {
            case 2 -> Short.toUnsignedInt(bytes.getShort());
            case 3 -> Integer.toUnsignedLong(bytes.getInt());
            case 10 -> bytes.getShort();
            case 11 -> bytes.getInt();
            case 4, 12 -> bytes.getLong();
            default -> reader.image.is64Bit() ? bytes.getLong() : Integer.toUnsignedLong(bytes.getInt());
        };
        if (application != 0) {
            value = UnsignedAddress.addDisplacement(application == 0x10 ? field : base, value, form >= 10);
        }
        else if (form >= 10 && !reader.image.is64Bit() && value < 0 && value >= Integer.MIN_VALUE) {
            value = Integer.toUnsignedLong((int) value);
        }
        require(reader.image.is64Bit() || Long.compareUnsigned(value, 0xffff_ffffL) <= 0,
            "unwind value outside target address range");
        return value;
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
                image.requireUnchanged(channel);
            }
            catch (IOException | RuntimeException failure) {
                channel.close();
                throw failure;
            }
        }

        private long locate(long address, long size) {
            require(size > 0 && size <= ElfImage.MAX_TABLE_BYTES, "unsupported unwind read extent");
            ElfLoadAllocations.Allocation selected = null;
            for (var allocation : allocations) {
                checkCancelled(cancelled);
                require(++comparisons <= 16L * 1024 * 1024, "unwind load-comparison budget exceeded");
                var section = allocation.section();
                if (UnsignedAddress.overlaps(address, size, section.address, section.size)) {
                    require(selected == null, "ambiguous unwind load mapping");
                    selected = allocation;
                }
            }
            require(selected != null && UnsignedAddress.contains(selected.section().address, selected.fileSize(), address, size),
                "unwind extent is not uniquely file backed");
            return Math.addExact(selected.section().offset, address - selected.section().address);
        }

        private ByteBuffer bytes(long address, int size) throws IOException {
            long offset = locate(address, size);
            require(size <= 128L * 1024 * 1024 - bytesRead, "unwind read budget exceeded");
            bytesRead += size;
            return image.readSourceBuffer(channel, offset, size, () -> checkCancelled(cancelled), "unwind input");
        }

        @Override
        public void close() throws IOException {
            channel.close();
        }
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("original unwind inventory cancelled");
        }
    }
}
