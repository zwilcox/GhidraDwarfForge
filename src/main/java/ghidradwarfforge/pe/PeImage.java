package ghidradwarfforge.pe;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.output.FileDigests;

/** Read-only, original-file PE/COFF metadata. RVAs and file offsets retain their distinct domains. */
public final class PeImage {
    private static final int COFF_SECTION_SIZE = 40;
    private static final int DEBUG_DIRECTORY_ENTRY_SIZE = 28;
    private static final int DEBUG_DIRECTORY_INDEX = 6;
    private static final int CODEVIEW = 2;
    private static final int RSDS = 0x53445352;
    private static final int NB10 = 0x3031424e;
    // The Windows image loader supports up to 96 sections. The other two limits bound parser work.
    private static final int MAX_SECTIONS = 96;
    private static final int MAX_DEBUG_ENTRIES = 65536;
    private static final int MAX_PATH_BYTES = 65536;

    public enum IdentitySource { RSDS, NB10, IMAGE_SHA256 }

    /** The PDB info-stream fields. GUID bytes retain CodeView wire order and ages are unsigned. */
    public static final class Identity {
        private final IdentitySource source;
        private final byte[] guid;
        private final long signature;
        private final long age;
        private final byte[] recordedPath;

        public Identity(IdentitySource source, byte[] guid, long signature, long age, byte[] recordedPath) {
            if (source == null || guid == null || guid.length != 16 || recordedPath == null ||
                    (signature >>> 32) != 0 || (age >>> 32) != 0) {
                throw new IllegalArgumentException("Invalid CodeView identity");
            }
            this.source = source;
            this.guid = guid.clone();
            this.signature = signature;
            this.age = age;
            this.recordedPath = recordedPath.clone();
        }

        public IdentitySource source() { return source; }
        public byte[] guidWireBytes() { return guid.clone(); }
        public long signature() { return signature; }
        public long age() { return age; }

        /** Original path bytes without the NUL, or empty for a nameless CodeView record or an image without one. */
        public byte[] recordedPathBytes() { return recordedPath.clone(); }

        private boolean sameRecord(Identity other) {
            return source == other.source && signature == other.signature && age == other.age &&
                Arrays.equals(guid, other.guid) && Arrays.equals(recordedPath, other.recordedPath);
        }
    }

    /** Section numbers follow COFF table order. The original header is needed for the DBI stream. */
    public static final class Section {
        private final int number;
        private final ByteBuffer header;

        public Section(int number, byte[] headerBytes) {
            if (number < 1 || number > MAX_SECTIONS || headerBytes == null || headerBytes.length != COFF_SECTION_SIZE) {
                throw new IllegalArgumentException("Invalid original COFF section header or section number");
            }
            this.number = number;
            this.header = littleEndian(headerBytes.clone());
        }

        public int number() { return number; }
        public byte[] headerBytes() { return header.array().clone(); }
        public long virtualSize() { return u32(header, 8); }
        public long rva() { return u32(header, 12); }
        public long rawSize() { return u32(header, 16); }
        public long rawOffset() { return u32(header, 20); }
        public boolean isWritable() { return (header.getInt(36) & 0x8000_0000) != 0; }
        public boolean isExecutable() { return (header.getInt(36) & 0x2000_0000) != 0; }
        public long virtualExtent() { return virtualSize() == 0 ? rawSize() : virtualSize(); }
    }

    /** Original base relocation directory, with offsets expressed as image-relative virtual addresses. */
    public record BaseRelocations(long rva, long size, boolean stripped) { }

    /** Original PE runtime function table, in image-relative virtual coordinates. */
    public record ExceptionDirectory(long rva, long size) { }

    private final BaseRelocations baseRelocations;
    private final ExceptionDirectory exceptions;
    private final long exportDirectoryRva;
    private final long exportDirectorySize;
    private final int machine;
    private final boolean pe32Plus;
    private final int subsystem;
    private final long imageBase;
    private final long imageSize;
    private final long headerSize;
    private final List<Section> sections;
    private final Identity identity;

    public static PeImage read(Path path, BooleanSupplier cancelled) throws IOException {
        return readObserved(FileDigests.observe(path, cancelled), cancelled);
    }

    /** Reuse the export coordinator's input observation, which is rechecked at publication. */
    public static PeImage readObserved(FileDigests.Observation original, BooleanSupplier cancelled)
            throws IOException {
        checkCancelled(cancelled);
        Path path = original.path();
        original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
        try (FileChannel input = FileChannel.open(path, StandardOpenOption.READ)) {
            if (input.size() != original.digest().byteCount()) throw new IOException("PE input size changed");
            var image = new PeImage(input, original.digest(), cancelled);
            checkCancelled(cancelled);
            original.requireIdentity(path, Files.readAttributes(path, BasicFileAttributes.class));
            return image;
        }
    }

    public BaseRelocations baseRelocations() { return baseRelocations; }
    public ExceptionDirectory exceptionDirectory() { return exceptions; }
    public int machine() { return machine; }
    public boolean is64Bit() { return pe32Plus; }
    /** Windows GUI and console images use the process loader and thread stack ABI. */
    public boolean usesWindowsUserSubsystem() { return subsystem == 2 || subsystem == 3; }
    public long preferredImageBase() { return imageBase; }
    public long imageSize() { return imageSize; }
    public List<Section> sections() { return sections; }
    public Identity identity() { return identity; }

    /** One-based COFF section and zero-based offset of a preferred-image virtual address. */
    public record SectionAddress(int sectionNumber, long offset) { }

    /** Locate the complete memory interval, including virtual zero-fill, in one original COFF section. */
    public Optional<SectionAddress> locate(long preferredAddress, long length) {
        return locate(sections, imageBase, preferredAddress, length);
    }

    /** The portable backend receives the same ordered section descriptions without a live input handle. */
    static Optional<SectionAddress> locate(List<Section> sections, long imageBase, long preferredAddress, long length) {
        long rva = preferredAddress - imageBase;
        if (length <= 0 || Long.compareUnsigned(preferredAddress, imageBase) < 0 || Long.compareUnsigned(rva, 0xffff_ffffL) > 0) {
            return Optional.empty();
        }
        for (Section section : sections) {
            long offset = rva - section.rva();
            if (offset >= 0 && offset < section.virtualExtent() && length <= section.virtualExtent() - offset) {
                return Optional.of(new SectionAddress(section.number(), offset));
            }
        }
        return Optional.empty();
    }

    private PeImage(FileChannel input, FileDigests.Result digest, BooleanSupplier cancelled) throws IOException {
        ByteBuffer dos = readAt(input, 0, 64);
        if (dos.getShort(0) != 0x5a4d) throw new IOException("Missing MZ signature");
        long peOffset = u32(dos, 60);
        if (peOffset < 64) throw new IOException("PE header overlaps DOS header");
        ByteBuffer coff = readAt(input, peOffset, 24);
        if (coff.getInt(0) != 0x4550) throw new IOException("Missing PE signature");
        machine = Short.toUnsignedInt(coff.getShort(4));
        int count = Short.toUnsignedInt(coff.getShort(6));
        if (count > MAX_SECTIONS) throw new IOException("Too many PE sections for a Windows image");
        long coffTimestamp = u32(coff, 8);
        int optionalSize = Short.toUnsignedInt(coff.getShort(20));
        if (optionalSize < 2) throw new IOException("Missing PE optional header");
        long optionalOffset = peOffset + 24;
        ByteBuffer optional = readAt(input, optionalOffset, optionalSize);
        int magic = Short.toUnsignedInt(optional.getShort(0));
        if (magic != 0x10b && magic != 0x20b) throw new IOException("Unsupported PE optional header magic");
        pe32Plus = magic == 0x20b;
        int directoryOffset = pe32Plus ? 112 : 96;
        if (optionalSize < directoryOffset) throw new IOException("Truncated PE optional header");
        subsystem = Short.toUnsignedInt(optional.getShort(68));
        imageBase = pe32Plus ? optional.getLong(24) : u32(optional, 28);
        imageSize = u32(optional, 56);
        headerSize = u32(optional, 60);
        if (imageSize == 0 || Long.compareUnsigned(imageBase + imageSize - 1, imageBase) < 0 ||
                (!pe32Plus && imageBase + imageSize > 0x1_0000_0000L)) {
            throw new IOException("PE image exceeds the preferred address space");
        }
        long directories = u32(optional, directoryOffset - 4);
        if (directories > (optionalSize - directoryOffset) / 8) throw new IOException("Truncated PE data directories");
        exportDirectoryRva = directories > 0 ? u32(optional, directoryOffset) : 0;
        exportDirectorySize = directories > 0 ? u32(optional, directoryOffset + 4) : 0;
        int exceptionDirectory = directoryOffset + 3 * 8;
        exceptions = new ExceptionDirectory(directories > 3 ? u32(optional, exceptionDirectory) : 0,
            directories > 3 ? u32(optional, exceptionDirectory + 4) : 0);
        int relocationDirectory = directoryOffset + 5 * 8;
        baseRelocations = new BaseRelocations(directories > 5 ? u32(optional, relocationDirectory) : 0,
            directories > 5 ? u32(optional, relocationDirectory + 4) : 0, (coff.getShort(22) & 1) != 0);
        long sectionOffset = optionalOffset + optionalSize;
        if (headerSize < sectionOffset + count * COFF_SECTION_SIZE ||
                headerSize > digest.byteCount() || headerSize > imageSize) {
            throw new IOException("Invalid PE header or section table extent");
        }
        ByteBuffer table = readAt(input, sectionOffset, count * COFF_SECTION_SIZE);
        var parsed = new ArrayList<Section>(count);
        for (int i = 0; i < count; i++) {
            byte[] bytes = new byte[COFF_SECTION_SIZE];
            table.get(bytes);
            var section = new Section(i + 1, bytes);
            if (section.rawSize() != 0 && (section.rawOffset() < headerSize ||
                    section.rawOffset() + section.rawSize() > digest.byteCount())) {
                throw new IOException("Invalid raw extent of PE section " + section.number());
            }
            if (section.virtualExtent() != 0) {
                if (section.rva() < headerSize || section.rva() + section.virtualExtent() > imageSize) {
                    throw new IOException("Invalid virtual extent of PE section " + section.number());
                }
                for (Section previous : parsed) {
                    if (previous.virtualExtent() != 0 && section.rva() < previous.rva() + previous.virtualExtent() &&
                            previous.rva() < section.rva() + section.virtualExtent()) {
                        throw new IOException("Overlapping PE virtual sections");
                    }
                }
            }
            parsed.add(section);
        }
        sections = List.copyOf(parsed);
        byte[] hash = HexFormat.of().parseHex(digest.sha256());
        byte[] hashGuid = Arrays.copyOf(hash, 16);
        Identity found = null;
        if (directories > DEBUG_DIRECTORY_INDEX) {
            int entry = directoryOffset + DEBUG_DIRECTORY_INDEX * 8;
            found = readDebugDirectory(input, u32(optional, entry), u32(optional, entry + 4),
                coffTimestamp, hashGuid, cancelled);
        }
        // Without CodeView take the GUID from hash bytes 0..15 and the signature from 16..19, little-endian.
        identity = found == null ? new Identity(IdentitySource.IMAGE_SHA256, hashGuid,
            u32(littleEndian(hash), 16), 1, new byte[0]) : found;
    }

    private Identity readDebugDirectory(FileChannel input, long rva, long size, long coffTimestamp,
            byte[] hashGuid, BooleanSupplier cancelled) throws IOException {
        if (size == 0 && rva == 0) return null;
        if (size == 0 || rva == 0 || size % DEBUG_DIRECTORY_ENTRY_SIZE != 0 ||
                size / DEBUG_DIRECTORY_ENTRY_SIZE > MAX_DEBUG_ENTRIES) {
            throw new IOException("Invalid PE debug directory extent");
        }
        ByteBuffer directory = readAt(input, fileOffset(rva, size), (int) size);
        Identity found = null;
        for (int offset = 0; offset < directory.limit(); offset += DEBUG_DIRECTORY_ENTRY_SIZE) {
            checkCancelled(cancelled);
            if (directory.getInt(offset + 12) != CODEVIEW) continue;
            long dataSize = u32(directory, offset + 16);
            long dataRva = u32(directory, offset + 20);
            long raw = u32(directory, offset + 24);
            if (dataRva != 0) {
                long mapped = fileOffset(dataRva, dataSize);
                if (raw != 0 && mapped != raw) throw new IOException("CodeView RVA disagrees with file pointer");
                raw = mapped;
            }
            if (raw == 0 || dataSize < 4 || raw + dataSize > input.size()) {
                throw new IOException("Invalid CodeView data extent");
            }
            ByteBuffer data = readAt(input, raw, (int) Math.min(dataSize, 24L + MAX_PATH_BYTES + 1));
            Identity record = readCodeView(data, coffTimestamp, hashGuid);
            if (found != null && !found.sameRecord(record)) throw new IOException("Conflicting PE CodeView records");
            found = record;
        }
        return found;
    }

    /** Resolve a complete on-disk interval. Virtual zero-fill and raw alignment padding cannot supply metadata. */
    public ByteBuffer readImageBytes(FileChannel original, long rva, int size) throws IOException {
        if (rva < 0 || size <= 0 || rva >= imageSize || size > imageSize - rva) {
            throw new IOException("PE byte interval is outside the original image");
        }
        return readAt(original, fileOffset(rva, size), size);
    }

    /** Named entry points present in the original file-backed export directory. Forwarders have no local entry. */
    public List<PeExportNames.Entry> namedExports(FileChannel original, BooleanSupplier cancelled) throws IOException {
        if (exportDirectoryRva == 0 && exportDirectorySize == 0) return List.of();
        if (exportDirectoryRva == 0 || exportDirectorySize < 40 || exportDirectorySize > 16 * 1024 * 1024) {
            throw new IOException("Invalid or oversized original PE export directory");
        }
        return PeExportNames.decode(readImageBytes(original, exportDirectoryRva, (int) exportDirectorySize),
            exportDirectoryRva, cancelled);
    }

    private long fileOffset(long rva, long size) throws IOException {
        if (rva < headerSize && rva + size <= headerSize) return rva;
        for (Section section : sections) {
            long offset = rva - section.rva();
            if (offset >= 0 && offset + size <= Math.min(section.rawSize(), section.virtualExtent())) {
                return section.rawOffset() + offset;
            }
        }
        throw new IOException("PE metadata RVA is outside file-backed image data");
    }

    private static Identity readCodeView(ByteBuffer data, long coffTimestamp, byte[] hashGuid) throws IOException {
        int kind = data.getInt(0);
        if (kind != RSDS && kind != NB10) throw new IOException("Unsupported PE CodeView signature");
        int pathStart = kind == RSDS ? 24 : 16;
        int end = pathStart;
        while (end < data.limit() && data.get(end) != 0) end++;
        if (end >= data.limit() || end - pathStart > MAX_PATH_BYTES) {
            throw new IOException("Unterminated or oversized CodeView PDB path");
        }
        byte[] path = Arrays.copyOfRange(data.array(), pathStart, end);
        if (kind == RSDS) {
            return new Identity(IdentitySource.RSDS, Arrays.copyOfRange(data.array(), 4, 20),
                coffTimestamp, u32(data, 20), path);
        }
        return new Identity(IdentitySource.NB10, hashGuid, u32(data, 8), u32(data, 12), path);
    }

    private static ByteBuffer readAt(FileChannel input, long offset, int count) throws IOException {
        if (offset < 0 || count > input.size() - offset) throw new IOException("Truncated PE input");
        var bytes = ByteBuffer.allocate(count).order(ByteOrder.LITTLE_ENDIAN);
        while (bytes.hasRemaining()) {
            if (input.read(bytes, offset + bytes.position()) <= 0) throw new IOException("Short PE file read");
        }
        return bytes.flip();
    }

    private static ByteBuffer littleEndian(byte[] bytes) { return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN); }
    private static long u32(ByteBuffer buffer, int offset) { return Integer.toUnsignedLong(buffer.getInt(offset)); }
    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("PE read cancelled");
    }
}
