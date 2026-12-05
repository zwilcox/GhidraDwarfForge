package ghidradwarfforge.unwind;

import ghidradwarfforge.targets.DwarfValidationProfile;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.UnsignedAddress;

/**
 * Bounded inventory of linked .debug_frame/.eh_frame record extents.
 * This does not validate CFI instructions or establish their runtime correctness.
 * Unsupported/malformed input throws; callers must not treat failure as absence.
 */
public final class OriginalFrameRanges {
    public enum Format { DEBUG_FRAME, EH_FRAME }
    public record Frame(int offset, int cieOffset, long address, long size, boolean signalFrame) { }
    public record Inventory(int cies, List<Frame> frames) {
        public Inventory { frames = List.copyOf(frames); }
    }
    private record Record(int start, int field, int end, int offsetBytes) {
        long readIdentity(Reader reader, int maxWidth) {
            reader.window(field, end);
            return reader.integer(Math.min(maxWidth, offsetBytes));
        }
    }
    private record Cie(int addressBytes, int encoding, boolean augmented, boolean signalFrame) { }
    private static final int MAX_BYTES = 64 * 1024 * 1024;
    private static final int MAX_RECORDS = 262144;
    private OriginalFrameRanges() { }

    public static Inventory read(byte[] data, ByteOrder order, int addressBytes,
            Format format, long sectionAddress, BooleanSupplier cancelled) {
        return read(data, order, addressBytes, format, sectionAddress, 0, cancelled);
    }

    public static Inventory read(byte[] data, ByteOrder order, int addressBytes,
            Format format, long sectionAddress, int machine, BooleanSupplier cancelled) {
        Objects.requireNonNull(data);
        Objects.requireNonNull(order);
        Objects.requireNonNull(format);
        Objects.requireNonNull(cancelled);
        check(cancelled);
        require(data.length <= MAX_BYTES && (addressBytes == 4 || addressBytes == 8),
            "unsupported frame section size or address width");
        require(UnsignedAddress.fitsObject(sectionAddress, Math.max(1, data.length), addressBytes),
            "frame section address exceeds supported domain");
        var reader = new Reader(data, order, cancelled);
        var records = new ArrayList<Record>();
        boolean extendedEh = false;
        while (reader.position() < data.length) {
            check(cancelled);
            require(records.size() < MAX_RECORDS, "frame record budget exceeded");
            int start = reader.position();
            long length = reader.integer(4);
            if (length == 0) {
                require(format == Format.EH_FRAME, "zero length in .debug_frame");
                while (reader.position() < data.length) {
                    require(reader.integer(1) == 0, "nonzero data after .eh_frame terminator");
                }
                break;
            }
            int offsetBytes = 4;
            if (length == 0xffff_ffffL) {
                length = reader.integer(8);
                offsetBytes = 8;
                extendedEh = format == Format.EH_FRAME;
            }
            else require(length < 0xffff_fff0L, "reserved frame initial length");
            require(length >= (format == Format.EH_FRAME ? 4 : offsetBytes) && length <= data.length - reader.position(),
                "truncated or excessive frame record");
            int end = reader.position() + (int) length;
            records.add(new Record(start, reader.position(), end, offsetBytes));
            reader.position(end);
        }
        if (!extendedEh) return inventory(reader, records, format, addressBytes, sectionAddress, machine, 8);

        // The LSB keeps a four-byte CIE identity after an extended length. GNU GDB
        // uses the DWARF offset width. Only admit extents supported by one layout
        // or identical across both interpretations of the complete section.
        Inventory standard;
        try {
            standard = inventory(reader, records, format, addressBytes, sectionAddress, machine, 4);
        }
        catch (IllegalArgumentException lsbFailure) {
            try {
                return inventory(reader, records, format, addressBytes, sectionAddress, machine, 8);
            }
            catch (IllegalArgumentException gnuFailure) {
                throw new IllegalArgumentException("invalid extended .eh_frame (LSB: " + lsbFailure.getMessage() +
                    ", GNU: " + gnuFailure.getMessage() + ")", lsbFailure);
            }
        }
        Inventory gnu;
        try {
            gnu = inventory(reader, records, format, addressBytes, sectionAddress, machine, 8);
        }
        catch (IllegalArgumentException unsupported) {
            return standard;
        }
        require(standard.equals(gnu), "ambiguous extended .eh_frame CIE pointer width");
        return standard;
    }

    private static Inventory inventory(Reader reader, List<Record> records, Format format, int addressBytes,
            long sectionAddress, int machine, int maxIdentityBytes) {
        var cancelled = reader.cancelled;
        var cies = new HashMap<Integer, Cie>();
        for (Record record : records) {
            check(cancelled);
            long marker = format == Format.EH_FRAME ? 0 : record.offsetBytes() == 8 ? -1L : 0xffff_ffffL;
            if (record.readIdentity(reader, maxIdentityBytes) == marker) {
                int version = (int) reader.integer(1);
                require(version == 1 || version == 3 || version == 4, "unsupported CIE version");
                String augmentation = reader.string();
                int width = version == 4 ? (int) reader.integer(1) : addressBytes;
                require(width == addressBytes, "CIE address width differs from target");
                if (version == 4) require(reader.integer(1) == 0, "segmented CIE addresses are unsupported");
                reader.leb(false);
                reader.leb(true);
                if (version == 1) reader.integer(1);
                else reader.leb(false);
                boolean augmented = augmentation.startsWith("z");
                if (!augmented && !augmentation.isEmpty()) {
                    boolean markerOnly = switch (augmentation) {
                        case "B", "G", "BG", "GB" -> true;
                        default -> false;
                    };
                    require(markerOnly && DwarfValidationProfile.hasAarch64FrameMarkers(machine),
                        "unsupported CIE augmentation");
                }
                int encoding = 0;
                boolean signal = false;
                if (augmented) {
                    require(format == Format.EH_FRAME, "unsupported CIE augmentation");
                    long bytes = reader.leb(false);
                    require(bytes >= 0 && bytes <= reader.remaining(), "CIE augmentation crosses record");
                    int augmentationEnd = reader.position() + (int) bytes;
                    reader.limit(augmentationEnd);
                    var seen = new HashSet<Character>();
                    for (int index = 1; index < augmentation.length(); index++) {
                        check(cancelled);
                        char kind = augmentation.charAt(index);
                        require(seen.add(kind), "duplicate CIE augmentation");
                        switch (kind) {
                            case 'R' -> {
                                encoding = (int) reader.integer(1);
                                require((encoding & 0xf0) == 0 || (encoding & 0xf0) == 0x10,
                                    "unsupported FDE pointer application");
                                require(scalarEncoding(encoding & 15), "unsupported FDE pointer format");
                            }
                            case 'L' -> {
                                int lsda = (int) reader.integer(1);
                                require(lsda == 0xff || skipEncoding(lsda), "unsupported LSDA encoding");
                            }
                            case 'P' -> {
                                int personality = (int) reader.integer(1);
                                require(skipEncoding(personality), "unsupported personality encoding");
                                reader.scalar(personality & 15, width);
                            }
                            case 'S' -> signal = true;
                            case 'B', 'G' -> require(DwarfValidationProfile.hasAarch64FrameMarkers(machine),
                                "unsupported CIE augmentation " + kind);
                            default -> throw new IllegalArgumentException("unsupported CIE augmentation " + kind);
                        }
                    }
                    require(reader.position() == augmentationEnd, "unexplained CIE augmentation bytes");
                }
                cies.put(record.start(), new Cie(width, encoding, augmented, signal));
            }
        }
        var frames = new ArrayList<Frame>();
        for (Record record : records) {
            check(cancelled);
            if (cies.containsKey(record.start())) continue;
            long reference = record.readIdentity(reader, maxIdentityBytes);
            if (format == Format.EH_FRAME) {
                int field = record.field();
                require(reference > 0 && reference <= field, "invalid relative CIE reference");
                reference = field - reference;
            }
            require(reference >= 0 && reference <= Integer.MAX_VALUE, "CIE reference outside section");
            Cie cie = cies.get((int) reference);
            require(cie != null, "FDE does not reference a complete CIE");
            int addressField = reader.position();
            long address = reader.scalar(cie.encoding() & 15, cie.addressBytes());
            boolean signed = (cie.encoding() & 8) != 0;
            if ((cie.encoding() & 0x70) == 0x10) {
                address = UnsignedAddress.addDisplacement(sectionAddress + addressField, address, signed);
            }
            else if (signed && addressBytes == 4 && address < 0 && address >= Integer.MIN_VALUE) {
                address = Integer.toUnsignedLong((int) address);
            }
            long size = reader.scalar(cie.encoding() & 15, cie.addressBytes());
            require(size >= 0, "FDE range exceeds supported byte count");
            require(UnsignedAddress.fitsObject(address, Math.max(1, size), addressBytes), "FDE extent overflows target address width");
            if (cie.augmented()) {
                long bytes = reader.leb(false);
                require(bytes >= 0 && bytes <= reader.remaining(), "FDE augmentation crosses record");
                reader.position(reader.position() + (int) bytes);
            }
            frames.add(new Frame(record.start(), (int) reference, address, size, cie.signalFrame()));
        }
        check(cancelled);
        return new Inventory(cies.size(), frames);
    }

    private static boolean scalarEncoding(int format) {
        return format == 0 || format == 1 || format == 2 || format == 3 || format == 4 ||
            format == 9 || format == 10 || format == 11 || format == 12;
    }
    private static boolean skipEncoding(int encoding) {
        int application = encoding & 0x70;
        return scalarEncoding(encoding & 15) &&
            (application == 0 || application == 0x10 || application == 0x20 ||
             application == 0x30 || application == 0x40);
    }
    private static void require(boolean condition, String reason) {
        if (!condition) throw new IllegalArgumentException(reason);
    }
    private static void check(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) throw new CancellationException("original frame inventory cancelled");
    }
    private static final class Reader {
        private final ByteBuffer bytes;
        private final BooleanSupplier cancelled;
        private Reader(byte[] data, ByteOrder order, BooleanSupplier cancelled) {
            bytes = ByteBuffer.wrap(data).order(order);
            this.cancelled = cancelled;
        }
        private int position() { return bytes.position(); }
        private int remaining() { return bytes.remaining(); }
        private void position(int value) { bytes.position(value); }
        private void limit(int value) { bytes.limit(value); }
        private void window(int start, int end) { bytes.limit(bytes.capacity()); bytes.position(start); bytes.limit(end); }
        private long integer(int size) {
            check(cancelled);
            require(size <= bytes.remaining(), "truncated frame field");
            return switch (size) {
                case 1 -> Byte.toUnsignedLong(bytes.get());
                case 2 -> Short.toUnsignedLong(bytes.getShort());
                case 4 -> Integer.toUnsignedLong(bytes.getInt());
                case 8 -> bytes.getLong();
                default -> throw new IllegalArgumentException("unsupported frame scalar width");
            };
        }
        private String string() {
            var value = new StringBuilder();
            while (true) {
                int next = (int) integer(1);
                if (next == 0) return value.toString();
                require(next < 128 && value.length() < 64, "unsupported or excessive CIE augmentation string");
                value.append((char) next);
            }
        }
        private long leb(boolean signed) {
            long value = 0;
            for (int index = 0; index < 10; index++) {
                int next = (int) integer(1);
                int payload = next & 127, shift = index * 7;
                if (index == 9) require(signed ? payload == 0 || payload == 127 : payload <= 1,
                    "overflowing frame LEB128");
                value |= (long) payload << shift;
                if ((next & 128) == 0) {
                    if (signed && shift < 63 && (next & 64) != 0) value |= -1L << (shift + 7);
                    return value;
                }
            }
            throw new IllegalArgumentException("unterminated frame LEB128");
        }
        private long scalar(int format, int addressBytes) {
            return switch (format) {
                case 0 -> integer(addressBytes);
                case 1 -> leb(false);
                case 2 -> integer(2);
                case 3 -> integer(4);
                case 4 -> integer(8);
                case 9 -> leb(true);
                case 10 -> (short) integer(2);
                case 11 -> (int) integer(4);
                case 12 -> integer(8);
                default -> throw new IllegalArgumentException("unsupported frame scalar encoding");
            };
        }
    }
}
