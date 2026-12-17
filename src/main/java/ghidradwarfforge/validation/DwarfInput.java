package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfValidationSections.Fragment;
import ghidradwarfforge.elf.ElfValidationSections.Relocation;
import java.io.IOException;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.NavigableMap;

/** A bounded cursor into one DWARF section. Offsets remain section-relative in nested records. */
final class DwarfInput {
    record Contribution(int start, int offsetWidth, DwarfInput body) { }

    private final String section;
    private final byte[] data;
    private final ByteOrder order;
    private final int start;
    private final int end;
    private int at;
    private final NavigableMap<Integer, Fragment> physicalSections;
    private final NavigableMap<Integer, Relocation> relocations;

    DwarfInput(String section, byte[] data, ByteOrder order) {
        this(section, data, order, Collections.emptyNavigableMap());
    }

    DwarfInput(String section, byte[] data, ByteOrder order, NavigableMap<Integer, Relocation> relocations) {
        this(section, data, order, relocations, Collections.emptyNavigableMap());
    }

    DwarfInput(String section, byte[] data, ByteOrder order, NavigableMap<Integer, Relocation> relocations,
            NavigableMap<Integer, Fragment> physicalSections) {
        this(section, data, order, 0, data.length, relocations, physicalSections);
    }

    private DwarfInput(String section, byte[] data, ByteOrder order, int at, int end, NavigableMap<Integer, Relocation> relocations, NavigableMap<Integer, Fragment> physicalSections) {
        this.physicalSections = physicalSections;
        this.relocations = relocations;
        this.section = section;
        this.data = data;
        this.order = order;
        this.start = at;
        this.at = at;
        this.end = end;
    }

    int position() { return at; }
    int remaining() { return end - at; }
    int end() { return end; }

    DwarfInput at(long offset) throws IOException {
        require(offset >= start && offset <= end, "offset outside section or contribution");
        var physical = physicalSections.floorEntry((int)offset);
        int limit = physical == null ? end : Math.min(end, physical.getValue().end());
        return new DwarfInput(section, data, order, (int)offset, limit, relocations, physicalSections);
    }

    Fragment physicalSection() { return physicalSections.get(start); }

    /** A record may never borrow bytes from a neighboring physical ELF section. */
    List<DwarfInput> fragments() throws IOException {
        if (physicalSections.isEmpty()) return List.of(at(start));
        var parts = new ArrayList<DwarfInput>(physicalSections.size());
        for (var part : physicalSections.values()) parts.add(at(part.start()));
        return parts;
    }

    boolean string() throws IOException {
        int begin = at;
        while (u8() != 0) {
            // DWARF permits arbitrary non-NUL bytes in a string.
        }
        return at - begin > 1;
    }

    int code() throws IOException {
        long value = leb(false);
        require(value >= 0 && value <= Integer.MAX_VALUE, "DWARF code exceeds supported domain");
        return (int)value;
    }

    void require(boolean condition, String message) throws IOException {
        if (!condition) throw new IOException(section + " at 0x" + Integer.toHexString(at) + ": " + message);
    }

    /** Advance the parent past the record and constrain a separate reader to the record itself. */
    DwarfInput take(long length) throws IOException {
        require(length >= 0 && length <= remaining(), "record exceeds available bytes (unexpected end of record)");
        int start = at;
        at += (int)length;
        return new DwarfInput(section, data, order, start, at, relocations, physicalSections);
    }

    void skip(long length) throws IOException {
        require(length >= 0 && length <= remaining(), "truncated operand");
        at += (int)length;
    }

    int u8() throws IOException {
        require(at < end, "unexpected end of record");
        return Byte.toUnsignedInt(data[at++]);
    }

    long integer(int width) throws IOException {
        require(width >= 1 && width <= 8 && width <= remaining(), "invalid integer width or unexpected end of record");
        long result = 0;
        for (int i = 0; i < width; i++) {
            int offset = order == ByteOrder.LITTLE_ENDIAN ? width - i - 1 : i;
            result = (result << 8) | Byte.toUnsignedInt(data[at + offset]);
        }
        at += width;
        return result;
    }

    long relocated(int width) throws IOException {
        return relocated(width, false, false);
    }

    // Only a CIE personality pointer can remain unresolved until the runtime is linked.
    long relocated(int width, boolean personality, boolean relative) throws IOException {
        int offset = at;
        long raw = integer(width);
        if (relocations.isEmpty()) return raw;
        // The ELF reader has already established that relocation fields are disjoint.
        var match = relocations.floorEntry(at - 1);
        if (match == null || match.getKey() + match.getValue().width() <= offset) return raw;
        var relocation = match.getValue();
        require(match.getKey() == offset && relocation.width() == width,
            "ELF relocation does not cover exactly the DWARF operand");
        require(!relocation.variableLength(), "ELF variable-length relocation at a fixed-width DWARF operand");
        require(!relocation.unresolved() || (personality && relocation.relative() == relative),
            "unresolved CFI relocation outside a matching personality pointer");
        return relocation.value();
    }

    DwarfCodeAddress codeAddress(int width) throws IOException {
        var relocation = relocations.get(at);
        return DwarfCodeAddress.of(relocation == null ? 0 : relocation.symbolSection(), relocated(width));
    }

    Contribution contribution() throws IOException {
        int start = at;
        long length = integer(4);
        int offsetWidth = 4;
        if (length == 0xffff_ffffL) {
            offsetWidth = 8;
            length = integer(8);
        }
        else require(length < 0xffff_fff0L, "reserved initial length");
        return new Contribution(start, offsetWidth, take(length));
    }

    long leb(boolean signed) throws IOException {
        long result = 0;
        for (int shift = 0; shift <= 63; shift += 7) {
            int octet = u8();
            int payload = octet & 0x7f;
            if (shift == 63) {
                require((octet & 0x80) == 0 && (payload == 0 || payload == (signed ? 127 : 1)), "LEB128 overflow");
            }
            result |= (long)payload << shift;
            if ((octet & 0x80) == 0) {
                if (signed && shift < 63 && (payload & 0x40) != 0) result |= -1L << (shift + 7);
                return result;
            }
        }
        throw new AssertionError("unterminated LEB128 escaped its bounds");
    }
}
