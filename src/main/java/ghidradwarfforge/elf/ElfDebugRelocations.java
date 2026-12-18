package ghidradwarfforge.elf;

import ghidradwarfforge.targets.DwarfValidationProfile;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;

/** Debug-field and call-frame relocations in unlinked objects, including LLVM compact relocations. */
final class ElfDebugRelocations {
    private static final long SHT_CREL = 0x40000014;

    static Map<String, NavigableMap<Integer, ElfValidationSections.Relocation>> read(ElfImage image,
            ElfValidationSections.SectionBuffers buffers, ElfDebugContributions sections) throws IOException {
        var result = new HashMap<String, NavigableMap<Integer, ElfValidationSections.Relocation>>();
        var symbolTables = new HashMap<Long, ByteBuffer>();
        var extendedSections = new HashMap<Long, ElfImage.Section>();
        for (var section : image.sections()) {
            if (section.type == 18 && extendedSections.putIfAbsent(section.link, section) != null) {
                throw new IOException("duplicate extended symbol section index table");
            }
        }
        var extendedIndices = new HashMap<Long, ByteBuffer>();
        boolean wide = image.is64Bit();
        int symbolSize = wide ? 24 : 16;
        for (var rel : image.sections()) {
            if (rel.type != 4 && rel.type != 9 && rel.type != SHT_CREL) continue;
            var part = sections.get((int)rel.info);
            if (part == null) continue;
            if (part.group() != sections.groupOf(rel.originalIndex)) throw new IOException("ELF debug relocation belongs to a different group");
            if (rel.link >= image.sections().size()) throw new IOException("invalid ELF debug relocation symbol table index");
            var symbols = image.sections().get((int)rel.link);
            if ((symbols.type != 2 && symbols.type != 11) || symbols.entrySize != symbolSize || symbols.size % symbolSize != 0) {
                throw new IOException("invalid ELF debug relocation symbol table");
            }
            var sym = symbolTables.get(rel.link);
            if (sym == null) {
                sym = ByteBuffer.wrap(buffers.read(symbols)).order(image.byteOrder());
                symbolTables.put(rel.link, sym);
                var extra = extendedSections.get(rel.link);
                if (extra != null) {
                    if (extra.entrySize != 4 || extra.size != symbols.size / symbolSize * 4) {
                        throw new IOException("invalid extended symbol section index table");
                    }
                    extendedIndices.put(rel.link, ByteBuffer.wrap(buffers.read(extra)).order(image.byteOrder()));
                }
            }
            var entries = ByteBuffer.wrap(buffers.read(rel)).order(image.byteOrder());
            var map = result.computeIfAbsent(part.name(), unused -> new TreeMap<>());
            var body = ByteBuffer.wrap(part.bytes()).order(image.byteOrder());
            var target = new Target(image.machine(), wide, body, sym, extendedIndices.get(rel.link),
                image.sections(), part, sections, map, image.machine() == 243 ? new RiscvDwarfDifferences() : null);
            if (rel.type == SHT_CREL) {
                readCompact(entries, target);
            }
            else {
                boolean rela = rel.type == 4;
                if (!rela && DwarfValidationProfile.requiresRela(image.machine())) {
                    throw new IOException("AMD64 ELF debug relocations require SHT_RELA with an explicit addend");
                }
                int stride = wide ? (rela ? 24 : 16) : (rela ? 12 : 8);
                if (rel.entrySize != stride || rel.size % stride != 0) throw new IOException("invalid ELF debug relocation entry size");
                while (entries.hasRemaining()) {
                    long offset = wide ? entries.getLong() : Integer.toUnsignedLong(entries.getInt());
                    long symbol;
                    int type;
                    if (DwarfValidationProfile.hasMixedEndianRelocationInfo(image.machine(), wide, image.byteOrder())) {
                        symbol = Integer.toUnsignedLong(entries.getInt());
                        type = Integer.reverseBytes(entries.getInt());
                    }
                    else if (wide) {
                        long info = entries.getLong();
                        symbol = info >>> 32;
                        type = (int)info;
                    }
                    else {
                        int info = entries.getInt();
                        symbol = info >>> 8;
                        type = info & 0xff;
                    }
                    long addend = rela ? (wide ? entries.getLong() : entries.getInt()) : 0;
                    target.add(offset, symbol, type, addend, rela);
                }
            }
            if (target.differences() != null) target.differences().finish();
        }
        return result;
    }

    private record Target(int machine, boolean wide, ByteBuffer body, ByteBuffer symbols, ByteBuffer extendedIndices, List<ElfImage.Section> sections,
            ElfDebugContributions.Part source, ElfDebugContributions contributions, NavigableMap<Integer, ElfValidationSections.Relocation> values,
            RiscvDwarfDifferences differences) {
        void add(long offset, long symbol, int type, long addend, boolean explicitAddend) throws IOException {
            boolean frame = source.name().equals(".debug_frame") || source.name().equals(".eh_frame");
            int relativeWidth = frame ? DwarfValidationProfile.frameRelativeWidth(machine, type) : 0;
            int width = relativeWidth != 0 ? relativeWidth : DwarfValidationProfile.relocationWidth(machine, wide, symbols.order(), type);
            int differenceWidth = 0;
            if (differences != null) {
                differences.checkNext(offset, type);
                differenceWidth = RiscvDwarfDifferences.width(body, offset, type);
                if (differenceWidth != 0) width = differenceWidth;
            }
            if (width == 0) return;
            if (width < 0) {
                throw new IOException("unsupported ELF debug relocation type " + Integer.toUnsignedString(type) + " on machine " + machine);
            }
            int symbolSize = wide ? 24 : 16;
            boolean halfword = DwarfValidationProfile.usesSignedLowHalfword(machine, type);
            int storageWidth = halfword ? 4 : width;
            if (offset < 0 || offset > body.limit() - storageWidth || symbol == 0 || symbol >= symbols.limit() / symbolSize) {
                throw new IOException("debug relocation offset or symbol outside section");
            }
            if (halfword && body.order() == ByteOrder.BIG_ENDIAN) offset += 2;
            int at = (int)symbol * symbolSize;
            int section = Short.toUnsignedInt(symbols.getShort(at + (wide ? 6 : 14)));
            boolean unresolved = frame && section == 0;
            if (section == 0xffff) {
                if (extendedIndices == null) throw new IOException("missing extended relocation symbol section index");
                section = extendedIndices.getInt((int)symbol * 4);
                if (section <= 0) throw new IOException("invalid extended relocation symbol section index");
            }
            else if (section >= 0xff00) section = 0; // Reserved, including SHN_ABS and SHN_COMMON.
            if (section >= sections.size()) throw new IOException("relocation symbol section index outside table");
            long value = wide ? symbols.getLong(at + 8) : Integer.toUnsignedLong(symbols.getInt(at + 4));
            boolean implicit = !explicitAddend || DwarfValidationProfile.inPlaceAddend(machine, type);
            int field = source.start() + (int)offset;
            var previous = values.floorEntry(field + width - 1);
            if (previous != null && previous.getKey() + previous.getValue().width() > field) {
                throw new IOException("multiple ELF debug relocations overlap one field");
            }
            if (differenceWidth != 0) {
                if (!explicitAddend) throw new IOException("RISC-V difference requires explicit addends");
                if (differences.apply(body, (int)offset, width, type, section, value + addend)) {
                    // Apply directly too: line advances, packed CFI opcodes and ULEB128 operands are read as
                    // raw bytes. A ULEB128 field keeps its span but is never a fixed-width operand.
                    values.put(field, type == RiscvDwarfDifferences.SUB_ULEB128
                        ? ElfValidationSections.Relocation.variableLength(width)
                        : new ElfValidationSections.Relocation(signedField((int)offset, width) & (-1L >>> (64 - width * 8)), 0, width));
                }
                return;
            }
            long stored = implicit ? signedField((int)offset, width) : 0;
            var destination = contributions.get(section);
            long relocated;
            if (relativeWidth != 0) {
                // ET_REL st_value is a section offset; P is the field in its physical section.
                BigInteger result = unsigned(value).add(BigInteger.valueOf(addend)).add(BigInteger.valueOf(stored));
                if (section != 0) result = result.add(unsigned(sections.get(section).address));
                result = result.subtract(unsigned(source.address())).subtract(BigInteger.valueOf(offset));
                if (result.bitLength() >= width * 8) throw new IOException("signed CFI displacement exceeds relocation width");
                relocated = result.longValue() & (-1L >>> (64 - width * 8));
            }
            else {
                long targetAddress = frame && section != 0 && destination == null ? sections.get(section).address : 0;
                relocated = halfword ? DwarfValidationProfile.relocateSignedLowHalfword(wide, value, addend, stored) :
                    absoluteValue(value, targetAddress, addend, stored, width, type);
            }
            if (destination != null && contributions.hasMultipleParts(destination.name())) {
                if (Long.compareUnsigned(relocated, destination.bytes().length) >= 0) {
                    throw new IOException("relocated DWARF offset outside its physical section");
                }
                if (!frame || !destination.name().equals(source.name())) relocated += destination.start();
                else if (destination.sectionIndex() != source.sectionIndex()) throw new IOException("CFI relocation crosses frame contributions");
            }
            values.put(field, new ElfValidationSections.Relocation(relocated, section, width, relativeWidth != 0, unresolved));
        }

        private static BigInteger unsigned(long value) {
            return value < 0 ? BigInteger.valueOf(value & Long.MAX_VALUE).setBit(63) : BigInteger.valueOf(value);
        }

        private long signedField(int offset, int width) {
            return switch (width) {
                case 1 -> body.get(offset);
                case 2 -> body.getShort(offset);
                case 4 -> body.getInt(offset);
                case 8 -> body.getLong(offset);
                default -> throw new AssertionError("unexpected absolute relocation width " + width);
            };
        }

        private long absoluteValue(long symbol, long targetAddress, long addend, long stored, int width, int type) throws IOException {
            int bits = width * 8;
            long mask = -1L >>> (64 - bits);
            if (DwarfValidationProfile.wrapsAbsoluteWord(machine, type, width)) return (symbol + targetAddress + addend + stored) & mask;
            // st_value is unsigned; r_addend and the in-place addend can be negative.
            // Keep the complete sum until it has been checked against the destination field.
            BigInteger base = unsigned(symbol).add(unsigned(targetAddress));
            BigInteger result = base.add(BigInteger.valueOf(addend)).add(BigInteger.valueOf(stored));
            boolean fits = result.signum() < 0 ? DwarfValidationProfile.admitsSignedAbsolute(machine, type) &&
                result.bitLength() < bits : result.bitLength() <= bits;
            if (!fits) throw new IOException("absolute ELF relocation exceeds operand width");
            return result.longValue() & mask;
        }
    }

    private static void readCompact(ByteBuffer data, Target target) throws IOException {
        long header = leb(data, false);
        long count = header >>> 3;
        if (count > data.remaining()) throw new IOException("truncated CREL relocation table");
        int shift = (int)header & 3;
        boolean explicitAddend = (header & 4) != 0;
        int flagsWidth = explicitAddend ? 3 : 2;
        long offset = 0;
        int symbol = 0;
        int type = 0;
        long addend = 0;
        for (long index = 0; index < count; index++) {
            if (!data.hasRemaining()) throw new IOException("truncated CREL relocation");
            int first = Byte.toUnsignedInt(data.get());
            // The flags and offset delta together can exceed 64 bits.
            long delta = (first & 0x7f) >>> flagsWidth;
            if ((first & 0x80) != 0) {
                int lowBits = 7 - flagsWidth;
                long high = leb(data, false);
                if ((high >>> (64 - lowBits)) != 0) throw new IOException("oversized CREL offset delta");
                delta |= high << lowBits;
            }
            offset += delta << shift;
            if (!target.wide()) offset = Integer.toUnsignedLong((int)offset);
            if ((first & 1) != 0) symbol += (int)leb(data, true);
            if ((first & 2) != 0) type += (int)leb(data, true);
            if (explicitAddend && (first & 4) != 0) addend += leb(data, true);
            target.add(offset, Integer.toUnsignedLong(symbol), type, target.wide() ? addend : (int)addend, explicitAddend);
        }
        if (data.hasRemaining()) throw new IOException("trailing CREL relocation bytes");
    }

    private static long leb(ByteBuffer data, boolean signed) throws IOException {
        long value = 0;
        for (int shift = 0; shift <= 63; shift += 7) {
            if (!data.hasRemaining()) throw new IOException("truncated CREL LEB128");
            int octet = Byte.toUnsignedInt(data.get());
            if (shift == 63 && octet != 0 && octet != (signed ? 0x7f : 1)) throw new IOException("oversized CREL LEB128");
            value |= (long)(octet & 0x7f) << shift;
            if ((octet & 0x80) == 0) {
                if (signed && shift < 63 && (octet & 0x40) != 0) value |= -1L << (shift + 7);
                return value;
            }
        }
        throw new IOException("unterminated CREL LEB128");
    }
}
