package ghidradwarfforge.elf;

import ghidradwarfforge.targets.DwarfValidationProfile;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.HashMap;
import java.util.Map;

/** Build absolute REL/RELA lookup tables for DWARF fields in unlinked objects. */
final class ElfDebugRelocations {
    static Map<String, Map<Integer, ElfValidationSections.Relocation>> read(ElfImage image, FileChannel file,
            Map<Integer, String> targets, Map<String, byte[]> sections) throws IOException {
        var result = new HashMap<String, Map<Integer, ElfValidationSections.Relocation>>();
        var symbolTables = new HashMap<Long, ByteBuffer>();
        boolean wide = image.is64Bit();
        for (var rel : image.sections()) {
            String name = targets.get((int)rel.info);
            if (name == null || (rel.type != 4 && rel.type != 9 && rel.type != 0x14)) continue;
            if (rel.type == 0x14) throw new IOException("unsupported compact ELF debug relocation table");
            boolean rela = rel.type == 4;
            int stride = wide ? (rela ? 24 : 16) : (rela ? 12 : 8);
            if (rel.entrySize != stride || rel.size % stride != 0) throw new IOException("invalid ELF debug relocation entry size");
            if (rel.link >= image.sections().size()) throw new IOException("invalid ELF debug relocation symbol table index");
            var symbols = image.sections().get((int)rel.link);
            int symbolSize = wide ? 24 : 16;
            if ((symbols.type != 2 && symbols.type != 11) || symbols.entrySize != symbolSize || symbols.size % symbolSize != 0) {
                throw new IOException("invalid ELF debug relocation symbol table");
            }
            var sym = symbolTables.get(rel.link);
            if (sym == null) {
                sym = ByteBuffer.wrap(ElfValidationSections.sectionData(file, symbols)).order(image.byteOrder());
                symbolTables.put(rel.link, sym);
            }
            var entries = ByteBuffer.wrap(ElfValidationSections.sectionData(file, rel)).order(image.byteOrder());
            var map = result.computeIfAbsent(name, unused -> new HashMap<>());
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
                if (DwarfValidationProfile.none(image.machine(), type)) continue;
                if (!DwarfValidationProfile.absolute(image.machine(), wide, type)) {
                    throw new IOException("unsupported ELF debug relocation type " + Integer.toUnsignedString(type) + " on machine " + image.machine());
                }
                if (offset < 0 || offset >= sections.get(name).length || symbol == 0 || symbol >= sym.limit() / symbolSize) {
                    throw new IOException("debug relocation offset or symbol outside section");
                }
                int at = (int)symbol * symbolSize;
                long value = wide ? sym.getLong(at + 8) : Integer.toUnsignedLong(sym.getInt(at + 4));
                boolean implicit = !rela || DwarfValidationProfile.inPlaceAddend(image.machine(), type);
                if (map.put((int)offset, new ElfValidationSections.Relocation(value + addend, implicit)) != null) {
                    throw new IOException("multiple ELF debug relocations at one offset");
                }
            }
        }
        return result;
    }
}
