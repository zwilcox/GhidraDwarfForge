package ghidradwarfforge.elf;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

/** Physical identities and logical DWARF offsets of an ELF file's section contributions. */
final class ElfDebugContributions {
    private static final int SHT_GROUP = 17;
    private static final int SHF_GROUP = 0x200;

    record Part(String name, int group, int start, byte[] bytes, int sectionIndex, long address) { }
    private record NameInGroup(String name, int group) { }

    private final int[] groupByIndex;
    private final ElfValidationSections.SectionBuffers buffers;
    private final Set<NameInGroup> names = new HashSet<>();
    private final Map<Integer, Part> byIndex = new HashMap<>();
    private final Map<String, List<Part>> byName = new HashMap<>();

    ElfDebugContributions(ElfImage image, ElfValidationSections.SectionBuffers buffers) throws IOException {
        this.buffers = buffers;
        var sections = image.sections();
        groupByIndex = new int[sections.size()];
        if (image.type() != 1) return;
        for (var group : sections) {
            if (group.type != SHT_GROUP) continue;
            if (group.flags != 0 || group.entrySize != 4 || group.size < 4 || group.size % 4 != 0 ||
                    group.size / 4 > (long)sections.size() + 1 || group.link >= sections.size()) {
                throw new IOException("invalid ELF section group");
            }
            var symbols = sections.get((int)group.link);
            int symbolSize = image.is64Bit() ? 24 : 16;
            if ((symbols.type != 2 && symbols.type != 11) || symbols.entrySize != symbolSize ||
                    symbols.size % symbolSize != 0 || group.info == 0 || group.info >= symbols.size / symbolSize) {
                throw new IOException("invalid ELF section group signature index");
            }
            var members = ByteBuffer.wrap(buffers.read(group)).order(image.byteOrder());
            members.getInt(); // Group flags do not change the physical identity of a member.
            while (members.hasRemaining()) {
                int index = members.getInt();
                if (index <= group.originalIndex || index >= sections.size() || groupByIndex[index] != 0 ||
                        sections.get(index).isInactive() || (sections.get(index).flags & SHF_GROUP) == 0) {
                    throw new IOException("invalid or repeated ELF section group member");
                }
                groupByIndex[index] = group.originalIndex;
            }
        }
        for (var section : sections) {
            if (!section.isInactive() && (section.flags & SHF_GROUP) != 0 && groupByIndex[section.originalIndex] == 0) {
                throw new IOException("ELF section marked as grouped has no group");
            }
        }
    }

    void checkName(int index, String name) throws IOException {
        if (!names.add(new NameInGroup(name, groupByIndex[index]))) {
            throw new IOException("duplicate DWARF section " + name);
        }
    }

    void add(ElfImage.Section section, String name, byte[] bytes) throws IOException {
        int index = section.originalIndex;
        var parts = byName.computeIfAbsent(name, unused -> new ArrayList<>());
        int start = parts.isEmpty() ? 0 : parts.getLast().start() + parts.getLast().bytes().length;
        if (bytes.length > Integer.MAX_VALUE - 8 - start) throw new IOException("combined DWARF section exceeds Java array limit");
        var part = new Part(name, groupByIndex[index], start, bytes, index, section.address);
        parts.add(part);
        byIndex.put(index, part);
    }

    Part get(int index) { return byIndex.get(index); }
    int groupOf(int index) { return groupByIndex[index]; }
    boolean hasMultipleParts(String name) { return byName.get(name).size() > 1; }

    Map<String, byte[]> bytes() throws IOException {
        var result = new HashMap<String, byte[]>();
        for (var entry : byName.entrySet()) {
            var name = entry.getKey();
            var parts = entry.getValue();
            if (parts.size() == 1) result.put(name, parts.getFirst().bytes());
            else {
                var last = parts.getLast();
                byte[] data = new byte[buffers.reserve((long)last.start() + last.bytes().length, "combined section " + name)];
                for (var part : parts) System.arraycopy(part.bytes(), 0, data, part.start(), part.bytes().length);
                result.put(name, data);
            }
        }
        return result;
    }

    Map<String, NavigableMap<Integer, ElfValidationSections.Fragment>> fragments() {
        var result = new HashMap<String, NavigableMap<Integer, ElfValidationSections.Fragment>>();
        byName.forEach((name, parts) -> {
            if (parts.size() == 1) return;
            var fragments = new TreeMap<Integer, ElfValidationSections.Fragment>();
            for (var part : parts) {
                if (part.bytes().length != 0) {
                    fragments.put(part.start(), new ElfValidationSections.Fragment(part.sectionIndex(), part.group(),
                        part.start(), part.start() + part.bytes().length, part.address()));
                }
            }
            result.put(name, java.util.Collections.unmodifiableNavigableMap(fragments));
        });
        return result;
    }
}
