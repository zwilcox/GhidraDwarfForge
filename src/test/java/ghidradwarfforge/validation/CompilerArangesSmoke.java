package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfImage;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;

/** Reads the real CU headers and aranges from a linked, source-built compiler fixture. */
public final class CompilerArangesSmoke {
    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            ElfImage image = ElfImage.read(Path.of(arg));
            var units = new HashMap<Long, Integer>();
            var info = section(image, ".debug_info");
            var abbreviations = new DwarfAbbreviations(section(image, ".debug_abbrev"));
            int[] entriesAndAttributes = new int[2];
            while (info.remaining() > 0) {
                var header = DwarfUnitHeader.read(info, false);
                DwarfDieReader.read(header, abbreviations, (offset, tag, attributes) -> {
                    if (tag != 0) entriesAndAttributes[0]++;
                    entriesAndAttributes[1] += attributes.size();
                });
                if (header.typeDie() < 0) units.put((long)header.offset(), header.addressWidth());
            }
            if (units.isEmpty()) throw new AssertionError("compiler fixture contains no compilation units");
            List<DwarfAddressSpace.Section> code = image.sections().stream().filter(ElfImage.Section::isExecutableAllocation)
                .map(sec -> new DwarfAddressSpace.Section(sec.virtualAddress(), sec.size(), true)).toList();
            var table = section(image, ".debug_aranges");
            if (table.remaining() == 0) throw new AssertionError("compiler fixture contains no aranges");
            DwarfAranges.verify(table, units, new DwarfAddressSpace(image.is64Bit() ? 8 : 4, code), false);
            if (entriesAndAttributes[0] <= units.size() || entriesAndAttributes[1] == 0) {
                throw new AssertionError("expected child DIEs and attributes in compiler fixture");
            }
            System.out.println("compiler-aranges=PASS file=" + Path.of(arg).getFileName() + " units=" + units.size() +
                " entries=" + entriesAndAttributes[0] + " attributes=" + entriesAndAttributes[1]);
        }
    }

    private static DwarfInput section(ElfImage image, String name) throws Exception {
        var section = image.sections().stream().filter(s -> s.name().equals(name)).findFirst().orElseThrow();
        return new DwarfInput(name, image.sectionData(section), image.byteOrder());
    }
}
