package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfImage;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Reads the real units and aranges from a linked, source-built compiler fixture. */
public final class CompilerArangesSmoke {
    public static void main(String[] args) throws Exception {
        for (String arg : args) {
            ElfImage image = ElfImage.read(Path.of(arg));
            var sections = sections(image);
            List<DwarfAddressSpace.Section> code = image.sections().stream().filter(ElfImage.Section::isExecutableAllocation)
                .map(sec -> new DwarfAddressSpace.Section(sec.virtualAddress(), sec.size(), true)).toList();
            var addresses = new HashMap<String, Long>();
            for (var section : image.sections()) addresses.put(section.name(), section.virtualAddress());
            var frames = DwarfFrames.verify(sections, addresses, image.is64Bit() ? 8 : 4, image.machine(),
                image.byteOrder() == java.nio.ByteOrder.BIG_ENDIAN);
            var table = sections.get(".debug_aranges");
            if (table == null || table.remaining() == 0) throw new AssertionError("compiler fixture contains no aranges");
            var units = DwarfUnits.read(sections, new DwarfAddressSpace(image.is64Bit() ? 8 : 4, code), DwarfUnits.Mode.GENERAL);
            if (units.entries() <= units.units() || units.attributes() == 0 || units.references() == 0) {
                throw new AssertionError("expected child DIEs, attributes and references in compiler fixture");
            }
            System.out.println("compiler-aranges=PASS file=" + Path.of(arg).getFileName() + " units=" + units.units() +
                " entries=" + units.entries() + " attributes=" + units.attributes() + " references=" + units.references() +
                " expressions=" + units.expressions() + " locations=" + units.locations() + " ranges=" + units.ranges() +
                " line_rows=" + units.lineRows() + " frames=" + frames.count() + " frame_alignment=" + frames.alignment().size());
        }
    }

    static Map<String, DwarfInput> sections(ElfImage image) throws IOException {
        var sections = new HashMap<String, DwarfInput>();
        for (var section : image.sections()) {
            if (section.name().startsWith(".debug_") || section.name().equals(".eh_frame")) {
                sections.put(section.name(), new DwarfInput(section.name(), image.sectionData(section), image.byteOrder()));
            }
        }
        return sections;
    }
}
