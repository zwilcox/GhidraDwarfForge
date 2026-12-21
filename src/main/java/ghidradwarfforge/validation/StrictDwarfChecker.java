package ghidradwarfforge.validation;

import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.elf.ElfValidationSections;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;

/** Standalone command-line validator for original ELF files and exported sidecars. */
public final class StrictDwarfChecker {
    static final String VERSION = "GhidraDwarfForge StrictDwarfChecker, output compatible with forge-dwarf-check 1.0.0";

    private StrictDwarfChecker() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream output, PrintStream errors) {
        if (args.length == 1 && args[0].equals("--version")) {
            // Reports keep the Rust checker's format; the version names this implementation.
            output.println(VERSION);
            return 0;
        }
        var mode = args.length == 2 ? switch (args[0]) {
            case "--verify" -> DwarfUnits.Mode.GENERAL;
            case "--verify-original" -> DwarfUnits.Mode.ORIGINAL;
            case "--verify-export" -> DwarfUnits.Mode.EXPORT;
            default -> null;
        } : null;
        if (mode == null) {
            errors.println("usage: forge-dwarf-check --verify <sidecar> | --verify-original <original> | --verify-export <exported-sidecar> | --version");
            return 2;
        }
        try {
            var image = ElfImage.read(Path.of(args[1]));
            var contents = ElfValidationSections.read(image);
            var sections = new HashMap<String, DwarfInput>();
            contents.sections().forEach((name, bytes) -> sections.put(name, new DwarfInput(name, bytes, image.byteOrder(),
                contents.relocations().getOrDefault(name, Collections.emptyNavigableMap()),
                contents.fragments().getOrDefault(name, Collections.emptyNavigableMap()))));
            if (mode == DwarfUnits.Mode.EXPORT) {
                for (String name : java.util.List.of(".debug_info", ".debug_abbrev", ".debug_line")) {
                    if (!sections.containsKey(name) || sections.get(name).end() == 0) throw new IOException("exported sidecar is missing " + name);
                }
            }
            int width = image.is64Bit() ? 8 : 4;
            var allocations = new java.util.ArrayList<DwarfAddressSpace.Section>();
            for (int index = 0; index < image.sections().size(); index++) {
                var s = image.sections().get(index);
                if (!s.isInactive() && s.isAllocated()) allocations.add(new DwarfAddressSpace.Section(s.virtualAddress(), s.size(),
                    s.isExecutableAllocation(), image.type() == 1 ? index : 0));
            }
            var space = new DwarfAddressSpace(width, allocations);
            var units = DwarfUnits.read(sections, space, mode);
            var addresses = new HashMap<String, Long>();
            for (var section : image.sections()) {
                if (!section.isInactive()) addresses.putIfAbsent(section.name(), section.virtualAddress());
            }
            var frames = DwarfFrames.verify(sections, addresses, width, image.machine(), image.byteOrder() == ByteOrder.BIG_ENDIAN,
                DwarfFrames.exportedCode(mode, image.type(), space));
            ElfValidationSections.requireUnchanged(image);
            frames.alignment().forEach(output::println);
            output.println("forge-dwarf-check 1 units=" + units.units() + " entries=" + units.entries() +
                " attributes=" + units.attributes() + " references=" + units.references() + " ranges=" + units.ranges() +
                " line_rows=" + units.lineRows() + " locations=" + units.locations() + " expressions=" + units.expressions() +
                " frames=" + frames.count() + " frame_alignment=" + frames.alignment().size());
            return 0;
        }
        catch (IOException | IllegalArgumentException | io.airlift.compress.MalformedInputException failure) {
            errors.println("forge-dwarf-check: " + failure.getMessage());
            return 1;
        }
    }
}
