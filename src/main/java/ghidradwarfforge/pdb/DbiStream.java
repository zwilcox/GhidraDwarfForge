package ghidradwarfforge.pdb;

import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The DBI stream: a 64-byte header, then the module info, section contribution, section
 * map, file info, type server map, edit-and-continue and optional debug header substreams.
 */
final class DbiStream {
    static final long VERSION_V70 = 19990903L;
    static final long SECTION_CONTRIBUTIONS_V60 = 0xf12eba2dL;
    /** The new-format flag with toolchain version 14.11, as lld writes it. */
    static final int BUILD_NUMBER = 0x8e0b;
    static final int NO_STREAM = 0xffff;
    static final int OPTIONAL_DEBUG_STREAMS = 11;
    static final int SECTION_HEADER_SLOT = 5;
    static final int FRAME_DATA_SLOT = 9;

    static final int MAP_READ = 0x1;
    static final int MAP_WRITE = 0x2;
    static final int MAP_EXECUTE = 0x4;
    static final int MAP_ADDRESS_IS_32_BIT = 0x8;
    static final int MAP_IS_SELECTOR = 0x100;
    static final int MAP_IS_ABSOLUTE_ADDRESS = 0x200;
    static final long SCN_MEM_16BIT = 0x00020000L;
    static final long SCN_MEM_EXECUTE = 0x20000000L;
    static final long SCN_MEM_READ = 0x40000000L;
    static final long SCN_MEM_WRITE = 0x80000000L;

    /** Part of a section that a module's code occupies. */
    record Contribution(int section, long offset, long size, long characteristics, int module) {
    }

    /**
     * A module's DBI entry; its first contribution, if any, is repeated in the entry.
     *
     * @param lineBytes the size of the C13 line information after the symbols
     * @param files the names of the module's source files
     */
    record Module(String name, String objectName, int stream, long symbolBytes, long lineBytes, List<String> files,
            Contribution first) {
    }

    /** The streams the DBI header and optional debug header name; {@link #NO_STREAM} for none. */
    record Streams(int globals, int publics, int symbols, int sectionHeaders, int frameData) {
    }

    private DbiStream() {
    }

    static byte[] encode(PdbIdentity identity, int machine, List<PdbSection> sections, List<Module> modules,
            List<Contribution> contributions, Streams streams) {
        byte[] moduleInfo = moduleInfo(modules);
        byte[] sectionContributions = sectionContributions(contributions);
        byte[] sectionMap = sectionMap(sections);
        byte[] fileInfo = fileInfo(modules);
        byte[] editAndContinueNames = new PdbStringTable().encode();
        var optional = new LittleEndianOutput();
        for (int slot = 0; slot < OPTIONAL_DEBUG_STREAMS; slot++) {
            optional.u16(slot == SECTION_HEADER_SLOT ? streams.sectionHeaders()
                : slot == FRAME_DATA_SLOT ? streams.frameData() : NO_STREAM);
        }
        return new LittleEndianOutput().u32(0xffffffffL).u32(VERSION_V70).u32(identity.age())
            .u16(streams.globals()).u16(BUILD_NUMBER).u16(streams.publics()).u16(0).u16(streams.symbols()).u16(0)
            .u32(moduleInfo.length).u32(sectionContributions.length).u32(sectionMap.length).u32(fileInfo.length)
            .u32(0).u32(0).u32(optional.size()).u32(editAndContinueNames.length).u16(0).u16(machine).u32(0)
            .bytes(moduleInfo).bytes(sectionContributions).bytes(sectionMap).bytes(fileInfo)
            .bytes(editAndContinueNames).bytes(optional.toByteArray()).toByteArray();
    }

    private static byte[] moduleInfo(List<Module> modules) {
        var output = new LittleEndianOutput();
        for (Module module : modules) {
            output.u32(0);
            contribution(output, module.first());
            output.u16(0).u16(module.stream()).u32(module.symbolBytes()).u32(0).u32(module.lineBytes())
                .u16(module.files().size()).u16(0).u32(0).u32(0).u32(0).cString(module.name())
                .cString(module.objectName());
            while (output.size() % 4 != 0) {
                output.u8(0);
            }
        }
        return output.toByteArray();
    }

    private static byte[] sectionContributions(List<Contribution> contributions) {
        var output = new LittleEndianOutput().u32(SECTION_CONTRIBUTIONS_V60);
        contributions.stream()
            .sorted(Comparator.comparingInt(Contribution::section).thenComparingLong(Contribution::offset))
            .forEach(contribution -> contribution(output, contribution));
        return output.toByteArray();
    }

    /** A contribution entry, or the reference implementation's "none" entry for a null one. */
    private static void contribution(LittleEndianOutput output, Contribution contribution) {
        if (contribution == null) {
            output.u16(0xffff).u16(0).u32(0).u32(0xffffffffL).u32(0).u16(0xffff).u16(0).u32(0).u32(0);
            return;
        }
        output.u16(contribution.section()).u16(0).u32(contribution.offset()).u32(contribution.size())
            .u32(contribution.characteristics()).u16(contribution.module()).u16(0).u32(0).u32(0);
    }

    /** One entry per section, then one for absolute addresses. */
    private static byte[] sectionMap(List<PdbSection> sections) {
        int count = sections.size() + 1;
        var output = new LittleEndianOutput().u16(count).u16(count);
        for (int index = 0; index < sections.size(); index++) {
            PdbSection section = sections.get(index);
            output.u16(mapFlags(section.characteristics())).u16(0).u16(0).u16(index + 1).u16(0xffff).u16(0xffff)
                .u32(0).u32(section.extent());
        }
        return output.u16(MAP_ADDRESS_IS_32_BIT | MAP_IS_ABSOLUTE_ADDRESS).u16(0).u16(0).u16(count).u16(0xffff)
            .u16(0xffff).u32(0).u32(0xffffffffL).toByteArray();
    }

    static int mapFlags(long characteristics) {
        int flags = MAP_IS_SELECTOR;
        if ((characteristics & SCN_MEM_READ) != 0) {
            flags |= MAP_READ;
        }
        if ((characteristics & SCN_MEM_WRITE) != 0) {
            flags |= MAP_WRITE;
        }
        if ((characteristics & SCN_MEM_EXECUTE) != 0) {
            flags |= MAP_EXECUTE;
        }
        if ((characteristics & SCN_MEM_16BIT) == 0) {
            flags |= MAP_ADDRESS_IS_32_BIT;
        }
        return flags;
    }

    /**
     * Each module's source file names: the module count and, as lld writes it, the number of
     * distinct names; each module's first index into the name offsets and its file count; one
     * offset per module and file into the name buffer; then the names, each written once.
     * Readers sum the counts, so the 16-bit totals may saturate.
     */
    private static byte[] fileInfo(List<Module> modules) {
        Map<String, Integer> offsets = new LinkedHashMap<>();
        var names = new LittleEndianOutput();
        int references = 0;
        for (Module module : modules) {
            for (String file : module.files()) {
                if (!offsets.containsKey(file)) {
                    offsets.put(file, names.size());
                    names.cString(file);
                }
            }
        }
        var output = new LittleEndianOutput().u16(modules.size()).u16(Math.min(offsets.size(), 0xffff));
        for (Module module : modules) {
            output.u16(references & 0xffff);
            references += module.files().size();
        }
        modules.forEach(module -> output.u16(module.files().size()));
        modules.forEach(module -> module.files().forEach(file -> output.u32(offsets.get(file))));
        output.bytes(names.toByteArray());
        while (output.size() % 4 != 0) {
            output.u8(0);
        }
        return output.toByteArray();
    }
}
