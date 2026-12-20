package ghidradwarfforge.validation;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteOrder;
import java.util.List;
import java.util.Map;

/** The checker's work budget, the DIEs that siblings and expressions name, and the code an export's FDEs describe. */
public final class DwarfCheckerBoundsSmoke {
    private static final int CU = 0x11, STRUCTURE = 0x13, MEMBER = 0x0d, VARIABLE = 0x34, BASE_TYPE = 0x24, PARAMETER = 0x05;
    private static final int SIBLING = 0x01, LOCATION = 0x02, REF4 = 0x13, SEC_OFFSET = 0x17, EXPRLOC = 0x18;
    private static final int REF_ADDR = 0x10;
    private static final int DATA4 = 0x06, STRING = 0x08, DATA1 = 0x0b, FLAG_PRESENT = 0x19;
    private static final DwarfAddressSpace CODE = space();
    /** Code that spans 2^63 and code that ends at 2^64, where signed order and exclusive ends would fail. */
    private static final DwarfAddressSpace HIGH_CODE = highSpace();

    public static void main(String[] args) throws IOException {
        limits();
        budget();
        abbreviationAttributes();
        lineContexts();
        lineEntries();
        listEntries();
        sharedLocationLists();
        siblings();
        expressionReferences();
        frameRanges();
        System.out.println("java-dwarf-checker-bounds=PASS");
    }

    private static DwarfAddressSpace space() {
        try {
            return new DwarfAddressSpace(8, List.of(new DwarfAddressSpace.Section(0x1000, 0x100, true),
                new DwarfAddressSpace.Section(0x2000, 0x100, false)));
        }
        catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static DwarfAddressSpace highSpace() {
        try {
            return new DwarfAddressSpace(8, List.of(new DwarfAddressSpace.Section(0x7fff_ffff_ffff_f000L, 0x2000, true),
                new DwarfAddressSpace.Section(0xffff_ffff_ffff_f000L, 0x1000, true)));
        }
        catch (IOException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static void limits() throws IOException {
        try {
            new DwarfBudget(-1);
            throw new AssertionError("accepted a negative work budget");
        }
        catch (IllegalArgumentException expected) {
            require(expected.getMessage().equals("negative DWARF work budget"), expected.getMessage());
        }
        var budget = new DwarfBudget(5);
        rejects("exceeds its work budget", () -> budget.spend(-1));
        accepts("the whole budget", () -> budget.spend(5));
        require(budget.remaining() == 0, "spent units were not counted");
        rejects("exceeds its work budget", () -> budget.spend(1));
        long bytes = 3 + 4;
        var sized = DwarfBudget.forSections(Map.of("a", new Bytes().u16(0).u8(0).input("a"), "b", new Bytes().u32(0).input("b")));
        require(sized.remaining() == DwarfBudget.BASE + DwarfBudget.PER_BYTE * bytes, "budget not sized by every section");
    }

    private static void budget() throws IOException {
        // One declaration with a thousand attributes whose forms take no bytes, used by one-byte DIEs.
        var abbreviations = new Bytes().uleb(1).uleb(CU).u8(1).u16(0);
        abbreviations.uleb(2).uleb(VARIABLE).u8(0);
        // Vendor attributes 0x2400 onward carry no form rules of their own.
        for (int name = 0x2400; name < 0x2400 + 1000; name++) abbreviations.uleb(name).uleb(FLAG_PRESENT);
        abbreviations.u16(0).u8(0);
        accepts("a hundred wide DIEs", () -> units(abbreviations, 100, 2));
        rejects("exceeds its work budget", () -> units(abbreviations, 20_000, 2));
        // Each unit starts its table one declaration later, so every unit parses the rest of the table again.
        var table = new Bytes();
        var starts = new java.util.ArrayList<Integer>();
        for (int code = 1; code <= 800; code++) {
            starts.add(table.size());
            table.uleb(code).uleb(CU).u8(0).u16(0);
        }
        table.u8(0);
        var info = new Bytes();
        for (int index = 0; index < starts.size(); index++) {
            info.unit(starts.get(index), new Bytes().uleb(index + 1).bytes());
        }
        rejects("exceeds its work budget", () -> read(table, info));
    }

    private static void lineContexts() throws IOException {
        // A version 4 line program with one directory, one file and no rows.
        byte[] header = {2, 4, 1, -5, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 'd', 0, 0, 'x', 0, 1, 0, 0, 0};
        var program = new Bytes().u32(6 + header.length).u16(4).u32(header.length).write(header);
        var tables = new DwarfIndexedTables(Map.of(".debug_line", program.input(".debug_line")));
        var unit = new DwarfUnitHeader(0, 4, 1, 8, 4, 0, 0, -1, program.input(".debug_info"));
        long cost = 6 + header.length;
        var budget = new DwarfBudget(2 * cost);
        var lines = new DwarfLineProgram(CODE, tables, DwarfUnits.Mode.GENERAL, budget);
        accepts("first line context", () -> lines.verify(0, unit, true, 0));
        accepts("cached line context", () -> lines.verify(0, unit, true, 0));
        require(budget.remaining() == cost, "a cached line table was charged, or the first read was not");
        // Another string base is another context, which runs the program again.
        accepts("second line context", () -> lines.verify(0, unit, true, 8));
        require(budget.remaining() == 0, "a second line context was not charged for the whole program");
        rejects("exceeds its work budget", () -> lines.verify(0, unit, true, 16));
    }

    /** DWARF 5 directory entries whose extra forms take no bytes. */
    private static void lineEntries() throws IOException {
        accepts("a hundred wide directory entries", () -> directories(100));
        rejects("exceeds its work budget", () -> directories(20_000));
    }

    private static void directories(int count) throws IOException {
        var header = new Bytes().write(new byte[]{2, 4, 1, -5, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1});
        header.u8(255).uleb(1).uleb(STRING);
        for (int format = 1; format < 255; format++) header.uleb(0x2001).uleb(FLAG_PRESENT);
        header.uleb(count);
        for (int i = 0; i < count; i++) header.u8(0);
        header.u8(2).uleb(1).uleb(STRING).uleb(2).uleb(DATA1).uleb(1).u8('x').u8(0).u8(0);
        byte[] fields = header.bytes();
        var program = new Bytes().u32(8 + fields.length).u16(5).u8(8).u8(0).u32(fields.length).write(fields);
        var sections = Map.of(".debug_line", program.input(".debug_line"));
        var unit = new DwarfUnitHeader(0, 5, 1, 8, 4, 0, 0, -1, program.input(".debug_info"));
        new DwarfLineProgram(CODE, new DwarfIndexedTables(sections), DwarfUnits.Mode.GENERAL,
            DwarfBudget.forSections(sections)).verify(0, unit, true, 0);
    }

    private static void listEntries() throws IOException {
        // Two DWARF 4 ranges and the terminator: three entries each time a DIE names the list.
        var ranges = new Bytes().u64(0x10).u64(0x20).u64(0x30).u64(0x40).u64(0).u64(0);
        var budget = new DwarfBudget(3);
        var lists = new DwarfLists(Map.of(".debug_ranges", ranges.input(".debug_ranges")), false, budget);
        var unit = new DwarfUnitHeader(0, 4, 1, 8, 4, 0, 0, -1, ranges.input(".debug_info"));
        var offset = new DwarfValue(DwarfValue.SEC_OFFSET, 0, null);
        var base = new DwarfCodeAddress(0, BigInteger.valueOf(0x1000));
        var seen = new java.util.ArrayList<BigInteger>();
        accepts("first list read", () -> lists.read(unit, offset, 0, base, 0, null,
            (section, begin, end, expression) -> seen.add(begin)));
        require(seen.equals(List.of(BigInteger.valueOf(0x1010), BigInteger.valueOf(0x1030))) && budget.remaining() == 0,
            "range list entries " + seen + " or their charge");
        rejects("exceeds its work budget", () -> lists.read(unit, offset, 0, base, 0, null,
            (section, begin, end, expression) -> { }));
    }

    /** Declarations with many attributes, which each unit parses again from its own offset. */
    private static void abbreviationAttributes() throws IOException {
        var table = new Bytes();
        var starts = new java.util.ArrayList<Integer>();
        for (int code = 1; code <= 120; code++) {
            starts.add(table.size());
            table.uleb(code).uleb(CU).u8(0);
            for (int name = 0x2400; name < 0x2400 + 120; name++) table.uleb(name).uleb(FLAG_PRESENT);
            table.u16(0);
        }
        table.u8(0);
        var info = new Bytes();
        for (int index = 0; index < starts.size(); index++) {
            info.unit(starts.get(index), new Bytes().uleb(index + 1).bytes());
        }
        accepts("one unit per declaration", () -> read(table, new Bytes().unit(starts.get(119), new Bytes().uleb(120).bytes())));
        rejects("exceeds its work budget", () -> read(table, info));
    }

    private static void units(Bytes abbreviations, int entries, int code) throws IOException {
        var dies = new Bytes().uleb(1);
        for (int i = 0; i < entries; i++) dies.uleb(code);
        read(abbreviations, new Bytes().unit(0, dies.u8(0).bytes()));
    }

    /** Many DIEs that name one location list verify its expressions each time. */
    private static void sharedLocationLists() throws IOException {
        var nops = new int[60_000];
        java.util.Arrays.fill(nops, 0x96);
        accepts("ten DIEs that share a list", () -> located(10, nops));
        rejects("exceeds its work budget", () -> located(1000, nops));
        // Expressions in lists name DIEs too: 12 CU; 13 base type; 14 variable; 19 end of the CU's children.
        accepts("DW_OP_call4 in a list", () -> located(1, 0x99, 13, 0, 0, 0));
        rejects("DW_OP_call4 target .debug_info+0xf is not a DIE boundary", () -> located(1, 0x99, 15, 0, 0, 0));
    }

    private static void located(int variables, int... expression) throws IOException {
        var dies = new Bytes().uleb(1).uleb(5);
        for (int i = 0; i < variables; i++) dies.uleb(8).u32(12);
        var entries = new Bytes().u8(7).u64(0x1000).u64(0x1010).uleb(expression.length);
        for (int op : expression) entries.u8(op);
        byte[] list = entries.u8(0).bytes();
        var lists = new Bytes().u32(8 + list.length).u16(5).u8(8).u8(0).u32(0).write(list);
        read(declarations(), new Bytes().unit(0, dies.u8(0).bytes()), Map.of(".debug_loclists", lists));
    }

    private static Bytes declarations() {
        return new Bytes()
            .uleb(1).uleb(CU).u8(1).u16(0)
            .uleb(2).uleb(STRUCTURE).u8(1).uleb(SIBLING).uleb(REF4).u16(0)
            .uleb(3).uleb(MEMBER).u8(0).u16(0)
            .uleb(4).uleb(VARIABLE).u8(0).uleb(SIBLING).uleb(REF4).u16(0)
            .uleb(5).uleb(BASE_TYPE).u8(0).u16(0)
            .uleb(6).uleb(VARIABLE).u8(0).uleb(LOCATION).uleb(EXPRLOC).u16(0)
            .uleb(7).uleb(CU).u8(1).uleb(SIBLING).uleb(REF4).u16(0)
            .uleb(8).uleb(VARIABLE).u8(0).uleb(LOCATION).uleb(SEC_OFFSET).u16(0)
            .uleb(9).uleb(STRUCTURE).u8(0).uleb(SIBLING).uleb(DATA4).u16(0)
            .uleb(10).uleb(PARAMETER).u8(0).u16(0)
            .uleb(11).uleb(STRUCTURE).u8(1).uleb(SIBLING).uleb(REF_ADDR).u16(0)
            .u8(0);
    }

    private static void siblings() throws IOException {
        // 12 CU; 13 structure (sibling 20); 18 member; 19 end of its children; 20 variable (sibling 25); 25 end.
        accepts("exact siblings", () -> sibling(20, 25));
        rejects("refers to 0xc, not its next sibling at 0x14", () -> sibling(12, 25));
        rejects("refers to 0xd, not its next sibling at 0x14", () -> sibling(13, 25));
        rejects("refers to 0x12, not its next sibling at 0x14", () -> sibling(18, 25));
        rejects("refers to 0x13, not its next sibling at 0x19", () -> sibling(20, 19));
        rejects("refers to 0x19, not its next sibling at 0x14", () -> sibling(25, 25));
        rejects("root has no sibling", () -> read(declarations(), new Bytes().unit(0,
            new Bytes().uleb(7).u32(17).u8(0).bytes())));
        // A constant that happens to hold the next sibling's offset is still not a reference.
        rejects("DW_AT_sibling is not a reference within its unit", () -> read(declarations(), new Bytes().unit(0,
            new Bytes().uleb(1).uleb(9).u32(18).u8(0).bytes())));
        // DW_FORM_ref_addr names the sibling by section offset. Its unit starts at 14, its structure at 27
        // (unit offset 13) and its variable at 34 (unit offset 20); the unit ends at 40.
        accepts("section-relative sibling", () -> sectionSibling(34));
        rejects("refers to 0x14, not its next sibling at 0x22", () -> sectionSibling(20));
        rejects("DW_AT_sibling is not a reference within its unit", () -> sectionSibling(12));
        rejects("DW_AT_sibling is not a reference within its unit", () -> sectionSibling(40));
    }

    private static void sectionSibling(int structure) throws IOException {
        var first = new Bytes().unit(0, new Bytes().uleb(1).u8(0).bytes());
        var dies = new Bytes().uleb(1).uleb(11).u32(structure).uleb(3).u8(0).uleb(4).u32(25).u8(0);
        read(declarations(), first.unit(0, dies.bytes()));
    }

    private static void sibling(int structure, int variable) throws IOException {
        var dies = new Bytes().uleb(1).uleb(2).u32(structure).uleb(3).u8(0).uleb(4).u32(variable).u8(0);
        read(declarations(), new Bytes().unit(0, dies.bytes()));
    }

    private static void expressionReferences() throws IOException {
        // 12 CU; 13 base type; 14 variable whose location is the expression; then the end of the CU's children.
        accepts("DW_OP_call4 to a DIE", () -> expression(0x99, 13, 0, 0, 0));
        rejects("DW_OP_call4 target .debug_info+0xf is not a DIE boundary", () -> expression(0x99, 15, 0, 0, 0));
        rejects("DW_OP_call4 refers to DW_TAG 0x0", () -> expression(0x99, 21, 0, 0, 0));
        accepts("DW_OP_call2 to a DIE", () -> expression(0x98, 13, 0));
        rejects("DW_OP_call2 refers to DW_TAG 0x0", () -> expression(0x98, 19, 0));
        accepts("DW_OP_implicit_pointer to a variable", () -> expression(0xa0, 14, 0, 0, 0, 0));
        rejects("DW_OP_implicit_pointer target .debug_info+0x7 is not a DIE boundary", () -> expression(0xa0, 7, 0, 0, 0, 0));
        accepts("DW_OP_convert to a base type", () -> expression(0xa8, 13));
        accepts("DW_OP_convert to the generic type", () -> expression(0xa8, 0));
        rejects("DW_OP_convert refers to DW_TAG 0x34", () -> expression(0xa8, 14));
        rejects("reference outside its CU", () -> expression(0xa8, 100));
        // A ULEB of 2^63 reads as a negative offset.
        rejects("reference outside its CU", () -> expression(0xa8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 1));
        rejects("DW_OP 0xa5 refers to DW_TAG 0x34", () -> expression(0xa5, 0, 14));
        // DW_OP_call_ref names a .debug_info offset, here in the unit before the expression's.
        accepts("DW_OP_call_ref to another unit", () -> callRef(14));
        rejects("DW_OP_call_ref refers to DW_TAG 0x0", () -> callRef(15));
        rejects("DW_OP_call_ref target .debug_info+0x10 is not a DIE boundary", () -> callRef(16));
        // 12 CU; 13 base type; 14 formal parameter; 15 variable.
        accepts("DW_OP_GNU_parameter_ref to a parameter", () -> parameterReference(14));
        rejects("DW_OP_GNU_parameter_ref refers to DW_TAG 0x24", () -> parameterReference(13));
    }

    private static void expression(int... operations) throws IOException {
        var dies = new Bytes().uleb(1).uleb(5).uleb(6).uleb(operations.length);
        for (int operation : operations) dies.u8(operation);
        read(declarations(), new Bytes().unit(0, dies.u8(0).bytes()));
    }

    /** 12 CU; 13 and 14 base types; 15 the end of its children. Then 28 CU; 29 a variable. */
    private static void callRef(int target) throws IOException {
        var first = new Bytes().uleb(1).uleb(5).uleb(5).u8(0);
        var second = new Bytes().uleb(1).uleb(6).uleb(5).u8(0x9a).u32(target).u8(0);
        read(declarations(), new Bytes().unit(0, first.bytes()).unit(0, second.bytes()));
    }

    private static void parameterReference(int target) throws IOException {
        var dies = new Bytes().uleb(1).uleb(5).uleb(10).uleb(6).uleb(5).u8(0xfa).u32(target).u8(0);
        read(declarations(), new Bytes().unit(0, dies.bytes()));
    }

    private static void read(Bytes abbreviations, Bytes info) throws IOException {
        read(abbreviations, info, Map.of());
    }

    private static void read(Bytes abbreviations, Bytes info, Map<String, Bytes> others) throws IOException {
        var sections = new java.util.HashMap<String, DwarfInput>();
        sections.put(".debug_abbrev", abbreviations.input(".debug_abbrev"));
        sections.put(".debug_info", info.input(".debug_info"));
        others.forEach((name, bytes) -> sections.put(name, bytes.input(name)));
        DwarfUnits.read(sections, CODE, DwarfUnits.Mode.GENERAL);
    }

    private static void frameRanges() throws IOException {
        // Executables (2) and shared objects (3) are checked when exported. Relocatable objects (1) and original files are not.
        require(DwarfFrames.exportedCode(DwarfUnits.Mode.EXPORT, 2, CODE) == CODE &&
            DwarfFrames.exportedCode(DwarfUnits.Mode.EXPORT, 3, CODE) == CODE, "an exported image's FDEs went unchecked");
        require(DwarfFrames.exportedCode(DwarfUnits.Mode.EXPORT, 1, CODE) == null, "a relocatable object's FDEs were checked");
        require(DwarfFrames.exportedCode(DwarfUnits.Mode.ORIGINAL, 2, CODE) == null &&
            DwarfFrames.exportedCode(DwarfUnits.Mode.GENERAL, 2, CODE) == null, "an original file's FDEs were checked");
        // .text is [0x1000,0x1100) and .data [0x2000,0x2100).
        accepts("adjacent FDEs in .text", () -> frames(true, 0x1000, 0x10, 0x1010, 0x10));
        accepts("FDEs in any order", () -> frames(true, 0x1010, 0x10, 0x1000, 0x10));
        accepts("an empty FDE outside .text", () -> frames(true, 0x2000, 0));
        rejects("FDE range 0x2000..0x2010 outside a valid .text range", () -> frames(true, 0x2000, 0x10));
        rejects("FDE range 0x10f0..0x1110 outside a valid .text range", () -> frames(true, 0x10f0, 0x20));
        rejects("overlapping FDE ranges in .debug_frame at 0x1008", () -> frames(true, 0x1008, 0x10, 0x1000, 0x10));
        rejects("overlapping FDE ranges in .debug_frame at 0x1000", () -> frames(true, 0x1000, 0x10, 0x1000, 0x10));
        rejects("overlapping FDE ranges in .debug_frame at 0x100f", () -> frames(true, 0x1000, 0x10, 0x100f, 0x10));
        // Addresses compare as unsigned values, and a range may end at 2^64.
        accepts("adjacent FDEs across 2^63", () -> highFrames(0x7fff_ffff_ffff_fff0L, 0x20, 0x8000_0000_0000_0010L, 0x10));
        rejects("overlapping FDE ranges in .debug_frame at 0x8000000000000000",
            () -> highFrames(0x7fff_ffff_ffff_fff0L, 0x20, 0x8000_0000_0000_0000L, 0x20));
        accepts("adjacent FDEs ending at 2^64", () -> highFrames(0xffff_ffff_ffff_fff0L, 0x10, 0xffff_ffff_ffff_ffe0L, 0x10));
        rejects("overlapping FDE ranges in .debug_frame at 0xfffffffffffffff8",
            () -> highFrames(0xffff_ffff_ffff_ffe0L, 0x20, 0xffff_ffff_ffff_fff8L, 0x8));
        // Without code, as for original files, neither rule applies.
        accepts("original FDEs", () -> frames(false, 0x2000, 0x10, 0x1000, 0x10, 0x1000, 0x10));
        // .eh_frame and .debug_frame are checked separately, since both can describe the same function.
        accepts("one function in both sections", () -> DwarfFrames.verify(Map.of(
            ".debug_frame", debugFrame(0x1000, 0x10).input(".debug_frame"),
            ".eh_frame", ehFrame(0x1000, 0x10).input(".eh_frame")), Map.of(), 8, 62, false, CODE));
        rejects("overlapping FDE ranges in .eh_frame at 0x1000", () -> eh(ehFrame(0x1000, 0x10, 0x1000, 0x10)));
        // Extended .eh_frame records are read twice, once for each CIE pointer width, and only the accepted
        // reading's ranges count.
        accepts("extended .eh_frame", () -> eh(extendedEhFrame(0x1000, 0x10, 0x1010, 0x10)));
        rejects("overlapping FDE ranges in .eh_frame at 0x1000", () -> eh(extendedEhFrame(0x1000, 0x10, 0x1000, 0x10)));
        rejects("FDE range 0x2000..0x2010 outside a valid .text range", () -> eh(extendedEhFrame(0x2000, 0x10)));
    }

    private static void eh(Bytes frame) throws IOException {
        DwarfFrames.verify(Map.of(".eh_frame", frame.input(".eh_frame")), Map.of(), 8, 62, false, CODE);
    }

    private static void highFrames(long... ranges) throws IOException {
        DwarfFrames.verify(Map.of(".debug_frame", debugFrame(ranges).input(".debug_frame")), Map.of(), 8, 62, false,
            HIGH_CODE);
    }

    private static void frames(boolean export, long... ranges) throws IOException {
        DwarfFrames.verify(Map.of(".debug_frame", debugFrame(ranges).input(".debug_frame")), Map.of(), 8, 62, false,
            export ? CODE : null);
    }

    /** A version 1 CIE padded to eight bytes, then one FDE per start and length. */
    private static Bytes debugFrame(long... ranges) {
        var frame = new Bytes().u32(12).u32(0xffff_ffffL).u8(1).u8(0).uleb(1).u8(0x78).u8(16).u16(0).u8(0);
        for (int i = 0; i < ranges.length; i += 2) frame.u32(20).u32(0).u64(ranges[i]).u64(ranges[i + 1]);
        return frame;
    }

    private static Bytes ehFrame(long... ranges) {
        var frame = new Bytes().u32(12).u32(0).u8(1).u8(0).uleb(1).u8(0x78).u8(16).u16(0).u8(0);
        for (int i = 0; i < ranges.length; i += 2) {
            int pointer = frame.size() + 4;
            frame.u32(20).u32(pointer).u64(ranges[i]).u64(ranges[i + 1]);
        }
        return frame.u32(0);
    }

    /** A 64-bit CIE with an eight-byte identifier, which the four-byte reading takes as CIE version 0. */
    private static Bytes extendedEhFrame(long... ranges) {
        var frame = new Bytes().u32(0xffff_ffffL).u64(20).u64(0).u8(1).u8(0).uleb(1).u8(0x78).u8(16).u32(0).u16(0).u8(0);
        for (int i = 0; i < ranges.length; i += 2) {
            int pointer = frame.size() + 12;
            frame.u32(0xffff_ffffL).u64(28).u64(pointer).u64(ranges[i]).u64(ranges[i + 1]).u32(0);
        }
        return frame.u32(0);
    }

    @FunctionalInterface
    private interface Check {
        void run() throws IOException;
    }

    private static void require(boolean condition, String failure) {
        if (!condition) throw new AssertionError(failure);
    }

    /** Valid input must pass. A rejection fails the smoke by assertion. */
    private static void accepts(String label, Check check) {
        try {
            check.run();
        }
        catch (IOException rejected) {
            throw new AssertionError(label + " was rejected: " + rejected.getMessage(), rejected);
        }
    }

    private static void rejects(String reason, Check check) throws IOException {
        try {
            check.run();
        }
        catch (IOException expected) {
            if (expected.getMessage().contains(reason)) return;
            throw new AssertionError("expected \"" + reason + "\", got \"" + expected.getMessage() + "\"", expected);
        }
        throw new AssertionError("accepted input that must fail with \"" + reason + "\"");
    }

    private static final class Bytes {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        Bytes u8(int value) { out.write(value); return this; }
        Bytes write(byte[] bytes) { out.writeBytes(bytes); return this; }
        Bytes u16(int value) { return u8(value).u8(value >>> 8); }
        Bytes u32(long value) { return u16((int)value).u16((int)(value >>> 16)); }
        Bytes u64(long value) { return u32(value).u32(value >>> 32); }

        Bytes uleb(long value) {
            do {
                int low = (int)(value & 0x7f);
                value >>>= 7;
                u8(value == 0 ? low : low | 0x80);
            } while (value != 0);
            return this;
        }

        /** A DWARF 5 compile unit with eight-byte addresses. */
        Bytes unit(int abbreviations, byte[] entries) {
            u32(8 + entries.length).u16(5).u8(1).u8(8).u32(abbreviations);
            out.writeBytes(entries);
            return this;
        }

        int size() { return out.size(); }
        byte[] bytes() { return out.toByteArray(); }
        DwarfInput input(String name) { return new DwarfInput(name, bytes(), ByteOrder.LITTLE_ENDIAN); }
    }
}
