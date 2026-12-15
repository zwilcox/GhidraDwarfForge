package ghidradwarfforge.dwarf;

import ghidradwarfforge.calls.CallValue;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.validation.DieListing;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import static ghidradwarfforge.encoding.DwarfConstants.*;

/** Checks production unit ownership, references and failure isolation at every target width and order. */
public final class DwarfCompilationUnitSmoke {
    public static final List<String> DEFAULT_PROFILES = List.of("x86_64", "mips64be", "i386", "mips32be");
    private record Profile(int width, ByteOrder order) {
        long address() {
            return width == 8 ? 0x1_0000_1000L : 0x40_1000L;
        }

        static Profile from(String name) {
            return switch (name) {
                case "x86_64", "arm64", "aarch64", "mips64le" -> new Profile(8, ByteOrder.LITTLE_ENDIAN);
                case "mips64be", "mips64high" -> new Profile(8, ByteOrder.BIG_ENDIAN);
                case "i386", "arm32", "mips32le" -> new Profile(4, ByteOrder.LITTLE_ENDIAN);
                case "mips32be", "arm32be8" -> new Profile(4, ByteOrder.BIG_ENDIAN);
                default -> throw new IllegalArgumentException("unknown test layout " + name);
            };
        }
    }

    private DwarfCompilationUnitSmoke() { }

    private static Die calls(String name, Profile profile) {
        Die unit = Die.compilationUnit();
        unit.string(DW_AT_NAME, name);
        Die caller = unit.child(DW_TAG_SUBPROGRAM);
        caller.string(DW_AT_NAME, "synthetic_caller");
        caller.address(DW_AT_LOW_PC, profile.address());
        caller.flag(DW_AT_CALL_ALL_CALLS, true);
        Die callee = unit.child(DW_TAG_SUBPROGRAM);
        callee.string(DW_AT_NAME, "synthetic_callee");
        callee.address(DW_AT_LOW_PC, profile.address() + 0x100);
        Die formal = callee.child(DW_TAG_FORMAL_PARAMETER);
        formal.string(DW_AT_NAME, "synthetic_parameter");

        Die site = caller.child(DW_TAG_CALL_SITE);
        site.address(DW_AT_CALL_PC, profile.address() + 4);
        site.address(DW_AT_CALL_RETURN_PC, profile.address() + 8);
        site.reference(DW_AT_CALL_ORIGIN, callee);
        Die parameter = site.child(DW_TAG_CALL_SITE_PARAMETER);
        parameter.reference(DW_AT_CALL_PARAMETER, formal);
        parameter.expression(DW_AT_LOCATION, new byte[] {0x50});
        byte[] value = {(byte) 0xa3, 1, 0x50};
        parameter.expression(DW_AT_CALL_VALUE, value);
        Arrays.fill(value, (byte) 0);

        var first = new CallValue.Incoming(5, profile.width);
        var second = new CallValue.Incoming(6, profile.width);
        var condition = CallValue.binary(CallValue.Op.EQUAL, second, new CallValue.Literal(0, profile.width), 1);
        var signedByte = CallValue.extend(CallValue.slice(first, 0, 1), true, profile.width);
        var computed = CallValue.select(condition,
            CallValue.binary(CallValue.Op.ADD, signedByte, new CallValue.Literal(1, profile.width), profile.width),
            CallValue.binary(CallValue.Op.ADD, first, second, profile.width));
        Die generated = site.child(DW_TAG_CALL_SITE_PARAMETER);
        generated.expression(DW_AT_LOCATION, new byte[] {0x51});
        byte[] generatedValue = computed.dwarf(profile.width, profile.order);
        generated.expression(DW_AT_CALL_VALUE, generatedValue);
        Arrays.fill(generatedValue, (byte) 0);
        return unit;
    }

    private static Map<String, byte[]> write(Die die, Profile profile, BooleanSupplier cancelled) {
        return DwarfCompilationUnit.write(die, profile.width, profile.order, Map.of(), cancelled);
    }

    private static void rejected(Runnable invalid) {
        try {
            invalid.run();
            throw new AssertionError("invalid compilation unit was accepted");
        }
        catch (IllegalArgumentException expected) { }
    }

    private static void compare(Map<String, byte[]> expected, Map<String, byte[]> actual) {
        if (!expected.keySet().equals(actual.keySet())) throw new AssertionError("section set changed");
        for (String name : expected.keySet()) {
            if (!Arrays.equals(expected.get(name), actual.get(name))) throw new AssertionError(name + " changed");
        }
    }

    private static void checkUnitBoundaries(Profile profile) {
        Die unit = Die.compilationUnit();
        Die child = unit.child(DW_TAG_SUBPROGRAM);
        rejected(() -> write(child, profile, () -> false));
        rejected(() -> child.child(DW_TAG_COMPILE_UNIT));
        rejected(() -> child.child(0));
        rejected(() -> child.string(0, "invalid attribute"));
        rejected(() -> DwarfCompilationUnit.write(unit, 2, profile.order, Map.of(), () -> false));

        String name = "analyse_λ_🔍";
        unit.string(DW_AT_NAME, name);
        child.string(DW_AT_NAME, name);
        byte[] expected = (name + "\0").getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(expected, write(unit, profile, () -> false).get(".debug_str"))) {
            throw new AssertionError("expected one complete UTF-8 string shared by both DIEs");
        }
        for (String invalid : List.of("cut\0off", "\uD800")) {
            Die badName = Die.compilationUnit();
            badName.string(DW_AT_NAME, invalid);
            rejected(() -> write(badName, profile, () -> false));
        }

        Die missing = Die.compilationUnit();
        missing.sectionOffset(DW_AT_STMT_LIST, ".debug_line", 0);
        rejected(() -> write(missing, profile, () -> false));
        for (long offset : new long[] { -1, 8 }) {
            Die atBoundary = Die.compilationUnit();
            atBoundary.sectionOffset(DW_AT_STMT_LIST, ".debug_line", offset);
            rejected(() -> DwarfCompilationUnit.write(atBoundary, profile.width, profile.order,
                Map.of(".debug_line", new byte[8]), () -> false));
        }
    }

    private static void checkRef4AndSectionOffset(Profile profile) {
        var unit = Die.compilationUnit();
        unit.reference(DW_AT_TYPE, unit.child(DW_TAG_BASE_TYPE));
        unit.sectionOffset(DW_AT_STMT_LIST, ".debug_line", 7);
        byte[] info = DwarfCompilationUnit.write(unit, profile.width, profile.order,
            Map.of(".debug_line", new byte[8]), () -> false).get(".debug_info");
        // One CU and one child. The 12-byte unit header and both four-byte
        // attributes put the child at CU-relative offset 21 for either target width.
        var expected = ByteBuffer.allocate(23).order(profile.order);
        expected.putInt(19).putShort((short) 5).put((byte) 1).put((byte) profile.width).putInt(0);
        expected.put((byte) 1).putInt(21).putInt(7).put((byte) 2).put((byte) 0);
        if (!Arrays.equals(expected.array(), info)) throw new AssertionError("DWARF32 reference or section offset encoding");
        var out = new DwarfOutput(profile.width, profile.order);
        out.fixed(0x7e, 1);
        rejected(() -> out.offset(0x1_0000_0007L));
        rejected(() -> out.fixed(0, 3));
        rejected(() -> DwarfOutput.writeUleb(out, -1));
        if (!Arrays.equals(out.toByteArray(), new byte[] {0x7e})) {
            throw new AssertionError("rejected DWARF operand left partial bytes in the stream");
        }
    }

    /**
     * A declared structure has DW_AT_declaration and no size or members, as GCC writes struct S;,
     * and an array of no elements has a count of 0 and no size.
     */
    private static void zeroLengthTypes(Profile profile) {
        var graph = new TypeGraph(List.of(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED),
            new TypeGraph.BaseType("char", "char", 1, TypeGraph.BaseEncoding.SIGNED_CHAR),
            new TypeGraph.AggregateType("placeholder", "placeholder", 0, TypeGraph.AggregateKind.STRUCTURE, List.of(), true),
            new TypeGraph.ArrayType("char[0]", "char[0]", 0, new TypeGraph.TypeRef("char"), 0),
            new TypeGraph.AggregateType("packet", "packet", 4, TypeGraph.AggregateKind.STRUCTURE,
                List.of(new TypeGraph.Member("count", new TypeGraph.TypeRef("int"), 0),
                    new TypeGraph.Member("data", new TypeGraph.TypeRef("char[0]"), 4)))));
        Die unit = Die.compilationUnit();
        new DwarfTypeDies(unit, graph, Map.of()).populate(profile.order, () -> { });
        List<DieListing.Entry> entries;
        try {
            entries = DieListing.entries(write(unit, profile, () -> false), profile.order);
        }
        catch (java.io.IOException invalid) {
            throw new AssertionError("the validator rejected the written types", invalid);
        }
        var structures = new java.util.ArrayList<String>();
        for (int index = 0; index < entries.size(); index++) {
            var entry = entries.get(index);
            var attributes = entry.attributes();
            boolean children = index + 1 < entries.size() && entries.get(index + 1).depth() > entry.depth();
            if (entry.tag() == DW_TAG_STRUCTURE_TYPE) {
                structures.add((attributes.contains((int) DW_AT_DECLARATION) ? "declared" : "defined") +
                    (attributes.contains((int) DW_AT_BYTE_SIZE) ? " sized" : "") + (children ? " members" : ""));
            }
            if (entry.tag() == DW_TAG_ARRAY_TYPE && (attributes.contains((int) DW_AT_BYTE_SIZE) ||
                    !entries.get(index + 1).attributes().contains((int) DW_AT_COUNT))) {
                throw new AssertionError("an array of no elements has a size or no count: " + entries);
            }
        }
        structures.sort(null);
        if (!structures.equals(List.of("declared", "defined sized members"))) {
            throw new AssertionError("declared and defined structures: " + structures);
        }
    }

    private static Map<String, byte[]> check(Profile profile) {
        zeroLengthTypes(profile);
        checkUnitBoundaries(profile);
        checkRef4AndSectionOffset(profile);
        Die first = calls("call-site.c", profile);
        Map<String, byte[]> baseline = write(first, profile, () -> false);
        Die other = calls("independent-export.c", profile);
        var second = write(other, profile, () -> false);
        if (Arrays.equals(baseline.get(".debug_str"), second.get(".debug_str"))) {
            throw new AssertionError("distinct units shared a string table");
        }
        // The foreign entry stays valid in its own unit. This unit cannot refer to it.
        Die foreign = Die.compilationUnit();
        foreign.reference(DW_AT_TYPE, other);
        rejected(() -> write(foreign, profile, () -> false));
        Die invalidOffset = Die.compilationUnit();
        invalidOffset.sectionOffset(DW_AT_STMT_LIST, ".debug_line", 0x1_0000_0007L);
        rejected(() -> DwarfCompilationUnit.write(invalidOffset, profile.width, profile.order,
            Map.of(".debug_line", new byte[8]), () -> false));
        if (profile.width == 4) {
            Die overflow = Die.compilationUnit();
            overflow.address(DW_AT_LOW_PC, 0x1_0000_0007L);
            rejected(() -> write(overflow, profile, () -> false));
        }
        rejected(() -> first.string(DW_AT_NAME, "duplicate"));
        int[] steps = {0};
        try {
            write(first, profile, () -> ++steps[0] == 3);
            throw new AssertionError("ignored mid-unit cancellation");
        }
        catch (CancellationException expected) { }

        compare(baseline, write(first, profile, () -> false));
        compare(baseline, write(calls("call-site.c", profile), profile, () -> false));
        return baseline;
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 2) throw new IllegalArgumentException("expected [target [empty section directory]]");
        var profiles = args.length == 0 ? DEFAULT_PROFILES : List.of(args[0]);
        for (String name : profiles) {
            var sections = check(Profile.from(name));
            if (args.length == 2) {
                Path output = Files.createDirectories(Path.of(args[1]));
                for (var section : sections.entrySet()) {
                    Files.write(output.resolve(section.getKey()), section.getValue(), StandardOpenOption.CREATE_NEW);
                }
            }
        }
        System.out.println("compilation-unit=PASS");
    }
}
