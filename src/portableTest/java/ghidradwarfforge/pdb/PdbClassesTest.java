package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ghidradwarfforge.pdb.PdbTypes.Access;
import ghidradwarfforge.pdb.PdbTypes.MethodKind;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * C++ classes: bases, virtual bases, virtual function tables, methods, overloads, static
 * members, nested types, access and member function ids. The references are clang 16's -O0
 * builds of {@code src/test/pdb/classes/classes.cpp} for x86_64 and i686, linked by lld 18.
 * Beside it, {@code classes-TARGET.layout} holds each one's types in {@link TypeLayouts}'s
 * C++ form and {@code classes-TARGET.symbols} holds its procedures in
 * {@link ProcedureSymbols} form.
 */
class PdbClassesTest {
    private static final Path REFERENCE = Path.of("src/test/pdb/classes");
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("5a1e3c7d0b9f4e2a8c6d1f3b5e7a9c0d"), 1, 0x7d3c1e5aL);
    private static final PdbTypes.CallingConvention CDECL = PdbTypes.CallingConvention.CDECL;
    private static final Pattern PROCEDURE = Pattern.compile("#0 S_GPROC32 \\[size = \\d+\\] `(.*)`\\R"
        + " +parent = 0, end = #\\d+, addr = 0001:(\\d+), code size = (\\d+)\\R +type = `(.*)`, debug start");

    /**
     * What differs between the reference builds: the machine, image base and sections, the
     * pointer size, {@code size_t}, and the calling convention of methods that take
     * {@code this}.
     */
    record Target(String name, int machine, long base, int pointer, String sizeType,
            PdbTypes.CallingConvention methods, List<PdbSection> sections) {
        /** Rounds up to a multiple of the pointer size, the classes' alignment. */
        long aligned(long size) {
            return (size + pointer - 1) / pointer * pointer;
        }
    }

    static final Target X64 = new Target("x86_64", CodeViewRegisters.AMD64, 0x140000000L, 8, "unsigned long long",
        CDECL, List.of(PdbSymbolsTest.section(".text", 0x1000, 0x918, 0x60000020L),
            PdbSymbolsTest.section(".rdata", 0x2000, 0x290, 0x40000040L),
            PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L),
            PdbSymbolsTest.section(".pdata", 0x4000, 0x1c8, 0x40000040L),
            PdbSymbolsTest.section(".reloc", 0x5000, 0x28, 0x42000040L)));
    static final Target X86 = new Target("i686", CodeViewRegisters.I386, 0x400000L, 4, "unsigned int",
        PdbTypes.CallingConvention.THISCALL, List.of(PdbSymbolsTest.section(".text", 0x1000, 0x87d, 0x60000020L),
            PdbSymbolsTest.section(".rdata", 0x2000, 0x116, 0x40000040L),
            PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L),
            PdbSymbolsTest.section(".reloc", 0x4000, 0x50, 0x42000040L)));
    static final List<Target> TARGETS = List.of(X64, X86);

    /** A member function; one without {@code this} is static and uses the C convention. */
    private static PdbTypes.MemberFunction function(Target target, String key, String returnType, String owner,
            String self, long adjust, boolean constructor, String... parameters) {
        return new PdbTypes.MemberFunction(key, returnType, owner, self, List.of(parameters), false,
            self == null ? CDECL : target.methods(), (int) adjust, constructor);
    }

    /** A constructor and a destructor, whose this adjustment is {@code adjust}. */
    private static List<PdbTypes.Type> structors(Target target, String owner, long adjust) {
        return List.of(function(target, owner + "::" + owner, "void", owner, owner + "*", 0, true),
            function(target, owner + "::~" + owner, "void", owner, owner + "*", adjust, false));
    }

    private static PdbTypes.Cxx cxx(boolean isClass, String unique, List<PdbTypes.BaseClass> bases,
            List<PdbTypes.VirtualBase> virtualBases, int slots, boolean pointer, List<PdbTypes.StaticMember> statics,
            List<PdbTypes.Method> methods, List<PdbTypes.NestedType> nested, boolean structors) {
        return new PdbTypes.Cxx(isClass, unique, bases, virtualBases, slots, pointer, statics, methods, nested,
            structors);
    }

    private static PdbTypes.Aggregate structure(String key, long size, List<PdbTypes.Member> members,
            PdbTypes.Cxx cxx) {
        String name = key.equals("Tag") ? "shapes::Tagged::Tag" : "shapes::" + key;
        return new PdbTypes.Aggregate(key, name, size, false, false, members, cxx);
    }

    private static PdbTypes.Method method(String name, String type, MethodKind kind, long offset) {
        return new PdbTypes.Method(name, type, Access.PUBLIC, kind, offset);
    }

    private static PdbTypes.BaseClass base(String type, long offset) {
        return new PdbTypes.BaseClass(type, offset, Access.PUBLIC);
    }

    /**
     * A class with a virtual base {@code Base} and one {@code int} member: its virtual base
     * table pointer, the member and then {@code Base}, at twice the pointer size.
     */
    private static PdbTypes.Aggregate virtualOnly(Target target, String key, String member) {
        return structure(key, 4L * target.pointer(), List.of(new PdbTypes.Member(member, "int", target.pointer())),
            cxx(false, ".?AU" + key + "@shapes@@", List.of(), List.of(virtualBase(false)), 0, false, List.of(),
                List.of(), List.of(), true));
    }

    private static PdbTypes.VirtualBase virtualBase(boolean indirect) {
        return new PdbTypes.VirtualBase("Base", indirect, 0, 1, Access.PUBLIC);
    }

    /**
     * classes.cpp's types for a target. Base and Named are a table pointer and a
     * pointer-aligned field; Square, Tagged and Diamond place their bases first and their
     * own fields after. A virtual base comes last, and a destructor of a class with one
     * adjusts {@code this} by its offset.
     */
    static PdbTypes types(Target target) {
        int p = target.pointer();
        long diamondBase = target.aligned(4L * p + 4);
        List<PdbTypes.Type> types = new ArrayList<>(List.of(
            new PdbTypes.Void("void"),
            new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("double", "double", 8, PdbTypes.Encoding.FLOAT),
            new PdbTypes.Base("char", "char", 1, PdbTypes.Encoding.SIGNED_CHAR),
            new PdbTypes.Base(target.sizeType(), target.sizeType(), p, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Pointer("void*", p, PdbTypes.PointerKind.POINTER, "void"),
            new PdbTypes.Qualified("const char", true, false, false, "char"),
            new PdbTypes.Pointer("const char*", p, PdbTypes.PointerKind.POINTER, "const char"),
            new PdbTypes.Procedure("delete", "void", List.of("void*"), false, CDECL),
            new PdbTypes.Procedure("sized delete", "void", List.of("void*", target.sizeType()), false, CDECL),
            new PdbTypes.Procedure("use", "int", List.of("Base*"), false, CDECL),
            new PdbTypes.Procedure("entry", "int", List.of(), false, CDECL),
            structure("Base", 2L * p, List.of(new PdbTypes.Member("id", "int", p)),
                cxx(false, ".?AUBase@shapes@@", List.of(), List.of(), 2, true,
                    List.of(new PdbTypes.StaticMember("count", "int", Access.PUBLIC)),
                    List.of(method("~Base", "Base::~Base", MethodKind.INTRODUCING_VIRTUAL, 0),
                        method("area", "Base::area", MethodKind.INTRODUCING_VIRTUAL, p)),
                    List.of(), true)),
            function(target, "Base::area", "int", "Base", "const Base*", 0, false),
            structure("Named", 2L * p, List.of(new PdbTypes.Member("name", "const char*", p)),
                cxx(false, ".?AUNamed@shapes@@", List.of(), List.of(), 1, true, List.of(),
                    List.of(method("label", "Named::label", MethodKind.INTRODUCING_VIRTUAL, 0)), List.of(), true)),
            function(target, "Named::label", "const char*", "Named", "const Named*", 0, false),
            structure("Square", target.aligned(2L * p + 4), List.of(new PdbTypes.Member("side", "int", 2L * p)),
                cxx(false, ".?AUSquare@shapes@@", List.of(base("Base", 0)), List.of(), 2, false, List.of(),
                    List.of(method("area", "Square::area", MethodKind.VIRTUAL, -1),
                        method("grow", "Square::grow(int)", MethodKind.VANILLA, -1),
                        method("grow", "Square::grow(double)", MethodKind.VANILLA, -1)),
                    List.of(), true)),
            function(target, "Square::area", "int", "Square", "const Square*", 0, false),
            function(target, "Square::grow(int)", "void", "Square", "Square*", 0, false, "int"),
            function(target, "Square::grow(double)", "void", "Square", "Square*", 0, false, "double"),
            structure("Tag", 4, List.of(new PdbTypes.Member("value", "int", 0)),
                cxx(false, ".?AUTag@Tagged@shapes@@", List.of(), List.of(), 0, false, List.of(), List.of(),
                    List.of(), false)),
            new PdbTypes.Enum("Kind", "shapes::Tagged::Kind", 4, true, false,
                List.of(new PdbTypes.Enumerator("PLAIN", 0), new PdbTypes.Enumerator("FANCY", 1)),
                ".?AW4Kind@Tagged@shapes@@"),
            structure("Tagged", 4L * p + 8, List.of(new PdbTypes.Member("tag", "Tag", 4L * p),
                    new PdbTypes.Member("kind", "Kind", 4L * p + 4)),
                cxx(false, ".?AUTagged@shapes@@", List.of(base("Base", 0), base("Named", 2L * p)), List.of(), 2, false,
                    List.of(), List.of(method("area", "Tagged::area", MethodKind.VIRTUAL, -1)),
                    List.of(new PdbTypes.NestedType("Tag", "Tag"), new PdbTypes.NestedType("Kind", "Kind")), true)),
            function(target, "Tagged::area", "int", "Tagged", "const Tagged*", 0, false),
            virtualOnly(target, "Shared", "shared"),
            virtualOnly(target, "Left", "left"),
            virtualOnly(target, "Right", "right"),
            structure("Diamond", diamondBase + 2L * p, List.of(new PdbTypes.Member("diamond", "int", 4L * p)),
                cxx(false, ".?AUDiamond@shapes@@", List.of(base("Left", 0), base("Right", 2L * p)),
                    List.of(virtualBase(true)), 0, false, List.of(), List.of(), List.of(), true)),
            new PdbTypes.Aggregate("Counter", "shapes::Counter", 8, false, false, List.of(
                new PdbTypes.Member("hidden", "int", 0, 0, 0, Access.PRIVATE),
                new PdbTypes.Member("seen", "int", 4, 0, 0, Access.PROTECTED)),
                cxx(true, ".?AVCounter@shapes@@", List.of(), List.of(), 0, false, List.of(),
                    List.of(method("Counter", "Counter::Counter", MethodKind.VANILLA, -1),
                        method("limit", "Counter::limit", MethodKind.STATIC, -1),
                        method("next", "Counter::next", MethodKind.VANILLA, -1)),
                    List.of(), true)),
            function(target, "Counter::Counter", "void", "Counter", "Counter*", 0, true),
            function(target, "Counter::limit", "int", "Counter", null, 0, false),
            function(target, "Counter::next", "int", "Counter", "Counter*", 0, false)));
        for (String owner : List.of("Base", "Named", "Square", "Tagged", "Shared", "Left", "Right", "Diamond",
                "Counter")) {
            types.add(new PdbTypes.Pointer(owner + "*", p, PdbTypes.PointerKind.POINTER, owner));
            types.add(new PdbTypes.Qualified("const " + owner, true, false, false, owner));
            types.add(new PdbTypes.Pointer("const " + owner + "*", p, PdbTypes.PointerKind.POINTER, "const " + owner));
        }
        types.addAll(structors(target, "Base", 0));
        types.addAll(structors(target, "Square", 0));
        types.addAll(structors(target, "Tagged", 0));
        types.addAll(structors(target, "Shared", 2L * p));
        types.addAll(structors(target, "Left", 2L * p));
        types.addAll(structors(target, "Right", 2L * p));
        types.addAll(structors(target, "Diamond", diamondBase));
        // Named's destructor is never called, so it has no code and no type.
        types.add(function(target, "Named::Named", "void", "Named", "Named*", 0, true));
        return new PdbTypes(types);
    }

    /**
     * The procedures of a reference listing: their names, addresses and sizes, and the keys of
     * their types, from their names and signatures.
     */
    static List<PdbContent.Procedure> procedures(Target target, String symbols) {
        List<PdbContent.Procedure> procedures = new ArrayList<>();
        Matcher procedure = PROCEDURE.matcher(symbols);
        while (procedure.find()) {
            String name = procedure.group(1);
            String signature = procedure.group(4);
            String key = name.startsWith("shapes::") ? name.substring("shapes::".length()) : name;
            if (key.equals("Square::grow")) {
                key += signature.endsWith("(int)") ? "(int)" : "(double)";
            } else if (key.equals("operator delete")) {
                key = signature.contains(",") ? "sized delete" : "delete";
            }
            procedures.add(new PdbContent.Procedure(name, true, target.base() + 0x1000
                + Long.parseLong(procedure.group(2)), Long.parseLong(procedure.group(3)), key));
        }
        return procedures;
    }

    private static String reference(Target target, String extension) throws IOException {
        return Files.readString(REFERENCE.resolve("classes-" + target.name() + "." + extension));
    }

    static PdbContent content(Target target, PdbTypes types) throws IOException {
        var module = new PdbContent.Module("classes.obj", "classes.obj", PdbContent.Language.CXX,
            procedures(target, reference(target, "symbols")), List.of());
        return new PdbContent(IDENTITY, target.machine(), target.base(), target.sections(), List.of(module), List.of(),
            types);
    }

    private static Path write(Path directory, Target target, PdbContent content) throws IOException {
        Path pdb = directory.resolve("classes-" + target.name() + ".pdb");
        Files.write(pdb, PdbWriter.write(content));
        return pdb;
    }

    /** Each procedure's own record, without the end pointer that counts the records inside it. */
    static List<String> procedureRecords(String symbols) {
        List<String> records = new ArrayList<>();
        boolean inside = false;
        for (String line : symbols.lines().toList()) {
            if (!line.startsWith("    ")) {
                inside = line.startsWith("#0 ");
            }
            if (inside) {
                records.add(line.replaceFirst("end = #\\d+", "end"));
            }
        }
        return records;
    }

    @Test
    void layoutsMatchClangForSingleMultipleAndVirtualInheritance(@TempDir Path directory)
            throws IOException, InterruptedException {
        for (Target target : TARGETS) {
            String pdb = write(directory, target, content(target, types(target))).toString();
            TypeLayouts.assertSameLayouts(reference(target, "layout"), TypeLayouts.cxxLayoutsOf(pdb));
        }
    }

    @Test
    void procedureRecordsMatchClang(@TempDir Path directory) throws IOException, InterruptedException {
        for (Target target : TARGETS) {
            String symbols = reference(target, "symbols");
            List<String> expected = procedureRecords(symbols);
            List<PdbContent.Procedure> records = procedures(target, symbols);
            assertEquals(39, records.size(), target.name());
            assertEquals(records, procedures(target, String.join("\r\n", symbols.lines().toList())), target.name());
            assertEquals(39 * 3, expected.size(), target.name());
            String pdb = write(directory, target, content(target, types(target))).toString();
            TypeLayouts.assertSameLayouts(expected, procedureRecords(ProcedureSymbols.of(pdb)));
        }
    }

    @Test
    void llvmPdbutilReadsTheClassesPdbs(@TempDir Path directory) throws IOException, InterruptedException {
        for (Target target : TARGETS) {
            String pdb = write(directory, target, content(target, types(target))).toString();
            String dump = PdbWriterTest.pdbutil("dump", "-all", pdb);
            assertTrue(dump.contains("LF_IVBCLASS") && dump.contains("LF_MFUNC_ID") && dump.contains("LF_METHODLIST"),
                "the dump has the class records");
            assertTrue(PdbWriterTest.pdbutil("pdb2yaml", "-tpi-stream", "-ipi-stream", pdb).contains("LF_VTSHAPE"));
        }
    }

    @Test
    void outputIsDeterministic() throws IOException {
        for (Target target : TARGETS) {
            assertArrayEquals(PdbWriter.write(content(target, types(target))),
                PdbWriter.write(content(target, types(target))));
        }
    }

    /**
     * The shapes clang 16 writes for classes with one to five virtual functions, from
     * {@code llvm-pdbutil dump -type-data} of their object file: each pair of slots is
     * {@code 0x55} and an odd last slot is {@code 0x00}.
     */
    @Test
    void tableShapesMatchClang() {
        assertArrayEquals(HEX.parseHex("06000a00010000f1"), TypeRecords.tableShape(1));
        assertArrayEquals(HEX.parseHex("06000a00020055f1"), TypeRecords.tableShape(2));
        assertArrayEquals(HEX.parseHex("06000a0003005500"), TypeRecords.tableShape(3));
        assertArrayEquals(HEX.parseHex("06000a0004005555"), TypeRecords.tableShape(4));
        assertArrayEquals(HEX.parseHex("0a000a000500555500f3f2f1"), TypeRecords.tableShape(5));
    }

    /** Method attributes put the access in bits 0-1 and the kind in bits 2-4, as cvinfo.h does. */
    @Test
    void methodAttributesCombineAccessAndKind() {
        assertEquals(0x13, TypeRecords.methodAttributes(
            new PdbTypes.Method("area", "f", Access.PUBLIC, MethodKind.INTRODUCING_VIRTUAL, 8)));
        assertEquals(0x0b, TypeRecords.methodAttributes(
            new PdbTypes.Method("limit", "f", Access.PUBLIC, MethodKind.STATIC, -1)));
        assertEquals(0x05, TypeRecords.methodAttributes(
            new PdbTypes.Method("area", "f", Access.PRIVATE, MethodKind.VIRTUAL, -1)));
        assertEquals(0x1a, TypeRecords.methodAttributes(
            new PdbTypes.Method("pure", "f", Access.PROTECTED, MethodKind.PURE_INTRODUCING_VIRTUAL, 0)));
        assertEquals(0x16, TypeRecords.methodAttributes(
            new PdbTypes.Method("pure", "f", Access.PROTECTED, MethodKind.PURE_VIRTUAL, -1)));
    }

    /** An introducing method in an overload list carries its slot offset after its type. */
    @Test
    void overloadsCarryTheirSlotOffsets() {
        byte[] list = TypeRecords.methodList(List.of(
            new PdbTypes.Method("f", "a", Access.PUBLIC, MethodKind.INTRODUCING_VIRTUAL, 16),
            new PdbTypes.Method("f", "b", Access.PRIVATE, MethodKind.VANILLA, -1)), List.of(0x1001, 0x1002));
        assertArrayEquals(HEX.parseHex("16000612" + "13000000" + "01100000" + "10000000" + "01000000" + "02100000"),
            list);
    }

    private static PdbTypes replace(String key, PdbTypes.Type replacement) {
        List<PdbTypes.Type> types = new ArrayList<>(types(X64).types());
        types.replaceAll(type -> type.key().equals(key) ? replacement : type);
        return new PdbTypes(types);
    }

    private static PdbTypes.Aggregate withCxx(String key, PdbTypes.Cxx cxx) {
        var aggregate = (PdbTypes.Aggregate) types(X64).types().stream().filter(type -> type.key().equals(key))
            .findFirst().orElseThrow();
        return new PdbTypes.Aggregate(key, aggregate.name(), aggregate.size(), aggregate.union(), aggregate.scoped(),
            aggregate.members(), cxx);
    }

    @Test
    void classModelsAreChecked() {
        assertDoesNotThrow(() -> types(X64));
        // Procedures may have member function types.
        assertDoesNotThrow(() -> content(X64, types(X64)));
        List<Supplier<Object>> rejected = List.of(
            // A method whose type belongs to another class.
            () -> replace("Square", withCxx("Square", cxx(false, null, List.of(), List.of(), 0, false, List.of(),
                List.of(method("area", "Base::area", MethodKind.VANILLA, -1)), List.of(), false))),
            // A method whose type is not a member function.
            () -> replace("Square", withCxx("Square", cxx(false, null, List.of(), List.of(), 0, false, List.of(),
                List.of(method("use", "use", MethodKind.VANILLA, -1)), List.of(), false))),
            // A static method with a this type, and a method without one.
            () -> replace("Counter", withCxx("Counter", cxx(true, null, List.of(), List.of(), 0, false, List.of(),
                List.of(method("next", "Counter::next", MethodKind.STATIC, -1)), List.of(), false))),
            () -> replace("Counter", withCxx("Counter", cxx(true, null, List.of(), List.of(), 0, false, List.of(),
                List.of(method("limit", "Counter::limit", MethodKind.VANILLA, -1)), List.of(), false))),
            // A base that is not a structure or class, directly or virtually.
            () -> replace("Square", withCxx("Square", cxx(false, null,
                List.of(new PdbTypes.BaseClass("int", 0, Access.PUBLIC)), List.of(), 0, false, List.of(), List.of(),
                List.of(), false))),
            () -> replace("Shared", withCxx("Shared", cxx(false, null, List.of(),
                List.of(new PdbTypes.VirtualBase("Kind", false, 0, 1, Access.PUBLIC)), 0, false, List.of(),
                List.of(), List.of(), false))),
            // A member function of something that is not a class, and a this type that is not a pointer.
            () -> small(function(X64, "f", "int", "int", null, 0, false)),
            () -> replace("Counter::next", function(X64, "Counter::next", "int", "Counter", "Counter", 0, false)),
            // A union with a base.
            () -> replace("Tag", new PdbTypes.Aggregate("Tag", "shapes::Tagged::Tag", 4, true, false, List.of(),
                cxx(false, null, List.of(new PdbTypes.BaseClass("Base", 0, Access.PUBLIC)), List.of(), 0, false,
                    List.of(), List.of(), List.of(), false))),
            // A table pointer without slots, a table offset for a method that adds no slot, and none for one that does.
            () -> cxx(false, null, List.of(), List.of(), 0, true, List.of(), List.of(), List.of(), false),
            () -> new PdbTypes.Method("f", "a", Access.PUBLIC, MethodKind.VIRTUAL, 0),
            () -> new PdbTypes.Method("f", "a", Access.PUBLIC, MethodKind.INTRODUCING_VIRTUAL, -1),
            // A virtual base table index of 0, which holds the table pointer's own offset.
            () -> new PdbTypes.VirtualBase("Base", false, 0, 0, Access.PUBLIC),
            // A base that is a union.
            () -> small(new PdbTypes.Aggregate("U", "U", 4, true, false, List.of(new PdbTypes.Member("i", "int", 0))),
                new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), cxx(false, null,
                    List.of(new PdbTypes.BaseClass("U", 0, Access.PUBLIC)), List.of(), 0, false, List.of(), List.of(),
                    List.of(), false))),
            // A static member, a nested type or a member function parameter of a type the model lacks.
            () -> small(new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), cxx(false, null, List.of(),
                List.of(), 0, false, List.of(new PdbTypes.StaticMember("s", "missing", Access.PUBLIC)), List.of(),
                List.of(), false))),
            () -> small(new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), cxx(false, null, List.of(),
                List.of(), 0, false, List.of(), List.of(), List.of(new PdbTypes.NestedType("N", "missing")), false))),
            () -> small(new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), null),
                function(X64, "D::f", "int", "D", null, 0, false, "missing")));
        for (Supplier<Object> model : rejected) {
            assertThrows(IllegalArgumentException.class, model::get);
        }
    }

    /** A model of {@code int} and some other types. */
    private static PdbTypes small(PdbTypes.Type... types) {
        List<PdbTypes.Type> all = new ArrayList<>(List.of(new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED)));
        all.addAll(List.of(types));
        return new PdbTypes(all);
    }

    /**
     * A member flattened from an unnamed member is no more accessible than the unnamed member. C++ gives an
     * anonymous union's members the anonymous member's access. clang 16 instead gives them the enclosing record's
     * default access: private for {@code b} below, and for {@code c} and {@code d}.
     */
    @Test
    void unnamedMembersLimitTheAccessOfTheMembersTheyHold(@TempDir Path directory)
            throws IOException, InterruptedException {
        PdbTypes.Cxx plainClass = cxx(true, null, List.of(), List.of(), 0, false, List.of(), List.of(), List.of(), false);
        PdbTypes types = small(
            new PdbTypes.Aggregate("Hidden::u", "Hidden::<unnamed-tag>", 4, true, false, List.of(
                new PdbTypes.Member("a", "int", 0), new PdbTypes.Member("fa", "int", 0))),
            new PdbTypes.Aggregate("Hidden", "Hidden", 8, false, false, List.of(
                new PdbTypes.Member("", "Hidden::u", 0, 0, 0, Access.PRIVATE),
                new PdbTypes.Member("pub", "int", 4)), plainClass),
            new PdbTypes.Aggregate("Open::u", "Open::<unnamed-tag>", 4, true, false, List.of(
                new PdbTypes.Member("b", "int", 0))),
            new PdbTypes.Aggregate("Open", "Open", 4, false, false, List.of(
                new PdbTypes.Member("", "Open::u", 0, 0, 0, Access.PUBLIC)), plainClass),
            new PdbTypes.Aggregate("Guarded::s", "Guarded::<unnamed-tag>", 8, false, false, List.of(
                new PdbTypes.Member("c", "int", 0), new PdbTypes.Member("d", "int", 4, 0, 0, Access.PRIVATE))),
            new PdbTypes.Aggregate("Guarded", "Guarded", 8, false, false, List.of(
                new PdbTypes.Member("", "Guarded::s", 0, 0, 0, Access.PROTECTED)), plainClass));
        var module = new PdbContent.Module("classes.obj", "classes.obj", PdbContent.Language.CXX, List.of(), List.of());
        var content = new PdbContent(IDENTITY, X64.machine(), X64.base(),
            List.of(PdbSymbolsTest.section(".text", 0x1000, 0x10, 0x60000020L)), List.of(module), List.of(), types);
        String dump = PdbWriterTest.pdbutil("dump", "-types", write(directory, X64, content).toString());
        Map<String, String> access = new HashMap<>();
        Matcher member = Pattern.compile("LF_MEMBER \\[name = `(\\w+)`.*attrs = (\\w+)\\]").matcher(dump);
        while (member.find()) {
            assertNull(access.put(member.group(1), member.group(2)), member.group(1));
        }
        assertEquals(Map.of("a", "private", "fa", "private", "pub", "public", "b", "public", "c", "protected",
            "d", "private"), access);
    }

    /** A variadic method's argument list ends with no type, as a variadic function's does. */
    @Test
    void variadicMethodsEndTheirArgumentsWithNoType(@TempDir Path directory) throws IOException, InterruptedException {
        PdbTypes types = small(new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), cxx(false, null, List.of(),
                List.of(), 0, false, List.of(), List.of(method("f", "D::f", MethodKind.STATIC, -1)), List.of(), false)),
            new PdbTypes.MemberFunction("D::f", "int", "D", null, List.of("int"), true, CDECL, 0, false));
        var module = new PdbContent.Module("classes.obj", "classes.obj", PdbContent.Language.CXX, List.of(), List.of());
        var content = new PdbContent(IDENTITY, X64.machine(), X64.base(),
            List.of(PdbSymbolsTest.section(".text", 0x1000, 0x10, 0x60000020L)), List.of(module), List.of(), types);
        String dump = PdbWriterTest.pdbutil("dump", "-types", write(directory, X64, content).toString());
        assertTrue(dump.contains("return type = 0x0074 (int), # args = 2"), dump);
        assertTrue(dump.contains("0x0074 (int): `int`\n           <no type>: ``"), dump);
    }
}
