package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ghidradwarfforge.pdb.PdbTypes.Access;
import ghidradwarfforge.pdb.PdbTypes.MethodKind;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * C++ classes: bases, virtual bases, virtual function tables, methods, overloads, static
 * members, nested types, access and member function ids. The reference is clang 16's -O0
 * build of {@code src/test/pdb/classes/classes.cpp}, linked by lld 18. Beside it,
 * {@code classes.layout} holds its types in {@link TypeLayouts}'s C++ form and
 * {@code classes.symbols} holds its procedures in {@link ProcedureSymbols} form.
 */
class PdbClassesTest {
    private static final Path REFERENCE = Path.of("src/test/pdb/classes");
    private static final HexFormat HEX = HexFormat.of();
    private static final PdbIdentity IDENTITY =
        new PdbIdentity(HEX.parseHex("5a1e3c7d0b9f4e2a8c6d1f3b5e7a9c0d"), 1, 0x7d3c1e5aL);
    private static final long BASE = 0x140000000L;
    private static final long TEXT = BASE + 0x1000;
    private static final PdbTypes.CallingConvention CDECL = PdbTypes.CallingConvention.CDECL;

    private static PdbTypes.MemberFunction function(String key, String returnType, String owner, String self,
            int adjust, boolean constructor, String... parameters) {
        return new PdbTypes.MemberFunction(key, returnType, owner, self, List.of(parameters), false, CDECL, adjust,
            constructor);
    }

    /** A constructor and a destructor, whose this adjustment is {@code adjust}. */
    private static List<PdbTypes.Type> structors(String owner, int adjust) {
        return List.of(function(owner + "::" + owner, "void", owner, owner + "*", 0, true),
            function(owner + "::~" + owner, "void", owner, owner + "*", adjust, false));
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

    /** A class with a virtual base {@code Base} and one {@code int} member at 8. */
    private static PdbTypes.Aggregate virtualOnly(String key, String member) {
        return structure(key, 32, List.of(new PdbTypes.Member(member, "int", 8)),
            cxx(false, ".?AU" + key + "@shapes@@", List.of(), List.of(virtualBase(false)), 0, false, List.of(),
                List.of(), List.of(), true));
    }

    private static PdbTypes.VirtualBase virtualBase(boolean indirect) {
        return new PdbTypes.VirtualBase("Base", indirect, 0, 1, Access.PUBLIC);
    }

    static PdbTypes types() {
        List<PdbTypes.Type> types = new ArrayList<>(List.of(
            new PdbTypes.Void("void"),
            new PdbTypes.Base("int", "int", 4, PdbTypes.Encoding.SIGNED),
            new PdbTypes.Base("double", "double", 8, PdbTypes.Encoding.FLOAT),
            new PdbTypes.Base("char", "char", 1, PdbTypes.Encoding.SIGNED_CHAR),
            new PdbTypes.Base("unsigned long long", "unsigned long long", 8, PdbTypes.Encoding.UNSIGNED),
            new PdbTypes.Pointer("void*", 8, PdbTypes.PointerKind.POINTER, "void"),
            new PdbTypes.Qualified("const char", true, false, false, "char"),
            new PdbTypes.Pointer("const char*", 8, PdbTypes.PointerKind.POINTER, "const char"),
            new PdbTypes.Procedure("delete", "void", List.of("void*"), false, CDECL),
            new PdbTypes.Procedure("sized delete", "void", List.of("void*", "unsigned long long"), false, CDECL),
            new PdbTypes.Procedure("use", "int", List.of("Base*"), false, CDECL),
            new PdbTypes.Procedure("entry", "int", List.of(), false, CDECL),
            structure("Base", 16, List.of(new PdbTypes.Member("id", "int", 8)),
                cxx(false, ".?AUBase@shapes@@", List.of(), List.of(), 2, true,
                    List.of(new PdbTypes.StaticMember("count", "int", Access.PUBLIC)),
                    List.of(method("~Base", "Base::~Base", MethodKind.INTRODUCING_VIRTUAL, 0),
                        method("area", "Base::area", MethodKind.INTRODUCING_VIRTUAL, 8)),
                    List.of(), true)),
            function("Base::area", "int", "Base", "const Base*", 0, false),
            structure("Named", 16, List.of(new PdbTypes.Member("name", "const char*", 8)),
                cxx(false, ".?AUNamed@shapes@@", List.of(), List.of(), 1, true, List.of(),
                    List.of(method("label", "Named::label", MethodKind.INTRODUCING_VIRTUAL, 0)), List.of(), true)),
            function("Named::label", "const char*", "Named", "const Named*", 0, false),
            structure("Square", 24, List.of(new PdbTypes.Member("side", "int", 16)),
                cxx(false, ".?AUSquare@shapes@@", List.of(new PdbTypes.BaseClass("Base", 0, Access.PUBLIC)),
                    List.of(), 2, false, List.of(),
                    List.of(method("area", "Square::area", MethodKind.VIRTUAL, -1),
                        method("grow", "Square::grow(int)", MethodKind.VANILLA, -1),
                        method("grow", "Square::grow(double)", MethodKind.VANILLA, -1)),
                    List.of(), true)),
            function("Square::area", "int", "Square", "const Square*", 0, false),
            function("Square::grow(int)", "void", "Square", "Square*", 0, false, "int"),
            function("Square::grow(double)", "void", "Square", "Square*", 0, false, "double"),
            structure("Tag", 4, List.of(new PdbTypes.Member("value", "int", 0)),
                cxx(false, ".?AUTag@Tagged@shapes@@", List.of(), List.of(), 0, false, List.of(), List.of(),
                    List.of(), false)),
            new PdbTypes.Enum("Kind", "shapes::Tagged::Kind", 4, true, false,
                List.of(new PdbTypes.Enumerator("PLAIN", 0), new PdbTypes.Enumerator("FANCY", 1)),
                ".?AW4Kind@Tagged@shapes@@"),
            structure("Tagged", 40, List.of(new PdbTypes.Member("tag", "Tag", 32), new PdbTypes.Member("kind", "Kind", 36)),
                cxx(false, ".?AUTagged@shapes@@", List.of(new PdbTypes.BaseClass("Base", 0, Access.PUBLIC),
                    new PdbTypes.BaseClass("Named", 16, Access.PUBLIC)), List.of(), 2, false, List.of(),
                    List.of(method("area", "Tagged::area", MethodKind.VIRTUAL, -1)),
                    List.of(new PdbTypes.NestedType("Tag", "Tag"), new PdbTypes.NestedType("Kind", "Kind")), true)),
            function("Tagged::area", "int", "Tagged", "const Tagged*", 0, false),
            virtualOnly("Shared", "shared"),
            virtualOnly("Left", "left"),
            virtualOnly("Right", "right"),
            structure("Diamond", 56, List.of(new PdbTypes.Member("diamond", "int", 32)),
                cxx(false, ".?AUDiamond@shapes@@", List.of(new PdbTypes.BaseClass("Left", 0, Access.PUBLIC),
                    new PdbTypes.BaseClass("Right", 16, Access.PUBLIC)), List.of(virtualBase(true)), 0, false,
                    List.of(), List.of(), List.of(), true)),
            new PdbTypes.Aggregate("Counter", "shapes::Counter", 8, false, false, List.of(
                new PdbTypes.Member("hidden", "int", 0, 0, 0, Access.PRIVATE),
                new PdbTypes.Member("seen", "int", 4, 0, 0, Access.PROTECTED)),
                cxx(true, ".?AVCounter@shapes@@", List.of(), List.of(), 0, false, List.of(),
                    List.of(method("Counter", "Counter::Counter", MethodKind.VANILLA, -1),
                        method("limit", "Counter::limit", MethodKind.STATIC, -1),
                        method("next", "Counter::next", MethodKind.VANILLA, -1)),
                    List.of(), true)),
            function("Counter::Counter", "void", "Counter", "Counter*", 0, true),
            function("Counter::limit", "int", "Counter", null, 0, false),
            function("Counter::next", "int", "Counter", "Counter*", 0, false)));
        for (String owner : List.of("Base", "Named", "Square", "Tagged", "Shared", "Left", "Right", "Diamond",
                "Counter")) {
            types.add(new PdbTypes.Pointer(owner + "*", 8, PdbTypes.PointerKind.POINTER, owner));
            types.add(new PdbTypes.Qualified("const " + owner, true, false, false, owner));
            types.add(new PdbTypes.Pointer("const " + owner + "*", 8, PdbTypes.PointerKind.POINTER, "const " + owner));
        }
        types.addAll(structors("Base", 0));
        types.addAll(structors("Square", 0));
        types.addAll(structors("Tagged", 0));
        // A destructor of a class with a virtual base adjusts this from the virtual base.
        types.addAll(structors("Shared", 16));
        types.addAll(structors("Left", 16));
        types.addAll(structors("Right", 16));
        types.addAll(structors("Diamond", 40));
        // Named's destructor is never called, so it has no code and no type.
        types.add(function("Named::Named", "void", "Named", "Named*", 0, true));
        return new PdbTypes(types);
    }

    /** The procedures of lld's image, in address order: start, length, name and type. */
    private static final Object[][] PROCEDURES = {
        {0x000, 7, "operator delete", "delete"},
        {0x010, 18, "operator delete", "sized delete"},
        {0x030, 26, "use", "use"},
        {0x050, 389, "entry", "entry"},
        {0x1e0, 44, "shapes::Square::Square", "Square::Square"},
        {0x210, 31, "shapes::Square::grow", "Square::grow(int)"},
        {0x230, 35, "shapes::Square::grow", "Square::grow(double)"},
        {0x260, 69, "shapes::Tagged::Tagged", "Tagged::Tagged"},
        {0x2b0, 139, "shapes::Diamond::Diamond", "Diamond::Diamond"},
        {0x340, 100, "shapes::Shared::Shared", "Shared::Shared"},
        {0x3b0, 24, "shapes::Counter::Counter", "Counter::Counter"},
        {0x3d0, 18, "shapes::Counter::next", "Counter::next"},
        {0x3f0, 6, "shapes::Counter::limit", "Counter::limit"},
        {0x400, 48, "shapes::Shared::~Shared", "Shared::~Shared"},
        {0x430, 48, "shapes::Diamond::~Diamond", "Diamond::~Diamond"},
        {0x460, 25, "shapes::Tagged::~Tagged", "Tagged::~Tagged"},
        {0x480, 25, "shapes::Square::~Square", "Square::~Square"},
        {0x4a0, 21, "shapes::Base::Base", "Base::Base"},
        {0x4c0, 74, "shapes::Square::~Square", "Square::~Square"},
        {0x510, 18, "shapes::Square::area", "Square::area"},
        {0x530, 74, "shapes::Base::~Base", "Base::~Base"},
        {0x580, 9, "shapes::Base::area", "Base::area"},
        {0x590, 7, "shapes::Base::~Base", "Base::~Base"},
        {0x5a0, 21, "shapes::Named::Named", "Named::Named"},
        {0x5c0, 74, "shapes::Tagged::~Tagged", "Tagged::~Tagged"},
        {0x610, 14, "shapes::Tagged::area", "Tagged::area"},
        {0x620, 15, "shapes::Named::label", "Named::label"},
        {0x630, 100, "shapes::Left::Left", "Left::Left"},
        {0x6a0, 100, "shapes::Right::Right", "Right::Right"},
        {0x710, 78, "shapes::Diamond::~Diamond", "Diamond::~Diamond"},
        {0x760, 78, "shapes::Left::~Left", "Left::~Left"},
        {0x7b0, 48, "shapes::Left::~Left", "Left::~Left"},
        {0x7e0, 7, "shapes::Left::~Left", "Left::~Left"},
        {0x7f0, 78, "shapes::Right::~Right", "Right::~Right"},
        {0x840, 48, "shapes::Right::~Right", "Right::~Right"},
        {0x870, 7, "shapes::Right::~Right", "Right::~Right"},
        {0x880, 78, "shapes::Shared::~Shared", "Shared::~Shared"},
        {0x8d0, 7, "shapes::Shared::~Shared", "Shared::~Shared"},
        {0x8e0, 56, "shapes::Diamond::~Diamond", "Diamond::~Diamond"},
    };

    static PdbContent content(PdbTypes types) {
        List<PdbContent.Procedure> procedures = new ArrayList<>();
        for (Object[] procedure : PROCEDURES) {
            procedures.add(new PdbContent.Procedure((String) procedure[2], true, TEXT + (int) procedure[0],
                (int) procedure[1], (String) procedure[3]));
        }
        List<PdbSection> sections = List.of(PdbSymbolsTest.section(".text", 0x1000, 0x918, 0x60000020L),
            PdbSymbolsTest.section(".rdata", 0x2000, 0x284, 0x40000040L),
            PdbSymbolsTest.section(".data", 0x3000, 8, 0xc0000040L),
            PdbSymbolsTest.section(".pdata", 0x4000, 0x1c8, 0x40000040L),
            PdbSymbolsTest.section(".reloc", 0x5000, 0x28, 0x42000040L));
        var module = new PdbContent.Module("classes.obj", "classes.obj", PdbContent.Language.CXX, procedures,
            List.of());
        return new PdbContent(IDENTITY, CodeViewRegisters.AMD64, BASE, sections, List.of(module), List.of(), types);
    }

    private static Path write(Path directory, PdbContent content) throws IOException {
        Path pdb = directory.resolve("classes.pdb");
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
        String expected = Files.readString(REFERENCE.resolve("classes.layout"));
        TypeLayouts.assertSameLayouts(expected, TypeLayouts.cxxLayoutsOf(write(directory, content(types())).toString()));
    }

    @Test
    void procedureRecordsMatchClang(@TempDir Path directory) throws IOException, InterruptedException {
        List<String> expected = procedureRecords(Files.readString(REFERENCE.resolve("classes.symbols")));
        List<String> actual = procedureRecords(ProcedureSymbols.of(write(directory, content(types())).toString()));
        assertEquals(39 * 3, expected.size());
        TypeLayouts.assertSameLayouts(expected, actual);
    }

    @Test
    void llvmPdbutilReadsTheClassesPdb(@TempDir Path directory) throws IOException, InterruptedException {
        String pdb = write(directory, content(types())).toString();
        String dump = PdbWriterTest.pdbutil("dump", "-all", pdb);
        assertTrue(dump.contains("LF_IVBCLASS") && dump.contains("LF_MFUNC_ID") && dump.contains("LF_METHODLIST"),
            "the dump has the class records");
        assertTrue(PdbWriterTest.pdbutil("pdb2yaml", "-tpi-stream", "-ipi-stream", pdb).contains("LF_VTSHAPE"));
    }

    @Test
    void outputIsDeterministic() {
        assertArrayEquals(PdbWriter.write(content(types())), PdbWriter.write(content(types())));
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
        List<PdbTypes.Type> types = new ArrayList<>(types().types());
        types.replaceAll(type -> type.key().equals(key) ? replacement : type);
        return new PdbTypes(types);
    }

    private static PdbTypes.Aggregate withCxx(String key, PdbTypes.Cxx cxx) {
        var aggregate = (PdbTypes.Aggregate) types().types().stream().filter(type -> type.key().equals(key))
            .findFirst().orElseThrow();
        return new PdbTypes.Aggregate(key, aggregate.name(), aggregate.size(), aggregate.union(), aggregate.scoped(),
            aggregate.members(), cxx);
    }

    @Test
    void classModelsAreChecked() {
        assertDoesNotThrow(PdbClassesTest::types);
        // Procedures may have member function types.
        assertDoesNotThrow(() -> content(types()));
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
            () -> small(function("f", "int", "int", null, 0, false)),
            () -> replace("Counter::next", function("Counter::next", "int", "Counter", "Counter", 0, false)),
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
                function("D::f", "int", "D", null, 0, false, "missing")));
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

    /** A variadic method's argument list ends with no type, as a variadic function's does. */
    @Test
    void variadicMethodsEndTheirArgumentsWithNoType(@TempDir Path directory) throws IOException, InterruptedException {
        PdbTypes types = small(new PdbTypes.Aggregate("D", "D", 4, false, false, List.of(), cxx(false, null, List.of(),
                List.of(), 0, false, List.of(), List.of(method("f", "D::f", MethodKind.STATIC, -1)), List.of(), false)),
            new PdbTypes.MemberFunction("D::f", "int", "D", null, List.of("int"), true, CDECL, 0, false));
        var module = new PdbContent.Module("classes.obj", "classes.obj", PdbContent.Language.CXX, List.of(), List.of());
        var content = new PdbContent(IDENTITY, CodeViewRegisters.AMD64, BASE,
            List.of(PdbSymbolsTest.section(".text", 0x1000, 0x10, 0x60000020L)), List.of(module), List.of(), types);
        String dump = PdbWriterTest.pdbutil("dump", "-types", write(directory, content).toString());
        assertTrue(dump.contains("return type = 0x0074 (int), # args = 2"), dump);
        assertTrue(dump.contains("0x0074 (int): `int`\n           <no type>: ``"), dump);
    }
}
