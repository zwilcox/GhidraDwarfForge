package ghidradwarfforge.pdb;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import ghidradwarfforge.pdbmodel.PdbTypeMapper;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.AggregateKind;
import ghidradwarfforge.types.TypeGraph.AggregateType;
import ghidradwarfforge.types.TypeGraph.ArrayType;
import ghidradwarfforge.types.TypeGraph.BaseEncoding;
import ghidradwarfforge.types.TypeGraph.BaseType;
import ghidradwarfforge.types.TypeGraph.EnumType;
import ghidradwarfforge.types.TypeGraph.Enumerator;
import ghidradwarfforge.types.TypeGraph.IndirectionKind;
import ghidradwarfforge.types.TypeGraph.IndirectionType;
import ghidradwarfforge.types.TypeGraph.Member;
import ghidradwarfforge.types.TypeGraph.Parameter;
import ghidradwarfforge.types.TypeGraph.QualifiedType;
import ghidradwarfforge.types.TypeGraph.Qualifier;
import ghidradwarfforge.types.TypeGraph.SubroutineType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.types.TypeGraph.TypedefType;
import ghidradwarfforge.types.TypeGraph.VoidType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The mapping from a program's type graph to the PDB writer's types. */
class PdbTypeMapperTest {
    @TempDir
    Path directory;

    private static TypeRef ref(String key) {
        return new TypeRef(key);
    }

    /**
     * The file-scope types of {@code types.c} as Ghidra describes them: Ghidra's base type names,
     * and bit fields in the fewest storage bytes. {@code holder}'s anonymous members and the
     * function-scoped types have no Ghidra form that matches clang's, so they are left out.
     */
    static List<TypeNode> graphOfTypesC(int pointer) {
        List<TypeNode> nodes = new ArrayList<>(List.of(
            new VoidType("void"),
            new BaseType("int", "int", 4, BaseEncoding.SIGNED),
            new BaseType("uint", "uint", 4, BaseEncoding.UNSIGNED),
            new BaseType("char", "char", 1, BaseEncoding.SIGNED_CHAR),
            new BaseType("schar", "schar", 1, BaseEncoding.SIGNED_CHAR),
            new BaseType("uchar", "uchar", 1, BaseEncoding.UNSIGNED_CHAR),
            new BaseType("short", "short", 2, BaseEncoding.SIGNED),
            new BaseType("ushort", "ushort", 2, BaseEncoding.UNSIGNED),
            new BaseType("long", "long", 4, BaseEncoding.SIGNED),
            new BaseType("ulong", "ulong", 4, BaseEncoding.UNSIGNED),
            new BaseType("longlong", "longlong", 8, BaseEncoding.SIGNED),
            new BaseType("ulonglong", "ulonglong", 8, BaseEncoding.UNSIGNED),
            new BaseType("bool", "bool", 1, BaseEncoding.BOOLEAN),
            new BaseType("float", "float", 4, BaseEncoding.FLOAT),
            new BaseType("double", "double", 8, BaseEncoding.FLOAT),
            new TypedefType("count_t", "count_t", 4, ref("uint")),
            new EnumType("color", "color", 4, true, List.of(new Enumerator("RED", -2), new Enumerator("GREEN", 7),
                new Enumerator("BLUE", 0x12345678))),
            new IndirectionType("node *", "node *", pointer, IndirectionKind.POINTER, ref("node")),
            new AggregateType("node", "node", 2L * pointer, AggregateKind.STRUCTURE,
                List.of(new Member("value", ref("int"), 0), new Member("next", ref("node *"), pointer))),
            new IndirectionType("left *", "left *", pointer, IndirectionKind.POINTER, ref("left")),
            new IndirectionType("right *", "right *", pointer, IndirectionKind.POINTER, ref("right")),
            new AggregateType("right", "right", 2L * pointer, AggregateKind.STRUCTURE,
                List.of(new Member("peer", ref("left *"), 0), new Member("tag", ref("short"), pointer))),
            new AggregateType("left", "left", 2L * pointer, AggregateKind.STRUCTURE,
                List.of(new Member("peer", ref("right *"), 0), new Member("tag", ref("char"), pointer))),
            // Ghidra packs each bit field into the fewest bytes that hold it.
            new AggregateType("flags", "flags", 8, AggregateKind.STRUCTURE, List.of(
                new Member("low", ref("uint"), 0, 3, 0, 1), new Member("mid", ref("uint"), 0, 9, 3, 2),
                new Member("high", ref("int"), 1, 20, 4, 3), new Member("last", ref("uchar"), 4, 1, 0, 1))),
            new QualifiedType("const volatile double", "const volatile double", 8,
                List.of(Qualifier.CONST, Qualifier.VOLATILE), ref("double")),
            new ArrayType("double[4]", "double[4]", 32, ref("const volatile double"), 4),
            new ArrayType("double[3][4]", "double[3][4]", 96, ref("double[4]"), 3),
            new AggregateType("grid", "grid", 104, AggregateKind.STRUCTURE, List.of(
                new Member("cells", ref("double[3][4]"), 0), new Member("count", ref("count_t"), 96),
                new Member("tint", ref("color"), 100))),
            new SubroutineType("callback", "callback", 0, ref("int"),
                List.of(new Parameter("", ref("node *"), false)), true),
            new IndirectionType("callback *", "callback *", pointer, IndirectionKind.POINTER, ref("callback")),
            new TypedefType("callback_t", "callback_t", pointer, ref("callback *")),
            new ArrayType("uchar[8]", "uchar[8]", 8, ref("uchar"), 8),
            new AggregateType("number", "number", 8, AggregateKind.UNION, List.of(
                new Member("i", ref("int"), 0), new Member("f", ref("float"), 0), new Member("d", ref("double"), 0),
                new Member("bytes", ref("uchar[8]"), 0))),
            new ArrayType("node[2]", "node[2]", 4L * pointer, ref("node"), 2),
            new IndirectionType("int *", "int *", pointer, IndirectionKind.POINTER, ref("int")),
            new QualifiedType("const int", "const int", 4, List.of(Qualifier.CONST), ref("int")),
            new IndirectionType("const int *", "const int *", pointer, IndirectionKind.POINTER, ref("const int")),
            new QualifiedType("int * const", "int * const", pointer, List.of(Qualifier.CONST), ref("int *")),
            new IndirectionType("void *", "void *", pointer, IndirectionKind.POINTER, ref("void"))));
        List<Member> mixed = new ArrayList<>(List.of(new Member("value", ref("number"), 0),
            new Member("nodes", ref("node[2]"), 8)));
        long at = 8 + 4L * pointer;
        for (String[] member : new String[][] {{"plain", "int *"}, {"to_const", "const int *"},
                {"const_pointer", "int * const"}, {"opaque", "void *"}}) {
            mixed.add(new Member(member[0], ref(member[1]), at));
            at += pointer;
        }
        long[] offsets = pointer == 8 ? new long[] {72, 73, 74, 76, 80, 84, 88, 96, 104, 108, 112}
            : new long[] {40, 41, 42, 44, 48, 52, 56, 64, 72, 76, 80};
        String[][] scalars = {{"sc", "schar"}, {"uc", "uchar"}, {"s", "short"}, {"us", "ushort"}, {"l", "long"},
            {"ul", "ulong"}, {"ll", "longlong"}, {"ull", "ulonglong"}, {"flag", "bool"}, {"single", "float"},
            {"twice", "double"}};
        for (int index = 0; index < scalars.length; index++) {
            mixed.add(new Member(scalars[index][0], ref(scalars[index][1]), offsets[index]));
        }
        nodes.add(new AggregateType("mixed", "mixed", pointer == 8 ? 120 : 88, AggregateKind.STRUCTURE, mixed));
        nodes.add(new AggregateType("wide", "wide", 8800, AggregateKind.STRUCTURE, IntStream.range(0, 2200)
            .mapToObj(index -> new Member(String.format("wide_member_with_a_long_name_%04d", index), ref("int"),
                4L * index)).toList()));
        return nodes;
    }

    private static ProgramTypeModel model(List<TypeNode> nodes, List<ProgramTypeModel.FunctionSignature> functions) {
        return new ProgramTypeModel(new TypeGraph(nodes), functions, List.of());
    }

    private static ProgramTypeModel.FunctionSignature function(String name, long address, String returnType,
            List<Parameter> parameters, boolean variadic, String convention, boolean nonDefault) {
        return new ProgramTypeModel.FunctionSignature(name, address, ref(returnType), parameters, List.of(), variadic,
            false, convention, "USER_DEFINED", nonDefault, "", convention);
    }

    @ParameterizedTest
    @ValueSource(strings = {"x86_64", "i686"})
    void mappedLayoutsMatchClangsReferencePdb(String target) throws Exception {
        boolean wide = target.equals("x86_64");
        var mapping = PdbTypeMapper.map(model(graphOfTypesC(wide ? 8 : 4), List.of()));
        Path pdb = Files.write(directory.resolve(target + ".pdb"), PdbTypesTest.write(mapping.types(),
            wide ? 0x8664 : 0x14c));
        List<String> expected = Files.readAllLines(PdbTypesTest.REFERENCE.resolve("types-" + target + ".layout"))
            .stream().filter(line -> !line.contains("holder") && !line.contains("use_scope_")).toList();
        TypeLayouts.assertSameLayouts(expected, Arrays.asList(TypeLayouts.layoutsOf(pdb.toString()).split("\n")));
    }

    @Test
    void signaturesWithTheSameShapeShareAProcedureType() {
        var hidden = new Parameter("__return", ref("int *"), true, true);
        var first = function("first", 0x1000, "int", List.of(new Parameter("n", ref("node *"), false)), false,
            "__fastcall", false);
        var second = function("second", 0x2000, "int", List.of(new Parameter("m", ref("node *"), false)), false,
            "__fastcall", false);
        var hiddenReturn = function("returns", 0x3000, "int", List.of(hidden, new Parameter("m", ref("node *"),
            false)), false, "__cdecl", false);
        var variadic = function("variadic", 0x4000, "int", List.of(new Parameter("n", ref("node *"), false)), true,
            "__fastcall", false);
        var vector = function("vector", 0x5000, "int", List.of(new Parameter("n", ref("node *"), false)), false,
            "__vectorcall", true);
        var mapping = PdbTypeMapper.map(model(graphOfTypesC(8), List.of(first, second, hiddenReturn, variadic, vector)));
        assertEquals(mapping.functionType(first), mapping.functionType(second));
        // The hidden return pointer is not a declared parameter, and the default convention is one code.
        assertEquals(mapping.functionType(first), mapping.functionType(hiddenReturn));
        assertNotEquals(mapping.functionType(first), mapping.functionType(variadic));
        assertNotEquals(mapping.functionType(first), mapping.functionType(vector));
        var procedure = (PdbTypes.Procedure) find(mapping.types(), mapping.functionType(vector));
        assertEquals(new PdbTypes.Procedure(mapping.functionType(vector), "int", List.of("node *"), false,
            PdbTypes.CallingConvention.VECTORCALL), procedure);
        var shared = (PdbTypes.Procedure) find(mapping.types(), mapping.functionType(hiddenReturn));
        assertEquals(List.of("node *"), shared.parameters());
        assertEquals(PdbTypes.CallingConvention.DEFAULT, shared.convention());
        assertThrows(IllegalArgumentException.class, () -> mapping.functionType(function("other", 0x6000, "int",
            List.of(), false, "__fastcall", false)));
    }

    @Test
    void conventionsAreRecordedOnlyWhenTheyDifferFromTheDefault() {
        var nodes = graphOfTypesC(4);
        List<ProgramTypeModel.FunctionSignature> functions = new ArrayList<>();
        String[] names = {"__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__pascal"};
        for (int index = 0; index < names.length; index++) {
            functions.add(function("f" + index, 0x1000L * (index + 1), "int", List.of(), false, names[index], true));
            functions.add(function("g" + index, 0x1000L * (index + 1) + 8, "int", List.of(), false, names[index],
                false));
        }
        var mapping = PdbTypeMapper.map(model(nodes, functions));
        List<PdbTypes.CallingConvention> expected = List.of(PdbTypes.CallingConvention.CDECL,
            PdbTypes.CallingConvention.STDCALL, PdbTypes.CallingConvention.FASTCALL,
            PdbTypes.CallingConvention.THISCALL, PdbTypes.CallingConvention.VECTORCALL,
            PdbTypes.CallingConvention.DEFAULT);
        for (int index = 0; index < names.length; index++) {
            var marked = (PdbTypes.Procedure) find(mapping.types(), mapping.functionType(functions.get(2 * index)));
            var unmarked = (PdbTypes.Procedure) find(mapping.types(),
                mapping.functionType(functions.get(2 * index + 1)));
            assertEquals(expected.get(index), marked.convention(), names[index]);
            assertEquals(PdbTypes.CallingConvention.DEFAULT, unmarked.convention(), names[index]);
        }
    }

    @Test
    void bitFieldsThatStraddleTheirUnitKeepGhidrasStorage() {
        var nodes = new ArrayList<TypeNode>(List.of(new BaseType("uchar", "uchar", 1, BaseEncoding.UNSIGNED_CHAR),
            new BaseType("ushort", "ushort", 2, BaseEncoding.UNSIGNED),
            new AggregateType("packed", "packed", 3, AggregateKind.STRUCTURE, List.of(
                new Member("across", ref("uchar"), 0, 4, 14, 3), new Member("inside", ref("ushort"), 1, 3, 2, 1)))));
        var aggregate = (PdbTypes.Aggregate) find(PdbTypeMapper.map(model(nodes, List.of())).types(), "packed");
        // Bits 14..17 do not fit one byte, so they stay where Ghidra put them.
        assertEquals(new PdbTypes.Member("across", "uchar", 0, 4, 14), aggregate.members().get(0));
        // Bits 10..12 fit the two-byte unit at offset 0.
        assertEquals(new PdbTypes.Member("inside", "ushort", 0, 3, 10), aggregate.members().get(1));
    }

    @Test
    void typesCodeViewCannotExpressKeepTheirNameAndSize() throws Exception {
        var nodes = new ArrayList<TypeNode>(List.of(new BaseType("int", "int", 4, BaseEncoding.SIGNED),
            new BaseType("longdouble", "longdouble", 16, BaseEncoding.FLOAT, 10),
            new ArrayType("longdouble[2]", "longdouble[2]", 32, ref("longdouble"), 2),
            new AggregateType("pair", "pair", 32, AggregateKind.STRUCTURE,
                List.of(new Member("values", ref("longdouble[2]"), 0))),
            new IndirectionType("near *", "int * __near", 2, IndirectionKind.POINTER, ref("int")),
            new EnumType("odd", "odd", 3, false, List.of(new Enumerator("ONE", 1))),
            new QualifiedType("atomic int", "_Atomic int", 4, List.of(Qualifier.ATOMIC), ref("int")),
            new IndirectionType("int &&", "int &&", 8, IndirectionKind.RVALUE_REFERENCE, ref("int"))));
        // PdbTypes rejects what CodeView cannot express, so a node mapped without a fallback fails here.
        var types = assertDoesNotThrow(() -> PdbTypeMapper.map(model(nodes, List.of()))).types();
        assertEquals(new PdbTypes.Opaque("longdouble", "longdouble", 16), find(types, "longdouble"));
        assertEquals(new PdbTypes.Opaque("near *", "int * __near", 2), find(types, "near *"));
        assertEquals(new PdbTypes.Opaque("odd", "odd", 3), find(types, "odd"));
        assertEquals(new PdbTypes.Qualified("atomic int", false, false, false, "int"), find(types, "atomic int"));
        assertEquals(new PdbTypes.Pointer("int &&", 8, PdbTypes.PointerKind.RVALUE_REFERENCE, "int"),
            find(types, "int &&"));
        // The writer accepts the result, and an array of padded floats keeps its 16-byte stride.
        Path pdb = Files.write(directory.resolve("fallbacks.pdb"), PdbTypesTest.write(types, 0x8664));
        String layouts = TypeLayouts.layoutsOf(pdb.toString());
        TypeLayouts.assertListed(layouts, "struct longdouble = 16 {}");
        TypeLayouts.assertListed(layouts, "struct pair = 32 {values@0 [32]struct longdouble}");
    }

    @Test
    void everyGraphNodeKindMapsToItsPdbType() {
        var nodes = new ArrayList<TypeNode>(List.of(new BaseType("int", "int", 4, BaseEncoding.SIGNED),
            new BaseType("uintptr", "uintptr", 8, BaseEncoding.ADDRESS),
            new BaseType("char16_t", "char16_t", 2, BaseEncoding.UTF),
            new BaseType("__int128", "__int128", 16, BaseEncoding.SIGNED),
            new IndirectionType("int &", "int &", 8, IndirectionKind.LVALUE_REFERENCE, ref("int")),
            new EnumType("e1", "e1", 1, true, List.of(new Enumerator("A", 1))),
            new EnumType("e2", "e2", 2, false, List.of(new Enumerator("B", 2))),
            new EnumType("e8", "e8", 8, true, List.of(new Enumerator("C", 3))),
            new TypeGraph.OpaqueType("blob", "blob", 24, "no layout"),
            new AggregateType("wide", "wide", 16, AggregateKind.STRUCTURE,
                List.of(new Member("bits", ref("__int128"), 0, 3, 70, 16))),
            new AggregateType("declared", "declared", 0, AggregateKind.UNION, List.of(), true)));
        var types = PdbTypeMapper.map(model(nodes, List.of())).types();
        assertEquals(new PdbTypes.Base("uintptr", "uintptr", 8, PdbTypes.Encoding.ADDRESS), find(types, "uintptr"));
        assertEquals(new PdbTypes.Base("char16_t", "char16_t", 2, PdbTypes.Encoding.CHARACTER), find(types, "char16_t"));
        assertEquals(new PdbTypes.Pointer("int &", 8, PdbTypes.PointerKind.LVALUE_REFERENCE, "int"),
            find(types, "int &"));
        for (String key : List.of("e1", "e2", "e8")) {
            assertTrue(find(types, key) instanceof PdbTypes.Enum, key);
        }
        assertEquals(1, ((PdbTypes.Enum) find(types, "e1")).size());
        assertEquals(new PdbTypes.Opaque("blob", "blob", 24), find(types, "blob"));
        assertEquals(new PdbTypes.Aggregate("declared", "declared", 0, true, false, List.of(), null, true),
            find(types, "declared"));
        // A storage unit wider than 8 bytes has no CodeView bit field position, so Ghidra's storage stays.
        assertEquals(new PdbTypes.Member("bits", "__int128", 0, 3, 70),
            ((PdbTypes.Aggregate) find(types, "wide")).members().get(0));
        PdbTypesTest.write(types, 0x8664);
    }

    @Test
    void signatureKeysAvoidTheGraphsKeys() {
        var nodes = new ArrayList<>(graphOfTypesC(8));
        nodes.add(new TypedefType("pdb-signature:0", "taken", 4, ref("int")));
        var function = function("f", 0x1000, "int", List.of(), false, "__fastcall", false);
        // PdbTypes rejects a key used twice, so a signature key equal to a graph key fails here.
        var mapping = assertDoesNotThrow(() -> PdbTypeMapper.map(model(nodes, List.of(function))));
        assertEquals("pdb-signature:1", mapping.functionType(function));
        assertTrue(find(mapping.types(), "pdb-signature:0") instanceof PdbTypes.Typedef);
    }

    @Test
    void mappingIsDeterministicAndKeepsGraphOrder() {
        var function = function("f", 0x1000, "int", List.of(), false, "__fastcall", false);
        var first = PdbTypeMapper.map(model(graphOfTypesC(8), List.of(function)));
        assertTrue(first.equals(PdbTypeMapper.map(model(graphOfTypesC(8), List.of(function)))),
            "a second mapping of the same model differs");
        List<String> keys = first.types().types().stream().map(PdbTypes.Type::key).toList();
        // The graph puts its nodes in its own canonical order; the mapping keeps it.
        List<String> graph = new TypeGraph(graphOfTypesC(8)).nodes().stream().map(TypeNode::key).toList();
        assertTrue(graph.equals(keys.subList(0, graph.size())), "the mapped types are not in graph order");
        assertEquals(List.of("pdb-signature:0"), keys.subList(graph.size(), keys.size()));
    }

    private static PdbTypes.Type find(PdbTypes types, String key) {
        return types.types().stream().filter(type -> type.key().equals(key)).findFirst().orElseThrow();
    }
}
