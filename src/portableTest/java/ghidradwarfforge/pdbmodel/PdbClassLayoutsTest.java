package ghidradwarfforge.pdbmodel;

import ghidradwarfforge.locations.VariableStorageModel;
import ghidradwarfforge.pdb.PdbTypes;
import ghidradwarfforge.targets.MsvcClassHierarchy;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.TypeGraph;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PdbClassLayoutsTest {
    private static ProgramTypeModel model() {
        return model(Set.of());
    }

    /** Five classes, each bound to its own structure; the structures with the given keys are only declared. */
    private static ProgramTypeModel model(Set<String> declared) {
        var scopes = new ArrayList<ClassScopeModel.Scope>();
        var bindings = new ArrayList<ClassScopeModel.Binding>();
        var types = new ArrayList<TypeGraph.TypeNode>();
        scopes.add(new ClassScopeModel.Scope(1, 0, "left", ClassScopeModel.Kind.NAMESPACE));
        scopes.add(new ClassScopeModel.Scope(2, 0, "right", ClassScopeModel.Kind.NAMESPACE));
        for (String name : List.of("Tag", "Drawing", "Shared", "Arm", "Tag")) {
            int id = scopes.size() + 1;
            scopes.add(new ClassScopeModel.Scope(id, id == 7 ? 2 : 1, name, ClassScopeModel.Kind.CLASS));
            String key = "key" + id;
            types.add(declared.contains(key)
                ? new TypeGraph.AggregateType(key, name, 0, TypeGraph.AggregateKind.STRUCTURE, List.of(), true)
                : new TypeGraph.AggregateType(key, name, 64, TypeGraph.AggregateKind.STRUCTURE, List.of()));
            bindings.add(new ClassScopeModel.Binding(id, new TypeGraph.TypeRef(key),
                ClassScopeModel.BindingSource.EXPLICIT_SAVED, "fixture class binding"));
        }
        return new ProgramTypeModel(new TypeGraph(types), List.of(), List.of(), new VariableStorageModel(List.of()),
            List.of(), List.of(), List.of(), new ClassScopeModel(scopes, bindings, List.of()));
    }

    private static MsvcClassHierarchy.Descriptor node(String name, int descendants, int mdisp, int pdisp, int vdisp, int flags) {
        return new MsvcClassHierarchy.Descriptor("left::" + name, ".?AV" + name + "@left@@", descendants,
            mdisp, pdisp, vdisp, flags);
    }

    private static Map<String, PdbTypes.Aggregate> mapped(List<MsvcClassHierarchy> layouts) {
        return mapped(model(), layouts);
    }

    private static Map<String, PdbTypes.Aggregate> mapped(ProgramTypeModel model, List<MsvcClassHierarchy> layouts) {
        return PdbTypeMapper.map(model, false, "", layouts).types().types().stream().map(PdbTypes.Aggregate.class::cast)
            .collect(Collectors.toMap(PdbTypes.Aggregate::key, value -> value));
    }

    @Test
    void aDeclaredClassStaysDeclaredWithOrWithoutALayout() {
        // Drawing has a layout and Arm has none; both are only declared.
        var layout = MsvcClassHierarchy.decode(List.of(node("Drawing", 1, 0, -1, 0, 64), node("Arm", 0, 0, -1, 0, 64)));
        var result = mapped(model(Set.of("key4", "key6")), List.of(new MsvcClassHierarchy(layout.bases(), List.of())));
        assertTrue(result.get("key4").declaration());
        assertEquals("left::Drawing", result.get("key4").name());
        assertEquals(".?AVDrawing@left@@", result.get("key4").cxx().uniqueName());
        assertTrue(result.get("key4").cxx().bases().isEmpty());
        assertTrue(result.get("key6").declaration());
        assertEquals("left::Arm", result.get("key6").name());
        assertNull(result.get("key6").cxx());
        assertFalse(result.get("key3").declaration());
    }

    @Test
    void emitsOnlyBoundPublicRelationshipsAndKeepsBothTagIdentities() {
        var layout = MsvcClassHierarchy.decode(List.of(node("Drawing", 4, 0, -1, 0, 64), node("Arm", 1, 0, -1, 0, 64),
            node("Shared", 0, 0, 8, 12, 80), node("Tag", 0, 32, -1, 0, 68), node("Missing", 0, 40, -1, 0, 64)));
        var root = MsvcClassHierarchy.decode(List.of(node("Arm", 0, 0, -1, 0, 64)));
        var table = List.of(new MsvcClassHierarchy.VfTable(0, List.of(0x140001000L, 0x140001020L)));
        var result = mapped(List.of(new MsvcClassHierarchy(layout.bases(), table), new MsvcClassHierarchy(root.bases(), table)));
        assertEquals("left::Tag", result.get("key3").name());
        assertEquals("right::Tag", result.get("key7").name());
        var drawing = result.get("key4").cxx();
        assertTrue(drawing.isClass());
        assertEquals(".?AVDrawing@left@@", drawing.uniqueName());
        assertEquals(List.of(new PdbTypes.BaseClass("key6", 0, PdbTypes.Access.PUBLIC)), drawing.bases());
        assertEquals(List.of(new PdbTypes.VirtualBase("key5", true, 8, 3, PdbTypes.Access.PUBLIC)), drawing.virtualBases());
        assertEquals(2, drawing.tableSlots());
        assertFalse(drawing.tablePointer());
        assertTrue(result.get("key6").cxx().tablePointer());
        assertNull(result.get("key3").cxx());
        var plain = mapped(List.of());
        assertNull(plain.get("key4").cxx());
        assertEquals("Tag", plain.get("key7").name());
    }

    @Test
    void aBaseInsideAVirtualBaseIsNotItselfAVirtualBase() {
        // struct Shared {...}; struct Arm : Shared {...}; struct Drawing : virtual Arm {...};
        // In Clang's Microsoft ABI RTTI, Shared inside Arm carries Arm's vbptr and vbtable displacements.
        var inside = MsvcClassHierarchy.decode(List.of(node("Drawing", 2, 0, -1, 0, 64), node("Arm", 1, 0, 0, 4, 80),
            node("Shared", 0, 0, 0, 4, 64)));
        var drawing = mapped(List.of(new MsvcClassHierarchy(inside.bases(), List.of()))).get("key4").cxx();
        assertEquals(List.of(new PdbTypes.VirtualBase("key6", false, 0, 1, PdbTypes.Access.PUBLIC)), drawing.virtualBases());
        assertTrue(drawing.bases().isEmpty());
        // With struct Arm : virtual Shared instead, Shared has its own vbtable entry and stays an indirect virtual base.
        var virtualInside = MsvcClassHierarchy.decode(List.of(node("Drawing", 2, 0, -1, 0, 64), node("Arm", 1, 0, 0, 4, 80),
            node("Shared", 0, 0, 0, 8, 80)));
        assertEquals(List.of(new PdbTypes.VirtualBase("key6", false, 0, 1, PdbTypes.Access.PUBLIC),
                new PdbTypes.VirtualBase("key5", true, 0, 2, PdbTypes.Access.PUBLIC)),
            mapped(List.of(new MsvcClassHierarchy(virtualInside.bases(), List.of()))).get("key4").cxx().virtualBases());
        // The same slot read through a different vbptr is a different vbtable, so Shared is still its own virtual base.
        var otherPointer = MsvcClassHierarchy.decode(List.of(node("Drawing", 2, 0, -1, 0, 64), node("Arm", 1, 0, 0, 4, 80),
            node("Shared", 0, 0, 8, 4, 80)));
        assertEquals(List.of(new PdbTypes.VirtualBase("key6", false, 0, 1, PdbTypes.Access.PUBLIC),
                new PdbTypes.VirtualBase("key5", true, 8, 1, PdbTypes.Access.PUBLIC)),
            mapped(List.of(new MsvcClassHierarchy(otherPointer.bases(), List.of()))).get("key4").cxx().virtualBases());
    }

    @Test
    void aMemberThatHoldsABaseIsLeftToTheBaseRecord() {
        // Drawing's saved structure holds its Arm base as a named member, as class recovery can.
        var original = model();
        var nodes = new ArrayList<TypeGraph.TypeNode>();
        nodes.add(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED));
        for (var node : original.types().nodes()) {
            nodes.add(!node.key().equals("key4") ? node : new TypeGraph.AggregateType("key4", "Drawing", 72,
                TypeGraph.AggregateKind.STRUCTURE, List.of(new TypeGraph.Member("base_Arm", new TypeGraph.TypeRef("key6"), 0),
                    new TypeGraph.Member("Arm_at_8", new TypeGraph.TypeRef("key6"), 8),
                    new TypeGraph.Member("width", new TypeGraph.TypeRef("int"), 64))));
        }
        var scope = original.classScopes();
        var program = new ProgramTypeModel(new TypeGraph(nodes), List.of(), List.of(), new VariableStorageModel(List.of()),
            List.of(), List.of(), List.of(), new ClassScopeModel(scope.scopes(), scope.bindings(), List.of()));
        var layout = MsvcClassHierarchy.decode(List.of(node("Drawing", 1, 0, -1, 0, 64), node("Arm", 0, 0, -1, 0, 64)));
        var drawing = PdbTypeMapper.map(program, false, "", List.of(new MsvcClassHierarchy(layout.bases(), List.of())))
            .types().types().stream().filter(type -> type.key().equals("key4")).map(PdbTypes.Aggregate.class::cast)
            .findFirst().orElseThrow();
        assertEquals(List.of(new PdbTypes.BaseClass("key6", 0, PdbTypes.Access.PUBLIC)), drawing.cxx().bases());
        // Only the member at the base's own offset is the base; another of its type is a member.
        assertEquals(List.of("Arm_at_8", "width"), drawing.members().stream().map(PdbTypes.Member::name).toList());
    }

    @Test
    void omitsAConflictingHierarchyAndOutOfBoundsBaseDisplacements() {
        var a = MsvcClassHierarchy.decode(List.of(node("Drawing", 2, 0, -1, 0, 64), node("Arm", 0, 64, -1, 0, 64),
            node("Shared", 0, 0, 64, 4, 80)));
        assertTrue(mapped(List.of(a)).get("key4").cxx().bases().isEmpty());
        assertTrue(mapped(List.of(a)).get("key4").cxx().virtualBases().isEmpty());
        var b = MsvcClassHierarchy.decode(List.of(node("Drawing", 0, 0, -1, 0, 64)));
        assertNull(mapped(List.of(a, b)).get("key4").cxx());
    }

    @Test
    void bindsAConstMemberAtItsCheckedPrimarySlotAndOmitsThisFromItsDeclaredArguments() {
        var original = model();
        var nodes = new ArrayList<>(original.types().nodes());
        var intRef = new TypeGraph.TypeRef("int");
        nodes.add(new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED));
        nodes.add(new TypeGraph.IndirectionType("object", "Drawing *", 8, TypeGraph.IndirectionKind.POINTER,
            new TypeGraph.TypeRef("key4")));
        var parameters = List.of(new TypeGraph.Parameter("this", new TypeGraph.TypeRef("object"), true, false, true),
            new TypeGraph.Parameter("amount", intRef, false));
        var signature = new ProgramTypeModel.FunctionSignature("measure", 0x140001100L, intRef, parameters, List.of(),
            false, false, "__thiscall", "USER_DEFINED", true, "");
        var scope = original.classScopes();
        var method = new ClassScopeModel.Method(20, 4, "measure",
            ClassScopeModel.FunctionReference.definition("measure", signature.address()));
        var program = new ProgramTypeModel(new TypeGraph(nodes), List.of(signature), List.of(), new VariableStorageModel(List.of()),
            List.of(), List.of(), List.of(), new ClassScopeModel(scope.scopes(), scope.bindings(), List.of(method)));
        var drawing = MsvcClassHierarchy.decode(List.of(node("Drawing", 1, 0, -1, 0, 64), node("Arm", 0, 0, -1, 0, 64)));
        var arm = MsvcClassHierarchy.decode(List.of(node("Arm", 0, 0, -1, 0, 64)));
        var decorated = new MsvcClassHierarchy.Method("measure", "?measure@Drawing@left@@UEBAHH@Z", signature.address(),
            MsvcClassHierarchy.Access.PROTECTED, false, true, true, false);
        var parent = new MsvcClassHierarchy(arm.bases(), List.of(new MsvcClassHierarchy.VfTable(0, List.of(0x140001000L))));
        var derived = new MsvcClassHierarchy(drawing.bases(), List.of(new MsvcClassHierarchy.VfTable(0, List.of(signature.address()))),
            List.of(decorated));
        var result = PdbTypeMapper.map(program, false, "", List.of(derived, parent));
        var byKey = result.types().types().stream().collect(Collectors.toMap(PdbTypes.Type::key, t -> t));
        var member = assertInstanceOf(PdbTypes.MemberFunction.class, byKey.get(result.functionType(signature)));
        assertEquals("key4", member.classType());
        assertEquals(List.of("int"), member.parameters());
        assertEquals(PdbTypes.CallingConvention.DEFAULT, member.convention());
        var x86 = PdbTypeMapper.map(program, true, "__cdecl", List.of(derived, parent));
        var x86Type = x86.types().types().stream().filter(type -> type.key().equals(x86.functionType(signature)))
            .findFirst().orElseThrow();
        assertEquals(PdbTypes.CallingConvention.THISCALL,
            assertInstanceOf(PdbTypes.MemberFunction.class, x86Type).convention());
        var pointer = assertInstanceOf(PdbTypes.Pointer.class, byKey.get(member.thisType()));
        assertEquals(8, pointer.size());
        var qualified = assertInstanceOf(PdbTypes.Qualified.class, byKey.get(pointer.target()));
        assertTrue(qualified.isConst());
        assertEquals("key4", qualified.target());
        var aggregate = assertInstanceOf(PdbTypes.Aggregate.class, byKey.get("key4"));
        assertEquals(List.of(new PdbTypes.Method("measure", member.key(), PdbTypes.Access.PROTECTED, PdbTypes.MethodKind.VIRTUAL, -1)),
            aggregate.cxx().methods());
        var secondary = new MsvcClassHierarchy(drawing.bases(),
            List.of(new MsvcClassHierarchy.VfTable(16, List.of(signature.address()))), List.of(decorated));
        var uncertain = PdbTypeMapper.map(program, false, "", List.of(secondary, parent));
        assertTrue(uncertain.types().types().stream().noneMatch(PdbTypes.MemberFunction.class::isInstance));
    }
}
