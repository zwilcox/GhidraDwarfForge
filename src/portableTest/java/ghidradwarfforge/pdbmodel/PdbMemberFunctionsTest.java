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
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

/** A saved method becomes a member function only with one decorated entry, its receiver and a checked slot. */
final class PdbMemberFunctionsTest {
    private static final TypeGraph.TypeRef INT = new TypeGraph.TypeRef("int");
    private static final long BASE = 2, DERIVED = 3, PLAIN = 4;

    private record Owned(long classId, ProgramTypeModel.FunctionSignature function) { }

    private static TypeGraph.TypeNode aggregate(String key, String name, long size) {
        return new TypeGraph.AggregateType(key, name, size, TypeGraph.AggregateKind.STRUCTURE, List.of());
    }

    private static TypeGraph.TypeNode receiver(String key, long size, TypeGraph.IndirectionKind kind, String target) {
        return new TypeGraph.IndirectionType(key, target + " *", size, kind, new TypeGraph.TypeRef(target));
    }

    private static ProgramTypeModel.FunctionSignature function(String name, long address, String receiver,
            TypeGraph.Parameter... others) {
        var parameters = new ArrayList<TypeGraph.Parameter>();
        if (receiver != null) {
            parameters.add(new TypeGraph.Parameter("this", new TypeGraph.TypeRef(receiver), true, false, true));
        }
        parameters.addAll(List.of(others));
        return new ProgramTypeModel.FunctionSignature(name, address, INT, parameters, List.of(), false, false,
            "__thiscall", "USER_DEFINED", true, "");
    }

    private static ProgramTypeModel model(List<Owned> owned, List<TypeGraph.TypeNode> extraTypes,
            List<ProgramTypeModel.FunctionDeclaration> declarations, List<ClassScopeModel.Method> declared) {
        var nodes = new ArrayList<TypeGraph.TypeNode>(List.of(aggregate("base", "Base", 16),
            aggregate("derived", "Derived", 32), aggregate("plain", "Plain", 8),
            new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED),
            receiver("pBase", 8, TypeGraph.IndirectionKind.POINTER, "base"),
            receiver("pDerived", 8, TypeGraph.IndirectionKind.POINTER, "derived"),
            receiver("rDerived", 8, TypeGraph.IndirectionKind.LVALUE_REFERENCE, "derived"),
            receiver("pDerived4", 4, TypeGraph.IndirectionKind.POINTER, "derived"),
            receiver("pDerived2", 2, TypeGraph.IndirectionKind.POINTER, "derived"),
            receiver("pPlain", 8, TypeGraph.IndirectionKind.POINTER, "plain")));
        nodes.addAll(extraTypes);
        var scopes = List.of(new ClassScopeModel.Scope(1, 0, "left", ClassScopeModel.Kind.NAMESPACE),
            new ClassScopeModel.Scope(BASE, 1, "Base", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(DERIVED, 1, "Derived", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(PLAIN, 1, "Plain", ClassScopeModel.Kind.CLASS));
        var bindings = List.of(binding(BASE, "base"), binding(DERIVED, "derived"), binding(PLAIN, "plain"));
        var methods = new ArrayList<>(declared);
        for (var item : owned) {
            var signature = item.function();
            methods.add(new ClassScopeModel.Method(100 + methods.size(), item.classId(), signature.name(),
                ClassScopeModel.FunctionReference.definition(signature.name(), signature.address())));
        }
        return new ProgramTypeModel(new TypeGraph(nodes), owned.stream().map(Owned::function).toList(), List.of(),
            new VariableStorageModel(List.of()), List.of(), declarations, List.of(),
            new ClassScopeModel(scopes, bindings, methods));
    }

    private static ProgramTypeModel model(List<Owned> owned, TypeGraph.TypeNode... extraTypes) {
        return model(owned, List.of(extraTypes), List.of(), List.of());
    }

    private static ClassScopeModel.Binding binding(long id, String key) {
        return new ClassScopeModel.Binding(id, new TypeGraph.TypeRef(key), ClassScopeModel.BindingSource.EXPLICIT_SAVED,
            "fixture class binding");
    }

    private static MsvcClassHierarchy.Descriptor node(String name, int contained, int member, int vbptr, int vbtable) {
        return new MsvcClassHierarchy.Descriptor("left::" + name, ".?AV" + name + "@left@@", contained,
            member, vbptr, vbtable, vbptr == -1 ? 64 : 80);
    }

    private static MsvcClassHierarchy.Method decorated(String name, long address, boolean isStatic, boolean isVirtual,
            boolean isConst, boolean isVolatile) {
        return new MsvcClassHierarchy.Method(name, "?" + name + "@Derived@left@@QEAAHXZ", address,
            MsvcClassHierarchy.Access.PUBLIC, isStatic, isVirtual, isConst, isVolatile);
    }

    private static MsvcClassHierarchy layout(List<MsvcClassHierarchy.Descriptor> descriptors,
            List<MsvcClassHierarchy.VfTable> tables, MsvcClassHierarchy.Method... methods) {
        return new MsvcClassHierarchy(MsvcClassHierarchy.decode(descriptors).bases(), tables, List.of(methods));
    }

    private static MsvcClassHierarchy derived(List<Long> primary, MsvcClassHierarchy.Method... methods) {
        return layout(List.of(node("Derived", 1, 0, -1, 0), node("Base", 0, 0, -1, 0)),
            List.of(new MsvcClassHierarchy.VfTable(0, primary)), methods);
    }

    private static MsvcClassHierarchy base(MsvcClassHierarchy.VfTable... tables) {
        return layout(List.of(node("Base", 0, 0, -1, 0)), List.of(tables));
    }

    private static PdbTypeMapper.Mapping map(ProgramTypeModel model, MsvcClassHierarchy... layouts) {
        return PdbTypeMapper.map(model, false, "", List.of(layouts));
    }

    private static Map<String, PdbTypes.Type> byKey(PdbTypeMapper.Mapping mapping) {
        return mapping.types().types().stream().collect(Collectors.toMap(PdbTypes.Type::key, type -> type));
    }

    private static PdbTypes.MemberFunction member(PdbTypeMapper.Mapping mapping, ProgramTypeModel.FunctionSignature function) {
        return assertInstanceOf(PdbTypes.MemberFunction.class, byKey(mapping).get(mapping.functionType(function)));
    }

    private static void ordinary(PdbTypeMapper.Mapping mapping, ProgramTypeModel.FunctionSignature function) {
        assertInstanceOf(PdbTypes.Procedure.class, byKey(mapping).get(mapping.functionType(function)), function.name());
    }

    private static List<PdbTypes.Method> methods(PdbTypeMapper.Mapping mapping, String key) {
        var cxx = assertInstanceOf(PdbTypes.Aggregate.class, byKey(mapping).get(key)).cxx();
        return cxx == null ? List.of() : cxx.methods();
    }

    @Test
    void joinsOnlyDefinitionsWithOneDecoratedEntryOfALaidOutClass() {
        var listed = function("listed", 0x2100, "pDerived");
        var folded = function("folded", 0x2000, "pDerived");
        var unlisted = function("unlisted", 0x2200, "pDerived");
        var plain = function("plain", 0x2300, "pPlain");
        var declaration = new ProgramTypeModel.FunctionDeclaration("declared-key", "declared", INT,
            List.of(new TypeGraph.Parameter("this", new TypeGraph.TypeRef("pDerived"), true, false, true)),
            false, false, "__thiscall", "USER_DEFINED", true, "");
        var model = model(List.of(new Owned(DERIVED, listed), new Owned(DERIVED, folded), new Owned(DERIVED, unlisted),
                new Owned(PLAIN, plain)), List.of(), List.of(declaration),
            List.of(new ClassScopeModel.Method(99, DERIVED, "declared",
                ClassScopeModel.FunctionReference.declaration("declared", "declared-key"))));
        // An identical-code-folded entry has two decorated names, and a declaration has no entry to check.
        var mapping = map(model, derived(List.of(0x9000L), decorated("listed", 0x2100, false, false, false, false),
            decorated("folded", 0x2000, false, false, false, false), decorated("alias", 0x2000, false, false, false, false),
            decorated("declared", 0x2400, false, false, false, false)));
        member(mapping, listed);
        for (var function : List.of(folded, unlisted, plain)) ordinary(mapping, function);
        assertEquals(List.of("listed"), methods(mapping, "derived").stream().map(PdbTypes.Method::name).toList());
        assertNull(assertInstanceOf(PdbTypes.Aggregate.class, byKey(mapping).get("plain")).cxx());
    }

    @Test
    void requiresTheDecoratedStaticnessAndAnAddressWidthPointerReceiver() {
        var staticWithThis = function("staticWithThis", 0x3000, "pDerived");
        var memberWithoutThis = function("memberWithoutThis", 0x3100, null);
        var utility = function("utility", 0x3200, null);
        var byReference = function("byReference", 0x3300, "rDerived");
        var narrow = function("narrow", 0x3400, "pDerived2");
        var wide32 = function("wide32", 0x3500, "pDerived4");
        var named = function("named", 0x3600, "tDerived");
        var model = model(List.of(staticWithThis, memberWithoutThis, utility, byReference, narrow, wide32, named).stream()
            .map(function -> new Owned(DERIVED, function)).toList(),
            new TypeGraph.TypedefType("tDerived", "PDerived", 8, new TypeGraph.TypeRef("pDerived")));
        var mapping = map(model, derived(List.of(0x9000L), decorated("staticWithThis", 0x3000, true, false, false, false),
            decorated("memberWithoutThis", 0x3100, false, false, false, false),
            decorated("utility", 0x3200, true, false, false, false),
            decorated("byReference", 0x3300, false, false, false, false),
            decorated("narrow", 0x3400, false, false, false, false),
            decorated("wide32", 0x3500, false, false, true, false), decorated("named", 0x3600, false, false, false, false)));
        // A receiver spelled through a typedef is not the pointer node that the member type records.
        for (var function : List.of(staticWithThis, memberWithoutThis, byReference, narrow, named)) ordinary(mapping, function);
        var helper = member(mapping, utility);
        assertNull(helper.thisType());
        assertEquals("derived", helper.classType());
        var types = byKey(mapping);
        var pointer = assertInstanceOf(PdbTypes.Pointer.class, types.get(member(mapping, wide32).thisType()));
        assertEquals(4, pointer.size());
        assertTrue(assertInstanceOf(PdbTypes.Qualified.class, types.get(pointer.target())).isConst());
        assertEquals(List.of(new PdbTypes.Method("utility", helper.key(), PdbTypes.Access.PUBLIC, PdbTypes.MethodKind.STATIC, -1),
                new PdbTypes.Method("wide32", mapping.functionType(wide32), PdbTypes.Access.PUBLIC, PdbTypes.MethodKind.VANILLA, -1)),
            methods(mapping, "derived"));
    }

    @Test
    void acceptsOnlyAReceiverThatPointsToTheOwningClass() {
        // The member type records the receiver pointer as Ghidra spells it. The model guarantees that
        // it points to the owning class, so a receiver typed as another class, even the base, is refused.
        for (var receiver : List.of("pPlain", "pBase")) {
            var function = function("foreign", 0x3700, receiver);
            var refused = assertThrows(IllegalArgumentException.class,
                () -> model(List.of(new Owned(DERIVED, function))), receiver);
            assertEquals("class layout conflicts with current object parameter type", refused.getMessage());
        }
        // A typedef or qualifier between the pointer and the class still names the owning class.
        var aliased = function("aliased", 0x3900, "pAliasDerived");
        var constant = function("constant", 0x3a00, "pConstDerived");
        var model = assertDoesNotThrow(() -> model(List.of(new Owned(DERIVED, aliased), new Owned(DERIVED, constant)),
            new TypeGraph.TypedefType("aliasDerived", "DerivedAlias", 32, new TypeGraph.TypeRef("derived")),
            receiver("pAliasDerived", 8, TypeGraph.IndirectionKind.POINTER, "aliasDerived"),
            new TypeGraph.QualifiedType("constDerived", "const Derived", 32, List.of(TypeGraph.Qualifier.CONST),
                new TypeGraph.TypeRef("derived")),
            receiver("pConstDerived", 8, TypeGraph.IndirectionKind.POINTER, "constDerived")));
        var mapping = map(model, derived(List.of(0x9000L), decorated("aliased", 0x3900, false, false, false, false),
            decorated("constant", 0x3a00, false, false, false, false)));
        assertEquals("pAliasDerived", member(mapping, aliased).thisType());
        assertEquals("pConstDerived", member(mapping, constant).thisType());
        assertEquals("derived", member(mapping, constant).classType());
        assertEquals(List.of("aliased", "constant"), methods(mapping, "derived").stream().map(PdbTypes.Method::name).toList());
    }

    @Test
    void introducesAVirtualMethodOnlyAtOneSlotOfThePrimaryTable() {
        var introduced = function("introduced", 0x4000, "pBase");
        var repeated = function("repeated", 0x4100, "pBase");
        var absent = function("absent", 0x4200, "pBase");
        var model = model(List.of(new Owned(BASE, introduced), new Owned(BASE, repeated), new Owned(BASE, absent)));
        var layout = layout(List.of(node("Base", 0, 0, -1, 0)),
            List.of(new MsvcClassHierarchy.VfTable(0, List.of(0x4050L, 0x4000L, 0x4100L, 0x4100L))),
            decorated("introduced", 0x4000, false, true, false, false), decorated("repeated", 0x4100, false, true, false, false),
            decorated("absent", 0x4200, false, true, false, false));
        var mapping = map(model, layout);
        ordinary(mapping, repeated);
        ordinary(mapping, absent);
        assertEquals(List.of(new PdbTypes.Method("introduced", mapping.functionType(introduced), PdbTypes.Access.PUBLIC,
            PdbTypes.MethodKind.INTRODUCING_VIRTUAL, 8)), methods(mapping, "base"));
    }

    @Test
    void overridesOnlyASlotThatTheNonvirtualPrimaryBaseSupplies() {
        var override = function("override", 0x5100, "pDerived");
        var model = model(List.of(new Owned(DERIVED, override)));
        var method = decorated("override", 0x5100, false, true, false, false);
        var primary = List.of(new MsvcClassHierarchy.VfTable(0, List.of(0x5000L, 0x5100L)));
        var twoSlots = base(new MsvcClassHierarchy.VfTable(0, List.of(0x4000L, 0x4100L)));
        var throughVirtualBase = layout(List.of(node("Derived", 1, 0, -1, 0), node("Base", 0, 0, 8, 4)), primary, method);
        var displacedBase = layout(List.of(node("Derived", 1, 0, -1, 0), node("Base", 0, 8, -1, 0)), primary, method);
        var withBase = derived(List.of(0x5000L, 0x5100L), method);
        ordinary(map(model, throughVirtualBase, twoSlots), override);
        ordinary(map(model, displacedBase, twoSlots), override);
        ordinary(map(model, withBase), override);
        ordinary(map(model, withBase, base(new MsvcClassHierarchy.VfTable(16, List.of(0x4000L, 0x4100L)))), override);
        ordinary(map(model, withBase, base(new MsvcClassHierarchy.VfTable(0, List.of(0x4000L)))), override);
        var mapping = map(model, withBase, twoSlots);
        assertEquals(List.of(new PdbTypes.Method("override", member(mapping, override).key(), PdbTypes.Access.PUBLIC,
            PdbTypes.MethodKind.VIRTUAL, -1)), methods(mapping, "derived"));
    }

    @Test
    void qualifiesTheReceiverOnlyForCvMethodsAndOmitsHiddenReturnStorage() {
        var volatileOnly = function("volatileOnly", 0x6000, "pDerived");
        var mutating = function("mutating", 0x6100, "pDerived");
        var returnsLarge = function("returnsLarge", 0x6200, "pDerived",
            new TypeGraph.Parameter("result", new TypeGraph.TypeRef("pPlain"), true, true),
            new TypeGraph.Parameter("amount", INT, false));
        // A program type already uses the first member type key.
        var model = model(List.of(new Owned(DERIVED, volatileOnly), new Owned(DERIVED, mutating), new Owned(DERIVED, returnsLarge)),
            new TypeGraph.BaseType("pdb-member:6000", "taken", 4, TypeGraph.BaseEncoding.SIGNED));
        var mapping = map(model, derived(List.of(0x9000L), decorated("volatileOnly", 0x6000, false, false, false, true),
            decorated("mutating", 0x6100, false, false, false, false), decorated("returnsLarge", 0x6200, false, false, false, false)));
        var types = byKey(mapping);
        var qualifiedMember = member(mapping, volatileOnly);
        assertEquals("pdb-member:6000_", qualifiedMember.key());
        assertEquals("pdb-member:6000_:this", qualifiedMember.thisType());
        var qualified = assertInstanceOf(PdbTypes.Qualified.class,
            types.get(assertInstanceOf(PdbTypes.Pointer.class, types.get(qualifiedMember.thisType())).target()));
        assertFalse(qualified.isConst());
        assertTrue(qualified.isVolatile());
        assertEquals("derived", qualified.target());
        assertEquals("pDerived", member(mapping, mutating).thisType());
        assertFalse(types.containsKey("pdb-member:6100:object"));
        assertEquals(List.of("int"), member(mapping, returnsLarge).parameters());
    }

    @Test
    void dropsAQualifiedNameThatTwoBoundStructuresShareOrThatNoBoundStructureSpells() {
        var nodes = List.of(aggregate("twinA", "Twin", 8), aggregate("twinB", "Twin", 8), aggregate("renamed", "Other", 8),
            new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED));
        var scopes = List.of(new ClassScopeModel.Scope(1, 0, "left", ClassScopeModel.Kind.NAMESPACE),
            new ClassScopeModel.Scope(5, 1, "Twin", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(6, 1, "Twin", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(7, 1, "Renamed", ClassScopeModel.Kind.CLASS));
        var model = new ProgramTypeModel(new TypeGraph(nodes), List.of(), List.of(), new VariableStorageModel(List.of()),
            List.of(), List.of(), List.of(),
            new ClassScopeModel(scopes, List.of(binding(5, "twinA"), binding(6, "twinB"), binding(7, "renamed")), List.of()));
        var twin = layout(List.of(node("Twin", 0, 0, -1, 0)), List.of());
        var renamed = layout(List.of(node("Renamed", 0, 0, -1, 0)), List.of());
        var types = byKey(map(model, twin, renamed));
        for (var key : List.of("twinA", "twinB", "renamed")) {
            assertNull(assertInstanceOf(PdbTypes.Aggregate.class, types.get(key)).cxx(), key);
        }
        assertEquals("Twin", ((PdbTypes.Aggregate) types.get("twinA")).name());
        assertEquals("Other", ((PdbTypes.Aggregate) types.get("renamed")).name());
    }

    private static ProgramTypeModel hierarchyModel() {
        var nodes = List.of(aggregate("derived", "Derived", 32), aggregate("mid", "Mid", 8), aggregate("shared", "Shared", 8),
            aggregate("displaced", "Displaced", 8), new TypeGraph.BaseType("int", "int", 4, TypeGraph.BaseEncoding.SIGNED));
        var scopes = List.of(new ClassScopeModel.Scope(1, 0, "left", ClassScopeModel.Kind.NAMESPACE),
            new ClassScopeModel.Scope(DERIVED, 1, "Derived", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(5, 1, "Mid", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(6, 1, "Shared", ClassScopeModel.Kind.CLASS),
            new ClassScopeModel.Scope(7, 1, "Displaced", ClassScopeModel.Kind.CLASS));
        var bindings = List.of(binding(DERIVED, "derived"), binding(5, "mid"), binding(6, "shared"), binding(7, "displaced"));
        return new ProgramTypeModel(new TypeGraph(nodes), List.of(), List.of(), new VariableStorageModel(List.of()),
            List.of(), List.of(), List.of(), new ClassScopeModel(scopes, bindings, List.of()));
    }

    @Test
    void keepsTheDirectPathToAVirtualBaseAndSkipsSelfAndDisplacedVirtualBases() {
        var model = hierarchyModel();
        var viaMidFirst = layout(List.of(node("Derived", 5, 0, -1, 0), node("Mid", 1, 0, -1, 0), node("Shared", 0, 0, 8, 4),
            node("Shared", 0, 0, 8, 4), node("Displaced", 0, 4, 8, 8), node("Derived", 0, 16, -1, 0)), List.of());
        var directFirst = layout(List.of(node("Derived", 3, 0, -1, 0), node("Shared", 0, 0, 8, 4), node("Mid", 1, 0, -1, 0),
            node("Shared", 0, 0, 8, 4)), List.of());
        for (var layout : List.of(viaMidFirst, directFirst)) {
            var cxx = ((PdbTypes.Aggregate) byKey(map(model, layout)).get("derived")).cxx();
            assertEquals(List.of(new PdbTypes.BaseClass("mid", 0, PdbTypes.Access.PUBLIC)), cxx.bases());
            assertEquals(List.of(new PdbTypes.VirtualBase("shared", false, 8, 1, PdbTypes.Access.PUBLIC)), cxx.virtualBases());
        }
    }

    @Test
    void removesOnlyTheMembersThatHoldAPublishedBase() {
        var model = hierarchyModel();
        var classes = new PdbClassLayouts(model, List.of(layout(List.of(node("Derived", 2, 0, -1, 0),
            node("Mid", 0, 0, -1, 0), node("Shared", 0, 0, 8, 4)), List.of())));
        var holder = new PdbTypes.Member("", "mid", 0);
        var other = new PdbTypes.Member("", "shared", 8);
        var misplaced = new PdbTypes.Member("", "mid", 16);
        var named = new PdbTypes.Member("mid", "mid", 0);
        var applied = classes.apply(new PdbTypes.Aggregate("derived", "Derived", 32, false, false,
            List.of(holder, other, misplaced, named)), List.of());
        assertEquals("left::Derived", applied.name());
        // Named or not, a member of Mid's type at Mid's offset is the base. Shared is virtual, so its member stays.
        assertEquals(List.of(other, misplaced), applied.members());
    }
}
