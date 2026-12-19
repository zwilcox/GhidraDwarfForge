package ghidradwarfforge;

import java.util.ArrayList;
import java.lang.reflect.Proxy;
import java.util.List;

import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DefaultDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.TypedefDataType;
import ghidra.program.model.data.Undefined1DataType;
import ghidra.program.model.data.UnsignedIntegerDataType;
import ghidra.util.UniversalID;
import ghidra.util.UniversalIdGenerator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.types.TypeGraph;

/** Exercises actual Ghidra type identities without native production or a Program. */
public final class DefaultTypeIdentitySmoke {
    private DefaultTypeIdentitySmoke() {
    }

    public static void main(String[] args) throws Exception {
        UniversalIdGenerator.initialize();
        var types = new GhidraDataTypes(null, ignored -> { });
        DataType generic = DefaultDataType.dataType;
        require(generic == DataType.DEFAULT && generic.getUniversalID() != null,
            "pinned generic singleton must expose its transient ID");
        String genericKey = types.reserve(generic).key();
        require(genericKey.equals(
            "type:ghidra.program.model.data.DefaultDataType:/undefined:1"),
            "generic identity must use its stable class/path/length fallback");
        require(types.reserve(generic.clone(null)).key().equals(genericKey) &&
                types.reserve(generic.copy(null)).key().equals(genericKey),
            "singleton copies must retain the same identity");

        // Name, size, and missing manager do not justify discarding another type's ID.
        var analyst = new StructureDataType("undefined", 1);
        requireUid(types, analyst);
        require(!types.reserve(analyst).key().equals(genericKey),
            "analyst type named undefined must remain distinct");
        var alias = new TypedefDataType("generic_alias", generic);
        requireUid(types, alias);
        require(!types.reserve(Undefined1DataType.dataType).key().equals(genericKey),
            "separate undefined built-ins must remain distinct");

        // Explicit IDs model persisted/imported identity across separate objects.
        DataType imported = persisted(0x12345678L);
        DataType reopened = persisted(0x12345678L);
        DataType distinct = persisted(0x23456789L);
        requireUid(types, imported);
        requireUid(types, reopened);
        requireUid(types, distinct);
        require(types.reserve(imported).key().equals(types.reserve(reopened).key()),
            "same persisted ID must keep its canonical key");
        require(!types.reserve(imported).key().equals(types.reserve(distinct).key()),
            "distinct persisted IDs must not collapse by matching shape or name");
        collidingLayouts();
        zeroLengthTypes();
        System.out.println("default-type-identity-smoke=PASS");
    }

    /** Actual imported Ghidra objects can share an ID without sharing a layout. */
    private static void collidingLayouts() throws Exception {
        // Each run recreates the imported objects. No process-local identity may affect the result.
        String previousKeys = null;
        List<TypeGraph.TypeRef> previousArrays = null;
        for (int run = 0; run < 2; run++) {
            var dataTypes = new GhidraDataTypes(null, ignored -> { });
            StructureDataType first = persistedLayout(1);
            StructureDataType second = persistedLayout(2);
            require(!first.isEquivalent(second), "collision fixture unexpectedly has equivalent layouts");
            var firstRef = dataTypes.reserve(first);
            require(firstRef.equals(dataTypes.reserve(first)), "same object acquired a second type identity");
            require(firstRef.equals(dataTypes.reserve(persistedLayout(1))), "equivalent imported layout was duplicated");
            var secondRef = dataTypes.reserve(second);
            require(!firstRef.equals(secondRef), "conflicting imported layouts collapsed into one type");
            require(secondRef.equals(dataTypes.reserve(persistedLayout(2))), "equivalent conflicting layout was duplicated");
            String keys = firstRef.key() + "\n" + secondRef.key();
            if (previousKeys != null) require(previousKeys.equals(keys), "collision keys depend on transient object identity");
            previousKeys = keys;
            try {
                dataTypes.reserve(persistedLayout(3));
                throw new AssertionError("ambiguous third layout silently replaced a previous type");
            }
            catch (IllegalStateException rejected) {
                require(rejected.getMessage().contains("cannot deterministically distinguish Ghidra type"),
                    "ambiguous identity failed for an unrelated reason: " + rejected);
            }
            var nodes = dataTypes.finish(null, TaskMonitor.DUMMY).byKey();
            require(nodes.get(firstRef.key()) instanceof TypeGraph.AggregateType aggregate && aggregate.byteSize() == 1,
                "first imported layout was overwritten");
            require(nodes.get(secondRef.key()) instanceof TypeGraph.AggregateType aggregate && aggregate.byteSize() == 2,
                "second imported layout was overwritten");
            require(nodes.values().stream().filter(TypeGraph.AggregateType.class::isInstance).count() == 2,
                "failed reservation left a partial aggregate node");
            var arrays = new ArrayList<TypeGraph.TypeRef>();
            for (int i = 0; i < 4; i++) {
                arrays.add(dataTypes.reserve(detachedArray(i)));
            }
            require(arrays.stream().distinct().count() == 4, "distinct detached arrays shared a type");
            for (int i = 3; i >= 0; i--) {
                require(arrays.get(i).equals(dataTypes.reserve(detachedArray(i))),
                    "an equivalent detached array acquired a new type");
            }
            nodes = dataTypes.finish(null, TaskMonitor.DUMMY).byKey();
            for (int i = 0; i < arrays.size(); i++) {
                var array = (TypeGraph.ArrayType) nodes.get(arrays.get(i).key());
                var element = (TypeGraph.AggregateType) nodes.get(array.element().key());
                require(element.members().size() == 1 && element.members().getFirst().name().equals("member" + i),
                    "detached array lost its element layout");
            }
            if (previousArrays != null) require(previousArrays.equals(arrays), "unstable detached array identities");
            previousArrays = arrays;
        }
    }

    private static ArrayDataType detachedArray(int field) {
        var element = new StructureDataType("Element", 0);
        element.add(UnsignedIntegerDataType.dataType, "member" + field, null);
        return new ArrayDataType(element, 2, -1);
    }

    private static StructureDataType persistedLayout(int bytes) {
        return new StructureDataType(new CategoryPath("/Imported"), "collision", bytes,
            new UniversalID(0x34567890L), null, 0, 0, null);
    }

    private static DataType persisted(long id) {
        return new StructureDataType(new CategoryPath("/Imported"), "undefined", 1,
            new UniversalID(id), null, 0, 0, null);
    }

    private static void requireUid(GhidraDataTypes types, DataType type) {
        require(type.getUniversalID() != null, "control must expose a persistent ID");
        require(types.reserve(type).key().equals("uid:" +
                Long.toUnsignedString(type.getUniversalID().getValue(), 16)),
            "non-default type ID must remain authoritative");
    }

    /**
     * Ghidra reports a zero-length type as one byte. A placeholder structure is a declaration
     * with no size; a zero-element array, a typedef of the placeholder and a constant
     * zero-element array have no size either, and a flexible array member does not extend past
     * its structure.
     */
    private static void zeroLengthTypes() throws Exception {
        // A packed structure with no members is defined and has no size, as GNU C's struct empty {} does.
        var empty = new StructureDataType("Empty", 0);
        empty.setPackingEnabled(true);
        require(empty.isZeroLength() && !empty.isNotYetDefined() && empty.getLength() == 1,
            "Ghidra no longer reports an empty packed structure as this check expects");
        var defined = new GhidraDataTypes(null, ignored -> { });
        var emptyRef = defined.reserve(empty);
        var emptyNode = defined.finish(null, TaskMonitor.DUMMY).byKey().get(emptyRef.key());
        require(emptyNode instanceof TypeGraph.AggregateType structure && structure.byteSize() == 0 &&
            !structure.declaration(), "an empty packed structure has a size or is only declared: " + emptyNode);
        var types = new GhidraDataTypes(null, ignored -> { });
        var placeholder = new StructureDataType("Placeholder", 0);
        var flexible = new ArrayDataType(CharDataType.dataType, 0, 1);
        var packet = new StructureDataType("Packet", 0);
        packet.add(IntegerDataType.dataType, "count", null);
        var member = packet.add(flexible, "data", null);
        var alias = new TypedefDataType("placeholder_t", placeholder);
        require(placeholder.getLength() == 1 && placeholder.isNotYetDefined() && flexible.getLength() == 1 &&
                flexible.isZeroLength() && alias.getLength() == 1 && alias.isZeroLength() && packet.getLength() == 4 &&
                !packet.isNotYetDefined() && member.getOffset() == 4 && member.getLength() == 0,
            "Ghidra no longer reports zero-length types as this check expects");
        var placeholderRef = types.reserve(placeholder);
        var flexibleRef = types.reserve(flexible);
        var packetRef = types.reserve(packet);
        var aliasRef = types.reserve(alias);
        Data constantObject = (Data) Proxy.newProxyInstance(Data.class.getClassLoader(), new Class<?>[] {Data.class},
            (proxy, method, arguments) -> method.getName().equals("isConstant") ? Boolean.TRUE : null);
        var constantRef = types.reserveObject(new ArrayDataType(CharDataType.dataType, 0, 1), constantObject);
        var nodes = types.finish(null, TaskMonitor.DUMMY).byKey();
        var failures = new ArrayList<String>();
        if (!(nodes.get(placeholderRef.key()) instanceof TypeGraph.AggregateType declared &&
                declared.byteSize() == 0 && declared.members().isEmpty() && declared.declaration())) {
            failures.add("an undefined structure has a size: " + nodes.get(placeholderRef.key()));
        }
        if (!(nodes.get(flexibleRef.key()) instanceof TypeGraph.ArrayType array &&
                array.byteSize() == 0 && array.elementCount() == 0)) {
            failures.add("a zero-element array has a size: " + nodes.get(flexibleRef.key()));
        }
        if (!(nodes.get(aliasRef.key()) instanceof TypeGraph.TypedefType typedef && typedef.byteSize() == 0)) {
            failures.add("a typedef of an undefined structure has a size: " + nodes.get(aliasRef.key()));
        }
        if (!(nodes.get(constantRef.key()) instanceof TypeGraph.QualifiedType constant && constant.byteSize() == 0)) {
            failures.add("a constant zero-element array has a size: " + nodes.get(constantRef.key()));
        }
        if (!(nodes.get(packetRef.key()) instanceof TypeGraph.AggregateType structure && !structure.declaration() &&
                structure.byteSize() == 4 && structure.members().size() == 2 &&
                structure.members().get(1).byteOffset() == 4 &&
                nodes.get(structure.members().get(1).type().key()) instanceof TypeGraph.ArrayType data &&
                data.byteSize() == 0)) {
            failures.add("a flexible array member extends past its structure: " + nodes.get(packetRef.key()));
        }
        if (!failures.isEmpty()) throw new AssertionError(String.join("\n", failures));
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
