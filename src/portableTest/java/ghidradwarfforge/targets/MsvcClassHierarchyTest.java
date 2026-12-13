package ghidradwarfforge.targets;

import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class MsvcClassHierarchyTest {
    private static MsvcClassHierarchy.Descriptor node(String name, int descendants, int member, int vbptr, int slot) {
        return new MsvcClassHierarchy.Descriptor("ns::" + name, ".?AU" + name + "@ns@@", descendants,
            member, vbptr, slot, vbptr == -1 ? 64 : 80);
    }

    @Test
    void preservesBothPathsToASharedBaseAndTheRealVirtualTableOffsets() {
        var drawing = node("Drawing", 4, 0, -1, 0);
        var left = node("Left", 1, 0, -1, 0);
        var right = node("Right", 1, 16, -1, 0);
        var shared = node("Shared", 0, 0, 8, 4);
        var hierarchy = MsvcClassHierarchy.decode(List.of(drawing, left, shared, right, shared));
        assertEquals(List.of(-1, 0, 1, 0, 3), hierarchy.bases().stream().map(MsvcClassHierarchy.Base::parent).toList());
        assertEquals(shared, hierarchy.bases().get(2).descriptor());
        assertEquals(shared, hierarchy.bases().get(4).descriptor());
        assertFalse(hierarchy.bases().get(3).descriptor().virtual());
        assertTrue(hierarchy.bases().get(4).descriptor().virtual());
        assertEquals(16, hierarchy.bases().get(3).descriptor().memberDisplacement());
        assertEquals(8, hierarchy.bases().get(4).descriptor().vbptrDisplacement());
        assertEquals(4, hierarchy.bases().get(4).descriptor().vbtableDisplacement());
    }

    @Test
    void rejectsOverlappingSubtreesAndUnrepresentableBaseLocations() {
        var root = node("Root", 3, 0, -1, 0);
        var parent = node("Parent", 1, 0, -1, 0);
        var leaf = node("Leaf", 0, 0, -1, 0);
        assertThrows(IllegalArgumentException.class,
            () -> MsvcClassHierarchy.decode(List.of(root, parent, node("Bad", 1, 0, -1, 0), leaf)));
        assertThrows(IllegalArgumentException.class, () -> MsvcClassHierarchy.decode(List.of(root, leaf)));
        assertThrows(IllegalArgumentException.class, () -> MsvcClassHierarchy.decode(List.of(node("Root", 0, 4, -1, 0))));
        assertThrows(IllegalArgumentException.class, () -> MsvcClassHierarchy.decode(List.of(node("Root", 0, 0, 8, 4))));
        for (var invalid : List.of(node("Bad", 0, 0, -2, 4), node("Bad", 0, 0, 4, 2),
                node("Bad", 0, 0, 4, 6), node("Bad", 0, 0, 4, 0), node("Bad", 0, -1, -1, 0))) {
            assertThrows(IllegalArgumentException.class,
                () -> MsvcClassHierarchy.decode(List.of(node("Root", 1, 0, -1, 0), invalid)));
        }
        // A base cannot claim more descendants than the whole hierarchy holds.
        assertThrows(IllegalArgumentException.class,
            () -> MsvcClassHierarchy.decode(List.of(root, node("Wide", 5, 0, -1, 0), leaf, leaf)));
    }

    @Test
    void boundsTheDescriptorCountAndRequiresDecoratedTypeNames() {
        assertThrows(IllegalArgumentException.class, () -> MsvcClassHierarchy.decode(List.of()));
        var leaves = new java.util.ArrayList<MsvcClassHierarchy.Descriptor>();
        leaves.add(node("Root", 1000, 0, -1, 0));
        for (int i = 0; i < 1000; i++) leaves.add(node("Leaf", 0, 0, -1, 0));
        assertThrows(IllegalArgumentException.class, () -> MsvcClassHierarchy.decode(leaves));
        assertEquals(1000, MsvcClassHierarchy.decode(leaves.subList(0, 1000).stream()
            .map(d -> d.containedBases() == 1000 ? node("Root", 999, 0, -1, 0) : d).toList()).bases().size());
        var structure = new MsvcClassHierarchy.Descriptor("ns::S", ".?AUS@ns@@", 1, 0, -1, 0, 64);
        var type = new MsvcClassHierarchy.Descriptor("ns::C", ".?AVC@ns@@", 0, 0, -1, 0, 64);
        assertEquals(List.of(".?AUS@ns@@", ".?AVC@ns@@"), MsvcClassHierarchy.decode(List.of(structure, type)).bases().stream()
            .map(base -> base.descriptor().uniqueName()).toList());
        for (String[] invalid : new String[][] { { null, ".?AVC@@" }, { " ", ".?AVC@@" }, { "C", null },
                { "C", ".?ATC@@" } }) {
            assertThrows(IllegalArgumentException.class,
                () -> new MsvcClassHierarchy.Descriptor(invalid[0], invalid[1], 0, 0, -1, 0, 64));
        }
        assertThrows(IllegalArgumentException.class,
            () -> new MsvcClassHierarchy.Descriptor("ns::C", ".?AVC@ns@@", -1, 0, -1, 0, 64));
        assertThrows(IllegalArgumentException.class, () -> new MsvcClassHierarchy.VfTable(-1, List.of(0x1000L)));
        assertThrows(IllegalArgumentException.class, () -> new MsvcClassHierarchy.VfTable(0, List.of()));
        assertEquals(List.of(0x1000L), new MsvcClassHierarchy.VfTable(8, List.of(0x1000L)).functionAddresses());
    }
}
