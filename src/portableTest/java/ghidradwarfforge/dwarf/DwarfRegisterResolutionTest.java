package ghidradwarfforge.dwarf;

import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import ghidradwarfforge.locations.TargetRegisterMap;
import ghidradwarfforge.locations.VariableStorageModel.*;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class DwarfRegisterResolutionTest {
    private static final TargetRegisterMap PROFILE = new TargetRegisterMap(
        "x86_64", "explicit test profile", Set.of("RAX", "missing")).withLanguage("x86:LE:64:default");
    private static final Evidence EVIDENCE = new Evidence(Confidence.USER_DEFINED, "explicit location");
    private static final RegisterStorage KNOWN = (RegisterStorage) PROFILE.register("RAX", 0, 32);
    private static final Storage UNKNOWN = PROFILE.register("missing", 0, 32);

    @Test
    void identityRetainsLanguageNameAndPhysicalSlice() {
        var id = KNOWN.register();
        assertEquals("x86:LE:64:default", id.languageId());
        assertEquals("RAX", id.ghidraName());
        assertEquals(new DwarfRegisterTable.Encoding(0, 64), DwarfRegisterTable.lookup(id));
        var high = (RegisterStorage) PROFILE.register("RAX", 16, 8);
        assertEquals(id, high.register());
        assertEquals(16, high.valueBitOffset());
        assertEquals(8, high.bitSize());
        var otherLanguage = PROFILE.withLanguage("x86:LE:64:other");
        assertNotEquals(KNOWN, otherLanguage.register("RAX", 0, 32));
        assertNull(DwarfRegisterTable.lookup(new RegisterIdentity("other", id.languageId(), "RAX")));
        var stack = new RegisterIdentity("arm", "ARM:LE:32:v8", "sp");
        assertEquals(13, DwarfRegisterTable.lookup(stack).number());
        assertNull(DwarfRegisterTable.forTarget("aarch64").encoding(stack));
    }

    @Test
    void unknownRegisterInAnyOperandHasNoDwarfExpression() {
        var relative = PROFILE.registerRelative("missing", -8);
        for (var storage : List.of(UNKNOWN, relative, new IndirectMemoryStorage(relative),
                new CompositeStorage(List.of(new Piece(KNOWN, 32), new Piece(UNKNOWN, 32))),
                new CompositeStorage(List.of(new Piece(KNOWN, 32), new Piece(relative, 32))))) {
            long bytes = storage instanceof CompositeStorage ? 8 : 4;
            var variable = new VariableLocation("function", 0x10, "v", VariableKind.LOCAL,
                bytes, List.of(new LocationRange(0x10, 0x14, storage, EVIDENCE)));
            var omitted = assertInstanceOf(DwarfLocationExpression.Omitted.class,
                DwarfLocationExpression.planStable(variable));
            assertEquals(OmissionReason.UNMAPPED_REGISTER, omitted.reason());
            assertTrue(omitted.diagnostic().contains("missing"));
            assertTrue(Dwarf5LocationLists.build(List.of(variable), 8, ByteOrder.LITTLE_ENDIAN).empty());
        }
    }

    @Test
    void missingMappingLeavesAHoleBetweenTwoProvenRanges() {
        var before = new LocationRange(0x10, 0x12, KNOWN, EVIDENCE);
        var gap = new LocationRange(0x12, 0x18, UNKNOWN, EVIDENCE);
        var after = new LocationRange(0x18, 0x20, PROFILE.registerRelative("RAX", -8), EVIDENCE);
        var variable = new VariableLocation("function", 0x10, "v", VariableKind.LOCAL,
            4, List.of(before, gap, after));
        var messages = new ArrayList<String>();
        var lists = Dwarf5LocationLists.build(List.of(variable), 8, ByteOrder.LITTLE_ENDIAN,
            () -> false, DwarfRegisterTable::lookup, messages::add);
        var emitted = lists.plans().get(variable);
        assertNotNull(emitted, "a missing register must preserve independently proven ranges");
        assertEquals(List.of(before, after), emitted.stream()
            .map(Dwarf5LocationLists.PlannedRange::range).toList());
        assertEquals(1, messages.size());
        assertTrue(messages.getFirst().contains("function.v at [0x12, 0x18)"));
        assertTrue(messages.getFirst().contains("missing"));
    }
}
