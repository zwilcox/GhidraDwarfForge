package ghidradwarfforge.locations;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Collectors;
import java.util.Set;

import ghidradwarfforge.locations.SuspendedCallerLocations.Call;
import ghidradwarfforge.locations.VariableStorageModel.CompositeStorage;
import ghidradwarfforge.locations.VariableStorageModel.Confidence;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.IndirectMemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.MemoryStorage;
import ghidradwarfforge.locations.VariableStorageModel.OmissionReason;
import ghidradwarfforge.locations.VariableStorageModel.Piece;
import ghidradwarfforge.locations.VariableStorageModel.RegisterIdentity;
import ghidradwarfforge.locations.VariableStorageModel.RegisterRelativeStorage;
import ghidradwarfforge.locations.VariableStorageModel.RegisterStorage;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.locations.VariableStorageModel.Storage;
import ghidradwarfforge.locations.VariableStorageModel.UnavailableStorage;
import org.junit.jupiter.api.Test;

/** A suspended caller is looked up one byte before the return address, after the callee ran. */
class SuspendedCallerLocationsTest {
    private static final RegisterIdentity EDI = new RegisterIdentity("x86_64", "EDI");
    private static final RegisterIdentity EBX = new RegisterIdentity("x86_64", "EBX");
    private static final RegisterIdentity RSP = new RegisterIdentity("x86_64", "RSP");
    private static final Storage IN_EDI = new RegisterStorage(EDI, 0, 32);
    private static final Storage IN_EBX = new RegisterStorage(EBX, 0, 32);
    private static final Evidence PROOF = new Evidence(Confidence.ANALYSIS, "fixture proof");
    private static final Evidence LATER = new Evidence(Confidence.USER_DEFINED, "fixture later proof");
    private static final UnavailableStorage MODIFIED = new UnavailableStorage(OmissionReason.REGISTER_MODIFIED,
        "fixture overwrite");

    @Test
    void endsAClobberedRegisterOneByteBeforeTheReturnAddress() {
        // The call occupies 0x1006..0x100a and returns to 0x100b, where the value is gone.
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, MODIFIED, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF),
            new LocationRange(0x100a, 0x1010, MODIFIED, LATER)), limited);
    }

    @Test
    void takesTheLocationAfterTheCallWhenTheCallKeepsItsRegisters() {
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, IN_EBX, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF),
            new LocationRange(0x100a, 0x1010, IN_EBX, LATER)), limited);
    }

    @Test
    void omitsTheByteWhenTheLocationAfterTheCallAlsoChanges() {
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, IN_EBX, LATER)), List.of(call(0x100a, EDI, EBX)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF),
            clobbered(0x100a, "EBX, EDI"), new LocationRange(0x100b, 0x1010, IN_EBX, LATER)), limited);
    }

    @Test
    void neverTakesMemoryFromAfterTheCall() {
        // A callee that pops its arguments moves the stack pointer, so a stack slot
        // proven after the call is not the same slot inside it.
        var slot = new RegisterRelativeStorage(RSP, 8);
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, slot, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF), clobbered(0x100a, "EDI"),
            new LocationRange(0x100b, 0x1010, slot, LATER)), limited);
    }

    @Test
    void takesAProvenRegisterCompositeFromAfterTheCall() {
        var pair = new CompositeStorage(List.of(new Piece(IN_EBX, 32),
            new Piece(new RegisterStorage(new RegisterIdentity("x86_64", "ESI"), 0, 32), 32)));
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, pair, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF),
            new LocationRange(0x100a, 0x1010, pair, LATER)), limited);
    }

    @Test
    void refusesACompositeWithAMemoryPieceFromAfterTheCall() {
        var mixed = new CompositeStorage(List.of(new Piece(IN_EBX, 32), new Piece(new StackStorage(8), 32)));
        var limited = SuspendedCallerLocations.limit(List.of(
            new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, mixed, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(clobbered(0x100a, "EDI")), List.of(limited.get(1)));
    }

    @Test
    void keepsARangeTheCallCannotChange() {
        var ranges = List.of(new LocationRange(0x1000, 0x1010, IN_EBX, PROOF));
        same(ranges, SuspendedCallerLocations.limit(ranges, List.of(call(0x100a, EDI))));
        var stack = List.of(new LocationRange(0x1000, 0x1010, new StackStorage(-8), PROOF),
            new LocationRange(0x1010, 0x1020, new MemoryStorage(0x4000), PROOF));
        same(stack, SuspendedCallerLocations.limit(stack, List.of(call(0x100a, EDI), call(0x101a, EDI))));
    }

    @Test
    void splitsARangeThatContinuesPastTheReturnAddress() {
        var limited = SuspendedCallerLocations.limit(List.of(new LocationRange(0x1000, 0x1010, IN_EDI, PROOF)),
            List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF), clobbered(0x100a, "EDI"),
            new LocationRange(0x100b, 0x1010, IN_EDI, PROOF)), limited);
    }

    @Test
    void handlesARangeThatStartsAtTheLastByte() {
        var limited = SuspendedCallerLocations.limit(List.of(new LocationRange(0x100a, 0x100b, IN_EDI, PROOF)),
            List.of(call(0x100a, EDI)));
        same(List.of(clobbered(0x100a, "EDI")), limited);
    }

    @Test
    void ignoresACallWhoseLastByteNoRangeCovers() {
        var ranges = List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF),
            new LocationRange(0x100b, 0x1010, IN_EDI, PROOF));
        same(ranges, SuspendedCallerLocations.limit(ranges, List.of(call(0x100a, EDI))));
        same(ranges, SuspendedCallerLocations.limit(ranges, List.of(call(0x2000, EDI))));
    }

    @Test
    void ignoresALaterRangeThatDoesNotStartAtTheReturnAddress() {
        var limited = SuspendedCallerLocations.limit(List.of(new LocationRange(0x1000, 0x100b, IN_EDI, PROOF),
            new LocationRange(0x100c, 0x1010, IN_EBX, LATER)), List.of(call(0x100a, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF), clobbered(0x100a, "EDI"),
            new LocationRange(0x100c, 0x1010, IN_EBX, LATER)), limited);
    }

    @Test
    void appliesEveryCallInTurn() {
        var limited = SuspendedCallerLocations.limit(List.of(new LocationRange(0x1000, 0x1020, IN_EDI, PROOF)),
            List.of(call(0x100a, EDI), call(0x1015, EDI)));
        same(List.of(new LocationRange(0x1000, 0x100a, IN_EDI, PROOF), clobbered(0x100a, "EDI"),
            new LocationRange(0x100b, 0x1015, IN_EDI, PROOF), clobbered(0x1015, "EDI"),
            new LocationRange(0x1016, 0x1020, IN_EDI, PROOF)), limited);
    }

    @Test
    void readsPointerAndPieceRegisters() {
        var relative = new RegisterRelativeStorage(EBX, 16);
        assertEquals(Set.of(EBX), SuspendedCallerLocations.registers(relative));
        assertEquals(Set.of(EBX), SuspendedCallerLocations.registers(new IndirectMemoryStorage(relative)));
        assertEquals(Set.of(), SuspendedCallerLocations.registers(new IndirectMemoryStorage(new MemoryStorage(0x4000))));
        assertEquals(Set.of(EDI, EBX), SuspendedCallerLocations.registers(new CompositeStorage(List.of(
            new Piece(IN_EDI, 32), new Piece(IN_EBX, 32)))));
        assertEquals(Set.of(), SuspendedCallerLocations.registers(MODIFIED));
        var indirect = List.of(new LocationRange(0x1000, 0x1010, new IndirectMemoryStorage(relative), PROOF));
        same(List.of(clobbered(0x100a, "EBX")),
            List.of(SuspendedCallerLocations.limit(indirect, List.of(call(0x100a, EBX))).get(1)));
    }

    @Test
    void requiresAChangedRegister() {
        assertThrows(IllegalArgumentException.class, () -> new Call(0x100a, Set.of()));
        assertThrows(IllegalArgumentException.class, () -> new Call(0x100a, null));
    }

    /** Compares the boundaries and storage first, so a failure prints a short rendering. */
    private static void same(List<LocationRange> expected, List<LocationRange> actual) {
        assertEquals(show(expected), show(actual));
        assertTrue(expected.equals(actual), "same boundaries and storage, but the evidence or diagnostic differs");
    }

    private static String show(List<LocationRange> ranges) {
        return ranges.stream().map(range -> "[0x" + Long.toHexString(range.start()) + ",0x" +
            Long.toHexString(range.end()) + ") " + show(range.storage())).collect(Collectors.joining("; "));
    }

    private static String show(Storage storage) {
        return switch (storage) {
            case RegisterStorage register -> register.register().ghidraName();
            case RegisterRelativeStorage relative -> relative.register().ghidraName() + "+" + relative.byteOffset();
            case IndirectMemoryStorage indirect -> "*" + show(indirect.pointerLocation());
            case CompositeStorage composite -> composite.pieces().stream().map(piece -> show(piece.storage()))
                .collect(Collectors.joining(",", "(", ")"));
            case StackStorage stack -> "stack" + stack.byteOffset();
            case MemoryStorage memory -> "0x" + Long.toHexString(memory.address());
            case UnavailableStorage unavailable -> unavailable.reason().name();
        };
    }

    private static Call call(long lastByte, RegisterIdentity... changed) {
        return new Call(lastByte, Set.of(changed));
    }

    private static LocationRange clobbered(long lastByte, String registers) {
        return new LocationRange(lastByte, lastByte + 1, new UnavailableStorage(OmissionReason.CALL_CLOBBERED,
            "the call ending at 0x" + Long.toHexString(lastByte) + " may change " + registers +
                " before a suspended caller resumes"),
            new Evidence(Confidence.ANALYSIS,
                "a suspended caller is looked up inside the call, after the callee may have changed the register"));
    }
}
