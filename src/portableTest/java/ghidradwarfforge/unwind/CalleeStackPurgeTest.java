package ghidradwarfforge.unwind;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static ghidradwarfforge.unwind.UnwindFlow.*;

final class CalleeStackPurgeTest {
    private static final Cell STACK = new Cell(Bank.REGISTER, 0, 4);
    private static final Cell COUNTER = new Cell(Bank.REGISTER, 4, 4);
    private static final State ENTRY = new State(Map.of(STACK, new StackAddress(0, 4)),
        Map.of(new Slot(0, 4), new ReturnAddress(4)));
    private static final UnwindCalls.Contract CONTRACT = new UnwindCalls.Contract(ENTRY, STACK, COUNTER, Map.of(), 4);

    private static Add adjust(int delta) { return new Add(STACK, STACK, new Constant(delta, 4), false); }

    private static Map<Integer, UnwindCalls.Body<Integer>> calls(int decodedPurge) {
        var callee = new UnwindCalls.Body<>(20, Map.of(20, new Node<Integer>(
            List.of(new Load(COUNTER, STACK), adjust(4 + decodedPurge)), List.of())), Map.of(), Set.of(20));
        // Two stack argument slots, then the hardware return address.
        var call = new Node<Integer>(List.of(adjust(-8), adjust(-4), new Store(STACK, new Constant(11, 4), 4),
            new Call(Set.of(), 1234, null, "unverified")), List.of(11));
        var done = new Node<Integer>(List.of(new Load(COUNTER, STACK), adjust(4)), List.of());
        var caller = new UnwindCalls.Body<>(10, Map.of(10, call, 11, done),
            Map.of(new UnwindCalls.Site<>(10, 3), 20), Set.of(11));
        return Map.of(10, caller, 20, callee);
    }

    @Test
    void callerUsesOnlyThePopCountProvedAtTheDirectCalleesReturn() {
        var proof = assertDoesNotThrow(() -> UnwindCalls.verify(calls(8), CONTRACT, Map.of(20, 8), () -> false));
        assertEquals(4, proof.summary(10).stackAdjustment());
        assertEquals(12, proof.summary(20).stackAdjustment());
        assertEquals(new StackAddress(0, 4), proof.flows().get(10).before().get(11).values().get(STACK));
        assertEquals(new ReturnAddress(4), proof.flows().get(10).after().get(11).values().get(COUNTER));
    }

    @Test
    void incorrectOrMisattributedCalleeCleanupCannotProduceACallerSummary() {
        assertThrows(IllegalArgumentException.class, () -> UnwindCalls.verify(calls(8), CONTRACT, () -> false));
        assertThrows(IllegalArgumentException.class, () -> UnwindCalls.verify(calls(4), CONTRACT, Map.of(20, 8), () -> false));
        assertThrows(IllegalArgumentException.class, () -> UnwindCalls.verify(calls(8), CONTRACT, Map.of(10, 8), () -> false));
        assertThrows(IllegalArgumentException.class, () -> UnwindCalls.verify(calls(8), CONTRACT, Map.of(12, 8), () -> false));
        assertThrows(IllegalArgumentException.class, () -> UnwindCalls.verify(calls(8), CONTRACT, Map.of(20, -4), () -> false));
    }
}
