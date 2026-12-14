package ghidradwarfforge.targets;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.unwind.UnwindCalls;
import ghidradwarfforge.unwind.UnwindFlow.*;
import ghidradwarfforge.unwind.UnwindStackSeparation;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

final class WindowsI386FrameRowsTest {
    private static final AddressSpace RAM = new GenericAddressSpace("ram", 32, AddressSpace.TYPE_RAM, 0);
    private static final long START = 0x401000;
    private static final Cell SP = new Cell(Bank.REGISTER, 16, 4);
    private static final Cell IP = new Cell(Bank.REGISTER, 20, 4);
    private static final Cell EBX = new Cell(Bank.REGISTER, 24, 4);
    private static final Incoming SAVED_EBX = new Incoming(0, 4);
    private static final Slot RETURN_SLOT = new Slot(0, 4);
    private static final ReturnAddress RETURN_ADDRESS = new ReturnAddress(4);
    private static final State ENTRY = state(0);
    private static final UnwindCalls.Contract CONTRACT = new UnwindCalls.Contract(ENTRY, SP, IP, Map.of(EBX, SAVED_EBX), 4);

    private record Instruction(long offset, String bytes, State before, State after) { }

    private static State state(long offset) {
        return new State(Map.of(SP, new StackAddress(offset, 4), EBX, SAVED_EBX), Map.of(RETURN_SLOT, RETURN_ADDRESS));
    }

    private static State spilled(long depth, long slot) {
        return new State(Map.of(SP, new StackAddress(-depth, 4)),
            Map.of(RETURN_SLOT, RETURN_ADDRESS, new Slot(slot, 4), SAVED_EBX));
    }

    private static Address address(long offset) {
        return RAM.getAddress(START + offset);
    }

    private static FunctionFrameEvidence project(Instruction... sequence) throws CancelledException {
        return project(Map.of(), Map.of(), sequence);
    }

    private static FunctionFrameEvidence project(Map<Address, Address> targets, Map<Address, WindowsI386Capture> callees,
            Instruction... sequence) throws CancelledException {
        var graph = new TreeMap<Address, Node<Address>>();
        var instructions = new TreeMap<Address, byte[]>();
        var before = new HashMap<Address, State>();
        var after = new HashMap<Address, State>();
        for (int index = 0; index < sequence.length; index++) {
            var step = sequence[index];
            var site = address(step.offset());
            graph.put(site, new Node<>(List.of(), index + 1 < sequence.length ? List.of(address(sequence[index + 1].offset())) : List.of()));
            instructions.put(site, HexFormat.of().parseHex(step.bytes()));
            if (step.before() != null) before.put(site, step.before());
            after.put(site, step.after());
        }
        var body = new UnwindCalls.Body<>(graph.firstKey(), graph, Map.of(), Set.of(graph.lastKey()));
        var function = new WindowsI386Capture(body, instructions, targets, 0, 0, List.of());
        var flow = new Result<>(before, after, 0, UnwindStackSeparation.NONE);
        return WindowsI386FrameRows.project(function, callees, flow, CONTRACT, 0, TaskMonitor.DUMMY);
    }

    @Test
    void marksTheCallAndResumeBoundariesAndExcludesOutgoingArgumentsFromFixedLocals() throws CancelledException {
        var calleeAddress = address(0x100);
        var body = new UnwindCalls.Body<>(calleeAddress, Map.of(calleeAddress, new Node<>(List.of(), List.of())),
            Map.of(), Set.of(calleeAddress));
        var callee = new WindowsI386Capture(body, Map.of(), Map.of(), 8, 8, List.of());
        var savedAtFour = spilled(4, -4);
        var savedAtTwelve = spilled(12, -4);
        var frame = project(Map.of(address(6), calleeAddress), Map.of(calleeAddress, callee),
            new Instruction(0, "53", ENTRY, state(-4)),
            new Instruction(1, "83ec08", state(-4), state(-12)),
            new Instruction(4, "31db", state(-12), savedAtTwelve),
            new Instruction(6, "e8f5000000", savedAtTwelve, savedAtFour),
            new Instruction(11, "5b", savedAtFour, ENTRY),
            new Instruction(12, "c3", ENTRY, ENTRY));

        assertEquals(START + 1, frame.prologueEnd());
        assertEquals(List.of(START + 6, START + 11), frame.rows().stream()
            .filter(FunctionFrameEvidence.Row::cleanupBoundary).map(FunctionFrameEvidence.Row::address).toList());
        assertEquals(List.of(16L, 8L), frame.rows().stream().filter(FunctionFrameEvidence.Row::cleanupBoundary)
            .map(FunctionFrameEvidence.Row::callerOffset).toList());
        assertEquals(List.of(new FunctionFrameEvidence.Saved("EBX", -8)), frame.rows().get(3).saved());
        assertEquals(0, frame.rows().get(3).localBytes());
    }

    @Test
    void accountsForBothImmediateWidthsAndMemoryPushAsFixedStackAllocations() throws CancelledException {
        for (var allocation : Map.of("83ec08", 8, "81ec84000000", 132, "ff742404", 4).entrySet()) {
            int size = allocation.getKey().length() / 2;
            var allocated = state(-allocation.getValue());
            var frame = project(new Instruction(0, allocation.getKey(), ENTRY, allocated),
                new Instruction(size, "90", allocated, allocated),
                new Instruction(size + 1, "90", allocated, allocated),
                new Instruction(size + 2, "81c4" + HexFormat.of().toHexDigits(allocation.getValue().byteValue()) + "000000",
                    allocated, ENTRY),
                new Instruction(size + 8, "c3", ENTRY, ENTRY));
            assertEquals(START + size, frame.prologueEnd());
            assertEquals(3, frame.rows().size());
            assertEquals(allocation.getValue().longValue(), frame.rows().get(1).localBytes());
            assertEquals(allocation.getValue() + 4L, frame.rows().get(1).callerOffset());
            assertEquals(0, frame.rows().getLast().localBytes());
        }
    }

    @Test
    void refusesMissingUnalignedOrOutOfBoundsStackFacts() {
        var noStackPointer = new State(Map.of(EBX, SAVED_EBX), ENTRY.memory());
        for (var invalid : new State[] { null, noStackPointer, state(4), state(-2), state(-0x7fff_fff4L) }) {
            var rejection = assertThrows(IllegalArgumentException.class, () ->
                project(new Instruction(0, "c3", invalid, ENTRY)));
            assertEquals("no proved integral stack depth at an instruction", rejection.getMessage());
        }
        var noReturn = new State(ENTRY.values(), Map.of());
        assertEquals("entry return slot unavailable", assertThrows(IllegalArgumentException.class, () ->
            project(new Instruction(0, "c3", noReturn, ENTRY))).getMessage());
        assertEquals("noncontiguous frame", assertThrows(IllegalArgumentException.class, () ->
            project(new Instruction(0, "90", ENTRY, ENTRY), new Instruction(2, "c3", ENTRY, ENTRY))).getMessage());
        assertEquals("nonallocating stack prologue", assertThrows(IllegalArgumentException.class, () ->
            project(new Instruction(0, "83ec00", ENTRY, ENTRY), new Instruction(3, "c3", ENTRY, ENTRY))).getMessage());
    }

    @Test
    void rejectsAmbiguousOrMovingRegisterSpillsAndSpillsOutsideTheFixedFrame() {
        var values = Map.<Cell, Value>of(SP, new StackAddress(-8, 4));
        var duplicated = new State(values, Map.of(RETURN_SLOT, RETURN_ADDRESS,
            new Slot(-4, 4), SAVED_EBX, new Slot(-8, 4), SAVED_EBX));
        var aboveReturn = new State(values, Map.of(RETURN_SLOT, RETURN_ADDRESS, new Slot(4, 4), SAVED_EBX));
        for (var invalid : List.of(duplicated, aboveReturn, new State(values, ENTRY.memory()))) {
            assertEquals("no unique saved stack location for EBX", assertThrows(IllegalArgumentException.class, () ->
                project(new Instruction(0, "c3", invalid, ENTRY))).getMessage());
        }
        assertEquals("saved register moves between stack slots", assertThrows(IllegalArgumentException.class, () ->
            project(new Instruction(0, "90", spilled(8, -4), spilled(8, -8)),
                new Instruction(1, "c3", spilled(8, -8), ENTRY))).getMessage());
        var spilled = spilled(8, -8);
        assertEquals("saved register outside the fixed prologue", assertThrows(IllegalArgumentException.class, () ->
            project(new Instruction(0, "90", ENTRY, spilled), new Instruction(1, "c3", spilled, ENTRY))).getMessage());
    }
}
