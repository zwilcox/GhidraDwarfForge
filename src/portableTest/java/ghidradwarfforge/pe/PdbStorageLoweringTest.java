package ghidradwarfforge.pe;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.CancellationException;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.locations.VariableStorageModel.*;
import ghidradwarfforge.pdb.PdbContent;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PdbStorageLoweringTest {
    private final PdbStorageLowering lower = new PdbStorageLowering(0x8664, 64, "pe-x86_64", "x86:LE:64:default");
    private final ExportControl control = new ExportControl(() -> false, ignored -> { });
    private final PdbContent.Range interval = new PdbContent.Range(0xffff_ffff_8000_1234L, 0xffff_ffff_8000_123cL);
    private final List<PdbContent.Range> ranges = List.of(interval);

    private RegisterIdentity identity(String name) {
        return new RegisterIdentity("pe-x86_64", "x86:LE:64:default", name);
    }

    private RegisterStorage register(String name, int offset, int bits) {
        return new RegisterStorage(identity(name), offset, bits);
    }

    private PdbStorageLowering.Decision decide(Storage storage, long bytes) {
        return lower.lower(storage, bytes, interval, null, PdbContent.FrameBase.NONE, offset -> 0, control);
    }

    @Test
    void keepsTheActualRegisterSliceAndRejectsUntranslatableValues() {
        var ah = new PdbContent.Register("RAX", 8, 8);
        assertEquals(List.of(new PdbContent.InRegister(ah, ranges)), decide(register("RAX", 8, 8), 1).locations());
        assertEquals("REGISTER_VALUE_WIDTH", decide(register("RCX", 0, 32), 8).omission());
        assertEquals("UNMAPPED_REGISTER", decide(register("RAX", 7, 8), 1).omission());
        assertEquals("UNMAPPED_REGISTER", decide(new RegisterStorage(
            new RegisterIdentity("elf-x86_64", "x86:LE:64:default", "RAX"), 0, 64), 8).omission());
        assertEquals("UNMAPPED_REGISTER", decide(new RegisterStorage(
            new RegisterIdentity("pe-x86_64", "other", "RAX"), 0, 64), 8).omission());
        assertEquals("ABSOLUTE_LOCAL_ADDRESS", decide(new MemoryStorage(0x4000), 4).omission());
        assertEquals("INDIRECT_MEMORY", decide(new IndirectMemoryStorage(new MemoryStorage(0x4000)), 4).omission());
        var missing = decide(new UnavailableStorage(OmissionReason.CALL_CLOBBERED, "a call overwrote it"), 4);
        assertEquals("CALL_CLOBBERED", missing.omission());
        assertEquals("a call overwrote it", missing.detail());
        assertTrue(missing.locations().isEmpty());
    }

    @Test
    void requiresProofOfTheFrameAnchorAndUsesSignedDisplacements() {
        var rsp = new PdbContent.Register("RSP", 0, 64);
        var direct = decide(new RegisterRelativeStorage(identity("RSP"), -12), 4);
        assertEquals(List.of(new PdbContent.RegisterRelative(rsp, -12, ranges)), direct.locations());
        assertFalse(direct.lowered());
        assertEquals("UNREPRESENTABLE_DISPLACEMENT", decide(new RegisterRelativeStorage(identity("RSP"), 1L<<32), 4).omission());
        var stack = new StackStorage(-20);
        assertEquals("UNPROVEN_STACK_BASE", decide(stack, 4).omission());
        var anchor = new PdbStorageLowering.StackAnchor(rsp, -40, PdbContent.FrameBase.STACK_POINTER);
        var framed = lower.lower(stack, 4, interval, anchor, PdbContent.FrameBase.STACK_POINTER, offset -> 0, control);
        assertEquals(List.of(new PdbContent.FrameRelative(20, ranges)), framed.locations());
        assertTrue(framed.lowered());
        var explicit = lower.lower(stack, 4, interval, anchor, PdbContent.FrameBase.NONE, offset -> 0, control);
        assertEquals(List.of(new PdbContent.RegisterRelative(rsp, 20, ranges)), explicit.locations());
    }

    @Test
    void preservesObjectOffsetsAndOmitsTheWholeIntervalForAnUnusablePiece() {
        var pair = new CompositeStorage(List.of(new Piece(register("RDX", 0, 32), 32), new Piece(register("RCX", 0, 32), 32)));
        assertEquals(List.of(new PdbContent.RegisterPiece(new PdbContent.Register("RDX",0,32),0,ranges),
            new PdbContent.RegisterPiece(new PdbContent.Register("RCX",0,32),4,ranges)), decide(pair,8).locations());
        assertEquals("COMPOSITE_WIDTH", decide(pair,16).omission());
        var secondMissing = new CompositeStorage(List.of(pair.pieces().getFirst(), new Piece(new StackStorage(8),32)));
        var omitted = decide(secondMissing,8);
        assertEquals("UNREPRESENTABLE_PIECE", omitted.omission());
        assertTrue(omitted.locations().isEmpty());
        var vector = new CompositeStorage(List.of(new Piece(register("XMM0",0,32),32), pair.pieces().getLast()));
        assertEquals("AMBIGUOUS_PIECE_WIDTH", decide(vector,8).omission());
        var typed = lower.lower(vector,8,interval,null,PdbContent.FrameBase.NONE,offset -> offset==0 ? 32 : 0,control);
        assertEquals(2,typed.locations().size());
        assertThrows(CancellationException.class, () -> lower.lower(pair,8,interval,null,PdbContent.FrameBase.NONE,
            offset -> 0, new ExportControl(() -> true, ignored -> { })));
    }

    @Test
    void rejectsInvalidDecisionAndInventoryCounts() {
        var register = new PdbContent.Register("RAX", 0, 64);
        List<PdbContent.Location> placed = List.of(new PdbContent.InRegister(register, ranges));
        assertThrows(IllegalArgumentException.class, () -> new PdbStorageLowering.Decision(List.of(), false, null, null));
        assertThrows(IllegalArgumentException.class, () -> new PdbStorageLowering.Decision(placed, false, null, "detail"));
        assertThrows(IllegalArgumentException.class, () -> new PdbStorageLowering.Decision(List.of(), true, "reason", "detail"));
        assertThrows(IllegalArgumentException.class, () -> new PdbLocationInventory(-1, 0, 0, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbLocationInventory(0, -1, 0, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbLocationInventory(0, 1, 0, List.of()));
        assertThrows(IllegalArgumentException.class, () -> new PdbLocationInventory(0, 0, 1, List.of()));
    }

    @Test
    void requiresARepresentableAddressRegisterAndStackDisplacement() {
        var unknown = new RegisterIdentity("pe-x86_64", "not-a-register");
        assertEquals("UNMAPPED_REGISTER", decide(new RegisterRelativeStorage(unknown, 4), 4).omission());
        var rsp = new PdbContent.Register("RSP", 0, 64);
        var noRole = new PdbStorageLowering.StackAnchor(rsp, 0, PdbContent.FrameBase.NONE);
        var relative = lower.lower(new StackStorage(4), 4, interval, noRole, PdbContent.FrameBase.NONE,
            offset -> 0, control);
        assertEquals(List.of(new PdbContent.RegisterRelative(rsp, 4, ranges)), relative.locations());
        for (var register : List.of(new PdbContent.Register("RAX", 8, 8),
                new PdbContent.Register("RAX", 0, 32), new PdbContent.Register("not-a-register", 0, 64))) {
            var anchor = new PdbStorageLowering.StackAnchor(register, 0, PdbContent.FrameBase.STACK_POINTER);
            var unavailable = lower.lower(new StackStorage(4), 4, interval, anchor, PdbContent.FrameBase.STACK_POINTER,
                offset -> 0, control);
            assertEquals("UNMAPPED_STACK_BASE", unavailable.omission(), register.toString());
        }
        var frame = new PdbStorageLowering.StackAnchor(rsp, 0, PdbContent.FrameBase.STACK_POINTER);
        var tooFar = lower.lower(new StackStorage((long) Integer.MAX_VALUE + 1), 4, interval, frame,
            PdbContent.FrameBase.STACK_POINTER, offset -> 0, control);
        assertEquals("UNREPRESENTABLE_DISPLACEMENT", tooFar.omission());
        var overflow = new PdbStorageLowering.StackAnchor(rsp, -1, PdbContent.FrameBase.STACK_POINTER);
        assertEquals("UNREPRESENTABLE_DISPLACEMENT", lower.lower(new StackStorage(Long.MAX_VALUE), 4, interval,
            overflow, PdbContent.FrameBase.STACK_POINTER, offset -> 0, control).omission());
    }

    @Test
    void checksCompositeWidthsAndTheLastEncodablePieceOffset() {
        var rax = register("RAX", 0, 64);
        assertEquals("REGISTER_VALUE_WIDTH", decide(rax, (long) Integer.MAX_VALUE / 8 + 1).omission());
        var targetOnly = new RegisterStorage(new RegisterIdentity("pe-x86_64", "RAX"), 0, 64);
        assertEquals(List.of(new PdbContent.InRegister(new PdbContent.Register("RAX", 0, 64), ranges)),
            decide(targetOnly, 8).locations());

        var single = new CompositeStorage(List.of(new Piece(rax, 64)));
        assertEquals("COMPOSITE_WIDTH", decide(single, 0).omission());
        assertEquals("COMPOSITE_WIDTH", decide(single, Long.MAX_VALUE).omission());
        var unaligned = new CompositeStorage(List.of(new Piece(rax, 1), new Piece(rax, 7)));
        assertEquals("UNREPRESENTABLE_PIECE", decide(unaligned, 1).omission());
        var wrongWidth = new CompositeStorage(List.of(new Piece(rax, 32)));
        assertEquals("UNREPRESENTABLE_PIECE", decide(wrongWidth, 4).omission());
        var unknown = new CompositeStorage(List.of(new Piece(register("not-a-register", 0, 64), 64)));
        assertEquals("UNMAPPED_REGISTER", decide(unknown, 8).omission());

        int fullPieces = (PdbContent.RegisterPiece.LAST_OFFSET + 1) / Long.BYTES;
        var slots = Collections.nCopies(fullPieces, new Piece(rax, 64));
        var lastFits = decide(new CompositeStorage(slots), (long) fullPieces * Long.BYTES);
        assertEquals(fullPieces, lastFits.locations().size());
        assertEquals((fullPieces - 1) * Long.BYTES,
            assertInstanceOf(PdbContent.RegisterPiece.class, lastFits.locations().getLast()).byteOffset());
        var tooMany = new CompositeStorage(Collections.nCopies(fullPieces + 1, new Piece(rax, 64)));
        var outOfRange = decide(tooMany, (long) (fullPieces + 1) * Long.BYTES);
        assertEquals("UNREPRESENTABLE_PIECE", outOfRange.omission());
        assertTrue(outOfRange.locations().isEmpty());
    }
}
