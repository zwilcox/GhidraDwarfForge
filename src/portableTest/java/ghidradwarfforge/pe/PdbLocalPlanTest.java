package ghidradwarfforge.pe;

import java.util.List;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.locations.VariableStorageModel.*;
import ghidradwarfforge.pdb.PdbContent;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

final class PdbLocalPlanTest {
    private final PdbStorageLowering lower = new PdbStorageLowering(0x8664, 64, "pe-x86_64", "x86:LE:64:default");
    private final ExportControl control = new ExportControl(() -> false, ignored -> { });
    private final Evidence evidence = new Evidence(Confidence.USER_DEFINED, "analyst fixture");
    private final RegisterStorage eax = new RegisterStorage(new RegisterIdentity("pe-x86_64","x86:LE:64:default","RAX"),0,32);
    private final UnavailableStorage away = new UnavailableStorage(OmissionReason.OPTIMIZED_AWAY, "confirmed optimization");

    private PdbLocalPlan local(List<LocationRange> storage, List<PdbContent.Range> scope) {
        return PdbLocalPlan.build("value","int",false,4,storage,scope,List.of(),PdbContent.FrameBase.NONE,lower,offset->0,control);
    }

    @Test
    void clipsToLexicalRangesAndKeepsProvenStorageGaps() {
        var visible = List.of(new PdbContent.Range(40,50), new PdbContent.Range(15,30));
        var plan = local(List.of(new LocationRange(10,21,eax,evidence), new LocationRange(24,45,eax,evidence)),visible);
        var known = List.of(new PdbContent.Range(15,21), new PdbContent.Range(24,30), new PdbContent.Range(40,45));
        assertEquals(List.of(new PdbContent.InRegister(new PdbContent.Register("RAX",0,32),known)),plan.local().locations());
        assertEquals(List.of(new PdbContent.Range(21,24),new PdbContent.Range(45,50)), plan.intervals().stream()
            .filter(row -> !row.emitted()).map(PdbLocalPlan.Interval::range).toList());
        assertFalse(plan.local().optimizedOut());
        assertFalse(plan.local().parameter());
        assertEquals("int",plan.local().type());
        assertEquals(List.of(new PdbContent.Range(15,21),new PdbContent.Range(21,30)),
            local(List.of(new LocationRange(10,30,eax,evidence)),List.of(new PdbContent.Range(15,21),
                new PdbContent.Range(21,30))).local().locations().getFirst().ranges());
    }

    @Test
    void aPhysicalLocationEndsAtTheOnlyLexicalScopeEvenIfTheRegisterRemainsValid() {
        var scope = new PdbContent.Range(15,21);
        var plan = local(List.of(new LocationRange(10,30,eax,evidence)),List.of(scope));
        assertEquals(List.of(scope),plan.local().locations().getFirst().ranges());
        assertEquals(List.of(scope),plan.intervals().stream().map(PdbLocalPlan.Interval::range).toList());
    }

    @Test
    void inventoryCountsAnIntervalOnceAndIdentifiesEveryUnexpressibleInterval() {
        var pair = new CompositeStorage(List.of(new Piece(new RegisterStorage(eax.register(),0,16),16),
            new Piece(new RegisterStorage(new RegisterIdentity("pe-x86_64","x86:LE:64:default","RDX"),0,16),16)));
        var coverage = new PdbLocationInventory.Builder();
        long start = 0xffff_ffff_8000_1000L;
        var plan = local(List.of(new LocationRange(start,start+4,eax,evidence),new LocationRange(start+4,start+8,pair,evidence),
            new LocationRange(start+10,start+12,new MemoryStorage(4000),evidence)),
            List.of(new PdbContent.Range(start,start+12)));
        coverage.add("decoded",start-8,"inner","variable",plan);
        var result = coverage.finish();
        assertEquals(2,result.emitted());
        assertEquals(1,result.lowered());
        assertEquals(2,result.unavailable());
        assertEquals(List.of("UNKNOWN_LIFETIME","ABSOLUTE_LOCAL_ADDRESS"),result.omissions().stream()
            .map(PdbLocationInventory.Omission::reason).toList());
        var gap = result.omissions().getFirst();
        assertEquals("0xffffffff80001008",gap.start());
        assertEquals("0xffffffff8000100a",gap.end());
        assertEquals("0xffffffff80000ff8",gap.ownerAddress());
        assertEquals("inner",gap.block());
        assertEquals("variable",gap.variable());
        assertEquals("local",gap.kind());
        assertThrows(UnsupportedOperationException.class,result.omissions()::clear);
    }

    @Test
    void setsTheOptimizationFlagOnlyForConfirmedCompleteCoverage() {
        var visible = List.of(new PdbContent.Range(10,20));
        assertFalse(local(List.of(),visible).local().optimizedOut());
        assertFalse(local(List.of(new LocationRange(10,18,away,evidence)),visible).local().optimizedOut());
        var gone = local(List.of(new LocationRange(10,20,away,evidence)),visible);
        assertTrue(gone.local().optimizedOut());
        assertTrue(gone.local().locations().isEmpty());
        assertEquals("OPTIMIZED_AWAY",gone.intervals().getFirst().reason());
    }

    @Test
    void stackLocationsFollowTheObservedPrologueAndEpilogue() {
        var rsp = new PdbContent.Register("RSP",0,64);
        var enter = new PdbLocalPlan.AnchorRange(new PdbContent.Range(10,12),
            new PdbStorageLowering.StackAnchor(rsp,0,PdbContent.FrameBase.STACK_POINTER));
        var saved = new PdbLocalPlan.AnchorRange(new PdbContent.Range(12,19),
            new PdbStorageLowering.StackAnchor(rsp,-40,PdbContent.FrameBase.STACK_POINTER));
        var visible = new PdbContent.Range(10,20);
        var plan = PdbLocalPlan.build("p","int",true,4,List.of(new LocationRange(10,20,new StackStorage(8),evidence)),
            List.of(visible),List.of(enter,saved),PdbContent.FrameBase.NONE,lower,offset->0,control);
        assertEquals(List.of(new PdbContent.RegisterRelative(rsp,8,List.of(enter.range())),
            new PdbContent.RegisterRelative(rsp,48,List.of(saved.range()))), plan.local().locations());
        assertEquals("UNPROVEN_STACK_BASE",plan.intervals().getLast().reason());
        assertTrue(plan.local().parameter());
    }

    @Test
    void leavesStackStorageUnlocatedUntilTheFirstProvenFrameWindow() {
        var stack = new PdbContent.Register("RSP", 0, 64);
        var visible = new PdbContent.Range(10, 20);
        var frameRange = new PdbContent.Range(12, 16);
        var frame = new PdbLocalPlan.AnchorRange(frameRange,
            new PdbStorageLowering.StackAnchor(stack, -32, PdbContent.FrameBase.STACK_POINTER));
        var plan = PdbLocalPlan.build("value", "int", false, 4,
            List.of(new LocationRange(10, 20, new StackStorage(8), evidence)),
            List.of(visible), List.of(frame), PdbContent.FrameBase.STACK_POINTER, lower, offset -> 0, control);
        assertEquals(List.of(new PdbContent.FrameRelative(40, List.of(frameRange))), plan.local().locations());
        assertEquals(List.of(new PdbContent.Range(10, 12), new PdbContent.Range(16, 20)), plan.intervals().stream()
            .filter(row -> !row.emitted()).map(PdbLocalPlan.Interval::range).toList());
        for (var row : plan.intervals()) {
            if (!row.emitted()) assertEquals("UNPROVEN_STACK_BASE", row.reason());
        }
    }

    @Test
    void usesTheFrameOnlyInsideItsProvenStackPointerWindow() {
        var identity = new RegisterIdentity("pe-x86_64", "x86:LE:64:default", "RSP");
        var stack = new PdbContent.Register("RSP", 0, 64);
        var visible = new PdbContent.Range(10, 20);
        var framed = new PdbContent.Range(12, 16);
        var anchor = new PdbLocalPlan.AnchorRange(framed,
            new PdbStorageLowering.StackAnchor(stack, -32, PdbContent.FrameBase.STACK_POINTER));
        var plan = PdbLocalPlan.build("value", "int", true, 4,
            List.of(new LocationRange(10, 20, new RegisterRelativeStorage(identity, 40), evidence)),
            List.of(visible), List.of(anchor), PdbContent.FrameBase.STACK_POINTER, lower, offset -> 0, control);
        assertEquals(List.of(
            new PdbContent.RegisterRelative(stack, 40, List.of(new PdbContent.Range(10, 12), new PdbContent.Range(16, 20))),
            new PdbContent.FrameRelative(40, List.of(framed))), plan.local().locations());
        assertTrue(plan.intervals().stream().allMatch(PdbLocalPlan.Interval::emitted));
    }

    @Test
    void rejectsOverlappingVisibilityAndKeepsAnEmptyScopeUnoptimized() {
        var plan = local(List.of(), List.of());
        assertTrue(plan.local().locations().isEmpty());
        assertTrue(plan.intervals().isEmpty());
        assertFalse(plan.local().optimizedOut());
        assertThrows(IllegalArgumentException.class,
            () -> local(List.of(), List.of(new PdbContent.Range(10, 16), new PdbContent.Range(12, 20))));
    }
}
