package ghidradwarfforge.pe;

import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.locations.VariableStorageModel.Confidence;
import ghidradwarfforge.locations.VariableStorageModel.Evidence;
import ghidradwarfforge.locations.VariableStorageModel.LocationRange;
import ghidradwarfforge.locations.VariableStorageModel.StackStorage;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.targets.WindowsI386StackFrames;
import java.util.List;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class WindowsI386StackFramesTest {
    private static final ExportControl CONTROL = new ExportControl(() -> false, ignored -> { });
    private static final long ENTRY = 0x401000;
    private static final PdbContent.Register ESP = new PdbContent.Register("ESP", 0, 32);

    @Test
    void usesTheEntryStackAndClipsOnlyDefensibleWindows() {
        var raw = new FunctionFrameEvidence(ENTRY, 16, 8, ENTRY + 4, "ESP", List.of(
            row(-4, 4, false), row(0, 4, false), row(4, 20, false),
            row(8, 20, true), row(10, 2, false), row(12, 8, false), row(20, 4, false)));
        var frames = WindowsI386StackFrames.fromUnwind(List.of(raw), CONTROL);
        var frame = frames.get(ENTRY);
        assertNull(frame.frame());
        assertEquals(List.of(interval(0, 4, 0), interval(4, 8, -16), interval(12, 16, -4)), frame.intervals());

        var anchors = frame.intervals().stream().map(interval -> new PdbLocalPlan.AnchorRange(interval.range(),
            new PdbStorageLowering.StackAnchor(interval.register(), interval.depth(), interval.role()))).toList();
        var plan = PdbLocalPlan.build("slot", "int", false, 4,
            List.of(new LocationRange(ENTRY, ENTRY + 16, new StackStorage(8), new Evidence(Confidence.USER_DEFINED, "fixture"))),
            List.of(range(0, 16)), anchors, PdbContent.FrameBase.NONE,
            new PdbStorageLowering(0x14c, 32, "pe-x86", "x86:LE:32:default"), offset -> 0, CONTROL);
        assertEquals(List.of(new PdbContent.RegisterRelative(ESP, 8, List.of(range(0, 4))),
            new PdbContent.RegisterRelative(ESP, 24, List.of(range(4, 8))),
            new PdbContent.RegisterRelative(ESP, 12, List.of(range(12, 16)))), plan.local().locations());
        assertEquals(List.of(range(8, 12)), plan.intervals().stream()
            .filter(interval -> !interval.emitted()).map(PdbLocalPlan.Interval::range).toList());
    }

    private static FunctionFrameEvidence.Row row(long offset, long callerOffset, boolean cleanup) {
        return new FunctionFrameEvidence.Row(ENTRY + offset, callerOffset, cleanup, 0, List.of());
    }

    private static PeProcedureFrame.StackInterval interval(long start, long end, long depth) {
        return new PeProcedureFrame.StackInterval(range(start, end), ESP, depth, PdbContent.FrameBase.NONE);
    }

    private static PdbContent.Range range(long start, long end) {
        return new PdbContent.Range(ENTRY + start, ENTRY + end);
    }
}
