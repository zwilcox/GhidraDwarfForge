package ghidradwarfforge.targets;

import java.util.List;

import ghidra.util.task.TaskMonitor;
import ghidradwarfforge.GhidraVariableStorage.StackDepthInterval;
import ghidradwarfforge.GhidraVariableStorage.StackDepthProfile;
import ghidradwarfforge.model.FunctionSymbol;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pe.PeProcedureFrame.StackInterval;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class WindowsAmd64FrameIntervalsTest {
    private static final long ENTRY = 0x140001000L;
    private static final long REBASE = 0x3000L;
    private static final FunctionSymbol FUNCTION = new FunctionSymbol("framed", ENTRY, 40);
    private static final WindowsAmd64UnwindInfo UNWIND = new WindowsAmd64UnwindInfo(6, 40, 16);
    private static final PdbContent.Register RSP = new PdbContent.Register("RSP", 0, 64);
    private static final PdbContent.FrameBase NONE = PdbContent.FrameBase.NONE;
    private static final PdbContent.FrameBase STACK = PdbContent.FrameBase.STACK_POINTER;

    @Test
    void splitsTheKnownStackDepthAtTheRebasedPrologueEnd() throws Exception {
        var profile = new StackDepthProfile("RSP", List.of(depth(-2, 0, -56, true),
            depth(0, 2, -56, false), depth(2, 4, -8, true), depth(4, 15, -56, true),
            depth(15, 28, -56, true), depth(28, 38, -8, true), depth(38, 41, -56, true)));
        var frame = WindowsAmd64Frames.frameForStackDepths(FUNCTION, UNWIND, profile, REBASE, TaskMonitor.DUMMY);

        assertEquals(40, frame.size());
        assertEquals(new PdbContent.Frame(40, 16, STACK, STACK), frame.frame());
        assertEquals(List.of(expected(2, 4, -8, NONE), expected(4, 6, -56, NONE), expected(6, 15, -56, STACK),
            expected(15, 28, -56, STACK), expected(28, 38, -8, NONE)), frame.intervals());
    }

    @Test
    void requiresMatchingRspEvidenceAfterThePrologue() throws Exception {
        assertNull(WindowsAmd64Frames.frameForStackDepths(FUNCTION, UNWIND,
            new StackDepthProfile("RBP", List.of(depth(6, 20, -56, true))), REBASE, TaskMonitor.DUMMY));
        assertNull(WindowsAmd64Frames.frameForStackDepths(FUNCTION, UNWIND,
            new StackDepthProfile("RSP", List.of(depth(0, 6, -56, true), depth(6, 20, -40, true))),
            REBASE, TaskMonitor.DUMMY));
    }

    private static StackDepthInterval depth(int start, int end, int depth, boolean known) {
        return new StackDepthInterval(ENTRY + REBASE + start, ENTRY + REBASE + end, depth, known);
    }

    private static StackInterval expected(int start, int end, int depth, PdbContent.FrameBase role) {
        return new StackInterval(new PdbContent.Range(ENTRY + start, ENTRY + end), RSP, depth, role);
    }
}
