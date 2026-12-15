package ghidradwarfforge.targets;

import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.export.ExportControl;
import ghidradwarfforge.export.FunctionFrameEvidence;
import ghidradwarfforge.pdb.PdbContent;
import ghidradwarfforge.pe.PeProcedureFrame;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Physical stack coordinates outside the ambiguous call-cleanup boundaries. */
public final class WindowsI386StackFrames {
    private static final PdbContent.Register ESP = new PdbContent.Register("ESP", 0, 32);
    private static final int RETURN_ADDRESS_BYTES = 4;

    private WindowsI386StackFrames() { }

    public static Map<Long, PeProcedureFrame> fromUnwind(List<FunctionFrameEvidence> frames, ExportControl control) {
        var result = new HashMap<Long, PeProcedureFrame>();
        for (var frame : frames) {
            control.checkCancelled();
            if (!frame.stackRegister().equals(ESP.name()) || frame.size() <= 0) continue;
            var intervals = new ArrayList<PeProcedureFrame.StackInterval>();
            long functionEnd = UnsignedAddress.endExclusive(frame.address(), frame.size());
            for (int index = 0; index < frame.rows().size(); index++) {
                control.checkCancelled();
                var row = frame.rows().get(index);
                long next = index + 1 < frame.rows().size() ? frame.rows().get(index + 1).address() : functionEnd;
                long end = UnsignedAddress.min(next, functionEnd);
                if (row.cleanupBoundary() || row.callerOffset() < RETURN_ADDRESS_BYTES ||
                        Long.compareUnsigned(row.address(), frame.address()) < 0 ||
                        Long.compareUnsigned(row.address(), end) >= 0) continue;
                intervals.add(new PeProcedureFrame.StackInterval(new PdbContent.Range(row.address(), end),
                    ESP, RETURN_ADDRESS_BYTES - row.callerOffset(), PdbContent.FrameBase.NONE));
            }
            result.putIfAbsent(frame.address(), new PeProcedureFrame(frame.size(), null, intervals));
        }
        return Map.copyOf(result);
    }
}
