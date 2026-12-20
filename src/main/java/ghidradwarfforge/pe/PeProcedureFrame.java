package ghidradwarfforge.pe;

import java.util.List;

import ghidradwarfforge.pdb.PdbContent;

/** Original PE frame metadata and independently bounded stack-pointer values. */
public record PeProcedureFrame(long size, PdbContent.Frame frame, List<StackInterval> intervals) {
    public PeProcedureFrame {
        intervals = List.copyOf(intervals);
    }

    /** Offset of the register from the entry stack pointer on a preferred-image range. */
    public record StackInterval(PdbContent.Range range, PdbContent.Register register, long depth,
            PdbContent.FrameBase role) { }
}
