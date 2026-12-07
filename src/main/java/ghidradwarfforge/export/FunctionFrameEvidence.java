package ghidradwarfforge.export;

import java.util.List;

/** Original-instruction evidence for a procedure and the incoming registers saved on its stack. */
public record FunctionFrameEvidence(long address, long size, long stackParameterBytes, long prologueEnd,
        String stackRegister, List<Row> rows) {
    public FunctionFrameEvidence {
        rows = List.copyOf(rows);
    }

    /** The offset of an incoming register's saved value, measured from the caller's pre-call stack pointer. */
    public record Saved(String register, long callerOffset) { }

    /**
     * At a cleanup boundary a suspended caller and a running caller may have different stack pointers
     * for this instruction. A consumer must account for both before using a fixed caller offset.
     */
    public record Row(long address, long callerOffset, boolean cleanupBoundary, long localBytes, List<Saved> saved) {
        public Row {
            saved = List.copyOf(saved);
        }
    }
}
