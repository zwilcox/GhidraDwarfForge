package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * x86 frame data: one 32-byte record per row, as a {@code DEBUG_S_FRAMEDATA} subsection holds
 * them, sorted by address in the DBI stream's frame data stream. lld moves the object files'
 * subsections there and leaves none in the module streams, and so does this writer. Each
 * record's program tells a debugger where the return address and the caller's registers are.
 * The writer phrases the programs as LLVM's {@code X86WinCOFFTargetStreamer} does:
 * {@code $T0} is the address of the return address, the CFA less 4, and in a realigned frame
 * {@code $T1} takes that role while {@code $T0} is the virtual frame.
 */
final class FrameDataRecords {
    static final int RECORD_LENGTH = 32;
    static final int FUNCTION_START = 0x4;
    /**
     * The registers a program can use, by CodeView number: the eight full-width general-purpose
     * registers, under the names LLVM gives them. A CFA based on a partial register would lose the
     * upper bits of the stack address, and a record counts 4 bytes for each saved register.
     */
    private static final Map<Integer, String> NAMES = Map.of(17, "$eax", 18, "$ecx", 19, "$edx", 20, "$ebx",
        21, "$esp", 22, "$ebp", 23, "$esi", 24, "$edi");

    private FrameDataRecords() {
    }

    /**
     * Checks the frame data against the machine, its register table and the sections.
     *
     * @throws IllegalArgumentException if anything can't be written
     */
    static void check(List<PdbContent.FrameData> frames, int machine, SectionTable table) {
        if (!frames.isEmpty() && machine != CodeViewRegisters.I386) {
            throw new IllegalArgumentException(String.format("frame data is for x86, not machine 0x%04x", machine));
        }
        PdbContent.FrameData previous = null;
        for (PdbContent.FrameData frame : sorted(frames)) {
            if (frame.size() <= 0 || frame.size() > 0xffffffffL || frame.parameterBytes() < 0
                || frame.parameterBytes() > 0xffffffffL) {
                throw new IllegalArgumentException("frame data size out of range");
            }
            table.locate(frame.address(), frame.size());
            long end = frame.address() + frame.size();
            if (previous != null && Long.compareUnsigned(previous.address() + previous.size(), frame.address()) > 0) {
                throw new IllegalArgumentException(String.format("frame data at 0x%s overlaps another function",
                    Long.toUnsignedString(frame.address(), 16)));
            }
            if (Long.compareUnsigned(frame.prologueEnd(), frame.address()) < 0
                || Long.compareUnsigned(frame.prologueEnd(), end) > 0) {
                throw new IllegalArgumentException("the prologue ends outside its function");
            }
            if (frame.rows().isEmpty() || frame.rows().get(0).address() != frame.address()) {
                throw new IllegalArgumentException("a function's first row starts at its first byte");
            }
            for (int index = 0; index < frame.rows().size(); index++) {
                PdbContent.FrameRow row = frame.rows().get(index);
                if ((index > 0 && Long.compareUnsigned(row.address(), frame.rows().get(index - 1).address()) <= 0)
                    || Long.compareUnsigned(row.address(), end) >= 0) {
                    throw new IllegalArgumentException("frame rows are out of order or outside their function");
                }
                checkRow(frame, row);
            }
            previous = frame;
        }
    }

    private static void checkRow(PdbContent.FrameData frame, PdbContent.FrameRow row) {
        if (row.cfa() == null) {
            if (row.cfaOffset() != 0 || row.realignment() != null) {
                throw new IllegalArgumentException("a row that searches for the return address has no CFA offset "
                    + "or realignment");
            }
        } else {
            name(row.cfa());
            if (row.cfaOffset() < 4 || row.cfaOffset() > 0xffffffffL) {
                throw new IllegalArgumentException("the CFA is at least 4 bytes above its register");
            }
        }
        for (PdbContent.SavedRegister saved : row.saved()) {
            name(saved.register());
            if (saved.offset() > -8 || saved.offset() < -0xffffffffL) {
                throw new IllegalArgumentException("a saved register lies at least 8 bytes below the CFA");
            }
        }
        if (row.saved().size() > 0xffff / 4 || row.localBytes() < 0 || row.localBytes() > 0xffffffffL
            || prologue(frame, row) > 0xffff) {
            throw new IllegalArgumentException("frame row field out of range");
        }
        PdbContent.Realignment realignment = row.realignment();
        if (realignment != null && (realignment.offset() < 4 || realignment.offset() > 0xffffffffL
            || realignment.alignment() < 2 || realignment.alignment() > 0x80000000L
            || Long.bitCount(realignment.alignment()) != 1)) {
            throw new IllegalArgumentException("a realignment is a power of two below the return address");
        }
    }

    /** The frame data stream, adding each program to the string table. */
    static byte[] encode(List<PdbContent.FrameData> frames, long imageBase, PdbStringTable names) {
        var output = new LittleEndianOutput();
        for (PdbContent.FrameData frame : sorted(frames)) {
            for (PdbContent.FrameRow row : frame.rows()) {
                output.u32(row.address() - imageBase).u32(frame.address() + frame.size() - row.address())
                    .u32(row.localBytes()).u32(frame.parameterBytes()).u32(0).u32(names.add(program(row)))
                    .u16((int) prologue(frame, row)).u16(4 * row.saved().size())
                    .u32(row.address() == frame.address() ? FUNCTION_START : 0);
            }
        }
        return output.toByteArray();
    }

    /** The bytes of prologue left at the row, or 0 once it has ended. */
    private static long prologue(PdbContent.FrameData frame, PdbContent.FrameRow row) {
        return Math.max(0, frame.prologueEnd() - row.address());
    }

    static String program(PdbContent.FrameRow row) {
        String returnAddress = row.realignment() == null ? "$T0" : "$T1";
        var text = new StringBuilder();
        if (row.cfa() == null) {
            text.append(returnAddress).append(" .raSearch = ");
        } else {
            text.append(returnAddress).append(' ').append(name(row.cfa())).append(' ').append(row.cfaOffset() - 4)
                .append(" + = ");
            if (row.realignment() != null) {
                text.append("$T0 ").append(returnAddress).append(' ').append(row.realignment().offset() - 4)
                    .append(" - ").append(row.realignment().alignment()).append(" @ = ");
            }
        }
        text.append("$eip ").append(returnAddress).append(" ^ = ");
        text.append("$esp ").append(returnAddress).append(" 4 + = ");
        for (PdbContent.SavedRegister saved : row.saved()) {
            text.append(name(saved.register())).append(' ').append(returnAddress).append(' ')
                .append(-saved.offset() - 4).append(" - ^ = ");
        }
        return text.toString();
    }

    /**
     * The program's name for a register.
     *
     * @throws IllegalArgumentException if it isn't a full-width x86 general-purpose register
     */
    private static String name(PdbContent.Register register) {
        String name = NAMES.get(CodeViewRegisters.number(CodeViewRegisters.I386, register));
        if (name == null) {
            throw new IllegalArgumentException(String.format("frame data uses %s bits %d+%d, not a full-width "
                + "x86 general-purpose register", register.name(), register.bitOffset(), register.bitSize()));
        }
        return name;
    }

    private static List<PdbContent.FrameData> sorted(List<PdbContent.FrameData> frames) {
        List<PdbContent.FrameData> sorted = new ArrayList<>(frames);
        sorted.sort(Comparator.comparing(PdbContent.FrameData::address, Long::compareUnsigned));
        return sorted;
    }
}
