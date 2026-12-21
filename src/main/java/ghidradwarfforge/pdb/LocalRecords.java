package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * The records inside a procedure, in clang's order: {@code S_FRAMEPROC}, then each scope's
 * variables, its static variables, and its {@code S_BLOCK32} scopes, each closed by
 * {@code S_END}.
 *
 * <p>A variable is {@code S_LOCAL} followed by a record for each location, except a
 * variable of the procedure's own scope whose one location holds over exactly the procedure's
 * code. MSVC writes such a variable as a single record, and so does this writer:
 * {@code S_REGREL32} for an offset from a register, and {@code S_BPREL32} for an offset from
 * the frame pointer where {@link CodeViewRegisters#framePointerRecord} says the variable's
 * frame base is that register. Variables in blocks stay {@code S_LOCAL}, as clang writes them.
 *
 * <p>A single record carries no parameter flag, and cdb reads both forms only in MSVC's
 * order. It shows no variable for a single record that follows an {@code S_LOCAL} record
 * (hosted run 47728880861, on x64 and ARM64). It takes a scope's leading records as the
 * parameters, as many as the procedure's type has, unless {@code S_LOCAL} marks them: with a
 * local's {@code S_REGREL32} ahead of two {@code S_LOCAL} parameters, {@code x} listed three
 * (hosted run 47732241537). With every variable a single record, parameters first, it listed
 * the signature and every variable correctly (hosted run 47728880861). So the writer writes
 * single records only in a scope whose parameters lead its variables and are all single
 * records, and whose procedure type counts them; see {@link #singleRecords}. Those records
 * come first, then the scope's {@code S_LOCAL} records. The cited runs' logs expire after
 * 90 days, so the observations are recorded here; the CI pdb-cdb and windows-host jobs
 * keep checking exported variables with cdb through src/test/pdb/locals/locals_cdb.py.
 */
final class LocalRecords {
    static final int S_FRAMEPROC = 0x1012;
    static final int S_BLOCK32 = 0x1103;
    static final int S_BPREL32 = 0x110b;
    static final int S_REGREL32 = 0x1111;
    static final int S_LOCAL = 0x113e;
    static final int S_DEFRANGE_REGISTER = 0x1141;
    static final int S_DEFRANGE_FRAMEPOINTER_REL = 0x1142;
    static final int S_DEFRANGE_SUBFIELD_REGISTER = 0x1143;
    static final int S_DEFRANGE_REGISTER_REL = 0x1145;
    static final int LOCAL_PARAMETER = 0x1;
    static final int LOCAL_OPTIMIZED_OUT = 0x100;
    static final int LOCAL_BASE_SHIFT = 14;
    static final int PARAMETER_BASE_SHIFT = 16;
    /** The longest range one location record covers, as LLVM writes them. */
    static final int MAX_DEF_RANGE = 0xf000;
    /** The most gaps in one record, keeping it within a symbol record's length. */
    static final int MAX_GAPS = 0x3f00;
    /** An {@code S_BLOCK32} record with an empty name. */
    static final int BLOCK_LENGTH = 24;

    private LocalRecords() {
    }

    /**
     * Checks a procedure's frame, variables and blocks against its ranges, the machine's
     * frame bases and register table, and the type keys.
     *
     * @throws IllegalArgumentException if anything can't be written
     */
    static void check(PdbContent.Procedure procedure, int machine, Set<String> types, SectionTable table) {
        PdbContent.Frame frame = procedure.frame();
        if (frame != null && !CodeViewRegisters.frameBases(machine)
                && (frame.locals() != PdbContent.FrameBase.NONE || frame.parameters() != PdbContent.FrameBase.NONE)) {
            throw new IllegalArgumentException(String.format("%s has a frame base, which machine 0x%04x has no "
                + "register for", procedure.name(), machine));
        }
        checkScope(procedure, procedure.scope(), procedure.ranges(), machine, types, table);
    }

    private static void checkScope(PdbContent.Procedure procedure, PdbContent.Scope scope,
            List<PdbContent.Range> parent, int machine, Set<String> types, SectionTable table) {
        for (PdbContent.Local local : scope.locals()) {
            if (local.type() != null && !types.contains(local.type())) {
                throw new IllegalArgumentException("the type of " + local.name() + " is not in the types");
            }
            // Each held entry is {first byte, end byte, range start, range end}; a whole value has first byte -1.
            List<long[]> held = new ArrayList<>();
            for (PdbContent.Location location : local.locations()) {
                long first = switch (location) {
                    case PdbContent.InRegister register -> {
                        CodeViewRegisters.number(machine, register.register());
                        yield -1;
                    }
                    case PdbContent.RegisterRelative relative -> {
                        CodeViewRegisters.number(machine, relative.base());
                        yield -1;
                    }
                    case PdbContent.RegisterPiece piece -> {
                        CodeViewRegisters.number(machine, piece.register());
                        yield piece.byteOffset();
                    }
                    case PdbContent.FrameRelative relative -> {
                        PdbContent.Frame frame = procedure.frame();
                        PdbContent.FrameBase base = frame == null ? PdbContent.FrameBase.NONE
                            : local.parameter() ? frame.parameters() : frame.locals();
                        if (base == PdbContent.FrameBase.NONE) {
                            throw new IllegalArgumentException(local.name() + " is frame-relative, but "
                                + procedure.name() + " has no frame base for it");
                        }
                        yield -1;
                    }
                };
                // A piece holds the bytes of the value that its register's bits cover.
                long last = location instanceof PdbContent.RegisterPiece piece
                    ? first + (piece.register().bitSize() + 7) / 8 : -1;
                for (PdbContent.Range range : location.ranges()) {
                    if (!inside(procedure.ranges(), range)) {
                        throw new IllegalArgumentException(String.format("a location of %s at 0x%s is outside %s",
                            local.name(), Long.toUnsignedString(range.start(), 16), procedure.name()));
                    }
                    table.locate(range.start(), range.end() - range.start());
                    for (long[] other : held) {
                        // A whole-value location excludes every other; pieces exclude pieces sharing a byte.
                        if ((first < 0 || other[0] < 0 || first < other[1] && other[0] < last)
                            && Long.compareUnsigned(range.start(), other[3]) < 0
                            && Long.compareUnsigned(other[2], range.end()) < 0) {
                            throw new IllegalArgumentException("locations of " + local.name() + " overlap");
                        }
                    }
                }
                location.ranges().forEach(range -> held.add(new long[] {first, last, range.start(), range.end()}));
            }
        }
        for (PdbContent.Data data : scope.statics()) {
            if (data.type() != null && !types.contains(data.type())) {
                throw new IllegalArgumentException("the type of " + data.name() + " is not in the types");
            }
            table.locate(data.address());
        }
        List<PdbContent.Block> blocks = scope.blocks();
        for (int index = 0; index < blocks.size(); index++) {
            PdbContent.Block block = blocks.get(index);
            var range = new PdbContent.Range(block.start(), block.end());
            if (!inside(parent, range)) {
                throw new IllegalArgumentException(String.format("the block at 0x%s is outside its parent in %s",
                    Long.toUnsignedString(block.start(), 16), procedure.name()));
            }
            for (PdbContent.Block other : blocks.subList(0, index)) {
                if (Long.compareUnsigned(block.start(), other.end()) < 0
                    && Long.compareUnsigned(other.start(), block.end()) < 0) {
                    throw new IllegalArgumentException("blocks overlap in " + procedure.name());
                }
            }
            checkScope(procedure, block.scope(), List.of(range), machine, types, table);
        }
    }

    private static boolean inside(List<PdbContent.Range> ranges, PdbContent.Range range) {
        return ranges.stream().anyMatch(outer -> Long.compareUnsigned(outer.start(), range.start()) <= 0
            && Long.compareUnsigned(range.end(), outer.end()) <= 0);
    }

    /**
     * The records between a procedure's own record and its separated code, starting at
     * {@code start} in the module stream. {@code parent} is the procedure record's offset.
     */
    static byte[] encode(PdbContent.Procedure procedure, int machine, TypeTable types, SectionTable table,
            long parent, long start) {
        var output = new LittleEndianOutput();
        PdbContent.Frame frame = procedure.frame();
        if (frame != null) {
            int flags = frame.locals().code << LOCAL_BASE_SHIFT | frame.parameters().code << PARAMETER_BASE_SHIFT;
            output.bytes(SymbolRecords.record(S_FRAMEPROC, new LittleEndianOutput().u32(frame.size()).u32(0).u32(0)
                .u32(frame.calleeSavedBytes()).u32(0).u16(0).u32(flags)));
        }
        List<PdbContent.Range> code = singleRecords(procedure, machine, types) ? procedure.ranges() : null;
        output.bytes(scope(procedure.scope(), code, frame, machine, types, table, parent, start + output.size()));
        return output.toByteArray();
    }

    /**
     * Whether the variables of the procedure's own scope may be single records: its
     * parameters come first, each is a single record, and the procedure's type has as many
     * parameters, without a variable argument list. cdb would otherwise count a local's single
     * record among the parameters.
     */
    private static boolean singleRecords(PdbContent.Procedure procedure, int machine, TypeTable types) {
        List<PdbContent.Local> locals = procedure.scope().locals();
        int parameters = (int) locals.stream().filter(PdbContent.Local::parameter).count();
        if (types.parameters(procedure.type()) != parameters) {
            return false;
        }
        for (PdbContent.Local local : locals.subList(0, parameters)) {
            if (!local.parameter() || wholeFunction(local, procedure.ranges(), procedure.frame(), machine,
                    TypeTable.T_NOTYPE) == null) {
                return false;
            }
        }
        return true;
    }

    /**
     * The records of a scope; {@code code} is the procedure's code for its own scope when its
     * variables may be single records, and null otherwise.
     */
    private static byte[] scope(PdbContent.Scope scope, List<PdbContent.Range> code, PdbContent.Frame frame,
            int machine, TypeTable types, SectionTable table, long parent, long start) {
        var single = new LittleEndianOutput();
        var ranged = new LittleEndianOutput();
        for (PdbContent.Local local : scope.locals()) {
            byte[] whole = wholeFunction(local, code, frame, machine, types.index(local.type()));
            if (whole != null) {
                single.bytes(whole);
                continue;
            }
            int flags = (local.parameter() ? LOCAL_PARAMETER : 0) | (local.optimizedOut() ? LOCAL_OPTIMIZED_OUT : 0);
            ranged.bytes(SymbolRecords.record(S_LOCAL, new LittleEndianOutput().u32(types.index(local.type()))
                .u16(flags).cString(local.name())));
            for (PdbContent.Location location : local.locations()) {
                location(ranged, location, machine, table);
            }
        }
        var output = new LittleEndianOutput().bytes(single.toByteArray()).bytes(ranged.toByteArray());
        for (PdbContent.Data data : scope.statics()) {
            output.bytes(SymbolRecords.data(data, types.index(data.type()), table.locate(data.address())));
        }
        for (PdbContent.Block block : scope.blocks()) {
            long at = start + output.size();
            byte[] children = scope(block.scope(), null, frame, machine, types, table, at, at + BLOCK_LENGTH);
            SectionTable.Location location = table.locate(block.start(), block.end() - block.start());
            output.bytes(SymbolRecords.record(S_BLOCK32, new LittleEndianOutput().u32(parent)
                .u32(at + BLOCK_LENGTH + children.length).u32(block.end() - block.start()).u32(location.offset())
                .u16(location.section()).cString(""))).bytes(children).bytes(SymbolRecords.end());
        }
        return output.toByteArray();
    }

    /**
     * The one record for a variable whose location holds over all of the procedure's
     * {@code code}, or null if the variable needs {@code S_LOCAL}.
     */
    private static byte[] wholeFunction(PdbContent.Local local, List<PdbContent.Range> code, PdbContent.Frame frame,
            int machine, int type) {
        if (code == null || local.locations().size() != 1 || !local.locations().get(0).ranges().equals(code)) {
            return null;
        }
        return switch (local.locations().get(0)) {
            case PdbContent.RegisterRelative relative -> SymbolRecords.record(S_REGREL32, new LittleEndianOutput()
                .u32(relative.offset()).u32(type).u16(CodeViewRegisters.number(machine, relative.base()))
                .cString(local.name()));
            case PdbContent.FrameRelative relative when CodeViewRegisters.framePointerRecord(machine,
                    local.parameter() ? frame.parameters() : frame.locals()) ->
                SymbolRecords.record(S_BPREL32, new LittleEndianOutput().u32(relative.offset()).u32(type)
                    .cString(local.name()));
            default -> null;
        };
    }

    private static void location(LittleEndianOutput output, PdbContent.Location location, int machine,
            SectionTable table) {
        switch (location) {
            case PdbContent.InRegister register -> ranges(output, S_DEFRANGE_REGISTER, new LittleEndianOutput()
                .u16(CodeViewRegisters.number(machine, register.register())).u16(0), register.ranges(), table);
            case PdbContent.FrameRelative relative -> ranges(output, S_DEFRANGE_FRAMEPOINTER_REL,
                new LittleEndianOutput().u32(relative.offset()), relative.ranges(), table);
            case PdbContent.RegisterPiece piece -> ranges(output, S_DEFRANGE_SUBFIELD_REGISTER, new LittleEndianOutput()
                .u16(CodeViewRegisters.number(machine, piece.register())).u16(0).u32(piece.byteOffset()),
                piece.ranges(), table);
            case PdbContent.RegisterRelative relative -> ranges(output, S_DEFRANGE_REGISTER_REL,
                new LittleEndianOutput().u16(CodeViewRegisters.number(machine, relative.base())).u16(0)
                    .u32(relative.offset()), relative.ranges(), table);
        }
    }

    /**
     * Writes a location's records the way LLVM's {@code encodeDefRange} does: ranges in one
     * section are joined, with gaps, while the whole span stays within {@link #MAX_DEF_RANGE},
     * and a longer single range is split into records of at most that length.
     */
    private static void ranges(LittleEndianOutput output, int kind, LittleEndianOutput prefix,
            List<PdbContent.Range> ranges, SectionTable table) {
        List<SectionTable.Location> starts = new ArrayList<>();
        List<Long> lengths = new ArrayList<>();
        for (PdbContent.Range range : ranges) {
            SectionTable.Location location = table.locate(range.start(), range.end() - range.start());
            int last = starts.size() - 1;
            if (last >= 0 && starts.get(last).section() == location.section()
                && starts.get(last).offset() + lengths.get(last) == location.offset()) {
                lengths.set(last, lengths.get(last) + range.end() - range.start());
            } else {
                starts.add(location);
                lengths.add(range.end() - range.start());
            }
        }
        byte[] fields = prefix.toByteArray();
        for (int first = 0; first < starts.size();) {
            SectionTable.Location begin = starts.get(first);
            long span = lengths.get(first);
            int next = first + 1;
            while (next < starts.size() && next - first <= MAX_GAPS && starts.get(next).section() == begin.section()
                && starts.get(next).offset() + lengths.get(next) - begin.offset() <= MAX_DEF_RANGE) {
                span = starts.get(next).offset() + lengths.get(next) - begin.offset();
                next++;
            }
            for (long bias = 0; bias < span; bias += MAX_DEF_RANGE) {
                var record = new LittleEndianOutput().bytes(fields).u32(begin.offset() + bias).u16(begin.section())
                    .u16((int) Math.min(MAX_DEF_RANGE, span - bias));
                if (bias + MAX_DEF_RANGE >= span) {
                    for (int gap = first + 1; gap < next; gap++) {
                        long gapStart = starts.get(gap - 1).offset() + lengths.get(gap - 1);
                        record.u16((int) (gapStart - begin.offset())).u16((int) (starts.get(gap).offset() - gapStart));
                    }
                }
                output.bytes(SymbolRecords.record(kind, record));
            }
            first = next;
        }
    }
}
