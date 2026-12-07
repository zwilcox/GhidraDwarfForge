package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Everything the writer puts in a PDB. Addresses are preferred virtual addresses: the
 * writer subtracts the preferred image base and places each one in the original section
 * table. Construction fails if an address is in no section, or a function runs past the
 * end of its section. Line records are checked as {@link Module} describes.
 *
 * @param identity the GUID, age and signature the image's CodeView record is matched by
 * @param machine the COFF machine number
 * @param imageBase the preferred image base from the optional header, unsigned
 * @param sections the original image's sections, in table order
 * @param modules the compilands, in the order their module numbers are assigned
 * @param publics the public symbols
 * @param types the types that procedures, variables and type names refer to by key
 * @param frames frame data, by function, for the machines whose debuggers walk the stack
 *     with it; {@code FrameDataRecords} names them, and other machines may have none
 */
public record PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
        List<Module> modules, List<Public> publics, PdbTypes types, List<FrameData> frames) {

    /** Content with no frame data. */
    public PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
            List<Module> modules, List<Public> publics, PdbTypes types) {
        this(identity, machine, imageBase, sections, modules, publics, types, List.of());
    }

    /** Content with no type records. */
    public PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
            List<Module> modules, List<Public> publics) {
        this(identity, machine, imageBase, sections, modules, publics, PdbTypes.NONE);
    }

    /**
     * The most streams {@link PdbWriter} puts after the module streams: the TPI and IPI hash
     * streams, the frame data stream and an ownership stream.
     */
    static final int TRAILING_STREAMS = 4;

    /**
     * The most modules a PDB can hold. Module streams follow stream 10, and up to
     * {@link #TRAILING_STREAMS} streams follow them. Each stream number must stay below 0xffff,
     * which means no stream.
     */
    public static final int MAX_MODULES = DbiStream.NO_STREAM - PdbWriter.FIRST_MODULE_STREAM - TRAILING_STREAMS;

    /** The source language a module was compiled from, as {@code S_COMPILE3} records it. */
    public enum Language {
        C(0), CXX(1);

        final int code;

        Language(int code) {
            this.code = code;
        }
    }

    /** How a source file's checksum was computed, with the CodeView kind and digest length. */
    public enum ChecksumKind {
        NONE(0, 0), MD5(1, 16), SHA1(2, 20), SHA256(3, 32);

        final int code;
        final int length;

        ChecksumKind(int code, int length) {
            this.code = code;
            this.length = length;
        }
    }

    /**
     * A source file that a module's lines refer to. It is listed in the module's file
     * checksums and in the DBI file list, and its name goes in the {@code /names} table.
     *
     * @param name the name a debugger looks for, written exactly as given
     * @param kind how the checksum was computed
     * @param checksum the digest, as many bytes as the kind has
     */
    public record SourceFile(String name, ChecksumKind kind, byte[] checksum) {
        public SourceFile {
            requireName(name, "source file");
            if (kind == null) {
                throw new IllegalArgumentException("a source file needs a checksum kind; use NONE for none");
            }
            checksum = checksum.clone();
            if (checksum.length != kind.length) {
                throw new IllegalArgumentException(String.format("a %s checksum has %d bytes, not %d", kind,
                    kind.length, checksum.length));
            }
        }

        @Override
        public byte[] checksum() {
            return checksum.clone();
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof SourceFile file && name.equals(file.name) && kind == file.kind
                && Arrays.equals(checksum, file.checksum);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * name.hashCode() + kind.hashCode()) + Arrays.hashCode(checksum);
        }

        @Override
        public String toString() {
            return "SourceFile[name=" + name + ", kind=" + kind + ", checksum=" + HexFormat.of().formatHex(checksum)
                + "]";
        }
    }

    /**
     * The code in the half-open range [start, end) that implements one source line.
     *
     * @param file the name of one of the module's {@link Module#files}
     * @param number the one-based line number, at most {@link #LAST_LINE}
     * @param start the address of the first byte
     * @param end the address after the last byte
     */
    public record Line(String file, int number, long start, long end) {
        /** The highest line number; CodeView reserves 0xF00F00 and 0xFEEFEE for code with no line. */
        public static final int LAST_LINE = 0xf00eff;

        public Line {
            requireName(file, "source file");
            if (number < 1 || number > LAST_LINE) {
                throw new IllegalArgumentException("line number out of range: " + number);
            }
            requireRange(start, end, "line " + number);
        }
    }

    /**
     * Code in the half-open range [start, end).
     *
     * @param start the address of the first byte
     * @param end the address after the last byte
     */
    public record Range(long start, long end) {
        public Range {
            requireRange(start, end, "code");
        }
    }

    /**
     * A register: its canonical name in the target's Ghidra language and the bits a value
     * occupies, counted from the register's least significant bit. The writer maps it to a
     * CodeView register number for the machine.
     *
     * @param name the canonical register name
     * @param bitOffset the first bit of the value
     * @param bitSize the number of bits
     */
    public record Register(String name, int bitOffset, int bitSize) {
        public Register {
            requireName(name, "register");
            if (bitOffset < 0 || bitSize < 1) {
                throw new IllegalArgumentException(String.format("invalid bits %d+%d of %s", bitOffset, bitSize, name));
            }
        }
    }

    /**
     * Where a variable's value is over some half-open address ranges. The ranges must be
     * sorted and disjoint; the code between two of them is a gap where the location doesn't
     * hold. Each range must lie inside the procedure's primary or a separated range.
     */
    public sealed interface Location permits InRegister, FrameRelative, RegisterRelative, RegisterPiece {
        /** The ranges where the location holds. */
        List<Range> ranges();
    }

    /** The whole value is in a register: {@code S_DEFRANGE_REGISTER}. */
    public record InRegister(Register register, List<Range> ranges) implements Location {
        public InRegister {
            requireRegister(register);
            ranges = requireRanges(ranges);
        }
    }

    /**
     * The value is in memory at a signed offset from the frame base that the procedure's
     * {@link Frame} names for parameters or for locals: {@code S_DEFRANGE_FRAMEPOINTER_REL}.
     */
    public record FrameRelative(int offset, List<Range> ranges) implements Location {
        public FrameRelative {
            ranges = requireRanges(ranges);
        }
    }

    /** The value is in memory at a signed offset from a register: {@code S_DEFRANGE_REGISTER_REL}. */
    public record RegisterRelative(Register base, int offset, List<Range> ranges) implements Location {
        public RegisterRelative {
            requireRegister(base);
            ranges = requireRanges(ranges);
        }
    }

    /**
     * Part of the value, starting {@code byteOffset} bytes into it, is in a register:
     * {@code S_DEFRANGE_SUBFIELD_REGISTER}. CodeView keeps 12 bits of the offset.
     */
    public record RegisterPiece(Register register, int byteOffset, List<Range> ranges) implements Location {
        /** The largest offset of a piece. */
        public static final int LAST_OFFSET = 0xfff;

        public RegisterPiece {
            requireRegister(register);
            if (byteOffset < 0 || byteOffset > LAST_OFFSET) {
                throw new IllegalArgumentException("piece offset out of range: " + byteOffset);
            }
            ranges = requireRanges(ranges);
        }
    }

    /**
     * A parameter or local variable: {@code S_LOCAL}, then a record for each location. A
     * variable with no locations has no value a debugger can show. Only one known to be
     * optimized away carries the optimized-out flag.
     *
     * @param name the variable name; empty for an unnamed parameter, as clang writes one
     * @param type the key of the variable's type in {@link PdbContent#types}, or null for none
     * @param parameter whether the variable is a parameter
     * @param locations where the value is; one location's ranges may not overlap another's
     * @param optimizedOut whether the evidence shows the value was optimized away; such a
     *     variable has no locations
     */
    public record Local(String name, String type, boolean parameter, List<Location> locations,
            boolean optimizedOut) {
        public Local {
            if (!(parameter && "".equals(name))) {
                requireName(name, "variable");
            }
            locations = List.copyOf(locations);
            if (optimizedOut && !locations.isEmpty()) {
                throw new IllegalArgumentException(name + " is optimized out but has a location");
            }
        }

        /** A variable not known to be optimized away. */
        public Local(String name, String type, boolean parameter, List<Location> locations) {
            this(name, type, parameter, locations, false);
        }

        /** A variable with no location, not known to be optimized away. */
        public Local(String name, String type, boolean parameter) {
            this(name, type, parameter, List.of());
        }
    }

    /**
     * The register a frame-relative location is measured from, as {@code S_FRAMEPROC}
     * encodes it. Each machine assigns its own register to each base; see
     * {@link CodeViewRegisters}.
     */
    public enum FrameBase {
        NONE(0), STACK_POINTER(1), FRAME_POINTER(2), BASE_POINTER(3);

        final int code;

        FrameBase(int code) {
            this.code = code;
        }
    }

    /**
     * A procedure's frame: {@code S_FRAMEPROC}.
     *
     * @param size the fixed frame size in bytes
     * @param calleeSavedBytes the bytes of callee-saved registers
     * @param locals the base of locals' frame-relative locations
     * @param parameters the base of parameters' frame-relative locations
     */
    public record Frame(long size, long calleeSavedBytes, FrameBase locals, FrameBase parameters) {
        public Frame {
            if (size < 0 || size > 0xffffffffL || calleeSavedBytes < 0 || calleeSavedBytes > 0xffffffffL) {
                throw new IllegalArgumentException("frame size out of range");
            }
            if (locals == null || parameters == null) {
                throw new IllegalArgumentException("use FrameBase.NONE for an unknown frame base");
            }
        }
    }

    /**
     * The variables and nested scopes of a procedure or block.
     *
     * @param locals the parameters and locals, in the order a debugger lists them
     * @param statics static variables declared in the scope: {@code S_LDATA32} or {@code S_GDATA32}
     * @param blocks nested lexical scopes, which may not overlap each other
     */
    public record Scope(List<Local> locals, List<Data> statics, List<Block> blocks) {
        /** A scope with nothing in it. */
        public static final Scope EMPTY = new Scope(List.of(), List.of(), List.of());

        public Scope {
            locals = List.copyOf(locals);
            statics = List.copyOf(statics);
            blocks = List.copyOf(blocks);
        }

        /** Variables with no static variables or blocks. */
        public Scope(List<Local> locals) {
            this(locals, List.of(), List.of());
        }
    }

    /**
     * A lexical scope in the half-open range [start, end), inside its parent's code:
     * {@code S_BLOCK32}.
     */
    public record Block(long start, long end, Scope scope) {
        public Block {
            requireRange(start, end, "block");
            if (scope == null) {
                throw new IllegalArgumentException("use Scope.EMPTY for a block with nothing in it");
            }
        }
    }

    /**
     * A compiland: one module stream and one module entry in the DBI stream.
     *
     * <p>Each line must lie inside the primary or a separated range of one of the module's
     * procedures, and no two lines may share an address. Contiguous lines with the same file
     * and number are written as one line entry. An address that no line covers has no line.
     *
     * @param name the module name
     * @param objectName the object file name recorded in {@code S_OBJNAME}
     * @param language the source language
     * @param procedures the functions
     * @param data the module's file-scope variables
     * @param files the source files, in the order they are listed; names must differ
     * @param lines the code of each source line
     */
    public record Module(String name, String objectName, Language language, List<Procedure> procedures,
            List<Data> data, List<SourceFile> files, List<Line> lines) {
        public Module {
            requireName(name, "module");
            requireName(objectName, "object");
            if (language == null) {
                throw new IllegalArgumentException("a module needs a language");
            }
            procedures = List.copyOf(procedures);
            data = List.copyOf(data);
            files = List.copyOf(files);
            lines = List.copyOf(lines);
            if (files.size() > 0xffff) {
                throw new IllegalArgumentException("too many source files in " + name + ": " + files.size());
            }
            if (files.stream().map(SourceFile::name).distinct().count() != files.size()) {
                throw new IllegalArgumentException("a source file is listed twice in " + name);
            }
        }

        /** A module with no source files or lines. */
        public Module(String name, String objectName, Language language, List<Procedure> procedures,
                List<Data> data) {
            this(name, objectName, language, procedures, data, List.of(), List.of());
        }
    }

    /**
     * A function: {@code S_GPROC32} or {@code S_LPROC32} in its module, and a procedure
     * reference in the globals stream.
     *
     * @param name the name a debugger shows
     * @param global whether the function has external linkage
     * @param address the entry address
     * @param length the code length in bytes; the code must lie in the entry's section
     * @param type the key of the function's signature in {@link PdbContent#types}, or null for none
     * @param separated the rest of a discontiguous body, each part written as {@code S_SEPCODE};
     *     parts must not overlap each other or [address, address + length)
     * @param frame the frame, or null when it isn't known
     * @param scope the function's variables and lexical scopes
     */
    public record Procedure(String name, boolean global, long address, long length, String type,
            List<Range> separated, Frame frame, Scope scope) {
        public Procedure {
            requireName(name, "procedure");
            separated = List.copyOf(separated);
            if (scope == null) {
                throw new IllegalArgumentException("use Scope.EMPTY for a procedure with no variables");
            }
        }

        /** A function with no known frame and no variables. */
        public Procedure(String name, boolean global, long address, long length, String type,
                List<Range> separated) {
            this(name, global, address, length, type, separated, null, Scope.EMPTY);
        }

        /** A function with no known frame. */
        public Procedure(String name, boolean global, long address, long length, String type,
                List<Range> separated, Scope scope) {
            this(name, global, address, length, type, separated, null, scope);
        }

        /** A function with a contiguous body. */
        public Procedure(String name, boolean global, long address, long length, String type, Scope scope) {
            this(name, global, address, length, type, List.of(), scope);
        }

        /** A function with a contiguous body and no variables. */
        public Procedure(String name, boolean global, long address, long length, String type) {
            this(name, global, address, length, type, List.of());
        }

        /** A function with a contiguous body and no type. */
        public Procedure(String name, boolean global, long address, long length) {
            this(name, global, address, length, null);
        }

        /** The primary range, then the separated ranges in the given order. */
        List<Range> ranges() {
            List<Range> ranges = new ArrayList<>();
            ranges.add(new Range(address, address + length));
            ranges.addAll(separated);
            return ranges;
        }
    }

    /**
     * Frame data for one function: how a debugger finds the caller's frame from each address
     * in it. The rows hold what a {@code CallFramePlan} frame's rows hold, in the same order, and each one holds from its address until the next row or the function's
     * end. The writer puts one frame data record per row in the DBI stream's frame data stream.
     *
     * @param address the function's first byte, where its first row starts
     * @param size the function's length in bytes
     * @param parameterBytes the bytes of arguments the caller passes on the stack
     * @param prologueEnd where the prologue ends, inside the function or at its end
     * @param rows the rows, in increasing address order
     */
    public record FrameData(long address, long size, long parameterBytes, long prologueEnd, List<FrameRow> rows) {
        public FrameData {
            rows = List.copyOf(rows);
        }
    }

    /**
     * How to find the caller's frame from {@code address} on. As in DWARF call frame
     * information, the canonical frame address (CFA) is the stack pointer's value before the
     * call, and the return address is just below it.
     *
     * @param address where the row starts
     * @param cfa the register that, plus {@code cfaOffset}, gives the CFA; null when the
     *     debugger has to search the stack for the return address, as MSVC and clang ask it to
     *     where no frame pointer holds the CFA
     * @param cfaOffset the CFA's offset from {@code cfa}, at least 4; 0 when {@code cfa} is null
     * @param saved the callee-saved registers, in the order they were saved, each with its
     *     offset from the CFA, at most -8
     * @param localBytes the bytes the function has allocated for locals, which a search for the
     *     return address skips
     * @param realignment how the function aligned its stack, or null if it hasn't
     */
    public record FrameRow(long address, Register cfa, long cfaOffset, List<SavedRegister> saved, long localBytes,
            Realignment realignment) {
        public FrameRow {
            saved = List.copyOf(saved);
        }
    }

    /** A callee-saved register and its offset from the CFA. */
    public record SavedRegister(Register register, long offset) {
        public SavedRegister {
            requireRegister(register);
        }
    }

    /**
     * A realigned stack. The stack pointer, {@code offset} bytes below the CFA, was rounded down
     * to a multiple of {@code alignment} bytes. Frame-relative locations are measured from
     * that result, the virtual frame.
     */
    public record Realignment(long offset, long alignment) {
    }

    /**
     * A variable at a fixed address: {@code S_GDATA32} or {@code S_LDATA32}.
     *
     * @param name the variable name
     * @param global whether the variable has external linkage
     * @param address the variable's address
     * @param type the key of the variable's type in {@link PdbContent#types}, or null for none
     */
    public record Data(String name, boolean global, long address, String type) {
        public Data {
            requireName(name, "variable");
        }

        /** A variable with no type. */
        public Data(String name, boolean global, long address) {
            this(name, global, address, null);
        }
    }

    /**
     * A public symbol: {@code S_PUB32} in the publics stream.
     *
     * @param name the linkage name
     * @param address the symbol's address
     * @param function whether the symbol names a function
     */
    public record Public(String name, long address, boolean function) {
        public Public {
            requireName(name, "public symbol");
        }
    }

    public PdbContent {
        if (identity == null) {
            throw new IllegalArgumentException("a PDB needs an identity");
        }
        if (machine < 0 || machine > 0xffff) {
            throw new IllegalArgumentException("COFF machine out of range: " + machine);
        }
        sections = List.copyOf(sections);
        modules = List.copyOf(modules);
        publics = List.copyOf(publics);
        frames = List.copyOf(frames);
        if (types == null) {
            throw new IllegalArgumentException("use PdbTypes.NONE for content without types");
        }
        Map<String, PdbTypes.Type> keyed = new HashMap<>();
        types.types().forEach(type -> keyed.put(type.key(), type));
        for (Module module : modules) {
            for (Procedure procedure : module.procedures()) {
                PdbTypes.Type type = procedure.type() == null ? null : withoutTypedefs(keyed, procedure.type());
                if (procedure.type() != null && !(type instanceof PdbTypes.Procedure)
                    && !(type instanceof PdbTypes.MemberFunction)) {
                    throw new IllegalArgumentException("the type of " + procedure.name() + " is not a function type");
                }
            }
            for (Data data : module.data()) {
                if (data.type() != null && !keyed.containsKey(data.type())) {
                    throw new IllegalArgumentException("the type of " + data.name() + " is not in the types");
                }
            }
        }
        if (sections.size() > 0xfffe) {
            throw new IllegalArgumentException("too many sections: " + sections.size());
        }
        if (modules.size() > MAX_MODULES) {
            throw new IllegalArgumentException("too many modules: " + modules.size());
        }
        if (!modules.isEmpty()) {
            SymbolRecords.cpu(machine);
        }
        var table = new SectionTable(imageBase, sections);
        for (Module module : modules) {
            for (Procedure procedure : module.procedures()) {
                table.locate(procedure.address(), procedure.length());
                List<Range> ranges = procedure.ranges();
                for (int index = 1; index < ranges.size(); index++) {
                    Range range = ranges.get(index);
                    table.locate(range.start(), range.end() - range.start());
                    for (Range other : ranges.subList(0, index)) {
                        if (Long.compareUnsigned(range.start(), other.end()) < 0
                            && Long.compareUnsigned(other.start(), range.end()) < 0) {
                            throw new IllegalArgumentException("the ranges of " + procedure.name() + " overlap");
                        }
                    }
                }
            }
            module.data().forEach(data -> table.locate(data.address()));
            LineRecords.runs(module, table);
            for (Procedure procedure : module.procedures()) {
                LocalRecords.check(procedure, machine, keyed.keySet(), table);
            }
        }
        publics.forEach(symbol -> table.locate(symbol.address()));
        FrameDataRecords.check(frames, machine, table);
    }

    private static void requireRegister(Register register) {
        if (register == null) {
            throw new IllegalArgumentException("a register location needs a register");
        }
    }

    private static List<Range> requireRanges(List<Range> ranges) {
        ranges = List.copyOf(ranges);
        if (ranges.isEmpty()) {
            throw new IllegalArgumentException("a location needs at least one range");
        }
        for (int index = 1; index < ranges.size(); index++) {
            if (Long.compareUnsigned(ranges.get(index).start(), ranges.get(index - 1).end()) < 0) {
                throw new IllegalArgumentException("a location's ranges must be sorted and disjoint");
            }
        }
        return ranges;
    }

    private static void requireRange(long start, long end, String what) {
        if (Long.compareUnsigned(start, end) >= 0) {
            throw new IllegalArgumentException(String.format("%s range [0x%s, 0x%s) is empty", what,
                Long.toUnsignedString(start, 16), Long.toUnsignedString(end, 16)));
        }
    }

    private static void requireName(String name, String what) {
        if (name == null || name.isEmpty() || name.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("invalid " + what + " name: " + name);
        }
    }

    /** The size of a pointer on the machine: 8 for x64, ARM64 and Itanium, otherwise 4. */
    int pointerSize() {
        return machine == 0x8664 || machine == 0xaa64 || machine == 0xa641 || machine == 0x0200 ? 8 : 4;
    }

    private static PdbTypes.Type withoutTypedefs(Map<String, PdbTypes.Type> keyed, String key) {
        PdbTypes.Type type = keyed.get(key);
        for (int depth = 0; type instanceof PdbTypes.Typedef typedef && depth <= keyed.size(); depth++) {
            type = keyed.get(typedef.target());
        }
        return type;
    }
}
