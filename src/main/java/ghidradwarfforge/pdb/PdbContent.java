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
 */
public record PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
        List<Module> modules, List<Public> publics, PdbTypes types) {

    /** Content with no type records. */
    public PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
            List<Module> modules, List<Public> publics) {
        this(identity, machine, imageBase, sections, modules, publics, PdbTypes.NONE);
    }

    /**
     * The most streams {@link PdbWriter} puts after the module streams: the TPI and IPI hash
     * streams and an ownership stream.
     */
    static final int TRAILING_STREAMS = 3;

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
     * @param scope the function's parameters and locals
     */
    public record Procedure(String name, boolean global, long address, long length, String type,
            List<Range> separated, Scope scope) {
        public Procedure {
            requireName(name, "procedure");
            separated = List.copyOf(separated);
            if (scope == null) {
                throw new IllegalArgumentException("use Scope.EMPTY for a procedure with no variables");
            }
        }

        /** A function with no variables. */
        public Procedure(String name, boolean global, long address, long length, String type,
                List<Range> separated) {
            this(name, global, address, length, type, separated, Scope.EMPTY);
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
     * A parameter or local variable: {@code S_LOCAL}, with no location, so a debugger can list
     * the variable and its type but not show its value. WinDbg builds a function's parameter
     * list from its parameters' records, not from its type, so a function's signature shows
     * only the parameters given here.
     *
     * @param name the variable name; empty for an unnamed parameter, as clang writes one
     * @param type the key of the variable's type in {@link PdbContent#types}, or null for none
     * @param parameter whether the variable is a parameter
     */
    public record Local(String name, String type, boolean parameter) {
        public Local {
            if (!(parameter && "".equals(name))) {
                requireName(name, "variable");
            }
        }
    }

    /**
     * The variables of a procedure.
     *
     * @param locals the parameters and locals, in the order a debugger lists them
     */
    public record Scope(List<Local> locals) {
        /** A scope with nothing in it. */
        public static final Scope EMPTY = new Scope(List.of());

        public Scope {
            locals = List.copyOf(locals);
        }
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
        if (types == null) {
            throw new IllegalArgumentException("use PdbTypes.NONE for content without types");
        }
        Map<String, PdbTypes.Type> keyed = new HashMap<>();
        types.types().forEach(type -> keyed.put(type.key(), type));
        for (Module module : modules) {
            for (Procedure procedure : module.procedures()) {
                if (procedure.type() != null && !(withoutTypedefs(keyed, procedure.type()) instanceof PdbTypes.Procedure)) {
                    throw new IllegalArgumentException("the type of " + procedure.name() + " is not a function type");
                }
                for (Local local : procedure.scope().locals()) {
                    if (local.type() != null && !keyed.containsKey(local.type())) {
                        throw new IllegalArgumentException("the type of " + local.name() + " is not in the types");
                    }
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
        }
        publics.forEach(symbol -> table.locate(symbol.address()));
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
