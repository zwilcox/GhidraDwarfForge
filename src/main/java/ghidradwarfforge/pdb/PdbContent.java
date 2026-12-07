package ghidradwarfforge.pdb;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Everything the writer puts in a PDB. Addresses are preferred virtual addresses: the
 * writer subtracts the preferred image base and places each one in the original section
 * table. Construction fails if an address is in no section, or a function runs past the
 * end of its section.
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

    /**
     * A compiland: one module stream and one module entry in the DBI stream.
     *
     * @param name the module name
     * @param objectName the object file name recorded in {@code S_OBJNAME}
     * @param language the source language
     * @param procedures the functions
     * @param data the module's file-scope variables
     */
    public record Module(String name, String objectName, Language language, List<Procedure> procedures,
            List<Data> data) {
        public Module {
            requireName(name, "module");
            requireName(objectName, "object");
            if (language == null) {
                throw new IllegalArgumentException("a module needs a language");
            }
            procedures = List.copyOf(procedures);
            data = List.copyOf(data);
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
     * @param scope the function's parameters and locals
     */
    public record Procedure(String name, boolean global, long address, long length, String type, Scope scope) {
        public Procedure {
            requireName(name, "procedure");
            if (scope == null) {
                throw new IllegalArgumentException("use Scope.EMPTY for a procedure with no variables");
            }
        }

        /** A function with no variables. */
        public Procedure(String name, boolean global, long address, long length, String type) {
            this(name, global, address, length, type, Scope.EMPTY);
        }

        /** A function with no type. */
        public Procedure(String name, boolean global, long address, long length) {
            this(name, global, address, length, null);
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
            module.procedures().forEach(procedure -> table.locate(procedure.address(), procedure.length()));
            module.data().forEach(data -> table.locate(data.address()));
        }
        publics.forEach(symbol -> table.locate(symbol.address()));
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
