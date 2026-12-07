package ghidradwarfforge.pdb;

import java.util.List;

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
 */
public record PdbContent(PdbIdentity identity, int machine, long imageBase, List<PdbSection> sections,
        List<Module> modules, List<Public> publics) {

    /**
     * The most modules a PDB can hold. Module streams follow stream 10, and a caller's ownership
     * stream follows them. Each stream number must stay below 0xffff, which means no stream.
     */
    public static final int MAX_MODULES = DbiStream.NO_STREAM - 1 - PdbWriter.FIRST_MODULE_STREAM;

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
     * @param typeIndex a built-in type index, or 0 for none, until the writer emits type records
     */
    public record Procedure(String name, boolean global, long address, long length, int typeIndex) {
        public Procedure {
            requireName(name, "procedure");
            requireSimpleType(typeIndex);
        }

        /** A function with no type. */
        public Procedure(String name, boolean global, long address, long length) {
            this(name, global, address, length, 0);
        }
    }

    /**
     * A variable at a fixed address: {@code S_GDATA32} or {@code S_LDATA32}.
     *
     * @param name the variable name
     * @param global whether the variable has external linkage
     * @param address the variable's address
     * @param typeIndex a built-in type index, or 0 for none, until the writer emits type records
     */
    public record Data(String name, boolean global, long address, int typeIndex) {
        public Data {
            requireName(name, "variable");
            requireSimpleType(typeIndex);
        }

        /** A variable with no type. */
        public Data(String name, boolean global, long address) {
            this(name, global, address, 0);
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

    private static void requireSimpleType(int typeIndex) {
        if (typeIndex < 0 || typeIndex >= 0x1000) {
            throw new IllegalArgumentException(String.format("type index 0x%x needs a type record", typeIndex));
        }
    }
}
