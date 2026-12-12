package ghidradwarfforge.pdb;

import java.util.List;
import java.util.Map;
import java.util.function.LongFunction;

/**
 * CodeView symbol records. Each record is a 16-bit length, a 16-bit kind and its fields,
 * padded with zeros to a multiple of four bytes; the length counts everything after itself.
 */
final class SymbolRecords {
    static final int S_END = 0x0006;
    static final int S_OBJNAME = 0x1101;
    static final int S_LDATA32 = 0x110c;
    static final int S_GDATA32 = 0x110d;
    static final int S_UDT = 0x1108;
    static final int S_BUILDINFO = 0x114c;
    static final int S_PUB32 = 0x110e;
    static final int S_LPROC32 = 0x110f;
    static final int S_GPROC32 = 0x1110;
    static final int S_PROCREF = 0x1125;
    static final int S_LPROCREF = 0x1127;
    static final int S_COMPILE3 = 0x113c;
    static final int S_SEPCODE = 0x1132;

    static final int PUBLIC_FUNCTION = 2;
    /** The offset of a procedure record's end pointer: length, kind and parent pointer come first. */
    static final int PROCEDURE_END_FIELD = 8;
    /** The size of an {@code S_SEPCODE} record. */
    static final int SEPARATED_CODE_LENGTH = 32;

    /**
     * {@code CV_CPU_TYPE_e} for each COFF machine Ghidra 12.2 imports as PE. x86 and ARM
     * use the codes clang writes; the others use the code cvconst.h names for that machine.
     */
    static final Map<Integer, Integer> CPU_TYPES = Map.of(
        0x014c, 0x07, // I386: CV_CFL_PENTIUMIII
        0x8664, 0xd0, // AMD64: CV_CFL_AMD64
        0xaa64, 0xf6, // ARM64: CV_CFL_ARM64
        0x01c4, 0xf4, // ARMNT: CV_CFL_ARMNT
        0x0166, 0x10, // R4000: CV_CFL_MIPSR4000
        0x01f0, 0x40, // POWERPC: CV_CFL_PPC601
        0x01a6, 0x53); // SH4: CV_CFL_SH4

    /** The producer that {@code LF_BUILDINFO} names, and {@code S_COMPILE3} on every machine but AMD64. */
    static final String PRODUCER = "GhidraDwarfForge";
    /**
     * The version string of {@code S_COMPILE3} on AMD64. It leads with the producer and names clang as a separate,
     * lowercase, space-delimited word, because WinDbg trusts a by-value aggregate parameter's type and location only
     * from a module whose string has that word. Without it, cdb shows an aggregate that the x64 ABI passes by
     * reference as a pointer and reads the object's first bytes as that pointer. The records describe the object
     * itself, as clang's do; {@code Clang}, {@code clang-compatible} and {@code (for clang)} don't count.
     */
    static final String AMD64_COMPILER = PRODUCER + " CodeView compatible with clang";
    /** The longest CodeView record, length and kind included, as LLVM's {@code MaxRecordLength}. */
    static final int MAX_RECORD_LENGTH = 0xff00;

    private SymbolRecords() {
    }

    static byte[] record(int kind, LittleEndianOutput fields) {
        byte[] body = fields.toByteArray();
        int padded = (4 + body.length + 3) & ~3;
        if (padded > MAX_RECORD_LENGTH) {
            throw new IllegalArgumentException("symbol record of " + padded + " bytes exceeds the CodeView limit of "
                + MAX_RECORD_LENGTH);
        }
        var output = new LittleEndianOutput().u16(padded - 2).u16(kind).bytes(body);
        while (output.size() < padded) {
            output.u8(0);
        }
        return output.toByteArray();
    }

    static byte[] objectName(String name) {
        return record(S_OBJNAME, new LittleEndianOutput().u32(0).cString(name));
    }

    static byte[] compile(PdbContent.Language language, int machine) {
        var fields = new LittleEndianOutput().u32(language.code).u16(cpu(machine));
        for (int version = 0; version < 8; version++) {
            fields.u16(0);
        }
        return record(S_COMPILE3, fields.cString(compiler(machine)));
    }

    /** The version string {@code S_COMPILE3} gives for a COFF machine. */
    static String compiler(int machine) {
        return machine == CodeViewRegisters.AMD64 ? AMD64_COMPILER : PRODUCER;
    }

    static int cpu(int machine) {
        Integer cpu = CPU_TYPES.get(machine);
        if (cpu == null) {
            throw new IllegalArgumentException(String.format("unsupported COFF machine 0x%04x", machine));
        }
        return cpu;
    }

    /**
     * A procedure starting at {@code start} in its module stream: its own record, the records
     * inside it and its end record, then an {@code S_SEPCODE} and its own end record for each
     * separated part of the body. As in Microsoft's PDBs, each {@code S_SEPCODE} follows the
     * procedure at the module's top level. Microsoft's linker sets a scope's parent pointer to
     * the scope that encloses it, so a top-level {@code S_SEPCODE}'s is 0, and it names its
     * procedure only by the procedure's address. Like clang, the procedure marks no prologue
     * or epilogue.
     *
     * @param separated the location of each of the procedure's separated ranges, in order
     * @param body the records inside the procedure, given the offset where they start
     */
    static byte[] procedure(PdbContent.Procedure procedure, int type, SectionTable.Location location,
            List<SectionTable.Location> separated, long start, LongFunction<byte[]> body) {
        var fields = new LittleEndianOutput().u32(0).u32(0).u32(0).u32(procedure.length()).u32(0).u32(0)
            .u32(type).u32(location.offset()).u16(location.section()).u8(0)
            .cString(procedure.name());
        byte[] record = record(procedure.global() ? S_GPROC32 : S_LPROC32, fields);
        var output = new LittleEndianOutput().bytes(record).bytes(body.apply(start + record.length));
        long end = start + output.size();
        output.bytes(end());
        for (int index = 0; index < separated.size(); index++) {
            PdbContent.Range range = procedure.separated().get(index);
            SectionTable.Location part = separated.get(index);
            long at = start + output.size();
            // pParent, pEnd, length, flags, offset, parent offset, section, parent section
            output.bytes(record(S_SEPCODE, new LittleEndianOutput().u32(0).u32(at + SEPARATED_CODE_LENGTH)
                .u32(range.end() - range.start()).u32(0).u32(part.offset()).u32(location.offset())
                .u16(part.section()).u16(location.section()))).bytes(end());
        }
        byte[] block = output.toByteArray();
        for (int index = 0; index < 4; index++) {
            block[PROCEDURE_END_FIELD + index] = (byte) (end >>> (8 * index));
        }
        return block;
    }

    static byte[] end() {
        return record(S_END, new LittleEndianOutput());
    }

    static byte[] procedureReference(PdbContent.Procedure procedure, long moduleOffset, int moduleNumber) {
        var fields = new LittleEndianOutput().u32(0).u32(moduleOffset).u16(moduleNumber).cString(procedure.name());
        return record(procedure.global() ? S_PROCREF : S_LPROCREF, fields);
    }

    static byte[] data(PdbContent.Data data, int type, SectionTable.Location location) {
        var fields = new LittleEndianOutput().u32(type).u32(location.offset()).u16(location.section())
            .cString(data.name());
        return record(data.global() ? S_GDATA32 : S_LDATA32, fields);
    }

    static byte[] userDefinedType(TypeTable.Udt udt) {
        return record(S_UDT, new LittleEndianOutput().u32(udt.type()).cString(udt.name()));
    }

    static byte[] buildInfo(int id) {
        return record(S_BUILDINFO, new LittleEndianOutput().u32(id));
    }

    static byte[] publicSymbol(PdbContent.Public symbol, SectionTable.Location location) {
        int flags = symbol.function() ? PUBLIC_FUNCTION : 0;
        var fields = new LittleEndianOutput().u32(flags).u32(location.offset()).u16(location.section())
            .cString(symbol.name());
        return record(S_PUB32, fields);
    }
}
