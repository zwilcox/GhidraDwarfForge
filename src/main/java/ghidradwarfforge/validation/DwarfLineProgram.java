package ghidradwarfforge.validation;

import java.io.IOException;
import java.math.BigInteger;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Verify source file indices, instruction boundaries and monotonically addressed line sequences. */
final class DwarfLineProgram {
    private record Key(long offset, int width) {}
    private record Context(Key table, int unitVersion, int offsetWidth, long stringBase, boolean hasUnitFile) {}
    record Table(int version, long files, BigInteger clearedEnd) {
        boolean contains(long file) {
            return version < 5 ? file >= 1 && file <= files : file >= 0 && file < files;
        }
    }
    private record Format(int content, DwarfAbbreviations.Attribute attribute) {}
    private final Map<Context, Table> verified = new HashMap<>();
    private final Set<Key> counted = new HashSet<>();
    private final Set<Long> referenced = new HashSet<>();
    private long rows;
    private final DwarfAddressSpace code;
    private final DwarfIndexedTables tables;
    private final DwarfBudget budget;
    private final boolean allowClearedZero;
    private final boolean exported;

    DwarfLineProgram(DwarfAddressSpace code, DwarfIndexedTables tables, DwarfUnits.Mode mode) {
        this(code, tables, mode, DwarfBudget.unlimited());
    }

    DwarfLineProgram(DwarfAddressSpace code, DwarfIndexedTables tables, DwarfUnits.Mode mode, DwarfBudget budget) {
        this.code = code;
        this.tables = tables;
        this.budget = budget;
        this.allowClearedZero = mode.allowsClearedZero(code);
        this.exported = mode == DwarfUnits.Mode.EXPORT;
    }

    long rows() { return rows; }

    Table verify(long offset, DwarfUnitHeader unit, boolean hasUnitFile, long stringBase) throws IOException {
        var key = new Key(offset, unit.addressWidth());
        var context = new Context(key, unit.version(), unit.offsetWidth(), stringBase, hasUnitFile);
        var cached = verified.get(context);
        if (cached != null) return cached;
        var contribution = tables.section(".debug_line").at(offset).contribution();
        var body = contribution.body();
        // Units that differ only in their context run the whole program again. Each opcode takes a byte.
        budget.spend(body.remaining());
        int version = (int)body.integer(2);
        body.require(version >= 2 && version <= 5, "unsupported line program version");
        body.require(!exported || version == 5, "exported line program is not DWARF 5");
        int width = unit.addressWidth();
        if (version == 5) {
            body.require(body.u8() == width, "line table address size differs from unit");
            body.require(body.u8() == 0, "segmented line addresses unsupported");
        }
        var header = body.take(body.integer(contribution.offsetWidth()));
        int minimum = header.u8();
        int maxOps = version >= 4 ? header.u8() : 1;
        header.require(minimum > 0 && maxOps > 0, "invalid instruction length or maximum operations");
        header.skip(2); // default_is_stmt and line_base do not affect addresses or file indices
        int lineRange = header.u8(), opcodeBase = header.u8();
        header.require(lineRange > 0 && opcodeBase > 0, "invalid line range or opcode base");
        int[] operands = new int[opcodeBase];
        for (int op = 1; op < opcodeBase; op++) operands[op] = header.u8();
        long directories = 0;
        long files;
        if (version < 5) {
            while (header.string()) directories++;
            files = 0;
            while (header.string()) {
                legacyFile(header, directories);
                files++;
            }
        }
        else {
            directories = names(header, unit, contribution.offsetWidth(), stringBase, -1);
            files = names(header, unit, contribution.offsetWidth(), stringBase, directories);
        }
        var state = new State(width, minimum, maxOps, files, version, hasUnitFile);
        while (body.remaining() > 0) {
            int op = body.u8();
            if (op >= opcodeBase) {
                state.advance(BigInteger.valueOf((op - opcodeBase) / lineRange));
                state.row(false);
            }
            else switch (op) {
                case 0 -> {
                    var extended = body.take(body.leb(false));
                    switch (extended.u8()) {
                        case 1 -> state.row(true);
                        case 2 -> state.setAddress(extended.codeAddress(width));
                        case 3 -> {
                            if (version < 5) {
                                extended.string();
                                legacyFile(extended, directories);
                                state.files++;
                            }
                        }
                        case 4 -> extended.leb(false);
                        default -> { /* Unrecognized extended opcodes are length-delimited. */ }
                    }
                }
                case 1 -> state.row(false);
                case 2 -> state.advance(DwarfAddressSpace.unsigned(body.leb(false)));
                case 3 -> body.leb(true);
                case 4 -> state.file = body.leb(false);
                case 5, 12 -> body.leb(false);
                case 6, 7, 10, 11 -> { /* Set flags only. */ }
                case 8 -> state.advance(BigInteger.valueOf((255 - opcodeBase) / lineRange));
                case 9 -> state.fixed(body.integer(2));
                default -> {
                    for (int i = 0; i < operands[op]; i++) body.leb(false);
                }
            }
        }
        body.require(state.previous == null, "final row is missing DW_LNE_end_sequence");
        var table = new Table(version, state.files, state.clearedEnd);
        verified.put(context, table);
        referenced.add(offset);
        if (counted.add(key)) rows += state.rows;
        return table;
    }

    /** An exported sidecar holds only line tables its units reference, so every one has been decoded. */
    void requireReferenced() throws IOException {
        for (var part : tables.section(".debug_line").fragments()) {
            while (part.remaining() > 0) {
                part.require(referenced.contains((long)part.position()), "line table is not referenced by a compilation unit");
                part.contribution();
            }
        }
    }

    private long names(DwarfInput header, DwarfUnitHeader unit, int offsetWidth, long stringBase, long directories) throws IOException {
        var formats = new Format[header.u8()];
        int paths = 0;
        for (int i = 0; i < formats.length; i++) {
            int content = header.code(), form = header.code();
            if (content == 1) paths++;
            formats[i] = new Format(content, new DwarfAbbreviations.Attribute(content, form, 0));
        }
        long count = header.leb(false);
        header.require(count >= 0 && count <= header.remaining(), "line directory or file count exceeds header");
        // Entries whose forms take no bytes still cost a visit each.
        budget.spend(count * formats.length);
        header.require(paths == 1 || (count == 0 && paths == 0), "line table requires exactly one path format");
        for (long i = 0; i < count; i++) {
            for (var format : formats) {
                var value = DwarfValue.read(header, format.attribute(), 5, unit.addressWidth(), offsetWidth);
                if (format.content() == 1) {
                    header.require(value.form() == DwarfValue.STRING || value.form() == DwarfValue.STRP ||
                        value.form() == DwarfValue.LINE_STRP || value.indexedString(), "invalid line table path form");
                    tables.string(unit, value, stringBase);
                }
                else if (directories >= 0 && format.content() == 2) { // DW_LNCT_directory_index
                    header.require(value.form() == DwarfValue.DATA1 || value.form() == DwarfValue.DATA2 ||
                        value.form() == DwarfValue.UDATA, "invalid directory index form");
                    header.require(value.value() >= 0 && value.value() < directories, "file references absent directory");
                }
            }
        }
        return count;
    }

    private static void legacyFile(DwarfInput input, long directories) throws IOException {
        long index = input.leb(false);
        // Before DWARF 5, zero selects the compilation directory and external entries start at one.
        input.require(index >= 0 && index <= directories, "file references absent directory");
        input.leb(false); // modification time
        input.leb(false); // file size
    }

    private final class State {
        final BigInteger limit, minimum, maxOps;
        final int version;
        final boolean hasUnitFile;
        long files, file = 1, rows;
        BigInteger address = BigInteger.ZERO, opIndex = BigInteger.ZERO;
        BigInteger first, previous;
        boolean discarded;
        boolean clearedSequence;
        BigInteger clearedEnd = BigInteger.ZERO;
        int section;

        State(int width, int minimum, int maxOps, long files, int version, boolean hasUnitFile) {
            this.limit = BigInteger.ONE.shiftLeft(width * 8);
            this.minimum = BigInteger.valueOf(minimum);
            this.maxOps = BigInteger.valueOf(maxOps);
            this.files = files;
            this.version = version;
            this.hasUnitFile = hasUnitFile;
        }

        void setAddress(DwarfCodeAddress selected) throws IOException {
            BigInteger value = selected.offset();
            boolean live = code.containsCode(selected.section(), value, value, false);
            if (previous != null && selected.section() != section) throw new IOException("line sequence changes ELF sections");
            clearedSequence = allowClearedZero && selected.section() == 0 && value.signum() == 0 && previous == null;
            if (previous != null && value.compareTo(previous) < 0 && live) {
                throw new IOException("line address decreases within a sequence");
            }
            discarded = !clearedSequence && !live && (value.compareTo(address) < 0 || value.compareTo(limit.subtract(BigInteger.TWO)) >= 0);
            if (discarded && exported) throw new IOException("exported line program selects a discarded line address");
            if (!discarded) {
                section = selected.section();
                address = value;
                opIndex = BigInteger.ZERO;
            }
        }

        void advance(BigInteger operations) throws IOException {
            if (discarded) return;
            var advance = opIndex.add(operations).divideAndRemainder(maxOps);
            address = address.add(minimum.multiply(advance[0]));
            opIndex = advance[1];
            checkLimit();
        }

        void fixed(long bytes) throws IOException {
            if (discarded) return;
            address = address.add(BigInteger.valueOf(bytes));
            opIndex = BigInteger.ZERO;
            checkLimit();
        }

        void checkLimit() throws IOException {
            if (address.compareTo(limit) > 0) throw new IOException("line address outside a valid address range");
        }

        void row(boolean end) throws IOException {
            if (!discarded) {
                if (previous != null && address.compareTo(previous) < 0) throw new IOException("line address decreases within a sequence");
                if (!end) {
                    boolean valid = version == 5 ? file >= 0 && file < files :
                        (file == 0 && hasUnitFile) || (file > 0 && file <= files);
                    if (!valid) throw new IOException("line row references absent file");
                    if (first == null) first = address;
                    previous = address;
                }
                if (clearedSequence && first != null) {
                    // The CU must supply a discarded function covering this whole sequence.
                    clearedEnd = clearedEnd.max(address.max(BigInteger.ONE));
                }
                else if (first != null && !code.containsCode(section, first, address, false)) {
                    throw new IOException("line sequence outside a valid .text range");
                }
                if (!clearedSequence) rows++;
            }
            if (end) {
                section = 0;
                first = null;
                previous = null;
                address = BigInteger.ZERO;
                opIndex = BigInteger.ZERO;
                file = 1;
                discarded = false;
                clearedSequence = false;
            }
        }
    }
}
