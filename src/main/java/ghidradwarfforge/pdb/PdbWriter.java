package ghidradwarfforge.pdb;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;

/**
 * Writes PDB files from a {@link PdbContent}.
 *
 * <p>The stream numbers are fixed: 0 is the empty old directory, 1 the PDB info stream,
 * 2 TPI, 3 DBI, 4 IPI, 5 {@code /LinkInfo}, 6 {@code /names}, 7 the globals hash, 8 the
 * publics stream, 9 the symbol records and 10 the section headers. Module streams follow
 * in module order, then the TPI and IPI hash streams when those streams have records, then
 * the frame data stream when there is frame data. A
 * module stream holds the module's symbols, then its line and file checksum subsections. An
 * ownership marker, when a caller supplies one, is always the last stream. The output
 * depends only on the content and the marker.
 */
public final class PdbWriter {
    static final int PDB_STREAM = 1;
    static final int TPI_STREAM = 2;
    static final int DBI_STREAM = 3;
    static final int IPI_STREAM = 4;
    static final int LINK_INFO_STREAM = 5;
    static final int NAMES_STREAM = 6;
    static final int GLOBALS_STREAM = 7;
    static final int PUBLICS_STREAM = 8;
    static final int SYMBOLS_STREAM = 9;
    static final int SECTION_HEADERS_STREAM = 10;
    static final int FIRST_MODULE_STREAM = 11;
    /**
     * The most streams after the module streams: the TPI and IPI hash streams, the frame data
     * stream and an ownership stream.
     */
    static final int TRAILING_STREAMS = 4;
    /** Module streams begin with the C13 signature. */
    static final int MODULE_SIGNATURE_C13 = 4;
    /** The named stream that holds a caller's ownership marker. */
    public static final String OWNERSHIP_STREAM = "/GhidraDwarfForge/ownership";

    private PdbWriter() {
    }

    /** Returns a PDB with the given identity and COFF machine and no sections, modules or symbols. */
    public static byte[] writeEmpty(PdbIdentity identity, int machine) {
        return write(new PdbContent(identity, machine, 0, List.of(), List.of(), List.of()));
    }

    public static byte[] write(PdbContent content) {
        return write(content, () -> false);
    }

    /**
     * Writes the PDB, asking {@code cancelled} before starting, before each module and before
     * assembling the file, so a caller can stop a large export between bounded units of work.
     *
     * @throws CancellationException when {@code cancelled} returns true
     */
    public static byte[] write(PdbContent content, BooleanSupplier cancelled) {
        return write(content, cancelled, null);
    }

    /**
     * Writes the PDB as {@link #write(PdbContent, BooleanSupplier)} does and, when
     * {@code ownership} is not null, adds a copy of it as the named stream
     * {@link #OWNERSHIP_STREAM}. That stream comes after every other stream, so no other stream
     * changes number; its own number varies with the content, so readers find it by name. The
     * writer does not interpret the marker, and an empty one gives an empty stream. A null
     * marker gives exactly the bytes of {@code write(content, cancelled)}.
     *
     * @throws CancellationException when {@code cancelled} returns true
     */
    public static byte[] write(PdbContent content, BooleanSupplier cancelled, byte[] ownership) {
        byte[] marker = ownership == null ? null : ownership.clone();
        checkCancelled(cancelled);
        var types = new TypeTable(content.types(), content.pointerSize());
        var names = new PdbStringTable();
        var table = new SectionTable(content.imageBase(), content.sections());
        var symbols = new LittleEndianOutput();
        List<PublicsStream.Entry> publics = new ArrayList<>();
        for (PdbContent.Public symbol : content.publics()) {
            SectionTable.Location location = table.locate(symbol.address());
            publics.add(new PublicsStream.Entry(symbol.name(), location, symbols.size()));
            symbols.bytes(SymbolRecords.publicSymbol(symbol, location));
        }

        List<GlobalSymbolHash.Entry> globals = new ArrayList<>();
        List<byte[]> moduleStreams = new ArrayList<>();
        List<DbiStream.Module> modules = new ArrayList<>();
        List<DbiStream.Contribution> contributions = new ArrayList<>();
        for (int index = 0; index < content.modules().size(); index++) {
            checkCancelled(cancelled);
            PdbContent.Module module = content.modules().get(index);
            var stream = new LittleEndianOutput().u32(MODULE_SIGNATURE_C13);
            stream.bytes(SymbolRecords.objectName(module.objectName()));
            stream.bytes(SymbolRecords.compile(module.language(), content.machine()));
            stream.bytes(SymbolRecords.buildInfo(types.buildInfo(SymbolRecords.PRODUCER, module.objectName())));
            DbiStream.Contribution first = null;
            for (PdbContent.Procedure procedure : module.procedures()) {
                SectionTable.Location location = table.locate(procedure.address(), procedure.length());
                List<SectionTable.Location> separated = new ArrayList<>();
                for (PdbContent.Range range : procedure.separated()) {
                    SectionTable.Location part = table.locate(range.start(), range.end() - range.start());
                    separated.add(part);
                    contributions.add(new DbiStream.Contribution(part.section(), part.offset(),
                        range.end() - range.start(), content.sections().get(part.section() - 1).characteristics(),
                        index));
                }
                long start = stream.size();
                int type = types.index(procedure.type());
                if (type != TypeTable.T_NOTYPE) {
                    types.functionId(procedure.name(), procedure.type(), type);
                }
                stream.bytes(SymbolRecords.procedure(procedure, type, location, separated, start,
                    body -> LocalRecords.encode(procedure, content.machine(), types, table, start, body)));
                globals.add(new GlobalSymbolHash.Entry(procedure.name(), symbols.size()));
                symbols.bytes(SymbolRecords.procedureReference(procedure, start, index + 1));
                var contribution = new DbiStream.Contribution(location.section(), location.offset(), procedure.length(),
                    content.sections().get(location.section() - 1).characteristics(), index);
                contributions.add(contribution);
                if (first == null) {
                    first = contribution;
                }
            }
            for (PdbContent.Data data : module.data()) {
                byte[] record = SymbolRecords.data(data, types.index(data.type()), table.locate(data.address()));
                if (!data.global()) {
                    stream.bytes(record);
                }
                globals.add(new GlobalSymbolHash.Entry(data.name(), symbols.size()));
                symbols.bytes(record);
            }
            int symbolBytes = stream.size();
            byte[] lines = LineRecords.encode(module, table, names);
            moduleStreams.add(stream.bytes(lines).u32(0).toByteArray());
            modules.add(new DbiStream.Module(module.name(), module.objectName(), FIRST_MODULE_STREAM + index,
                symbolBytes, lines.length, module.files().stream().map(PdbContent.SourceFile::name).toList(), first));
        }

        for (TypeTable.Udt udt : types.udts()) {
            globals.add(new GlobalSymbolHash.Entry(udt.name(), symbols.size()));
            symbols.bytes(SymbolRecords.userDefinedType(udt));
        }

        byte[] frameData = FrameDataRecords.encode(content.frames(), content.imageBase(), names);

        checkCancelled(cancelled);
        int nextStream = FIRST_MODULE_STREAM + moduleStreams.size();
        List<byte[]> hashStreams = new ArrayList<>();
        TypeStream.Encoded tpi = TypeStream.encode(types.typeRecords(), nextStream);
        if (tpi.hashes() != null) {
            hashStreams.add(tpi.hashes());
        }
        TypeStream.Encoded ipi = TypeStream.encode(types.idRecords(), nextStream + hashStreams.size());
        if (ipi.hashes() != null) {
            hashStreams.add(ipi.hashes());
        }
        var sectionHeaders = new LittleEndianOutput();
        content.sections().forEach(section -> sectionHeaders.bytes(section.header()));
        List<byte[]> trailing = new ArrayList<>(hashStreams);
        int frameDataStream = DbiStream.NO_STREAM;
        if (frameData.length != 0) {
            frameDataStream = FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size();
            trailing.add(frameData);
        }
        var named = new NamedStreamMap().put("/LinkInfo", LINK_INFO_STREAM).put("/names", NAMES_STREAM);
        if (marker != null) {
            named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size());
        }
        var streams = new DbiStream.Streams(GLOBALS_STREAM, PUBLICS_STREAM, SYMBOLS_STREAM, SECTION_HEADERS_STREAM,
            frameDataStream);
        List<byte[]> all = new ArrayList<>(List.of(new byte[0], PdbStreams.info(content.identity(), named),
            tpi.stream(),
            DbiStream.encode(content.identity(), content.machine(), content.sections(), modules, contributions,
                streams),
            ipi.stream(), new byte[0], names.encode(), GlobalSymbolHash.encode(globals),
            PublicsStream.encode(publics), symbols.toByteArray(), sectionHeaders.toByteArray()));
        all.addAll(moduleStreams);
        all.addAll(trailing);
        if (marker != null) {
            all.add(marker);
        }
        return MsfWriter.write(all);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("PDB writing was cancelled");
        }
    }
}
