package ghidradwarfforge.nativeapi;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.annotations.SyntheticConstant;
import ghidradwarfforge.annotations.SyntheticConstants;
import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.dwarf.Dwarf5LineTable;
import ghidradwarfforge.dwarf.DwarfSidecarExporter;
import ghidradwarfforge.elf.ElfFunctionModeCue;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.types.ProgramTypeModel;

/**
 * Compatibility API for scripts using the original exporter name and its public model records.
 * The installed exporter and these overloads both use {@link DwarfSidecarExporter}. These
 * records convert to the internal model at this boundary, so no other package depends on
 * this one.
 */
public final class MinimalDwarfSidecarExporter {
    public static final String PRODUCER_VERSION = DwarfSidecarExporter.PRODUCER_VERSION;

    public record FunctionRange(long address, long size) {
        public FunctionRange {
            internal(address, size);
        }

        public long endExclusive() {
            return internal().endExclusive();
        }

        public boolean contains(long candidate) {
            return internal().contains(candidate);
        }

        /** Converts a range recovered by the extension's internal extractors. */
        public static FunctionRange of(ghidradwarfforge.model.FunctionRange range) {
            return new FunctionRange(range.address(), range.size());
        }

        ghidradwarfforge.model.FunctionRange internal() {
            return internal(address, size);
        }

        private static ghidradwarfforge.model.FunctionRange internal(long address, long size) {
            return new ghidradwarfforge.model.FunctionRange(address, size);
        }
    }

    /**
     * Address is the true entry; body ranges stay sorted by address. The lexical
     * name remains the source/signature/location key. A recorded plain namespace
     * path supplies an analyst-facing display name, not original C++ identity.
     */
    public record FunctionSymbol(String name, long address, List<FunctionRange> ranges,
            List<String> namespacePath) {
        public FunctionSymbol(String name, long address, long size) {
            this(name, address, List.of(new FunctionRange(address, size)), List.of());
        }

        public FunctionSymbol(String name, long address, List<FunctionRange> ranges) {
            this(name, address, ranges, List.of());
        }

        public FunctionSymbol {
            // The internal model applies the same checks in the same order.
            namespacePath = internal(name, address, ranges, namespacePath).namespacePath();
            ranges = List.copyOf(ranges);
        }

        public String qualifiedDisplayName() {
            return internal().qualifiedDisplayName();
        }

        /**
         * Ghidra permits literal delimiters in names. Preserve their spelling,
         * but never silently flatten distinct recorded identities to one name.
         * Same-path/name functions at different addresses remain valid duplicates.
         */
        public static void validateDisplayNames(List<FunctionSymbol> functions) {
            ghidradwarfforge.model.FunctionSymbol.validateDisplayNames(internal(functions));
        }

        public boolean contiguous() {
            return internal().contiguous();
        }

        public boolean usesRangeList() {
            return internal().usesRangeList();
        }

        public long size() {
            return internal().size();
        }

        public boolean contains(long candidate) {
            return internal().contains(candidate);
        }

        /** Converts a function recovered by the extension's internal extractors, such as GhidraFunctionSymbols. */
        public static FunctionSymbol of(ghidradwarfforge.model.FunctionSymbol function) {
            return new FunctionSymbol(function.name(), function.address(),
                function.ranges().stream().map(FunctionRange::of).toList(), function.namespacePath());
        }

        /** Converts functions recovered by the extension's internal extractors, preserving their order. */
        public static List<FunctionSymbol> of(List<ghidradwarfforge.model.FunctionSymbol> functions) {
            return functions.stream().map(FunctionSymbol::of).toList();
        }

        ghidradwarfforge.model.FunctionSymbol internal() {
            return internal(name, address, ranges, namespacePath);
        }

        static List<ghidradwarfforge.model.FunctionSymbol> internal(List<FunctionSymbol> functions) {
            return functions.stream().map(FunctionSymbol::internal).toList();
        }

        private static ghidradwarfforge.model.FunctionSymbol internal(String name, long address,
                List<FunctionRange> ranges, List<String> namespacePath) {
            // Null lists and elements reach the model unchanged, so its diagnostics match.
            List<ghidradwarfforge.model.FunctionRange> body = null;
            if (ranges != null) {
                body = new java.util.ArrayList<>(ranges.size());
                for (FunctionRange range : ranges) body.add(range == null ? null : range.internal());
            }
            return new ghidradwarfforge.model.FunctionSymbol(name, address, body, namespacePath);
        }
    }

    public record ExportResult(DwarfTarget target, int functionCount,
            List<String> sectionNames, String producer,
            ExportEmission emission) {
        static ExportResult of(ghidradwarfforge.dwarf.ExportResult result) {
            return new ExportResult(DwarfTarget.of(result.target()), result.functionCount(),
                result.sectionNames(), result.producer(), result.emission());
        }
    }

    private final DwarfSidecarExporter exporter;

    public MinimalDwarfSidecarExporter() {
        this(ghidradwarfforge.elf.DebugSectionCompression.NONE);
    }

    public MinimalDwarfSidecarExporter(ghidradwarfforge.elf.DebugSectionCompression compression) {
        this(compression, Map.of());
    }

    public MinimalDwarfSidecarExporter(ghidradwarfforge.elf.DebugSectionCompression compression,
            Map<String, String> formatterAliases) {
        this(compression, formatterAliases, null);
    }

    /** Optional file presentation; all type and address evidence retains its original identity. */
    public MinimalDwarfSidecarExporter(ghidradwarfforge.elf.DebugSectionCompression compression,
            Map<String, String> formatterAliases, Dwarf5LineTable.FileLayout sourceFiles) {
        this(compression, formatterAliases, sourceFiles, ghidradwarfforge.calls.CallSitePlan.EMPTY);
    }

    /** Use the call-site plan recovered for the selected program. Constructors without one emit no call sites. */
    public MinimalDwarfSidecarExporter(ghidradwarfforge.elf.DebugSectionCompression compression,
            Map<String, String> formatterAliases, Dwarf5LineTable.FileLayout sourceFiles,
            ghidradwarfforge.calls.CallSitePlan callSites) {
        exporter = new DwarfSidecarExporter(compression, formatterAliases, sourceFiles, callSites);
    }

    /** Inputs used to emit a single staged sidecar. The destination is chosen by its publisher. */
    public record ExportRequest(List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel, String sourceFileName,
            BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues, List<ElfFunctionAlias> aliases,
            List<ElfFunctionModeCue> aliasModeCues, List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            SyntheticConstants syntheticConstants, java.util.function.Consumer<String> diagnostic,
            ghidradwarfforge.unwind.CallFramePlan framePlan) {
        public ExportRequest {
            Objects.requireNonNull(cancelled, "cancelled");
            Objects.requireNonNull(diagnostic, "diagnostic");
            functions = List.copyOf(functions);
            modeCues = List.copyOf(modeCues);
            aliases = List.copyOf(aliases);
            aliasModeCues = List.copyOf(aliasModeCues);
            sectionModes = List.copyOf(sectionModes);
        }

        ghidradwarfforge.export.ExportRequest internal() {
            return new ghidradwarfforge.export.ExportRequest(FunctionSymbol.internal(functions),
                syntheticSource, typeModel, sourceFileName, syntheticConstants);
        }

        ghidradwarfforge.elf.ElfExportOptions elfOptions() {
            return new ghidradwarfforge.elf.ElfExportOptions(modeCues, aliases, aliasModeCues, sectionModes, framePlan);
        }

        ghidradwarfforge.export.ExportControl control() {
            return new ghidradwarfforge.export.ExportControl(cancelled, diagnostic);
        }
    }

    public ExportResult export(Path input, Path output, ExportRequest request) throws IOException {
        return ExportResult.of(exporter.export(input, output, request.internal(), request.elfOptions(), request.control()));
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions) throws IOException {
        return export(input, output, functions, null, null);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource) throws IOException {
        return export(input, output, functions,
            syntheticSource, null);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel)
            throws IOException {
        return export(input, output, functions,
            syntheticSource, typeModel,
            output.getFileName() + ".c");
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName) throws IOException {
        return export(input, output, functions,
            syntheticSource, typeModel, sourceFileName, () -> false);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled) throws IOException {
        return export(input, output, functions,
            syntheticSource, typeModel, sourceFileName, cancelled, List.of(), ignored -> { });
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, List.of(), diagnostic);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, aliases, List.of(), diagnostic);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues, List.of(), diagnostic);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues, sectionModes,
            List.of(), diagnostic);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            List<SyntheticConstant> constants, java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues, sectionModes,
            new SyntheticConstants(constants, Set.of()), diagnostic);
    }

    public ExportResult export(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            SyntheticConstants syntheticConstants, java.util.function.Consumer<String> diagnostic) throws IOException {
        return export(input, output, new ExportRequest(functions,
            syntheticSource, typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues,
            sectionModes, syntheticConstants, diagnostic, null));
    }

    /**
     * Explicit internal integration path for already proved frame rules. The caller
     * must bind the plan to its Ghidra/input evidence and guard staged publication.
     * Only tests call it. The export script passes its frame plan to DwarfSidecarExporter directly.
     */
    public ExportResult exportWithFrames(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            java.util.function.Consumer<String> diagnostic, ghidradwarfforge.unwind.CallFramePlan framePlan) throws IOException {
        return exportWithFrames(input, output, functions, syntheticSource,
            typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues, sectionModes,
            new SyntheticConstants(List.of(), Set.of()), diagnostic, framePlan);
    }

    /** Retains analyst constants when adding independently recovered frame rules. */
    public ExportResult exportWithFrames(Path input, Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            SyntheticConstants syntheticConstants, java.util.function.Consumer<String> diagnostic,
            ghidradwarfforge.unwind.CallFramePlan framePlan) throws IOException {
        Objects.requireNonNull(framePlan, "proved frame plan");
        return export(input, output, new ExportRequest(functions,
            syntheticSource, typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues,
            sectionModes, syntheticConstants, diagnostic, framePlan));
    }

    /**
     * Compatibility overload for callers that supply the firmware export arguments individually.
     * New callers can pass the same settings in an {@link ExportRequest}.
     */
    public ExportResult exportFirmware(ghidradwarfforge.firmware.FirmwareExportImage firmware,
            Path output, List<FunctionSymbol> functions,
            SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            String sourceFileName, BooleanSupplier cancelled, List<ElfFunctionModeCue> modeCues,
            List<ElfFunctionAlias> aliases, List<ElfFunctionModeCue> aliasModeCues,
            List<ghidradwarfforge.elf.Arm32SectionModes.Evidence> sectionModes,
            SyntheticConstants syntheticConstants, java.util.function.Consumer<String> diagnostic,
            ghidradwarfforge.unwind.CallFramePlan framePlan) throws IOException {
        return exportFirmware(firmware, output, new ExportRequest(functions,
            syntheticSource, typeModel, sourceFileName, cancelled, modeCues, aliases, aliasModeCues,
            sectionModes, syntheticConstants, diagnostic, framePlan));
    }

    /**
     * Produce DWARF from a private firmware byte witness and synthetic allocation metadata.
     * The caller owns the image, supplies a staging output, and publishes the provenance
     * manifest with the output pair after final consistency checks.
     */
    public ExportResult exportFirmware(ghidradwarfforge.firmware.FirmwareExportImage firmware,
            Path output, ExportRequest request) throws IOException {
        return ExportResult.of(exporter.exportFirmware(firmware, output, request.internal(), request.elfOptions(), request.control()));
    }
}
