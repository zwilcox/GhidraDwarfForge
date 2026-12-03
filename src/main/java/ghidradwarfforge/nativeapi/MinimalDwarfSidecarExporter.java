package ghidradwarfforge.nativeapi;

import java.io.IOException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

import ghidradwarfforge.UnsignedAddress;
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
 * The installed exporter and these overloads both use {@link DwarfSidecarExporter}.
 */
public final class MinimalDwarfSidecarExporter {
    public static final String PRODUCER_VERSION = DwarfSidecarExporter.PRODUCER_VERSION;

    public record FunctionRange(long address, long size) {
        public FunctionRange {
            UnsignedAddress.endExclusive(address, size);
        }

        public long endExclusive() {
            return address + size; // The constructor checked the exclusive endpoint.
        }

        public boolean contains(long candidate) {
            return Long.compareUnsigned(candidate - address, size) < 0;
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
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException("function name is required");
            }
            if (namespacePath == null || namespacePath.stream().anyMatch(
                    part -> part == null || part.isBlank())) {
                throw new IllegalArgumentException("invalid function namespace path for " + name);
            }
            namespacePath = List.copyOf(namespacePath);
            if (ranges == null || ranges.isEmpty()) {
                throw new IllegalArgumentException("function ranges are required for " + name);
            }
            ranges = List.copyOf(ranges);
            long previousEnd = 0;
            for (FunctionRange range : ranges) {
                if (Long.compareUnsigned(range.address(), previousEnd) < 0) {
                    throw new IllegalArgumentException(
                        "function ranges overlap or are unsorted for " + name);
                }
                previousEnd = range.endExclusive();
            }
            if (ranges.stream().noneMatch(range -> range.contains(address))) {
                throw new IllegalArgumentException(
                    "function entry is outside its body ranges for " + name);
            }
        }

        public String qualifiedDisplayName() {
            return namespacePath.isEmpty() ? name : String.join("::", namespacePath) +
                "::" + name;
        }

        /**
         * Ghidra permits literal delimiters in names. Preserve their spelling,
         * but never silently flatten distinct recorded identities to one name.
         * Same-path/name functions at different addresses remain valid duplicates.
         */
        public static void validateDisplayNames(List<FunctionSymbol> functions) {
            Map<String, FunctionSymbol> identities = new HashMap<>();
            for (FunctionSymbol function : functions) {
                FunctionSymbol previous = identities.putIfAbsent(
                    function.qualifiedDisplayName(), function);
                if (previous != null && (!previous.name().equals(function.name()) ||
                        !previous.namespacePath().equals(function.namespacePath()))) {
                    throw new IllegalArgumentException("ambiguous qualified function display " +
                        "name '" + function.qualifiedDisplayName() + "': namespace " +
                        previous.namespacePath() + " / lexical name '" + previous.name() +
                        "' conflicts with namespace " + function.namespacePath() +
                        " / lexical name '" + function.name() + "'");
                }
            }
        }

        public boolean contiguous() {
            return ranges.size() == 1;
        }

        public boolean usesRangeList() {
            // A contiguous interior entry also needs entry-first intervals for
            // consumers that do not interpret DW_AT_entry_pc.
            return !contiguous() || address != ranges.get(0).address();
        }

        public long size() {
            if (!contiguous()) {
                throw new IllegalStateException("discontiguous function has no single size: " + name);
            }
            return ranges.get(0).size();
        }

        public boolean contains(long candidate) {
            return ranges.stream().anyMatch(range -> range.contains(candidate));
        }
    }

    public record ExportResult(DwarfTarget target, int functionCount,
            List<String> sectionNames, String producer,
            ExportEmission emission) {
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
    }

    public ExportResult export(Path input, Path output, ExportRequest request) throws IOException {
        return exporter.export(input, output, request);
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
     * The export script uses this path when opted-in unwind recovery produces a frame plan.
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
        return exporter.exportFirmware(firmware, output, request);
    }
}
