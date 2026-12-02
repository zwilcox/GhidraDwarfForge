package ghidradwarfforge.nativeapi;

import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_INHERITANCE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_ACCESSIBILITY;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CONTAINING_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_VIRTUALITY;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_VTABLE_ELEM_LOCATION;

import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_CALL_SITE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_CALL_SITE_PARAMETER;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_ALL_CALLS;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_ALL_TAIL_CALLS;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_PC;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_RETURN_PC;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_ORIGIN;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_VALUE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALL_TAIL_CALL;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_HIGH_PC;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_LANGUAGE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_LOW_PC;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_ENTRY_PC;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_STMT_LIST;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_RANGES;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_LEXICAL_BLOCK;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_LOCATION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_DECL_FILE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_DECL_LINE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_DECLARATION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_ARTIFICIAL;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_OBJECT_POINTER;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_BIT_SIZE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_BYTE_SIZE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CALLING_CONVENTION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_CONST_VALUE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_COUNT;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_DATA_BIT_OFFSET;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_DATA_MEMBER_LOCATION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_ENCODING;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_EXTERNAL;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_NORETURN;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_NAME;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_COMP_DIR;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_PRODUCER;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_PROTOTYPED;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_SPECIFICATION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_IMPORT;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_AT_TRAMPOLINE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_IMPORTED_DECLARATION;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_LANG_C11;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_SUBPROGRAM;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_ARRAY_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_ATOMIC_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_BASE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_CONST_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_ENUMERATION_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_ENUMERATOR;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_FORMAL_PARAMETER;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_MEMBER;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_NAMESPACE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_POINTER_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_REFERENCE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_RESTRICT_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_RVALUE_REFERENCE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_STRUCTURE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_SUBRANGE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_SUBROUTINE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_TYPEDEF;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_UNION_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_UNSPECIFIED_PARAMETERS;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_UNSPECIFIED_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_VOLATILE_TYPE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_TAG_VARIABLE;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_ADDRESS;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_BOOLEAN;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_FLOAT;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_SIGNED;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_SIGNED_CHAR;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_UNSIGNED;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_UNSIGNED_CHAR;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_ATE_UTF;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_CC_NORMAL;
import static ghidradwarfforge.nativeapi.DwarfConstants.DW_CC_NOCALL;

import java.io.IOException;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;


import ghidradwarfforge.UnsignedAddress;
import ghidradwarfforge.elf.ElfImage;
import ghidradwarfforge.annotations.SyntheticConstant;
import ghidradwarfforge.annotations.SyntheticConstants;
import ghidradwarfforge.coverage.ExportEmission;
import ghidradwarfforge.coverage.ExportEmission.ExpressionLocation;
import ghidradwarfforge.coverage.ExportEmission.FunctionEmission;
import ghidradwarfforge.coverage.ExportEmission.Kind;
import ghidradwarfforge.coverage.ExportEmission.ListLocation;
import ghidradwarfforge.coverage.ExportEmission.Location;
import ghidradwarfforge.coverage.ExportEmission.NoLocation;
import ghidradwarfforge.coverage.ExportEmission.VariableEmission;
import ghidradwarfforge.elf.MatchedElfSidecarWriter;
import ghidradwarfforge.elf.ElfFunctionModeCue;
import ghidradwarfforge.elf.ElfLocalFunctionSymbol;
import ghidradwarfforge.elf.ElfFunctionAlias;
import ghidradwarfforge.dwarf.DwarfCompilationUnit;
import ghidradwarfforge.dwarf.DwarfCompilationUnit.Die;
import ghidradwarfforge.dwarf.Dwarf5LineTable;
import ghidradwarfforge.dwarf.Dwarf5LocationLists;
import ghidradwarfforge.dwarf.Dwarf5RangeLists;
import ghidradwarfforge.dwarf.DwarfAddressRanges;
import ghidradwarfforge.dwarf.DwarfLocationExpression;
import ghidradwarfforge.dwarf.DwarfLocationExpression.AddressOperation;
import ghidradwarfforge.dwarf.DwarfLocationExpression.Expression;
import ghidradwarfforge.locations.VariableStorageModel.VariableKind;
import ghidradwarfforge.locations.VariableStorageModel.VariableLocation;
import ghidradwarfforge.output.FileSystemPaths;
import ghidradwarfforge.performance.ExportPhase;
import ghidradwarfforge.source.SyntheticSourceFile;
import ghidradwarfforge.source.FunctionStaticPolicy;
import ghidradwarfforge.source.SyntheticSourceFile.FunctionLines;
import ghidradwarfforge.types.ProgramTypeModel;
import ghidradwarfforge.types.ClassScopeModel;
import ghidradwarfforge.types.GlobalScopeNames;
import ghidradwarfforge.types.TypeGraph;
import ghidradwarfforge.types.TypeGraph.AggregateType;
import ghidradwarfforge.types.TypeGraph.ArrayType;
import ghidradwarfforge.types.TypeGraph.BaseType;
import ghidradwarfforge.types.TypeGraph.EnumType;
import ghidradwarfforge.types.TypeGraph.IndirectionType;
import ghidradwarfforge.types.TypeGraph.OpaqueType;
import ghidradwarfforge.types.TypeGraph.QualifiedType;
import ghidradwarfforge.types.TypeGraph.SubroutineType;
import ghidradwarfforge.types.TypeGraph.TypeNode;
import ghidradwarfforge.types.TypeGraph.TypeRef;
import ghidradwarfforge.types.TypeGraph.TypedefType;
import ghidradwarfforge.types.TypeGraph.VoidType;

/**
 * Production milestone: one DWARF 5 CU containing named, contiguous
 * subprograms, an optional synthetic-source line table, and an optional
 * canonical type/signature graph, discontiguous range lists, defined
 * memory-backed globals, stable variable locations, and DWARF 5 location lists
 * supplied by the canonical model. Ghidra storage extraction remains separate.
 */
public final class MinimalDwarfSidecarExporter {
    public static final String PRODUCER_VERSION = "GhidraDwarfForge Java DWARF 5";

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

    private record ProductionResult(Map<String, byte[]> sections,
            ExportEmission emission) {
    }

    private record AllocatedType(Die primary, List<Die> related) {
    }

    private record VariableKey(long functionAddress, VariableKind kind, String name) {
    }

    private final ghidradwarfforge.elf.DebugSectionCompression compression;
    private final Map<String, String> formatterAliases;
    private final Dwarf5LineTable.FileLayout sourceFiles;
    private final ghidradwarfforge.calls.CallSitePlan callSites;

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
        this.compression = Objects.requireNonNull(compression, "compression");
        this.sourceFiles = sourceFiles;
        this.callSites = Objects.requireNonNull(callSites, "callSites");
        this.formatterAliases = java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(formatterAliases));
        if (formatterAliases.values().stream().anyMatch(name -> !name.matches("__forge_formatter_[0-9a-f]{64}")) ||
                new java.util.HashSet<>(formatterAliases.values()).size() != formatterAliases.size()) {
            throw new IllegalArgumentException("invalid formatter type witness names");
        }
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
        return exportInternal(input, output, request, null);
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
        Objects.requireNonNull(firmware, "explicit firmware image");
        firmware.requireSafeOutput(output);
        firmware.requireInputsUnchanged(request.cancelled());
        var result = exportInternal(firmware.witnessPath(), output, request, firmware);
        firmware.requireInputsUnchanged(request.cancelled());
        return result;
    }

    private ExportResult exportInternal(Path input, Path output, ExportRequest request,
            ghidradwarfforge.firmware.FirmwareExportImage firmware) throws IOException {
        var cancelled = request.cancelled();
        var diagnostic = request.diagnostic();
        var typeModel = request.typeModel();
        var syntheticSource = request.syntheticSource();
        var aliases = request.aliases();
        var framePlan = request.framePlan();
        var syntheticConstants = request.syntheticConstants();
        var constants = syntheticConstants.values();
        var constantNames = new java.util.HashSet<String>();
        for (var constant : constants) {
            checkCancelled(cancelled);
            if (!constantNames.add(constant.name())) throw new IllegalArgumentException("duplicate synthetic constant name");
        }
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("DWARF export cancelled");
        }
        Path source = requireFile(input, firmware == null ? "input ELF" : "private firmware byte witness");
        if (request.functions().isEmpty()) {
            throw new IllegalArgumentException("at least one function is required");
        }
        List<FunctionSymbol> ordered = new ArrayList<>(request.functions());
        ordered.sort(Comparator.comparing(FunctionSymbol::address, Long::compareUnsigned)
            .thenComparing(FunctionSymbol::name));
        FunctionSymbol.validateDisplayNames(ordered);
        Path destination = FileSystemPaths.resolveLeaf(output, "DWARF sidecar path");

        ElfImage elf = ElfImage.readForExport(source);
        DwarfTarget target = DwarfTarget.fromElf(elf);
        if (typeModel != null && typeModel.classScopes().inheritance().abi() !=
                ghidradwarfforge.targets.CxxAbiProfile.UNSPECIFIED) {
            typeModel.classScopes().inheritance().abi().requireTarget(elf.machine(), target.addressBytes(), elf.byteOrder());
        }
        if (framePlan != null && (framePlan.addressBytes() != target.addressBytes() || framePlan.order() != elf.byteOrder())) {
            throw new IllegalArgumentException("frame plan target layout differs from original ELF");
        }
        typeModel = target.applyCallRestrictions(elf, typeModel, cancelled, diagnostic);
        var vtableReserved = new java.util.HashSet<>(constantNames);
        vtableReserved.addAll(formatterAliases.values());
        for (var function : ordered) vtableReserved.add(function.qualifiedDisplayName());
        for (var alias : aliases) vtableReserved.add(alias.name());
        var vtables = ghidradwarfforge.elf.VtableSymbols.plan(elf, typeModel, vtableReserved, cancelled, diagnostic);
        typeModel = vtables.types();
        Map<Integer, String> constantTypeNames = new java.util.TreeMap<>();
        if (!constants.isEmpty()) {
            var namesModel = typeModel == null ? new ProgramTypeModel(new TypeGraph(List.of()), List.of(), List.of()) : typeModel;
            var reserved = ghidradwarfforge.elf.EquateNameReservations.read(elf, namesModel, ordered, aliases,
                cancelled, diagnostic).withNames(syntheticConstants.reservedNames(), cancelled);
            for (var constant : constants) {
                checkCancelled(cancelled);
                if (reserved.test(constant.name())) throw new IllegalArgumentException("synthetic constant shadows a real name");
                constantTypeNames.put(constant.bits() * 2 + (constant.signed() ? 1 : 0), "");
            }
            for (int key : constantTypeNames.keySet()) {
                String base = "forge_equate_type_" + (key % 2 == 1 ? "s" : "u") + key / 2;
                String name = base;
                long suffix = 0;
                long bound = Math.addExact(reserved.size(), constantNames.size());
                while (reserved.test(name) || constantNames.contains(name)) {
                    checkCancelled(cancelled);
                    if (++suffix > bound) throw new IllegalArgumentException("incomplete constant type name bound");
                    name = base + "_" + suffix;
                }
                constantNames.add(name);
                constantTypeNames.put(key, name);
            }
        }
        List<ElfLocalFunctionSymbol> modeSymbols = target.planFunctionModeSymbols(
            elf, request.modeCues(), ordered, cancelled, diagnostic);
        List<ghidradwarfforge.elf.ElfLocalSymbol> supplemental = new ArrayList<>(modeSymbols);
        supplemental.addAll(vtables.symbols());
        var plannedAliases = target.planFunctionAliases(elf, aliases, ordered, modeSymbols,
            request.aliasModeCues(), cancelled, diagnostic);
        supplemental.addAll(plannedAliases);
        var reservedFunctions = new ArrayList<>(modeSymbols);
        reservedFunctions.addAll(plannedAliases);
        supplemental.addAll(ghidradwarfforge.elf.Arm32SectionModes.plan(
            elf, request.sectionModes(), reservedFunctions, cancelled, diagnostic));
        callSites.validate(ordered, typeModel, target.addressBytes());
        var originReserved = new java.util.HashSet<>(constantNames);
        originReserved.addAll(formatterAliases.values());
        for (var symbol : supplemental) originReserved.add(symbol.name());
        var originSymbols = target.planCallOriginSymbols(elf, callSites, ordered, typeModel, aliases,
            originReserved, cancelled, diagnostic);
        supplemental.addAll(originSymbols);
        var acceptedAliasNames = plannedAliases.stream().map(ElfLocalFunctionSymbol::name)
            .collect(java.util.stream.Collectors.toSet());
        var relatedAliases = aliases.stream().filter(alias -> acceptedAliasNames.contains(alias.name()))
            .distinct().sorted(Comparator.comparing(ElfFunctionAlias::name)).toList();
        var globalReservedNames = new ArrayList<String>();
        for (var function : ordered) globalReservedNames.add(function.qualifiedDisplayName());
        for (var alias : plannedAliases) globalReservedNames.add(alias.name());
        if (typeModel != null) {
            for (var declaration : typeModel.functionDeclarations()) globalReservedNames.add(declaration.name());
            for (var alias : ghidradwarfforge.types.ClassScopeNames.build(typeModel.types(), typeModel.classScopes()).aliases()) {
                globalReservedNames.add(alias.name());
            }
        }
        for (var witness : formatterAliases.entrySet()) {
            checkCancelled(cancelled);
            if (typeModel == null || typeModel.types().lookup(witness.getKey()) == null ||
                    constantNames.contains(witness.getValue()) || globalReservedNames.contains(witness.getValue()) ||
                    typeModel.types().nodes().stream().anyMatch(node -> node.name().equals(witness.getValue())) ||
                    typeModel.globals().stream().anyMatch(value -> value.name().equals(witness.getValue()))) {
                throw new IllegalArgumentException("missing or conflicting formatter canonical type witness");
            }
        }
        var globalNames = typeModel == null ? new GlobalScopeNames.Plan(Set.of(), Set.of(), List.of()) :
            GlobalScopeNames.build(typeModel.globals(), typeModel.types(), globalReservedNames);
        for (String message : globalNames.diagnostics()) diagnostic.accept(message);
        byte[] addressRanges = DwarfAddressRanges.build(ordered,
            target.addressBytes(), elf.byteOrder());
        String unitName = request.sourceFileName();
        if (unitName == null || unitName.isBlank() ||
                unitName.contains("/") || unitName.contains("\\")) {
            throw new IllegalArgumentException("synthetic source filename is invalid");
        }
        // Staging and final artifacts share their parent directory. Record that
        // directory, not the random staging filename or the debugger's CWD.
        Path sourceDirectory = destination.getParent();
        if (sourceDirectory == null) {
            throw new IllegalArgumentException("synthetic source directory is missing");
        }
        String directoryName = sourceDirectory.toString();
        if (sourceDirectory.getFileSystem().getSeparator().equals("\\")) {
            directoryName = directoryName.replace('\\', '/');
        }
        var fileLayout = sourceFiles == null ? Dwarf5LineTable.FileLayout.single(unitName) : sourceFiles;
        if (!fileLayout.names().getFirst().equals(unitName)) {
            throw new IllegalArgumentException("source index filename differs from compilation unit");
        }
        fileLayout.requireSource(syntheticSource);
        Dwarf5LineTable.Result linePlan = Dwarf5LineTable.buildWithPlan(
            fileLayout, directoryName, target.addressBytes(), elf.byteOrder(), ordered,
            syntheticSource == null ? List.of() : syntheticSource.mappedLines(), syntheticSource != null);
        byte[] lineTable = linePlan.section();
        // Failed source functions remain symbol-only. Do not serialize orphan
        // scope/location lists for declarations that produce() will not emit.
        var emittedSignatures = emittedFunctionSignatures(ordered, typeModel, syntheticSource);
        var scopedOwners = emittedSignatures.keySet().stream().map(FunctionKey::address)
            .collect(java.util.stream.Collectors.toSet());
        Dwarf5RangeLists.Result rangeLists = Dwarf5RangeLists.build(ordered,
            typeModel == null ? List.of() : typeModel.lexicalScopes().stream()
                .filter(scope -> scopedOwners.contains(scope.functionAddress())).toList(),
            target.addressBytes(), elf.byteOrder());
        var bodies = new HashMap<FunctionKey, List<FunctionRange>>();
        for (var function : ordered) {
            var key = FunctionKey.of(function);
            if (emittedSignatures.containsKey(key)) bodies.put(key, function.ranges());
        }
        var boundedVariables = new ArrayList<VariableLocation>();
        if (typeModel != null) {
            for (var variable : typeModel.variableStorage().variables()) {
                checkCancelled(cancelled);
                var body = bodies.get(new FunctionKey(variable.functionName(), variable.functionAddress()));
                if (body == null) continue;
                // A bare expression applies at every instruction address of the enclosing DIE.
                if (body.size() == 1 && variable.locations().size() == 1) {
                    var range = variable.locations().getFirst();
                    if (body.getFirst().address() == range.start() &&
                            body.getFirst().endExclusive() == range.end()) continue;
                }
                boundedVariables.add(variable);
            }
        }
        Dwarf5LocationLists.Result locationLists = Dwarf5LocationLists.build(boundedVariables,
            target.addressBytes(), elf.byteOrder(), cancelled);
        ProductionResult production;
        try (var phase = ExportPhase.start("dwarf-production")) {
            production = produce(target, ordered,
                unitName, directoryName, syntheticSource, typeModel, lineTable, rangeLists, locationLists,
                elf.byteOrder(), relatedAliases, globalNames, linePlan, constants, constantTypeNames, formatterAliases,
                callSites, originSymbols, cancelled);
            phase.completed = true;
        }
        Map<String, byte[]> sections = production.sections();
        if (sections.putIfAbsent(".debug_aranges", addressRanges) != null) {
            throw new IllegalStateException("producer supplied an unexpected address lookup");
        }
        try (var phase = ExportPhase.start("elf-packaging")) {
            var writer = new MatchedElfSidecarWriter(compression, ordered);
            // Synthetic allocations have the same section indices as the checked byte
            // witness, but no code/data payload or original executable identity.
            ElfImage packaging = firmware == null ? elf : firmware.allocations();
            if (framePlan == null) writer.write(packaging, destination, sections, supplemental, cancelled, diagnostic);
            else writer.writeWithFrames(packaging, destination, sections, supplemental, framePlan, cancelled, diagnostic);
            phase.completed = true;
        }
        var emittedSections = new ArrayList<>(sections.keySet());
        if (framePlan != null && !framePlan.frames().isEmpty()) emittedSections.add(".debug_frame");
        return new ExportResult(target, ordered.size(), List.copyOf(emittedSections),
            PRODUCER_VERSION, production.emission());
    }

    private static ProductionResult produce(DwarfTarget target, List<FunctionSymbol> functions,
            String unitName, String directoryName, SyntheticSourceFile syntheticSource, ProgramTypeModel typeModel,
            byte[] lineTable, Dwarf5RangeLists.Result rangeLists,
            Dwarf5LocationLists.Result locationLists,
            ByteOrder byteOrder, List<ElfFunctionAlias> aliases, GlobalScopeNames.Plan globalNames,
            Dwarf5LineTable.Result linePlan, List<SyntheticConstant> constants,
            Map<Integer, String> constantTypeNames, Map<String, String> formatterAliases,
            ghidradwarfforge.calls.CallSitePlan callSites, List<ElfLocalFunctionSymbol> originSymbols,
            BooleanSupplier cancelled) {
        Die unit = Die.compilationUnit();
        unit.string(DW_AT_NAME, unitName);
        // This is the generated source's directory, not an inferred original
        // compiler working directory. Keep CU and line-table lookup aligned.
        unit.string(DW_AT_COMP_DIR, directoryName);
        unit.string(DW_AT_PRODUCER, PRODUCER_VERSION);
        unit.constant(DW_AT_LANGUAGE, DW_LANG_C11);
        emitSyntheticConstants(unit, constants, constantTypeNames, byteOrder, cancelled);
        Map<List<String>, Die> namespaceDies = allocateNamespaces(unit, typeModel);
        ClassAllocation classes = allocateClassScopes(unit,
            typeModel, namespaceDies);
        Map<String, AllocatedType> allocatedTypes = allocateTypes(unit, typeModel, classes.types());
        var typeReferences = populateTypes(typeModel, allocatedTypes, byteOrder, cancelled);
        for (var witness : formatterAliases.entrySet()) {
            checkCancelled(cancelled);
            var canonical = allocatedTypes.get(witness.getKey());
            if (canonical == null) {
                throw new IllegalArgumentException("missing or conflicting formatter canonical type witness");
            }
            Die alias = unit.child(DW_TAG_TYPEDEF);
            alias.string(DW_AT_NAME, witness.getValue());
            alias.reference(DW_AT_TYPE, canonical.primary());
        }
        Map<FunctionKey, FunctionLines> sourceFunctions = sourceFunctions(syntheticSource);
        var declarationLines = declarationLines(syntheticSource, cancelled);
        var scopesByAddress = new HashMap<Long, ghidradwarfforge.types.LexicalScopeModel>();
        if (typeModel != null) {
            for (var scope : typeModel.lexicalScopes()) {
                checkCancelled(cancelled);
                scopesByAddress.put(scope.functionAddress(), scope);
            }
        }
        Map<FunctionKey, ProgramTypeModel.FunctionSignature> signatures =
            emittedFunctionSignatures(functions, typeModel, syntheticSource);
        Map<ClassScopeModel.FunctionReference, Die> methodDeclarations = allocateMethodDeclarations(
            typeModel, classes.scopes(), allocatedTypes, signatures);
        emitInheritance(typeModel, classes.scopes(), methodDeclarations, cancelled);
        Map<VariableKey, VariableLocation> variableLocations =
            variableLocations(typeModel);
        Map<Long, Die> functionDies = new HashMap<>();
        Map<Long, Die> callOrigins = new HashMap<>();
        Map<Long, String> originNames = new HashMap<>();
        for (var symbol : originSymbols) originNames.put(symbol.value(), symbol.name());
        for (var function : functions) {
            checkCancelled(cancelled);
            String aliasName = originNames.get(function.address());
            if (aliasName == null) continue;
            // A generated declaration for a sidecar-local ELF alias. It is
            // not the analyst's declaration and claims no original linkage,
            // body, signature or source coordinates. Its ELF symbol names
            // exactly the canonical function entry; its definition remains
            // the existing function DIE with all original body ranges.
            Die declaration = unit.child(DW_TAG_SUBPROGRAM);
            declaration.string(DW_AT_NAME, aliasName);
            declaration.flag(DW_AT_DECLARATION, true);
            declaration.flag(DW_AT_ARTIFICIAL, true);
            callOrigins.put(function.address(), declaration);
        }
        Map<Long, Map<Integer, Die>> formalDies = new HashMap<>();
        Set<Long> sourceFailedFunctions = new java.util.HashSet<>();
        Map<FunctionKey, List<VariableEmission>> emittedVariables = new LinkedHashMap<>();
        Map<Long, FunctionKey> emittedOwners = new HashMap<>();
        Map<ClassScopeModel.FunctionReference, Die> relatedFunctions = new HashMap<>();
        Map<ghidradwarfforge.types.LexicalScopeModel.Key, Die> lexicalOwners = new HashMap<>();
        var functionStatics = FunctionStaticPolicy.select(typeModel, syntheticSource)
            .exported();
        if (lineTable.length != 0) {
            unit.sectionOffset(DW_AT_STMT_LIST, ".debug_line", 0);
        }
        if (!rangeLists.empty()) {
            unit.sectionOffset(DW_AT_RANGES, ".debug_rnglists", rangeLists.compilationUnitOffset());
        }
        for (FunctionSymbol function : functions) {
            checkCancelled(cancelled);
            List<VariableEmission> declarations = new ArrayList<>();
            emittedVariables.put(FunctionKey.of(function), declarations);
            emittedOwners.put(function.address(), FunctionKey.of(function));
            Die die = unit.child(DW_TAG_SUBPROGRAM);
            functionDies.put(function.address(), die);
            relatedFunctions.put(ClassScopeModel.FunctionReference.definition(function.name(), function.address()), die);
            // C11 stays truthful. Plain analyst scopes are a flat display
            // name on the CU-owned definition, not guessed language scopes.
            die.string(DW_AT_NAME, function.qualifiedDisplayName());
            callOrigins.putIfAbsent(function.address(), die);
            if (!function.usesRangeList()) {
                die.address(DW_AT_LOW_PC, function.ranges().get(0).address());
                die.constant(DW_AT_HIGH_PC, function.size());
            }
            else {
                Long offset = rangeLists.functionOffsets().get(function);
                if (offset == null) {
                    throw new IllegalStateException("missing range list for " + function.name());
                }
                die.sectionOffset(DW_AT_RANGES, ".debug_rnglists", offset);
            }
            // DWARF 5 section 2.18: coverage and the actual execution entry
            // are independent. Retain the explicit entry even for readers
            // that also derive it from our first serialized range.
            if (function.address() != function.ranges().get(0).address()) {
                die.address(DW_AT_ENTRY_PC, function.address());
            }
            FunctionLines sourceFunction = sourceFunctions.get(FunctionKey.of(function));
            boolean sourceFailed = sourceFunction != null && sourceFunction.failureDiagnostic() != null;
            if (sourceFunction != null && sourceFunction.decompiled()) {
                var declarationPosition = linePlan.files().locate(declarationLines.get(sourceFunction));
                die.constant(DW_AT_DECL_FILE, declarationPosition.file());
                die.constant(DW_AT_DECL_LINE, declarationPosition.line());
            }
            ProgramTypeModel.FunctionSignature signature = sourceFailed ? null :
                signatures.get(FunctionKey.of(function));
            if (sourceFailed) sourceFailedFunctions.add(function.address());
            if (signature != null) {
                Die declaration = methodDeclarations.get(ClassScopeModel.FunctionReference.definition(
                    function.name(), function.address()));
                if (declaration != null) {
                    die.reference(DW_AT_SPECIFICATION, declaration);
                }
                // A DEFAULT listing signature does not establish a complete
                // argument list, even when its scalar return was recovered.
                if (!signature.signatureSource().equals("DEFAULT")) {
                    die.flag(DW_AT_PROTOTYPED, true);
                }
                if (knownCallingConvention(signature.callingConvention()) || signature.debuggerCallsDisabled()) {
                    die.constant(DW_AT_CALLING_CONVENTION, signature.debuggerCallsDisabled()
                            ? DW_CC_NOCALL : DW_CC_NORMAL);
                }
                addTypeReference(die,
                    signature.returnType(), typeModel.types(), allocatedTypes);
                if (signature.noReturn()) {
                    die.flag(DW_AT_NORETURN, true);
                }
                for (int ordinal = 0; ordinal < signature.parameters().size(); ordinal++) {
                    checkCancelled(cancelled);
                    TypeGraph.Parameter parameter = signature.parameters().get(ordinal);
                    // GDB derives return-buffer transport from the formal return
                    // type. Listing it as another argument shifts injected calls.
                    // Preserve the known carrier as an artificial scoped variable.
                    Die parameterDie = die.child(parameter.returnStorage() ? DW_TAG_VARIABLE : DW_TAG_FORMAL_PARAMETER);
                    if (!parameter.returnStorage()) {
                        formalDies.computeIfAbsent(function.address(), ignored -> new HashMap<>()).put(ordinal, parameterDie);
                    }
                    if (!parameter.name().isBlank()) {
                        parameterDie.string(DW_AT_NAME, parameter.name());
                    }
                    addTypeReference(parameterDie,
                        parameter.type(), typeModel.types(), allocatedTypes);
                    if (parameter.artificial()) {
                        parameterDie.flag(DW_AT_ARTIFICIAL, true);
                    }
                    Location location = addVariableLocation(parameterDie,
                        variableLocations.get(new VariableKey(function.address(),
                            VariableKind.PARAMETER, parameter.name())), locationLists, target.addressBytes(), byteOrder, cancelled);
                    if (parameter.objectPointer()) {
                        die.reference(DW_AT_OBJECT_POINTER, parameterDie);
                    }
                    declarations.add(new VariableEmission(Kind.PARAMETER, ordinal,
                        parameter.name(), parameter.name(), "", parameter.type(),
                        parameter.artificial(), parameter.returnStorage(), location));
                }
                if (signature.variadic()) {
                    die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
                }
                var scopes = scopesByAddress.get(function.address());
                Map<String, Die> lexicalDies = new HashMap<>();
                lexicalDies.put("", die);
                if (scopes != null) {
                    for (var block : scopes.blocks()) {
                        Die parent = Objects.requireNonNull(lexicalDies.get(block.parent()), "lexical parent");
                        Die blockDie = parent.child(DW_TAG_LEXICAL_BLOCK);
                        lexicalDies.put(block.id(), blockDie);
                        lexicalOwners.put(new ghidradwarfforge.types.LexicalScopeModel.Key(function.address(), block.id()), blockDie);
                        if (block.ranges().size() == 1) {
                            var range = block.ranges().getFirst();
                            blockDie.address(DW_AT_LOW_PC, range.address());
                            blockDie.constant(DW_AT_HIGH_PC, range.size());
                        }
                        else {
                            Long offset = rangeLists.lexicalOffsets().get(
                                new ghidradwarfforge.types.LexicalScopeModel.Key(function.address(), block.id()));
                            blockDie.sectionOffset(DW_AT_RANGES, ".debug_rnglists", Objects.requireNonNull(offset, "lexical ranges"));
                        }
                    }
                }
                for (ProgramTypeModel.LocalVariable local : signature.locals()) {
                    checkCancelled(cancelled);
                    var binding = scopes == null ? null : scopes.local(local.name());
                    Die parent = binding == null ? die : Objects.requireNonNull(lexicalDies.get(binding.block()));
                    Die localDie = parent.child(DW_TAG_VARIABLE);
                    localDie.string(DW_AT_NAME, binding == null ? local.name() : binding.displayName());
                    addTypeReference(localDie, local.type(),
                        typeModel.types(), allocatedTypes);
                    Location location = addVariableLocation(localDie,
                        variableLocations.get(new VariableKey(function.address(),
                            VariableKind.LOCAL, local.name())), locationLists, target.addressBytes(), byteOrder, cancelled);
                    declarations.add(new VariableEmission(Kind.LOCAL, -1, local.name(),
                        binding == null ? local.name() : binding.displayName(),
                        binding == null ? "" : binding.block(), local.type(), false, false, location));
                }
            }
        }
        if (typeModel != null) {
            for (ProgramTypeModel.FunctionDeclaration declaration : typeModel.functionDeclarations()) {
                Die die = unit.child(DW_TAG_SUBPROGRAM);
                relatedFunctions.put(ClassScopeModel.FunctionReference.declaration(declaration.name(), declaration.key()), die);
                die.string(DW_AT_NAME, declaration.name());
                Die methodDeclaration = methodDeclarations.get(ClassScopeModel.FunctionReference.declaration(
                    declaration.name(), declaration.key()));
                if (methodDeclaration != null) {
                    die.reference(DW_AT_SPECIFICATION, methodDeclaration);
                }
                die.flag(DW_AT_DECLARATION, true);
                die.flag(DW_AT_EXTERNAL, true);
                die.flag(DW_AT_PROTOTYPED, true);
                addTypeReference(die,
                    declaration.returnType(), typeModel.types(), allocatedTypes);
                if (knownCallingConvention(declaration.callingConvention()) || declaration.debuggerCallsDisabled()) {
                    die.constant(DW_AT_CALLING_CONVENTION, declaration.debuggerCallsDisabled()
                            ? DW_CC_NOCALL : DW_CC_NORMAL);
                }
                if (declaration.noReturn()) {
                    die.flag(DW_AT_NORETURN, true);
                }
                for (TypeGraph.Parameter parameter : declaration.parameters()) {
                    // GDB derives return-buffer transport from the formal return
                    // type. Listing it as another argument shifts injected calls.
                    // Preserve the known carrier as an artificial scoped variable.
                    Die parameterDie = die.child(parameter.returnStorage() ? DW_TAG_VARIABLE : DW_TAG_FORMAL_PARAMETER);
                    if (!parameter.name().isBlank()) {
                        parameterDie.string(DW_AT_NAME, parameter.name());
                    }
                    addTypeReference(parameterDie,
                        parameter.type(), typeModel.types(), allocatedTypes);
                    if (parameter.artificial()) {
                        parameterDie.flag(DW_AT_ARTIFICIAL, true);
                    }
                    if (parameter.objectPointer()) {
                        die.reference(DW_AT_OBJECT_POINTER, parameterDie);
                    }
                }
                if (declaration.variadic()) {
                    die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
                }
            }
            for (ProgramTypeModel.FunctionStaticVariable variable :
                    functionStatics) {
                checkCancelled(cancelled);
                Die owner = variable.block().isEmpty() ? functionDies.get(variable.ownerAddress()) :
                    lexicalOwners.get(new ghidradwarfforge.types.LexicalScopeModel.Key(variable.ownerAddress(), variable.block()));
                if (owner == null) {
                    throw new IllegalArgumentException("missing exported owner for static " +
                        variable.name());
                }
                Die die = owner.child(DW_TAG_VARIABLE);
                die.string(DW_AT_NAME, variable.name());
                addTypeReference(die, variable.type(),
                    typeModel.types(), allocatedTypes);
                addAddressLocation(die, variable.address(), target.addressBytes(), byteOrder, cancelled);
                emittedVariables.get(Objects.requireNonNull(emittedOwners.get(variable.ownerAddress())))
                    .add(new VariableEmission(Kind.FUNCTION_STATIC, -1, variable.name(),
                        variable.name(), variable.block(), variable.type(), false, false,
                        new ExpressionLocation(new Expression(List.of(new AddressOperation(variable.address()))))));
            }
            for (var thunk : typeModel.functionRelations().thunks()) {
                Die origin = relatedFunctions.get(thunk.function());
                Die destination = relatedFunctions.get(thunk.target());
                if (origin != null && destination != null) {
                    origin.reference(DW_AT_TRAMPOLINE, destination);
                }
            }
            for (ProgramTypeModel.GlobalVariable global : typeModel.globals()) {
                boolean qualified = globalNames.qualified().contains(global);
                Die die = (qualified ? unit : namespaceParent(global.namespace(), namespaceDies, unit)).child(DW_TAG_VARIABLE);
                die.string(DW_AT_NAME, qualified ? GlobalScopeNames.qualifiedName(global) : global.name());
                if (qualified) {
                    // A synthetic lookup import records the actual namespace
                    // association without duplicating the variable's location.
                    Die association = namespaceParent(global.namespace(), namespaceDies, unit).child(DW_TAG_IMPORTED_DECLARATION);
                    if (globalNames.shortAliases().contains(global)) association.string(DW_AT_NAME, global.name());
                    association.reference(DW_AT_IMPORT, die);
                }
                addTypeReference(die, global.type(),
                    typeModel.types(), allocatedTypes);
                if (global.declaration()) {
                    die.flag(DW_AT_DECLARATION, true);
                    die.flag(DW_AT_EXTERNAL, true);
                }
                else {
                    addAddressLocation(die, global.address(), target.addressBytes(), byteOrder, cancelled);
                }
            }
        }
        for (var alias : aliases) {
            Die owner = functionDies.get(alias.address());
            if (owner == null) throw new IllegalStateException("accepted alias has no emitted primary");
            Die imported = unit.child(DW_TAG_IMPORTED_DECLARATION);
            imported.string(DW_AT_NAME, alias.name());
            imported.reference(DW_AT_IMPORT, owner);
        }
        emitCallSites(callSites, functionDies, callOrigins,
            formalDies, sourceFailedFunctions, target.addressBytes(), byteOrder, cancelled);
        Map<String, byte[]> supplemental = new LinkedHashMap<>();
        if (lineTable.length != 0) {
            supplemental.put(".debug_line", lineTable.clone());
        }
        if (!rangeLists.empty()) {
            supplemental.put(".debug_rnglists", rangeLists.section());
        }
        if (!locationLists.empty()) {
            supplemental.put(".debug_loclists", locationLists.section());
        }
        var result = DwarfCompilationUnit.write(unit, target.addressBytes(), byteOrder, supplemental, cancelled);
        List<FunctionEmission> emittedFunctions = new ArrayList<>();
        for (FunctionSymbol function : functions) {
            checkCancelled(cancelled);
            emittedFunctions.add(new FunctionEmission(function, signatures.get(FunctionKey.of(function)),
                emittedVariables.get(FunctionKey.of(function))));
        }
        return new ProductionResult(result, new ExportEmission(
            typeModel == null ? new TypeGraph(List.of()) : typeModel.types(), typeReferences,
            linePlan, emittedFunctions));
    }

    private static void emitCallSites(ghidradwarfforge.calls.CallSitePlan plan, Map<Long, Die> functions, Map<Long, Die> origins,
            Map<Long, Map<Integer, Die>> formals, Set<Long> sourceFailures, int addressBytes,
            ByteOrder byteOrder, BooleanSupplier cancelled) {
        for (var function : plan.functions()) {
            checkCancelled(cancelled);
            // A failed decompilation retains the promised symbol-only function.
            if (sourceFailures.contains(function.caller())) continue;
            Die owner = Objects.requireNonNull(functions.get(function.caller()));
            short completeness = function.completeness() == ghidradwarfforge.calls.CallSitePlan.Completeness.ALL_TAILS ?
                DW_AT_CALL_ALL_TAIL_CALLS : DW_AT_CALL_ALL_CALLS;
            // False is semantically absent in DWARF. It does not assert coverage;
            // it also permits partial inventories under LLVM's attribute-presence check.
            owner.flag(completeness, function.completeness() != ghidradwarfforge.calls.CallSitePlan.Completeness.PARTIAL);
            for (var site : function.sites()) {
                checkCancelled(cancelled);
                Die die = owner.child(DW_TAG_CALL_SITE);
                die.address(DW_AT_CALL_PC, site.instructionAddress());
                die.address(DW_AT_CALL_RETURN_PC, site.returnPc());
                if (site.tail()) die.flag(DW_AT_CALL_TAIL_CALL, true);
                if (site.callee() != null) {
                    die.reference(DW_AT_CALL_ORIGIN, Objects.requireNonNull(origins.get(site.callee())));
                }
                for (var argument : site.arguments()) {
                    checkCancelled(cancelled);
                    Die formal = formals.getOrDefault(site.callee(), Map.of()).get(argument.ordinal());
                    if (formal == null) continue;
                    Die child = die.child(DW_TAG_CALL_SITE_PARAMETER);
                    var location = new java.io.ByteArrayOutputStream();
                    location.write(0x90); // DW_OP_regx
                    int register = argument.dwarfRegister();
                    do {
                        int part = register & 0x7f;
                        register >>>= 7;
                        location.write(part | (register == 0 ? 0 : 0x80));
                    } while (register != 0);
                    child.expression(DW_AT_LOCATION, location.toByteArray());
                    child.expression(DW_AT_CALL_VALUE, argument.value().dwarf(addressBytes, byteOrder));
                    // GDB 15.1 accepts either register location or formal reference,
                    // rejecting a parameter with both. The plan already validates
                    // formal identity; register entry values use the location form.
                }
            }
        }
    }

    private record ClassAllocation(Map<Long, Die> scopes, Map<String, Die> types) { }

    private static ClassAllocation allocateClassScopes(Die unit, ProgramTypeModel model,
            Map<List<String>, Die> namespaces) {
        var scopes = new LinkedHashMap<Long, Die>();
        var declarations = new HashMap<Long, Die>();
        var types = new LinkedHashMap<String, Die>();
        if (model == null) return new ClassAllocation(scopes, types);
        var bindings = new HashMap<Long, ClassScopeModel.Binding>();
        for (var binding : model.classScopes().bindings()) bindings.put(binding.classId(), binding);
        var names = ghidradwarfforge.types.ClassScopeNames.build(model.types(), model.classScopes());
        var paths = new HashMap<Long, List<String>>();
        paths.put(0L, List.of());
        for (var scope : model.classScopes().scopes()) {
            Die parent = scope.parent() == 0 ? unit : Objects.requireNonNull(declarations.get(scope.parent()));
            var parts = new ArrayList<>(paths.get(scope.parent()));
            parts.add(scope.name());
            var path = List.copyOf(parts);
            paths.put(scope.id(), path);
            Die die;
            if (scope.kind() == ClassScopeModel.Kind.NAMESPACE) {
                die = namespaces.get(path);
                if (die == null) {
                    die = parent.child(DW_TAG_NAMESPACE);
                    die.string(DW_AT_NAME, scope.name());
                    namespaces.put(path, die);
                }
                declarations.put(scope.id(), die);
            }
            else {
                // Preserve real lexical ownership on the declaration. Keep the
                // canonical definition at CU scope: GDB's C11 cooked index and
                // full reader disagree on names of namespace-nested types.
                Die declaration = parent.child(DW_TAG_STRUCTURE_TYPE);
                declaration.string(DW_AT_NAME, scope.name());
                declaration.flag(DW_AT_DECLARATION, true);
                declarations.put(scope.id(), declaration);
                die = unit.child(DW_TAG_STRUCTURE_TYPE);
                die.reference(DW_AT_SPECIFICATION, declaration);
                var binding = bindings.get(scope.id());
                if (binding == null) {
                    die.string(DW_AT_NAME, names.names().get(scope.id()));
                    die.flag(DW_AT_DECLARATION, true);
                    // GDB's C index omits declaration-only structure names.
                    // A typedef exposes the already collision-checked spelling
                    // while its target remains incomplete; do not invent a size.
                    typeAlias(unit, die,
                        names.names().get(scope.id()));
                }
                else types.put(binding.type().key(), die);
            }
            scopes.put(scope.id(), die);
        }
        for (var alias : names.aliases()) {
            typeAlias(unit, scopes.get(alias.classId()), alias.name());
        }
        return new ClassAllocation(scopes, types);
    }

    private static void typeAlias(Die parent, Die target, String name) {
        Die alias = parent.child(DW_TAG_TYPEDEF);
        alias.string(DW_AT_NAME, name);
        alias.reference(DW_AT_TYPE, target);
    }

    private static Map<ClassScopeModel.FunctionReference, Die> allocateMethodDeclarations(
            ProgramTypeModel model,
            Map<Long, Die> scopes, Map<String, AllocatedType> types,
            Map<FunctionKey, ProgramTypeModel.FunctionSignature> emitted) {
        var result = new LinkedHashMap<ClassScopeModel.FunctionReference, Die>();
        if (model == null) return result;
        var external = new HashMap<ClassScopeModel.FunctionReference, ProgramTypeModel.FunctionDeclaration>();
        for (var declaration : model.functionDeclarations()) {
            external.put(ClassScopeModel.FunctionReference.declaration(declaration.name(), declaration.key()), declaration);
        }
        for (var method : model.classScopes().methods()) {
            var target = method.function();
            var definition = target.declarationKey().isEmpty() ? emitted.get(new FunctionKey(target.name(), target.address())) : null;
            var declaration = external.get(target);
            // Genuine source failure remains symbol-only; no specification may
            // reintroduce a signature indirectly through the class declaration.
            if (definition == null && declaration == null) continue;
            var parameters = definition != null ? definition.parameters() : declaration.parameters();
            TypeRef returnType = definition != null ? definition.returnType() : declaration.returnType();
            boolean variadic = definition != null ? definition.variadic() : declaration.variadic();
            boolean noReturn = definition != null ? definition.noReturn() : declaration.noReturn();
            String convention = definition != null ? definition.callingConvention() : declaration.callingConvention();
            boolean disabled = definition != null ? definition.debuggerCallsDisabled() : declaration.debuggerCallsDisabled();
            Die die = Objects.requireNonNull(scopes.get(method.classId())).child(DW_TAG_SUBPROGRAM);
            die.string(DW_AT_NAME, method.name());
            die.flag(DW_AT_DECLARATION, true);
            die.flag(DW_AT_EXTERNAL, true);
            if (definition == null || !definition.signatureSource().equals("DEFAULT")) {
                die.flag(DW_AT_PROTOTYPED, true);
            }
            addTypeReference(die, returnType, model.types(), types);
            if (knownCallingConvention(convention) || disabled) {
                die.constant(DW_AT_CALLING_CONVENTION, disabled ? DW_CC_NOCALL : DW_CC_NORMAL);
            }
            if (noReturn) die.flag(DW_AT_NORETURN, true);
            for (var parameter : parameters) {
                Die child = die.child(parameter.returnStorage() ? DW_TAG_VARIABLE : DW_TAG_FORMAL_PARAMETER);
                if (!parameter.name().isBlank()) child.string(DW_AT_NAME, parameter.name());
                addTypeReference(child, parameter.type(), model.types(), types);
                if (parameter.artificial()) child.flag(DW_AT_ARTIFICIAL, true);
                if (parameter.objectPointer()) die.reference(DW_AT_OBJECT_POINTER, child);
            }
            if (variadic) die.child(DW_TAG_UNSPECIFIED_PARAMETERS);
            result.put(target, die);
        }
        return result;
    }

    private static void emitInheritance(ProgramTypeModel model, Map<Long, Die> classes,
            Map<ClassScopeModel.FunctionReference, Die> methods,
            BooleanSupplier cancelled) {
        if (model == null) return;
        var inheritance = model.classScopes().inheritance();
        if (inheritance.bases().isEmpty() && inheritance.virtualMethods().isEmpty()) return;
        var bindings = new HashMap<Long, ClassScopeModel.Binding>();
        for (var binding : model.classScopes().bindings()) {
            checkCancelled(cancelled);
            bindings.put(binding.classId(), binding);
        }
        var types = model.types().byKey();
        for (var base : inheritance.bases()) {
            checkCancelled(cancelled);
            Die owner = Objects.requireNonNull(classes.get(base.derivedClassId()));
            Die die = owner.child(DW_TAG_INHERITANCE);
            die.reference(DW_AT_TYPE, Objects.requireNonNull(classes.get(base.baseClassId())));
            die.constant(DW_AT_ACCESSIBILITY, accessibility(base.access()));
            if (base.location() instanceof ghidradwarfforge.types.InheritanceModel.FixedBase fixed) {
                die.constant(DW_AT_DATA_MEMBER_LOCATION, fixed.offset());
            }
            else if (base.location() instanceof ghidradwarfforge.types.InheritanceModel.VirtualBase virtual) {
                die.constant(DW_AT_VIRTUALITY, 1);
                long size = types.get(bindings.get(base.derivedClassId()).type().key()).byteSize();
                die.expression(DW_AT_DATA_MEMBER_LOCATION, ghidradwarfforge.dwarf.DwarfInheritanceExpression.virtualBase(inheritance.abi(), virtual, size));
            }
        }
        var identities = new HashMap<Long, ClassScopeModel.Method>();
        for (var method : model.classScopes().methods()) {
            checkCancelled(cancelled);
            identities.put(method.id(), method);
        }
        for (var virtual : inheritance.virtualMethods()) {
            checkCancelled(cancelled);
            var method = Objects.requireNonNull(identities.get(virtual.methodId()));
            Die die = methods.get(method.function());
            if (die == null) continue; // Preserve genuine source-failure symbol-only behavior.
            die.constant(DW_AT_ACCESSIBILITY, accessibility(virtual.access()));
            die.constant(DW_AT_VIRTUALITY, virtual.virtuality() == ghidradwarfforge.types.InheritanceModel.Virtuality.PURE_VIRTUAL ? 2 : 1);
            die.reference(DW_AT_CONTAINING_TYPE, Objects.requireNonNull(classes.get(method.classId())));
            die.expression(DW_AT_VTABLE_ELEM_LOCATION, ghidradwarfforge.dwarf.DwarfInheritanceExpression.virtualSlot(virtual.slot()));
        }
    }

    private static int accessibility(ghidradwarfforge.types.InheritanceModel.Access access) {
        return switch (access) { case PUBLIC -> 1; case PROTECTED -> 2; case PRIVATE -> 3; };
    }

    private static Map<List<String>, Die> allocateNamespaces(Die unit, ProgramTypeModel typeModel) {
        List<List<String>> paths = new ArrayList<>();
        if (typeModel != null) {
            for (ProgramTypeModel.GlobalVariable global : typeModel.globals()) {
                addNamespacePrefixes(paths, global.namespace());
            }
        }
        paths = paths.stream().distinct()
            .sorted(Comparator.comparing(path -> String.join("\u0000", path))).toList();
        Map<List<String>, Die> result = new LinkedHashMap<>();
        for (List<String> path : paths) {
            List<String> parentPath = path.subList(0, path.size() - 1);
            Die parent = parentPath.isEmpty() ? unit : Objects.requireNonNull(
                result.get(parentPath), "namespace parent " + parentPath);
            Die die = parent.child(DW_TAG_NAMESPACE);
            die.string(DW_AT_NAME, path.get(path.size() - 1));
            result.put(path, die);
        }
        return result;
    }

    private static void addNamespacePrefixes(List<List<String>> paths, List<String> path) {
        for (int length = 1; length <= path.size(); length++) {
            paths.add(List.copyOf(path.subList(0, length)));
        }
    }

    private static Die namespaceParent(List<String> path,
            Map<List<String>, Die> namespaceDies, Die unit) {
        return path.isEmpty() ? unit : Objects.requireNonNull(namespaceDies.get(path),
            "namespace " + path);
    }

    private static Map<FunctionKey, ProgramTypeModel.FunctionSignature>
            functionSignatures(ProgramTypeModel model) {
        if (model == null) {
            return Map.of();
        }
        Map<FunctionKey, ProgramTypeModel.FunctionSignature> result = new HashMap<>();
        for (ProgramTypeModel.FunctionSignature function : model.functions()) {
            FunctionKey key = new FunctionKey(function.name(), function.address());
            if (result.put(key, function) != null) {
                throw new IllegalArgumentException("duplicate function signature " + key);
            }
        }
        return result;
    }

    private static Map<FunctionKey, ProgramTypeModel.FunctionSignature> emittedFunctionSignatures(
            List<FunctionSymbol> functions, ProgramTypeModel model, SyntheticSourceFile source) {
        var signatures = functionSignatures(model);
        var sources = sourceFunctions(source);
        var emitted = new HashMap<FunctionKey, ProgramTypeModel.FunctionSignature>();
        for (var function : functions) {
            var key = FunctionKey.of(function);
            var signature = signatures.get(key);
            var text = sources.get(key);
            if (signature != null && (text == null || text.failureDiagnostic() == null)) {
                emitted.put(key, signature);
            }
        }
        return emitted;
    }

    private static Map<VariableKey, VariableLocation> variableLocations(
            ProgramTypeModel model) {
        if (model == null) {
            return Map.of();
        }
        Map<VariableKey, VariableLocation> result = new HashMap<>();
        for (VariableLocation variable : model.variableStorage().variables()) {
            VariableKey key = new VariableKey(variable.functionAddress(), variable.kind(),
                variable.name());
            if (result.put(key, variable) != null) {
                throw new IllegalArgumentException("duplicate variable location " + key);
            }
        }
        return result;
    }

    private static Map<String, AllocatedType> allocateTypes(Die unit, ProgramTypeModel model,
            Map<String, Die> classTypes) {
        if (model == null) {
            return Map.of();
        }
        Map<String, AllocatedType> result = new LinkedHashMap<>();
        for (TypeNode node : model.types().nodes()) {
            if (node instanceof VoidType) {
                continue;
            }
            List<Die> related = new ArrayList<>();
            Die primary;
            if (node instanceof QualifiedType qualified) {
                for (TypeGraph.Qualifier qualifier : qualified.qualifiers()) {
                    related.add(unit.child(qualifierTag(qualifier)));
                }
                primary = related.get(0);
            }
            else {
                primary = classTypes.get(node.key());
                if (primary == null) primary = unit.child(typeTag(node));
                if (node instanceof ArrayType) {
                    related.add(primary.child(DW_TAG_SUBRANGE_TYPE));
                }
                else if (node instanceof EnumType enumeration) {
                    for (int index = 0; index < enumeration.values().size(); index++) {
                        related.add(primary.child(DW_TAG_ENUMERATOR));
                    }
                }
                else if (node instanceof AggregateType aggregate) {
                    for (int index = 0; index < aggregate.members().size(); index++) {
                        related.add(primary.child(DW_TAG_MEMBER));
                    }
                }
                else if (node instanceof SubroutineType subroutine) {
                    for (int index = 0; index < subroutine.parameters().size(); index++) {
                        related.add(primary.child(DW_TAG_FORMAL_PARAMETER));
                    }
                    if (subroutine.variadic()) {
                        related.add(primary.child(DW_TAG_UNSPECIFIED_PARAMETERS));
                    }
                }
            }
            result.put(node.key(), new AllocatedType(primary, List.copyOf(related)));
        }
        return result;
    }

    private static Map<String, List<TypeGraph.TypeRef>> populateTypes(ProgramTypeModel model,
            Map<String, AllocatedType> allocated, ByteOrder byteOrder, BooleanSupplier cancelled) {
        if (model == null) {
            return Map.of();
        }
        Map<String, List<TypeGraph.TypeRef>> represented = new LinkedHashMap<>();
        for (TypeNode node : model.types().nodes()) {
            checkCancelled(cancelled);
            if (node instanceof VoidType) {
                // Void is represented by deliberately absent DW_AT_type, never a DIE.
                represented.put(node.key(), List.of());
                continue;
            }
            AllocatedType allocation = Objects.requireNonNull(allocated.get(node.key()),
                "allocated type " + node.key());
            Die die = allocation.primary();
            if (node instanceof BaseType base) {
                die.string(DW_AT_NAME, base.name());
                die.constant(DW_AT_BYTE_SIZE, base.byteSize());
                die.constant(DW_AT_ENCODING, baseEncoding(base.encoding()));
            }
            else if (node instanceof IndirectionType indirection) {
                die.constant(DW_AT_BYTE_SIZE, indirection.byteSize());
                addTypeReference(die, indirection.target(),
                    model.types(), allocated);
            }
            else if (node instanceof QualifiedType qualified) {
                for (int index = 0; index < allocation.related().size(); index++) {
                    Die target = index + 1 < allocation.related().size()
                        ? allocation.related().get(index + 1) : typeDie(qualified.target(),
                            model.types(), allocated);
                    if (target != null) {
                        allocation.related().get(index).reference(DW_AT_TYPE, target);
                    }
                }
            }
            else if (node instanceof ArrayType array) {
                addTypeReference(die, array.element(),
                    model.types(), allocated);
                if (array.byteSize() > 0) {
                    die.constant(DW_AT_BYTE_SIZE, array.byteSize());
                }
                allocation.related().get(0).constant(DW_AT_COUNT, array.elementCount());
            }
            else if (node instanceof TypedefType typedef) {
                die.string(DW_AT_NAME, typedef.name());
                addTypeReference(die, typedef.target(),
                    model.types(), allocated);
            }
            else if (node instanceof EnumType enumeration) {
                die.string(DW_AT_NAME, enumeration.name());
                die.constant(DW_AT_BYTE_SIZE, enumeration.byteSize());
                die.constant(DW_AT_ENCODING, enumeration.signed() ? DW_ATE_SIGNED : DW_ATE_UNSIGNED);
                for (int index = 0; index < enumeration.values().size(); index++) {
                    TypeGraph.Enumerator value = enumeration.values().get(index);
                    Die valueDie = allocation.related().get(index);
                    valueDie.string(DW_AT_NAME, value.name());
                    if (enumeration.signed()) {
                        valueDie.sleb(DW_AT_CONST_VALUE, value.value());
                    }
                    else {
                        valueDie.constant(DW_AT_CONST_VALUE, value.value());
                    }
                }
            }
            else if (node instanceof AggregateType aggregate) {
                die.string(DW_AT_NAME, aggregate.name());
                if (aggregate.byteSize() > 0) {
                    die.constant(DW_AT_BYTE_SIZE, aggregate.byteSize());
                }
                for (int index = 0; index < aggregate.members().size(); index++) {
                    TypeGraph.Member member = aggregate.members().get(index);
                    Die memberDie = allocation.related().get(index);
                    memberDie.string(DW_AT_NAME, member.name());
                    addTypeReference(memberDie, member.type(),
                        model.types(), allocated);
                    if (member.bitSize() > 0) {
                        memberDie.constant(DW_AT_BIT_SIZE, member.bitSize());
                        memberDie.uleb(DW_AT_DATA_BIT_OFFSET, dataBitOffset(member, byteOrder));
                    }
                    else {
                        memberDie.constant(DW_AT_DATA_MEMBER_LOCATION, member.byteOffset());
                    }
                }
            }
            else if (node instanceof SubroutineType subroutine) {
                die.string(DW_AT_NAME, subroutine.name());
                if (knownCallingConvention(subroutine.callingConvention()) || subroutine.debuggerCallsDisabled()) {
                    die.constant(DW_AT_CALLING_CONVENTION, subroutine.debuggerCallsDisabled() ? DW_CC_NOCALL : DW_CC_NORMAL);
                }
                die.flag(DW_AT_PROTOTYPED, true);
                addTypeReference(die, subroutine.returnType(),
                    model.types(), allocated);
                for (int index = 0; index < subroutine.parameters().size(); index++) {
                    TypeGraph.Parameter parameter = subroutine.parameters().get(index);
                    Die parameterDie = allocation.related().get(index);
                    if (!parameter.name().isBlank()) {
                        parameterDie.string(DW_AT_NAME, parameter.name());
                    }
                    addTypeReference(parameterDie,
                        parameter.type(), model.types(), allocated);
                }
            }
            else if (node instanceof OpaqueType opaque) {
                die.string(DW_AT_NAME, opaque.name());
            }
            // All semantic edges in this node's branch have succeeded, including
            // implicit void edges. Preserve repeated member/parameter references.
            represented.put(node.key(), node.references());
        }
        return represented;
    }

    private static long typeTag(TypeNode node) {
        if (node instanceof BaseType) {
            return DW_TAG_BASE_TYPE;
        }
        if (node instanceof IndirectionType indirection) {
            return switch (indirection.kind()) {
                case POINTER -> DW_TAG_POINTER_TYPE;
                case LVALUE_REFERENCE -> DW_TAG_REFERENCE_TYPE;
                case RVALUE_REFERENCE -> DW_TAG_RVALUE_REFERENCE_TYPE;
            };
        }
        if (node instanceof ArrayType) {
            return DW_TAG_ARRAY_TYPE;
        }
        if (node instanceof TypedefType) {
            return DW_TAG_TYPEDEF;
        }
        if (node instanceof EnumType) {
            return DW_TAG_ENUMERATION_TYPE;
        }
        if (node instanceof AggregateType aggregate) {
            return aggregate.kind() == TypeGraph.AggregateKind.STRUCTURE
                ? DW_TAG_STRUCTURE_TYPE : DW_TAG_UNION_TYPE;
        }
        if (node instanceof SubroutineType) {
            return DW_TAG_SUBROUTINE_TYPE;
        }
        if (node instanceof OpaqueType) {
            return DW_TAG_UNSPECIFIED_TYPE;
        }
        throw new IllegalArgumentException("unsupported type node " + node.getClass());
    }

    private static long qualifierTag(TypeGraph.Qualifier qualifier) {
        return switch (qualifier) {
            case ATOMIC -> DW_TAG_ATOMIC_TYPE;
            case CONST -> DW_TAG_CONST_TYPE;
            case RESTRICT -> DW_TAG_RESTRICT_TYPE;
            case VOLATILE -> DW_TAG_VOLATILE_TYPE;
        };
    }

    private static long baseEncoding(TypeGraph.BaseEncoding encoding) {
        return switch (encoding) {
            case ADDRESS -> DW_ATE_ADDRESS;
            case BOOLEAN -> DW_ATE_BOOLEAN;
            case FLOAT -> DW_ATE_FLOAT;
            case SIGNED -> DW_ATE_SIGNED;
            case SIGNED_CHAR -> DW_ATE_SIGNED_CHAR;
            case UNSIGNED -> DW_ATE_UNSIGNED;
            case UNSIGNED_CHAR -> DW_ATE_UNSIGNED_CHAR;
            case UTF -> DW_ATE_UTF;
        };
    }

    private static boolean knownCallingConvention(String callingConvention) {
        return callingConvention != null && !callingConvention.isBlank() &&
            !callingConvention.equals("unknown");
    }

    private static long dataBitOffset(TypeGraph.Member member,
            ByteOrder byteOrder) {
        long memberStart = Math.multiplyExact(member.byteOffset(), 8L);
        if (byteOrder == ByteOrder.LITTLE_ENDIAN) {
            return Math.addExact(memberStart, member.storageBitOffset());
        }
        long storageBits = Math.multiplyExact(member.storageByteSize(), 8L);
        long fromHighEnd = Math.addExact(member.storageBitOffset(), member.bitSize());
        if (fromHighEnd > storageBits) {
            throw new IllegalArgumentException("bit field exceeds its component storage");
        }
        return Math.addExact(memberStart, storageBits - fromHighEnd);
    }

    private static void addTypeReference(Die owner, TypeRef reference,
            TypeGraph graph, Map<String, AllocatedType> allocated) {
        Die target = typeDie(reference, graph, allocated);
        if (target != null) {
            owner.reference(DW_AT_TYPE, target);
        }
    }

    private static Die typeDie(TypeRef reference, TypeGraph graph,
            Map<String, AllocatedType> allocated) {
        TypeNode targetNode = graph.lookup(reference.key());
        if (targetNode == null) {
            throw new IllegalArgumentException("missing referenced type " + reference.key());
        }
        if (targetNode instanceof VoidType) {
            return null;
        }
        AllocatedType target = allocated.get(reference.key());
        if (target == null) {
            throw new IllegalArgumentException("unallocated referenced type " + reference.key());
        }
        return target.primary();
    }

    private record FunctionKey(String name, long address) {
        private static FunctionKey of(FunctionSymbol function) {
            return new FunctionKey(function.name(), function.address());
        }
    }

    private static Map<FunctionKey, FunctionLines> sourceFunctions(
            SyntheticSourceFile source) {
        if (source == null) {
            return Map.of();
        }
        Map<FunctionKey, FunctionLines> result = new HashMap<>();
        for (FunctionLines function : source.functions()) {
            FunctionKey key = new FunctionKey(function.name(), function.address());
            if (result.put(key, function) != null) {
                throw new IllegalArgumentException("duplicate source function " + key);
            }
        }
        return result;
    }

    static Map<FunctionLines, Integer> declarationLines(SyntheticSourceFile source,
            BooleanSupplier cancelled) {
        if (source == null) return Map.of();
        var entryLines = new HashMap<Long, java.util.NavigableSet<Integer>>();
        for (var function : source.functions()) {
            checkCancelled(cancelled);
            if (function.decompiled()) entryLines.computeIfAbsent(function.address(), key -> new java.util.TreeSet<>());
        }
        for (var row : source.mappedLines()) {
            checkCancelled(cancelled);
            for (long address : row.addresses()) {
                var lines = entryLines.get(address);
                if (lines != null) lines.add(row.line());
            }
        }
        var declarations = new HashMap<FunctionLines, Integer>();
        for (var function : source.functions()) {
            checkCancelled(cancelled);
            if (!function.decompiled()) continue;
            Integer line = entryLines.get(function.address()).ceiling(function.startLine());
            declarations.put(function, line != null && line <= function.endLine() ? line : function.startLine());
        }
        return declarations;
    }

    private static void addAddressLocation(Die die, long address, int addressBytes,
            ByteOrder byteOrder, BooleanSupplier cancelled) {
        var expression = new Expression(List.of(new AddressOperation(address)));
        die.expression(DW_AT_LOCATION, Dwarf5LocationLists.encodeExpression(expression, addressBytes, byteOrder, cancelled));
    }

    private static Location addStableLocation(Die die, VariableLocation variable,
            int addressBytes, ByteOrder byteOrder, BooleanSupplier cancelled) {
        if (variable == null) {
            return new NoLocation("NO_STORAGE_EVIDENCE", "No variable storage record was supplied");
        }
        var planned = DwarfLocationExpression.planStable(variable);
        if (planned instanceof DwarfLocationExpression.Omitted omitted) {
            return new NoLocation(omitted.reason().name(), omitted.diagnostic());
        }
        Expression plan = (Expression) planned;
        die.expression(DW_AT_LOCATION, Dwarf5LocationLists.encodeExpression(plan, addressBytes, byteOrder, cancelled));
        return new ExpressionLocation(plan);
    }

    private static Location addVariableLocation(Die die, VariableLocation variable,
            Dwarf5LocationLists.Result locationLists, int addressBytes, ByteOrder byteOrder, BooleanSupplier cancelled) {
        if (variable == null) {
            return new NoLocation("NO_STORAGE_EVIDENCE", "No variable storage record was supplied");
        }
        Long offset = locationLists.offsets().get(variable);
        if (offset != null) {
            die.sectionOffset(DW_AT_LOCATION, ".debug_loclists", offset);
            return new ListLocation(offset, Objects.requireNonNull(locationLists.plans().get(variable),
                "emitted location-list plan"));
        }
        return addStableLocation(die, variable, addressBytes, byteOrder, cancelled);
    }

    private static void checkCancelled(BooleanSupplier cancelled) {
        if (cancelled.getAsBoolean()) {
            throw new CancellationException("DWARF emission cancelled");
        }
    }

    private static void emitSyntheticConstants(Die unit, List<SyntheticConstant> constants, Map<Integer, String> typeNames,
            ByteOrder byteOrder,
            BooleanSupplier cancelled) {
        Map<Integer, Die> types = new HashMap<>();
        for (var constant : constants) {
            checkCancelled(cancelled);
            int key = constant.bits() * 2 + (constant.signed() ? 1 : 0);
            Die type = types.get(key);
            if (type == null) {
                Die base = unit.child(DW_TAG_BASE_TYPE);
                base.string(DW_AT_NAME, typeNames.get(key));
                base.constant(DW_AT_BYTE_SIZE, (constant.bits() + 7) / 8);
                if (constant.bits() % 8 != 0) {
                    base.constant(DW_AT_BIT_SIZE, constant.bits());
                    // DWARF 5 section 5.1 counts from the beginning of storage.
                    // Integer constants occupy its low bits in either byte order.
                    base.uleb(DW_AT_DATA_BIT_OFFSET, byteOrder == ByteOrder.BIG_ENDIAN ? 8 - constant.bits() % 8 : 0);
                }
                base.constant(DW_AT_ENCODING, constant.signed() ? DW_ATE_SIGNED : DW_ATE_UNSIGNED);
                type = unit.child(DW_TAG_CONST_TYPE);
                type.reference(DW_AT_TYPE, base);
                types.put(key, type);
            }
            Die die = unit.child(DW_TAG_VARIABLE);
            die.string(DW_AT_NAME, constant.name());
            die.reference(DW_AT_TYPE, type);
            die.flag(DW_AT_ARTIFICIAL, true);
            die.flag(DW_AT_EXTERNAL, true);
            if (constant.signed()) die.sleb(DW_AT_CONST_VALUE, constant.value());
            else die.uleb(DW_AT_CONST_VALUE, constant.value());
            // Deliberately no location, lifetime, source row or recovered-variable coverage entry.
        }
    }

    private static Path requireFile(Path value, String description) throws IOException {
        Path path = FileSystemPaths.resolveLeaf(value, description);
        if (!Files.isRegularFile(path)) {
            throw new IllegalArgumentException(description + " does not exist: " + path);
        }
        return path;
    }
}
