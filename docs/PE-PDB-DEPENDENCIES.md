# ELF and DWARF dependencies at the export boundary

This is the M0 inventory for the [export contract](PE-PDB-CONTRACT.md), based on `94c06606`. Paths in the tables are relative to `src/main/java/ghidradwarfforge` and omit `.java`. Each row gives a disposition for the indicated dependency. **Adapt** creates a format-neutral representation. **Isolate** moves a dependency behind the ELF backend or its target profile. **Keep** preserves an already format-specific implementation or a shared algorithm with no encoding dependency.

## Image selection, addresses and Ghidra evidence

| Consumers | Dependency | Disposition |
| --- | --- | --- |
| `ExporterPreflight`, `GhidraExportCommand` | Preflight description and export dispatch. The command directly opens `ElfImage`, obtains `DwarfTarget`, invokes `DwarfSidecarExporter` with `dwarf.ExportRequest` and consumes `dwarf.ExportResult`. | Adapt dispatch and the common request/result. Isolate compression, equate-name reservations, firmware, GDB loader, call-site and synthesized-unwind setup in the ELF path. |
| `GhidraExportConsistency` | Imported-ELF path, byte identity and saved-program consistency | Adapt format checks to the selected image reader. Keep file observations, revalidation and cancellation. |
| `GhidraImageBase`, `AddressNormalizer` | SDK `ElfLoader.getElfOriginalImageBase`, ELF-named modular translation and exclusive range ends | Isolate the loader property. Adapt the translation API to preferred-image coordinates. Keep width, overflow and inverse-rebase semantics. |
| `GhidraFunctionSymbols` | `ElfImage` for target-dependent function handling and original addresses | Adapt function gathering and entry/range normalization. Isolate the ELF target policy. |
| `GhidraArm32FunctionModes`, `GhidraArm32SectionModes` | `DwarfTarget`, `ElfFunctionModeCue`, `ElfFunctionAlias`, `Arm32SectionModes` and `ElfImage` | Isolate original ELF mapping-symbol and section-mode emission. Preserve recorded instruction-mode evidence independently where PE needs it. |
| `GhidraFunctionAliases`, `GhidraEquateNames` | `ElfFunctionAlias`, `EquateNameReservations` and ELF-normalized addresses | Adapt recovered aliases and names. Isolate ELF symbol-table admission and reservations. |
| `GhidraTargetAgreement` | `ElfImage`, `DwarfTarget.fromElf`, loader and register profile agreement | Isolate ELF header interpretation. Adapt the agreement check at preflight with a separate PE adapter. |
| `GhidraCortexM3Profile`, `GhidraMmioProfile` | `ElfImage`, Cortex-M attributes, target flags | Isolate the firmware/MMIO profile selection. PE processor identity does not select it. |
| `GhidraCallParameters`, `GhidraCompilerCallPolicy` | `ElfImage`, `DwarfTarget`, `MipsWideCallPolicy`, unwind profile and DWARF register IDs in call-value plans | Adapt parameter identity, storage and convention evidence. Isolate ELF ABI rules and DWARF call-site retrieval. Use Windows-specific convention evidence for PE. |
| `GhidraInstructionEvidence`, `GhidraLexicalScopes`, `GhidraListingAnnotationSource`, `GhidraSourceContext`, `GhidraSyntheticSource`, `GhidraTypeGraph`, `GhidraVtableBindings` | `toElfAddress` or `toElfExclusiveEnd` used for instruction, scope, global, token or table addresses | Adapt translation at extraction. Keep token addresses, scope/type identity and source ordering. Isolate original ELF vtable-symbol admission. |
| `GhidraRegisterStorage`, `RegisterByteSlice`, `GhidraVariableStorage`, `LocalPrefixes`, `CompositeValueFlow` | Register-map admission, logical pieces, debugger-facing storage and flow evidence | Adapt register identity and map-independent bit positions. Keep proven lifetime endpoints, unavailable intervals and object-byte order. |
| `GhidraDataTypes`, `UnsignedAddress` | Comments reference `DW_AT_byte_size`, `DW_AT_noreturn`, `DW_EH_PE` and ELF64 | Keep extraction and unsigned arithmetic. The producer chooses attributes and pointer encodings. |
| `model/FunctionRange`, `model/FunctionSymbol`, `types/LexicalScopeModel`, `types/VtableEvidence`, `types/GlobalScopeNames` | ELF address terminology, range-list/DW_AT_entry_pc policy, GDB-visible spelling and original ELF alias admission | Adapt address terminology and isolate DWARF presentation decisions. Keep entry-point, disjoint range, ownership and name evidence. |
| `types/ProgramTypeModel`, `types/TypeGraph` | The program model reaches DWARF register numbers through `VariableStorageModel`. Canonical type references themselves carry no DIE offsets. | Adapt the nested storage model. Keep canonical type identities and physical layouts. |

## Registers, target policy, calls and frames

| Consumers | Dependency | Disposition |
| --- | --- | --- |
| `locations/VariableStorageModel` | `DwarfRegister(ghidraName, dwarfNumber, lowBytePieceBits)` in register and register-relative storage, frame-base assumptions in stack storage | Adapt to a target-qualified register and physical slice with defined stack anchor. Keep evidence, pieces, indirection and interval structure. |
| `locations/TargetRegisterMap` | `ElfImage`, `MipsAbiFlags`, SDK DWARF numbering, ELF/GDB profiles and paired/sliced register handling | Isolate ELF profile selection and DWARF numbers. Adapt the verified physical-register/alias/piece description for common extraction. CodeView has an independent mapping. |
| `targets/TargetParameterAllocation` | Selects parameter admission from `ElfImage` | Adapt the dispatch to bound ABI policy. |
| `targets/Aarch64ParameterAllocation`, `targets/I386ParameterAllocation` | `ElfImage` and `DwarfTarget.fromElf` | Isolate existing ABI admission. Reuse generic allocation evidence only after Windows convention checks. |
| `targets/ArmCompositeParameterAllocation`, `targets/ArmHfaParameterAllocation`, `targets/MipsWideParameterAllocation` | `ElfImage`, `Arm32CallAbi`, `MipsAbiFlags` | Isolate these ELF ABI rules. Preserve their tested register/stack behavior. |
| `targets/CxxAbiProfile` | Existing ELF/Itanium C++ evidence profile | Keep as an ELF profile. MSVC evidence needs its own vfptr, vbptr, RTTI and calling rules. |
| `calls/CallSitePlan`, `calls/CallValue` | DWARF register IDs, DW_OP operations, LEB128 call-value encoding and GDB admission | Isolate the DWARF call-site plan and encoding. PDB has no equivalent call-site record. |
| `calls/GhidraBoundedSwitch`, `calls/GhidraCallSiteEvidence`, `calls/GhidraTailStateProof` | `ElfImage`, `ElfCodeBytes`, `ElfRelocationEffects`, translated code addresses and unwind proof | Isolate ELF byte and relocation checks with the existing call-site feature. |
| `calls/GhidraCallArgumentFlow`, `calls/GhidraCallSitePlan` | `ElfImage`, `UnwindAbiProfile`, register numbering and normalized addresses | Isolate ELF call-site construction. Keep independent flow evidence available for future consumers. |
| `targets/DwarfValidationProfile`, `targets/UnwindRelocationProfile`, `targets/UnwindSectionProfile` | DW_CFA opcodes, `ElfImage`, ELF relocations, MIPS/ARM section types | Keep with the ELF validator/unwind implementation. |
| `targets/UnwindAbiProfile` | `ElfImage`, ELF machine/ABI, CFA and register numbers | Isolate target selection and DWARF register-number conversion. |
| `unwind/CallFramePlan`, `unwind/UnwindFrameRows`, `unwind/GhidraUnwindFrames`, `unwind/UnwindFlow` | CFA, register recovery rows, frame offsets and preferred-address translation | Adapt proven frame facts and register identities for x86 frame data. Isolate CFI encoding. |
| `unwind/GhidraUnwindCalls`, `unwind/GhidraUnwindRecovery`, `unwind/UnwindOptions` | `ElfImage`, `ElfCodeBytes`, `OriginalUnwindCoverage`, `ElfRelocatedPointers`, original sections and command options | Isolate ELF sources and options. PE x64/ARM64 use the original PE's unwind tables. |
| `unwind/OriginalFrameRanges`, `unwind/UnwindStackSeparation` | DWARF CFI and LEB128 reader, ELF memory regions and translated instruction addresses | Keep original-frame decoding with ELF. Adapt region facts only when supported by the selected image. |
| `unwind/GhidraUnwindInstructions`, `unwind/UnwindCalls` | Instruction and flow inputs to existing unwind proofs | Keep the instruction/flow algorithms. Their existing profile callers supply the format-specific evidence. |

## Writing, publication, and reporting

| Consumers | Dependency | Disposition |
| --- | --- | --- |
| `dwarf/ExportRequest` | `ElfFunctionModeCue`, `ElfFunctionAlias`, alias mode cues, `Arm32SectionModes.Evidence`, frame plan, functions, types and source | Adapt the common snapshot. Isolate all ELF mode and alias records in ELF options. |
| `dwarf/ExportResult` | `elf.DwarfTarget`, ELF section names and DWARF-flavored `ExportEmission` | Adapt target, counts and diagnostics. Isolate producer-specific emission metadata. |
| `coverage/ExportEmission`, `coverage/SourceCoverageIndex`, `coverage/SourceCoverageInventory`, `coverage/TypeCoverageIndex` | `Dwarf5LineTable.Result`, `Dwarf5LocationLists.PlannedRange`, `DwarfLocationExpression.Expression`, DIE/type references and offsets | Isolate encoded evidence. Adapt common emitted ranges, line observations, canonical type references and omissions. Count each backend's actual output. |
| `source/FunctionStaticPolicy`, `source/SyntheticSourceFile`, `output/SourceBundleFiles` | Symbol-only DWARF terminology, temporary file prefix, DWARF source filenames | Keep source bytes, failed-decompilation behavior and part verification. Adapt caller-provided filenames. |
| `output/SourceBundle` | `Dwarf5LineTable` file layout | Adapt logical partitioning and source bytes. Isolate the DWARF layout conversion. |
| `output/OutputPathPolicy`, `output/CompanionArtifactPublisher` | Original-ELF diagnostics, default `.dbg` suffix, optional GDB companion | Adapt format-selected naming, validation and replacement admission. Keep the transaction and rollback machinery. |
| `output/PublicationJournal`, `output/FileDigests`, `output/ExportArtifactHashBinding` | Existing journal/command naming and ELF wording in comments | Keep recovery compatibility, stable observations and digest semantics. |
| `output/ExportReport`, `output/ExportReportClaims`, `output/UnwindEvidenceJson` | `DwarfTarget`, `ElfImage`, ELF machine/section/unwind evidence and historical libdwarf/producer fields | Adapt a format-tagged report. Keep historical ELF readers and isolate producer-specific fields. |
| `output/CoverageReportJson`, `output/CoverageReportClaims`, `output/CoverageComparison`, `output/CoveragePresentation`, `output/CoverageReportTool` | ELF_LINK_TIME address domain, DWARF metric terms, GDB-oriented presentation and CLI help | Adapt new profiles and presentation. Keep old domain semantics. Compare only compatible domains/metrics. |
| `firmware/FirmwareExportImage`, `firmware/FirmwareTarget`, `firmware/GhidraFirmwareSession`, `formatters/FormatterPlan` | Synthetic ELF metadata, `ElfImage`, EABI flags, GDB pretty-printer generation | Keep these format-specific routes. |

## Boundaries and cross-checks

- Keep the classes under `elf/`, the DWARF encoders under `dwarf/` and `encoding/`, and the checker under `validation/` with the existing backend. This includes the direct `ElfImage` consumers `dwarf/DwarfSidecarExporter` and `validation/StrictDwarfChecker`. Keep `nativeapi/DwarfTarget`, `nativeapi/DwarfConstants` and `nativeapi/MinimalDwarfSidecarExporter` as existing compatibility APIs, including the former's direct `ElfImage` reference. The shared request/result changes are listed above.
- Adapt ordinary export and preflight in `ghidra_scripts/` and the Bash/PowerShell headless wrappers to select by input. Keep the explicit GDB loader, compression, ELF unwind, MMIO, formatter and firmware choices scoped to ELF. Keep the GDB loader and formatter Python resources and the ELF checker CLI with their respective consumers. Keep report and recovery launchers compatible with existing exports.
- Keep existing architecture, mutation, strict-validator and debugger harnesses. When moving a production type, audit script literals, mutation source anchors, coverage inventories, Gradle tasks and public-API probes as well as Java imports. A green compile alone cannot verify those callers.
- The literal `ElfImage` count is 31 Java files outside `elf/` at this revision. Reproduce it with `git grep -l -w ElfImage -- src/main/java | grep -v '/elf/'`. For fully qualified or imported dependencies search `ghidradwarfforge\.(elf|dwarf|encoding|nativeapi|validation)\.`. For indirect dependencies search for `toElfAddress`, `toElfExclusiveEnd`, `dwarfRegister`, `dwarfNumber`, `DW_`, `ELF_LINK_TIME`, `.dbg` and Ghidra's `ElfLoader`. The tables include indirect address, report, source and storage dependencies beyond the 31 direct files.
