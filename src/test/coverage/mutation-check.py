#!/usr/bin/env python3
"""Compile bounded, explicit mutants outside the checkout and require behavioral failures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


REPO = Path(__file__).resolve().parents[3]
UNWIND_ARITHMETIC = "ghidradwarfforge/unwind/UnwindFlow.java"
UNWIND_ARITHMETIC_TEST = "ghidradwarfforge.unwind.UnwindArithmeticSmoke"
UNWIND_MEMORY_TEST = "ghidradwarfforge.unwind.UnwindMemorySmoke"
UNWIND_CALL_MEMORY_TEST = "ghidradwarfforge.unwind.UnwindCallMemorySmoke"
UNWIND_CALL_MEMORY_MUTANTS = [
    ("unwind-call-ignores-write-bound", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "slot.offset() < bound", "false"),
    ("unwind-call-drops-exact-boundary-slot", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "slot.offset() < bound", "slot.offset() <= bound"),
    ("unwind-call-wraps-write-bound", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "Math.addExact(address.offset(), call.writeBound())", "address.offset() + call.writeBound()"),
    ("unwind-call-preserves-partial-register-alias", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "!call.preserved().contains(cell)", "call.preserved().stream().noneMatch(kept -> overlaps(kept, cell))"),
    ("unwind-call-forgets-stack-adjustment", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "plus(stack, new Constant(call.stackAdjustment(), stackPointer.bytes()), false, stackPointer.bytes())",
     "plus(stack, new Constant(0, stackPointer.bytes()), false, stackPointer.bytes())"),
    ("unwind-call-retains-released-memory", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "if (stackWritten) {", "if (false) {"),
    ("unwind-call-truncates-summary-adjustment", UNWIND_ARITHMETIC, UNWIND_CALL_MEMORY_TEST,
     "new Constant(call.stackAdjustment(), stackPointer.bytes()).signed() != call.stackAdjustment()", "false"),
]
UNWIND_MEMORY_MUTANTS = [
    ("unwind-memory-misses-last-byte-overlap", UNWIND_ARITHMETIC, UNWIND_MEMORY_TEST,
     "left <= right + rightBytes - 1", "left < right + rightBytes - 1"),
    ("unwind-memory-misses-first-byte-overlap", UNWIND_ARITHMETIC, UNWIND_MEMORY_TEST,
     "right <= left + leftBytes - 1", "right < left + leftBytes - 1"),
    ("unwind-memory-retains-unknown-store-aliases", UNWIND_ARITHMETIC, UNWIND_MEMORY_TEST,
     "else if (!separation.permits(address, store.bytes())) memory.clear();",
     "else if (!separation.permits(address, store.bytes())) { }"),
    ("unwind-memory-stores-mismatched-value-width", UNWIND_ARITHMETIC, UNWIND_MEMORY_TEST,
     "value != null && value.bytes() == store.bytes()", "value != null"),
    ("unwind-memory-reloads-adjacent-address", UNWIND_ARITHMETIC, UNWIND_MEMORY_TEST,
     "memory.get(new Slot(stack.offset(), output.bytes()))", "memory.get(new Slot(stack.offset() + 1, output.bytes()))"),
]
UNWIND_ARITHMETIC_MUTANTS = [
    ("unwind-arithmetic-ignores-left-width", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "left.bytes() != bytes", "false"),
    ("unwind-arithmetic-ignores-right-width", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "right.bytes() != bytes", "false"),
    ("unwind-arithmetic-commutes-subtraction", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "!subtract && left instanceof Constant && !(right instanceof Constant)",
     "left instanceof Constant && !(right instanceof Constant)"),
    ("unwind-arithmetic-preserves-shifted-caller-value", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "return offset == 0 ? left : null;", "return left;"),
    ("unwind-arithmetic-wraps-stack-offset", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "Math.addExact(stack.offset(), offset)", "stack.offset() + offset"),
    ("unwind-arithmetic-exceeds-target-offset-width", UNWIND_ARITHMETIC, UNWIND_ARITHMETIC_TEST,
     "bytes < 8 && (offset <", "false && (offset <"),
]
UNIT = "ghidradwarfforge/dwarf/DwarfCompilationUnit.java"
DWARF_OUTPUT = "ghidradwarfforge/dwarf/DwarfOutput.java"
RELOCATE = "ghidradwarfforge/dwarf/SyntheticSourceRelocation.java"
PUBLISH = "ghidradwarfforge/output/CompanionArtifactPublisher.java"
UNIT_TEST = "ghidradwarfforge.dwarf.DwarfCompilationUnitSmoke"
RELOCATE_TEST = "ghidradwarfforge.dwarf.SyntheticSourceRelocationBoundarySmoke"
PUBLISH_TEST = "ghidradwarfforge.output.CompanionPublicationFailureSmoke"
PROTECT = "ghidradwarfforge/GhidraProjectOutputProtection.java"
PROTECT_TEST = "ghidradwarfforge.GhidraProjectOutputProtectionSmoke"
FIRMWARE = "ghidradwarfforge/firmware/FirmwareExportImage.java"
# An oracle named "junit:<class>" runs that JUnit class through the console launcher.
JUNIT = "junit:"
PUBLICATION_HOST_TEST = JUNIT + "ghidradwarfforge.output.PublicationHostDiagnosticsTest"
PUBLICATION_ACCESS_TEST = JUNIT + "ghidradwarfforge.output.PosixPublicationAccessTest"
EXPORT_HOST_TEST = JUNIT + "ghidradwarfforge.GhidraExportHostTest"
PUBLICATION_HOST_MUTANTS = [
    ("export-skips-publication-host-preflight", "ghidradwarfforge/GhidraExportCommand.java", EXPORT_HOST_TEST,
     "        CompanionArtifactPublisher.requireSupportedHost();\n        String executablePath",
     "        String executablePath"),
    ("linux-rename-error-drops-original-errno", "ghidradwarfforge/output/LinuxAtomicRename.java", PUBLICATION_HOST_TEST,
     'rename failed (errno=" + error +', 'rename failed (errno=" + 0 +'),
    ("linux-rename-error-propagates-strerror-failure", "ghidradwarfforge/output/LinuxAtomicRename.java", PUBLICATION_HOST_TEST,
     "            detail = null;", "            throw unavailable;"),
    ("windows-exchange-drops-native-cause", "ghidradwarfforge/output/PublicationExchange.java", PUBLICATION_HOST_TEST,
     'throw new IOException("Windows transactional rename is unavailable", unavailable);',
     'throw new IOException("Windows transactional rename is unavailable");'),
    ("new-files-keep-the-launcher-umask", "ghidradwarfforge/output/PosixPublicationAccess.java", PUBLICATION_ACCESS_TEST,
     "Files.setPosixFilePermissions(probe, permissions);", "Files.getPosixFilePermissions(probe);"),
]
FIRMWARE_TEST = JUNIT + "ghidradwarfforge.firmware.FirmwareImageLifecycleTest"
INHERITANCE = "ghidradwarfforge/dwarf/DwarfInheritanceExpression.java"
INHERITANCE_TEST = "ghidradwarfforge.dwarf.DwarfInheritanceExpressionSmoke"
UNWIND_REPORT = "ghidradwarfforge/output/UnwindEvidenceJson.java"
UNWIND_REPORT_TEST = "ghidradwarfforge.output.UnwindEvidenceJsonBoundarySmoke"
INTRA_RAW = "ghidradwarfforge/IntraInstructionFlow.java"
FIRMWARE_MAP = "ghidradwarfforge/firmware/FirmwareMemoryMap.java"
FIRMWARE_MAP_TEST = "ghidradwarfforge.firmware.FirmwareMemoryMapSmoke"
MIPS_AGGREGATE = "ghidradwarfforge/elf/MipsAggregateCallPolicy.java"
MIPS_AGGREGATE_TEST = "ghidradwarfforge.elf.MipsAggregateCallPolicySmoke"
CALL_TYPE_ALIASES = "ghidradwarfforge/elf/CallTypeAliases.java"
MIPS_SIGNATURE = "ghidradwarfforge/elf/MipsWideCallPolicy.java"
MIPS_SIGNATURE_TEST = "ghidradwarfforge.elf.MipsWideSignatureBoundarySmoke"
ARM_SIGNATURE = "ghidradwarfforge/elf/Arm32CallPolicy.java"
ARM_SIGNATURE_TEST = "ghidradwarfforge.elf.ArmCallSignatureBoundarySmoke"
ARM_ABI_METADATA = "ghidradwarfforge/elf/Arm32CallAbi.java"
ARM_ABI_METADATA_TEST = "ghidradwarfforge.elf.Arm32CallPolicySmoke"
SOURCE_DISPOSITION = "ghidradwarfforge/source/SyntheticSourceFile.java"
SOURCE_DISPOSITION_TEST = "ghidradwarfforge.source.SyntheticSourceDispositionSmoke"
INHERITANCE_BUDGET = "ghidradwarfforge/GhidraInheritanceBindings.java"
INHERITANCE_BUDGET_TEST = "ghidradwarfforge.InheritanceBudgetSmoke"
UNWIND_PROFILE_METADATA_TEST = "ghidradwarfforge.unwind.UnwindAbiProfileSmoke"
FUNCTION_MODEL_TEST = "ghidradwarfforge.dwarf.FunctionEntrySmoke"
COMPATIBILITY_FACADE_TEST = JUNIT + "ghidradwarfforge.nativeapi.CompatibilityFacadeTest"
SUSPENDED_CALLER = "ghidradwarfforge/locations/SuspendedCallerLocations.java"
SUSPENDED_CALLER_TEST = JUNIT + "ghidradwarfforge.locations.SuspendedCallerLocationsTest"
INHERITANCE_PHYSICAL_TEST = "ghidradwarfforge.InheritanceBindingEvidenceSmoke"
OMISSION_AUTHORITY_TEST = "ghidradwarfforge.AllocationOmissionAuthoritySmoke"
INTRA_RAW_TEST = "ghidradwarfforge.IntraInstructionBoundarySmoke"
CUSTOM_SCALAR = "ghidradwarfforge/GhidraCustomCallStorage.java"
CUSTOM_SCALAR_TEST = "ghidradwarfforge.CustomScalarCallStorageSmoke"
FRAME_DISCOVERY = "ghidradwarfforge/elf/SectionlessUnwind.java"
TRUNCATED_AFFINE_TEST = "ghidradwarfforge.TruncatedAffineBoundarySmoke"
DELAY_CONTRACT_TEST = "ghidradwarfforge.DelayedReturnPrefixSmoke"
COPY_CHAIN_IDENTITY_TEST = "ghidradwarfforge.RegisterCopyChainSmoke"
REGISTER_CONTROL_TEST = "ghidradwarfforge.RegisterControlBoundarySmoke"
FORMATTER_SELECTION_TEST = "ghidradwarfforge.formatters.FormatterPlanSmoke"
REPORT_INVENTORY_TEST = "ghidradwarfforge.output.ExportReportDetailsSmoke"
FIRMWARE_INPUT_TEST = "ghidradwarfforge.output.FirmwareInputsSmoke"
FRAME_CORROBORATE_TEST = "ghidradwarfforge.elf.InheritedFrameBytesSmoke"
FRAME_DISCOVERY_TEST = "ghidradwarfforge.elf.SectionlessUnwindBoundarySmoke"
RELOCATED_POINTER = "ghidradwarfforge/elf/ElfRelocatedPointers.java"
RELOCATED_POINTER_TEST = "ghidradwarfforge.elf.ElfRelocatedPointersSmoke"
FIRMWARE_CAPTURE = "ghidradwarfforge/firmware/GhidraFirmwareMemoryMap.java"
FIRMWARE_CAPTURE_TEST = "ghidradwarfforge.firmware.FirmwareCaptureConsistencySmoke"
CORTEX_M_CODE = "ghidradwarfforge/GhidraCortexMCode.java"
CORTEX_M_CODE_TEST = "ghidradwarfforge.GhidraCortexMCodeSmoke"
ARM_HFA = "ghidradwarfforge/targets/ArmHfaParameterAllocation.java"
ARM_HFA_TEST = "ghidradwarfforge.ArmHfaAdmissionSmoke"
ARM_COMPOSITE = "ghidradwarfforge/targets/ArmCompositeParameterAllocation.java"
ARM_COMPOSITE_TEST = "ghidradwarfforge.ArmCompositeAdmissionSmoke"
UNWIND_CAPTURE = "ghidradwarfforge/unwind/GhidraUnwindInstructions.java"
UNWIND_CAPTURE_TEST = "ghidradwarfforge.unwind.UnwindCaptureAdmissionSmoke"
MMIO = "ghidradwarfforge/output/MmioSelection.java"
MMIO_TEST = "ghidradwarfforge.output.MmioSelectionBoundarySmoke"
MMIO_PROFILE_TEST = "ghidradwarfforge.GhidraMmioEvidenceSmoke"
DIRECT_CALL_SHAPE_TEST = "ghidradwarfforge.DirectLeafCallSmoke"
CALL_RETURNS = "ghidradwarfforge/GhidraCallReturns.java"
REGISTER_SLICE_TEST = "ghidradwarfforge.RegisterByteSliceFlowSmoke"
FUNCTION_EXTRACTION_TEST = "ghidradwarfforge.QualifiedFunctionNameSmoke"
RECOVERY_CONTRACT_TEST = "ghidradwarfforge.RecoveredParameterSmoke"
FUNCTION_ALIASES_TEST = "ghidradwarfforge.GhidraFunctionAliasesSmoke"
# Only the shared-read check: the full ParallelDecompilationSmoke takes about 38 s on CI.
DECOMPILER_SHARED_READS_TEST = "ghidradwarfforge.DecompilerSharedReadsSmoke"
CXX_SELECTION = "ghidradwarfforge/output/CxxSelection.java"
CXX_SELECTION_TEST = "ghidradwarfforge.output.CxxSelectionBoundarySmoke"
PROGRAM_TYPES = "ghidradwarfforge/types/ProgramTypeModel.java"
PROGRAM_TYPES_TEST = "ghidradwarfforge.types.ProgramTypeModelBoundarySmoke"
SECTIONLESS = "ghidradwarfforge/elf/SectionlessDynamicSymbols.java"
SECTIONLESS_TEST = "ghidradwarfforge.elf.SectionlessDynamicSymbolsSmoke"
DYNAMIC = "ghidradwarfforge/elf/DynamicSymbolMirror.java"
DYNAMIC_TEST = "ghidradwarfforge.elf.DynamicSymbolMirrorSmoke"
SOURCE_FILES = "ghidradwarfforge/output/SourceBundleFiles.java"
SOURCE_FILES_TEST = "ghidradwarfforge.output.SourceBundleFilesSmoke"
SOURCE_BUNDLE = "ghidradwarfforge/output/SourceBundle.java"
SOURCE_BUNDLE_TEST = "ghidradwarfforge.output.SourceBundleSmoke"
REPORT_CLAIMS = "ghidradwarfforge/output/CoverageReportClaims.java"
REPORT_CLAIMS_TEST = "ghidradwarfforge.output.CoverageReportClaimsBoundarySmoke"
TYPE_CLAIMS_TEST = "ghidradwarfforge.output.CoverageTypeEvidenceSmoke"
LOCAL_MAPPING = "ghidradwarfforge/GhidraLocalMappings.java"
LOCAL_MAPPING_TEST = "ghidradwarfforge.LocalMappingsSmoke"
MIPS_ALLOCATION = "ghidradwarfforge/targets/MipsWideParameterAllocation.java"
MIPS_ALLOCATION_TEST = "ghidradwarfforge.MipsN32ParameterAllocationSmoke"
STACK_FLOW = "ghidradwarfforge/StackValueFlow.java"
STACK_FLOW_TEST = "ghidradwarfforge.RegisterByteSliceFlowSmoke"
STACK_TRANSFER_TEST = "ghidradwarfforge.StackTransferShapeSmoke"
STACK_CARRIER_TEST = "ghidradwarfforge.StackValueFlowSmoke"
STACK_LOCAL_TEST = "ghidradwarfforge.StackLocalLifetimeSmoke"
STACK_LOCAL = "ghidradwarfforge/StackLocalLifetime.java"
INDIRECT_METADATA_TEST = "ghidradwarfforge.IndirectParameterStorageSmoke"
STORAGE_REFINEMENT_TEST = "ghidradwarfforge.StorageRefinementSmoke"
VTABLE_BINDINGS = "ghidradwarfforge/GhidraVtableBindings.java"
VTABLE_BINDINGS_TEST = "ghidradwarfforge.VtableBindingEvidenceSmoke"
STATIC_RECOVERY = "ghidradwarfforge/GhidraStaticRecovery.java"
STATIC_RECOVERY_TEST = "ghidradwarfforge.StaticRecoverySmoke"
LEXICAL_RECORD_TEST = "ghidradwarfforge.LexicalScopeEvidenceSmoke"
STATIC_BINDING_TEST = "ghidradwarfforge.StaticBindingEvidenceSmoke"
BOUNDED_SWITCH = "ghidradwarfforge/calls/GhidraBoundedSwitch.java"
BOUNDED_SWITCH_TEST = "ghidradwarfforge.calls.BoundedSwitchProofSmoke"
ARM_MODE_INVENTORY = "ghidradwarfforge/elf/Arm32FunctionAliasSymbols.java"
ARM_MODE_INVENTORY_TEST = "ghidradwarfforge.elf.Arm32FunctionAliasSymbolsSmoke"
ARM_MODE_SYMBOLS = "ghidradwarfforge/elf/Arm32ModeSymbols.java"
ARM_MODE_SYMBOLS_TEST = "ghidradwarfforge.elf.Arm32ModeSymbolsSmoke"
ARM_SAVED_MODES = "ghidradwarfforge/GhidraArm32FunctionModes.java"
ARM_SAVED_MODES_TEST = "ghidradwarfforge.GhidraArm32FunctionModesSmoke"
ARM_SECTION_EVIDENCE = "ghidradwarfforge/GhidraArm32SectionModes.java"
ARM_SECTION_EVIDENCE_TEST = "ghidradwarfforge.GhidraArm32SectionModesSmoke"
DATA_TYPES = "ghidradwarfforge/GhidraDataTypes.java"
CURATED_TYPES = "ghidradwarfforge/GhidraTypeGraph.java"
CURATED_TYPES_TEST = "ghidradwarfforge.FloatingTypeLayoutSmoke"
TYPE_IDENTITY_TEST = "ghidradwarfforge.DefaultTypeIdentitySmoke"
TARGET_DESCRIPTOR_TEST = "ghidradwarfforge.elf.DwarfTargetSmoke"
CALL_MEMORY = "ghidradwarfforge/CallMemoryEffects.java"
CALL_MEMORY_TEST = "ghidradwarfforge.CallMemoryEffectsSmoke"
CALL_PARAMETERS = "ghidradwarfforge/GhidraCallParameters.java"
CALL_PARAMETERS_TEST = "ghidradwarfforge.calls.GhidraCallArgumentFlowSmoke"

CXX_PROFILE = "ghidradwarfforge/GhidraCxxProfile.java"
CXX_PROFILE_TEST = "ghidradwarfforge.CxxProfileSmoke"
CALL_VALUE = "ghidradwarfforge/calls/CallValue.java"
CALL_VALUE_TEST = "ghidradwarfforge.calls.CallValueSmoke"
CALL_VALUE_ORACLE = REPO / "src/test/integration/check-call-values.py"
REPORT_LEXICAL = "ghidradwarfforge/output/ReportJsonReader.java"
REPORT_LEXICAL_TEST = JUNIT + "ghidradwarfforge.output.ReportValueReaderTest"
UNWIND_OPTIONS_TEST = JUNIT + "ghidradwarfforge.unwind.UnwindOptionsTest"
PDB_TEST = JUNIT + "ghidradwarfforge.pdb.PdbWriterTest"
PDB_SYMBOLS_TEST = JUNIT + "ghidradwarfforge.pdb.PdbSymbolsTest"
PDB_HASH = "ghidradwarfforge/pdb/PdbHash.java"
PDB_NAMED = "ghidradwarfforge/pdb/NamedStreamMap.java"
PDB_STRINGS = "ghidradwarfforge/pdb/PdbStringTable.java"
PDB_MSF = "ghidradwarfforge/pdb/MsfWriter.java"
PDB_STREAMS = "ghidradwarfforge/pdb/PdbStreams.java"
PDB_IDENTITY = "ghidradwarfforge/pdb/PdbIdentity.java"
PDB_WRITER = "ghidradwarfforge/pdb/PdbWriter.java"
PDB_OUTPUT = "ghidradwarfforge/pdb/LittleEndianOutput.java"
PDB_DBI = "ghidradwarfforge/pdb/DbiStream.java"
PDB_GLOBALS = "ghidradwarfforge/pdb/GlobalSymbolHash.java"
PDB_PUBLICS = "ghidradwarfforge/pdb/PublicsStream.java"
PDB_RECORDS = "ghidradwarfforge/pdb/SymbolRecords.java"
PDB_SECTIONS = "ghidradwarfforge/pdb/SectionTable.java"
PDB_SECTION = "ghidradwarfforge/pdb/PdbSection.java"
PDB_CONTENT = "ghidradwarfforge/pdb/PdbContent.java"
PDB_TYPES_TEST = JUNIT + "ghidradwarfforge.pdb.PdbTypesTest"
PDB_MAPPER_TEST = JUNIT + "ghidradwarfforge.pdb.PdbTypeMapperTest"
PDB_TYPES = "ghidradwarfforge/pdb/PdbTypes.java"
PDB_TABLE = "ghidradwarfforge/pdb/TypeTable.java"
PDB_TYPE_STREAM = "ghidradwarfforge/pdb/TypeStream.java"
PDB_TYPE_RECORDS = "ghidradwarfforge/pdb/TypeRecords.java"
PDB_MAPPER = "ghidradwarfforge/pdbmodel/PdbTypeMapper.java"
PDB_LINES_TEST = JUNIT + "ghidradwarfforge.pdb.PdbLinesTest"
PDB_LINES = "ghidradwarfforge/pdb/LineRecords.java"
PDB_LOCALS_TEST = JUNIT + "ghidradwarfforge.pdb.PdbLocalsTest"
PDB_LOCALS = "ghidradwarfforge/pdb/LocalRecords.java"
PDB_REGISTERS = "ghidradwarfforge/pdb/CodeViewRegisters.java"
PDB_MACHINES_TEST = JUNIT + "ghidradwarfforge.pdb.PdbMachinesTest"
PDB_FRAMES = "ghidradwarfforge/pdb/FrameDataRecords.java"
PDB_CLASSES_TEST = JUNIT + "ghidradwarfforge.pdb.PdbClassesTest"
PDB_TARGETS_TEST = JUNIT + "ghidradwarfforge.pdb.PdbTargetsTest"
PDB_WRITER_MUTANTS = [
    ("pdb-hash-omits-case-mask", PDB_HASH, PDB_TEST, "result |= 0x20202020;", "result |= 0;"),
    ("pdb-hash-sign-extends-tail-byte", PDB_HASH, PDB_TEST, "result ^= bytes[index] & 0xff;", "result ^= bytes[index];"),
    ("pdb-hash-shifts-wrong-width", PDB_HASH, PDB_TEST, "result ^= result >>> 11;", "result ^= result >>> 12;"),
    ("named-map-probes-backward", PDB_NAMED, PDB_TEST,
     "bucket = (bucket + 1) % buckets.length;", "bucket = (bucket + buckets.length - 1) % buckets.length;"),
    ("named-map-miscounts-present-words", PDB_NAMED, PDB_TEST,
     "output.u32(words.length);", "output.u32(words.length + 1);"),
    ("named-map-grows-to-odd-capacity", PDB_NAMED, PDB_TEST,
     "rehash(buckets, maxLoad(buckets.length) * 2);", "rehash(buckets, maxLoad(buckets.length) * 2 + 1);"),
    ("info-omits-nimac-word", PDB_STREAMS, PDB_TEST,
     "return output.u32(0).u32(FEATURE_VC140).toByteArray();", "return output.u32(FEATURE_VC140).toByteArray();"),
    ("info-writes-fixed-age", PDB_STREAMS, PDB_TEST,
     ".u32(identity.signature()).u32(identity.age())", ".u32(identity.signature()).u32(1)"),
    ("dbi-writes-signature-as-age", PDB_DBI, PDB_TEST,
     ".u32(VERSION_V70).u32(identity.age())", ".u32(VERSION_V70).u32(identity.signature())"),
    ("dbi-drops-machine", PDB_DBI, PDB_TEST, ".u16(0).u16(machine).u32(0)", ".u16(0).u16(0).u32(0)"),
    ("content-accepts-wide-machine", PDB_CONTENT, PDB_SYMBOLS_TEST, "machine > 0xffff", "machine > 0x10000"),
    ("dbi-omits-module-symbol-size", PDB_DBI, PDB_SYMBOLS_TEST,
     ".u16(module.stream()).u32(module.symbolBytes())", ".u16(module.stream()).u32(0)"),
    ("dbi-leaves-contributions-unsorted", PDB_DBI, PDB_SYMBOLS_TEST,
     ".sorted(Comparator.comparingInt(Contribution::section).thenComparingLong(Contribution::offset))",
     ".sorted((left, right) -> 0)"),
    ("dbi-drops-section-header-stream", PDB_DBI, PDB_SYMBOLS_TEST,
     "optional.u16(slot == SECTION_HEADER_SLOT ? streams.sectionHeaders()", "optional.u16(slot == -1 ? streams.sectionHeaders()"),
    ("section-map-drops-write-flag", PDB_DBI, PDB_SYMBOLS_TEST, "flags |= MAP_WRITE;", "flags |= 0;"),
    ("section-map-inverts-32-bit-flag", PDB_DBI, PDB_SYMBOLS_TEST,
     "if ((characteristics & SCN_MEM_16BIT) == 0) {", "if ((characteristics & SCN_MEM_16BIT) != 0) {"),
    ("global-hash-stores-raw-offsets", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "records.u32(entry.offset() + 1).u32(1);", "records.u32(entry.offset()).u32(1);"),
    ("global-hash-counts-bucket-starts-in-file-records", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "starts.add(count * BUCKET_START_UNIT);", "starts.add(count * 8);"),
    ("global-hash-sorts-with-case", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "a = Character.toLowerCase(a);", "a = a;"),
    ("global-hash-reverses-ties", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     ".thenComparingLong(Entry::offset);", ".thenComparing(Entry::offset, Comparator.reverseOrder());"),
    ("global-hash-sorts-mixed-buckets-directly", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "for (Entry entry : order(chain)) {",
     "chain.sort(Comparator.comparing(Entry::bytes, GlobalSymbolHash::compareNames)\n"
     "                .thenComparingLong(Entry::offset));\n            for (Entry entry : chain) {"),
    ("global-hash-puts-other-names-first", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "while (below < byBytes.size() && compareNames(", "while (false && below < byBytes.size() && compareNames("),
    ("global-hash-forgets-earlier-ascii-names", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     "last = Math.max(last, byBytes.get(below++));", "last = byBytes.get(below++);"),
    ("global-hash-orders-case-ties-by-offset", PDB_GLOBALS, PDB_SYMBOLS_TEST,
     ".thenComparing(Entry::bytes, Arrays::compareUnsigned).thenComparingLong", ".thenComparingLong"),
    ("global-hash-writes-empty-bitmap", PDB_GLOBALS, PDB_TEST,
     "long bucketBytes = starts.isEmpty() ? 0 : 4L * (bitmap.length + starts.size());",
     "long bucketBytes = 4L * (bitmap.length + starts.size());"),
    ("publics-map-ignores-section", PDB_PUBLICS, PDB_SYMBOLS_TEST,
     ".sorted(Comparator.<Entry>comparingInt(entry -> entry.location().section())",
     ".sorted(Comparator.<Entry>comparingInt(entry -> 0)"),
    ("publics-header-omits-address-map", PDB_PUBLICS, PDB_SYMBOLS_TEST,
     ".u32(hash.length).u32(4L * entries.size())", ".u32(hash.length).u32(0)"),
    ("record-pads-to-two-bytes", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "int padded = (4 + body.length + 3) & ~3;", "int padded = (4 + body.length + 1) & ~1;"),
    ("record-exceeds-codeview-limit", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "if (padded > MAX_RECORD_LENGTH) {", "if (padded > MAX_RECORD_LENGTH + 4) {"),
    ("procedure-end-points-at-itself", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "long end = start + output.size();", "long end = start;"),
    ("procedures-omit-variables", PDB_WRITER, PDB_TYPES_TEST,
     "body -> LocalRecords.encode(procedure, content.machine(), types, table, start, body)", "body -> new byte[0]"),
    ("procedure-records-drop-variables", PDB_RECORDS, PDB_LINES_TEST,
     ".bytes(record).bytes(body.apply(start + record.length));", ".bytes(record);"),
    ("public-marks-functions-as-code", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "symbol.function() ? PUBLIC_FUNCTION : 0", "symbol.function() ? 1 : 0"),
    ("local-procedure-gets-global-reference", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "procedure.global() ? S_PROCREF : S_LPROCREF", "S_PROCREF"),
    ("compile-omits-language", PDB_RECORDS, PDB_SYMBOLS_TEST,
     ".u32(language.code).u16(cpu(machine))", ".u32(0).u16(cpu(machine))"),
    ("compile-names-only-producer", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "return machine == CodeViewRegisters.AMD64 ? AMD64_COMPILER : PRODUCER;", "return PRODUCER;"),
    ("compile-names-clang-everywhere", PDB_RECORDS, PDB_SYMBOLS_TEST,
     "return machine == CodeViewRegisters.AMD64 ? AMD64_COMPILER : PRODUCER;", "return AMD64_COMPILER;"),
    ("build-info-names-compiler-label", PDB_WRITER, PDB_SYMBOLS_TEST,
     "types.buildInfo(SymbolRecords.PRODUCER, module.objectName())",
     "types.buildInfo(SymbolRecords.AMD64_COMPILER, module.objectName())"),
    ("arm64-written-as-amd64", PDB_RECORDS, PDB_SYMBOLS_TEST, "0xaa64, 0xf6,", "0xaa64, 0xd0,"),
    ("writer-skips-module-cancellation-check", PDB_WRITER, PDB_SYMBOLS_TEST,
     "            checkCancelled(cancelled);\n            PdbContent.Module module", "            PdbContent.Module module"),
    ("writer-ignores-cancellation", PDB_WRITER, PDB_SYMBOLS_TEST,
     "if (cancelled.getAsBoolean()) {", "if (false) {"),
    ("writer-omits-ownership-stream", PDB_WRITER, PDB_SYMBOLS_TEST,
     "            all.add(marker);\n", ""),
    ("writer-leaves-ownership-out-of-the-map", PDB_WRITER, PDB_SYMBOLS_TEST,
     "named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size());", "named.getClass();"),
    ("writer-maps-ownership-to-the-first-module", PDB_WRITER, PDB_SYMBOLS_TEST,
     "named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size());",
     "named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM);"),
    ("writer-shares-the-callers-marker", PDB_WRITER, PDB_SYMBOLS_TEST,
     "byte[] marker = ownership == null ? null : ownership.clone();", "byte[] marker = ownership;"),
    ("writer-keeps-global-data-in-module", PDB_WRITER, PDB_SYMBOLS_TEST,
     "if (!data.global()) {", "if (true) {"),
    ("writer-numbers-modules-from-zero", PDB_WRITER, PDB_SYMBOLS_TEST,
     "SymbolRecords.procedureReference(procedure, start, index + 1)",
     "SymbolRecords.procedureReference(procedure, start, index)"),
    ("section-table-accepts-overrun", PDB_SECTIONS, PDB_SYMBOLS_TEST,
     "if (length > section.extent() - offset) {", "if (length > section.extent() - offset + 1) {"),
    ("section-table-allows-overlap", PDB_SECTIONS, PDB_SYMBOLS_TEST,
     "if (ordered.get(index).rva() < previous.rva() + previous.extent()) {",
     "if (ordered.get(index).rva() < previous.rva()) {"),
    ("section-table-allows-wrap", PDB_SECTIONS, PDB_SYMBOLS_TEST,
     "Long.compareUnsigned(section.rva() + section.extent(), -imageBase) > 0",
     "Long.compareUnsigned(section.rva() + section.extent(), -imageBase) > 1"),
    ("section-skips-rva-check", PDB_SECTION, PDB_SYMBOLS_TEST,
     "if (rva != Integer.toUnsignedLong(fields().getInt(12))) {", "if (false) {"),
    ("section-shares-header", PDB_SECTION, PDB_SYMBOLS_TEST,
     "this.header = header.clone();", "this.header = header;"),
    ("content-checks-only-entry-points", PDB_CONTENT, PDB_SYMBOLS_TEST,
     "table.locate(procedure.address(), procedure.length())", "table.locate(procedure.address())"),
    ("content-accepts-non-function-types", PDB_CONTENT, PDB_TYPES_TEST,
     "if (procedure.type() != null && !(type instanceof PdbTypes.Procedure)",
     "if (false && !(type instanceof PdbTypes.Procedure)"),
    ("content-accepts-unknown-data-types", PDB_CONTENT, PDB_TYPES_TEST,
     "if (data.type() != null && !keyed.containsKey(data.type())) {", "if (false) {"),
    ("content-accepts-unnamed-locals", PDB_CONTENT, PDB_TYPES_TEST,
     "if (!(parameter && \"\".equals(name))) {", "if (!\"\".equals(name)) {"),
    ("content-rejects-unnamed-parameters", PDB_CONTENT, PDB_TYPES_TEST,
     "if (!(parameter && \"\".equals(name))) {", "if (true) {"),
    ("content-module-cap-ignores-trailing-streams", PDB_CONTENT, PDB_SYMBOLS_TEST,
     "DbiStream.NO_STREAM - PdbWriter.FIRST_MODULE_STREAM - TRAILING_STREAMS",
     "DbiStream.NO_STREAM - PdbWriter.FIRST_MODULE_STREAM - 0"),
    ("content-forgets-frame-data-stream", PDB_CONTENT, PDB_SYMBOLS_TEST,
     "static final int TRAILING_STREAMS = 4;", "static final int TRAILING_STREAMS = 3;"),
    ("content-skips-machine-check", PDB_CONTENT, PDB_SYMBOLS_TEST,
     "            SymbolRecords.cpu(machine);\n", "\n"),
    ("string-table-grows-late", PDB_STRINGS, PDB_TEST, "if (buckets * 3 / 4 < count) {", "if (buckets * 3 / 4 <= count) {"),
    ("string-table-overwrites-collisions", PDB_STRINGS, PDB_TEST,
     "while (buckets[slot] != 0) {", "while (false && buckets[slot] != 0) {"),
    ("string-table-drops-count", PDB_STRINGS, PDB_TEST,
     "return output.u32(offsets.size()).toByteArray();", "return output.u32(0).toByteArray();"),
    ("msf-uses-alternate-map-blocks", PDB_MSF, PDB_TEST,
     "return position == 1 || position == 2;", "return position == 1;"),
    ("msf-leaves-used-blocks-free", PDB_MSF, PDB_TEST,
     "file.put(position, (byte) (file.get(position) & ~(1 << bit)));", "file.put(position, file.get(position));"),
    ("msf-fills-only-first-interval-maps", PDB_MSF, PDB_TEST,
     "for (int block = 1; block < blockCount; block += BLOCK_SIZE) {", "for (int block = 1; block < 2; block += BLOCK_SIZE) {"),
    ("msf-omits-stream-count-from-directory", PDB_MSF, PDB_TEST,
     "long directoryBytes = 4L + 4L * streams.size();", "long directoryBytes = 4L * streams.size();"),
    ("msf-overflows-past-two-gibibytes", PDB_MSF, PDB_TEST,
     "if (blocks > Integer.MAX_VALUE / BLOCK_SIZE) {", "if (false) {"),
    ("msf-rejects-largest-file", PDB_MSF, PDB_TEST,
     "if (blocks > Integer.MAX_VALUE / BLOCK_SIZE) {", "if (blocks >= Integer.MAX_VALUE / BLOCK_SIZE) {"),
    ("identity-accepts-wide-age", PDB_IDENTITY, PDB_TEST, "age < 0 || age > U32_MAX", "age < 0"),
    ("identity-shares-guid", PDB_IDENTITY, PDB_TEST, "this.guid = guid.clone();", "this.guid = guid;"),
    ("writer-maps-names-to-link-info", PDB_WRITER, PDB_TEST,
     '.put("/names", NAMES_STREAM)', '.put("/names", LINK_INFO_STREAM)'),
    ("output-writes-u16-big-endian", PDB_OUTPUT, PDB_TEST, "return u8(value).u8(value >>> 8);", "return u8(value >>> 8).u8(value);"),
    ("types-define-pointees-inline", PDB_TABLE, PDB_TYPES_TEST,
     "return forward(aggregate.key(), kind(aggregate), declaration(aggregate.key(), aggregate.scoped()),\n"
     "                aggregate.name(), uniqueName(aggregate));",
     "return complete(aggregate.key());"),
    ("types-never-continue-field-lists", PDB_TABLE, PDB_TYPES_TEST,
     "if (!current.isEmpty() && length + member.length > TypeRecords.MAX_RECORD - TypeRecords.CONTINUATION) {",
     "if (false) {"),
    ("types-keep-unnamed-members", PDB_TABLE, PDB_TYPES_TEST, "if (member.name().isEmpty()) {", "if (false) {"),
    ("types-flatten-at-inner-offsets", PDB_TABLE, PDB_TYPES_TEST,
     "long offset = base + member.offset();", "long offset = member.offset();"),
    ("types-define-embedded-types", PDB_TABLE, PDB_TYPES_TEST, "if (embedded.contains(type.key())) {", "if (false) {"),
    ("types-name-scoped-types-globally", PDB_TABLE, PDB_TYPES_TEST, "if (!aggregate.scoped()) {", "if (true) {"),
    ("types-leave-unions-unsealed", PDB_TABLE, PDB_TYPES_TEST,
     "| (aggregate.union() ? TypeRecords.PROPERTY_SEALED : 0);", "| 0;"),
    ("types-share-no-unique-names", PDB_TABLE, PDB_TYPES_TEST,
     "return sharedNames.contains(name) ? key : null;", "return null;"),
    ("types-repeat-identical-records", PDB_TABLE, PDB_TYPES_TEST, "if (same != null) {", "if (false) {"),
    ("types-make-every-pointer-64-bit", PDB_TABLE, PDB_TYPES_TEST,
     "(pointer.size() == 8 ? POINTER_64 : POINTER_NEAR32)", "POINTER_64"),
    ("types-index-arrays-64-bit", PDB_TABLE, PDB_TYPES_TEST,
     "indexType = pointerSize == 8 ? T_UQUAD : T_ULONG;", "indexType = T_UQUAD;"),
    ("types-drop-typedef-names", PDB_TABLE, PDB_TYPES_TEST,
     "                udts.add(new Udt(typedef.name(), target));\n", "\n"),
    ("type-hash-skips-unique-names", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "return PdbHash.stringV1(cString(record, nameAt + name.length + 1));", "return PdbHash.stringV1(name);"),
    ("type-hash-names-scoped-definitions", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "if (!forward && !scoped && !anonymous) {", "if (!forward && !anonymous) {"),
    ("type-hash-names-forward-references", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "boolean forward = (properties & TypeRecords.PROPERTY_FORWARD_REFERENCE) != 0;", "boolean forward = false;"),
    ("type-hash-names-anonymous-types", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "boolean anonymous = hasUniqueName && anonymous(new String(name, StandardCharsets.UTF_8));",
     "boolean anonymous = false;"),
    ("type-index-offsets-only-first", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "if (before == 0 || (before + record.length) / INDEX_INTERVAL > before / INDEX_INTERVAL) {",
     "if (before == 0) {"),
    ("type-hash-uses-wrong-bucket-count", PDB_TYPE_STREAM, PDB_TYPES_TEST,
     "buckets.u32(Integer.remainderUnsigned(hash(record), PdbStreams.TYPE_HASH_BUCKETS));",
     "buckets.u32(Integer.remainderUnsigned(hash(record), PdbStreams.TYPE_HASH_BUCKETS - 1));"),
    ("type-records-drop-unique-name", PDB_TYPE_RECORDS, PDB_TYPES_TEST, "fields.cString(uniqueName);", ";"),
    ("types-complete-arrays-behind-pointers", PDB_TABLE, PDB_TYPES_TEST,
     "if (type instanceof PdbTypes.Array array && !complete.containsKey(resolved)) {",
     "if (type instanceof PdbTypes.Array array && false) {"),
    ("types-rebuild-complete-arrays-behind-pointers", PDB_TABLE, PDB_TYPES_TEST,
     "if (type instanceof PdbTypes.Array array && !complete.containsKey(resolved)) {",
     "if (type instanceof PdbTypes.Array array) {"),
    ("types-allow-arrays-of-themselves-behind-pointers", PDB_TABLE, PDB_TYPES_TEST,
     "enter(referencedArrays, key);", "referencedArrays.add(key);"),
    ("types-allow-any-cycle", PDB_TABLE, PDB_TYPES_TEST,
     "if (!building.add(key)) {", "if (!building.add(key) && false) {"),
    ("types-nesting-unbounded", PDB_TABLE, PDB_TYPES_TEST,
     "if (defining.size() + referencedArrays.size() + flattening.size() >= MAX_NESTING) {", "if (false) {"),
    ("types-nesting-ignores-array-references", PDB_TABLE, PDB_TYPES_TEST,
     "defining.size() + referencedArrays.size() + flattening.size()", "defining.size() + flattening.size()"),
    ("types-nesting-ignores-flattened-members", PDB_TABLE, PDB_TYPES_TEST,
     "defining.size() + referencedArrays.size() + flattening.size()", "defining.size() + referencedArrays.size()"),
    ("types-nesting-allows-one-more", PDB_TABLE, PDB_TYPES_TEST,
     "flattening.size() >= MAX_NESTING) {", "flattening.size() > MAX_NESTING) {"),
    ("mapper-gives-padded-floats-a-base-type", PDB_MAPPER, PDB_MAPPER_TEST,
     "                : new PdbTypes.Opaque(key, base.name(), base.byteSize());",
     "                : new PdbTypes.Base(key, base.name(), base.valueByteSize(), encoding(base.encoding()));"),
    ("type-records-sign-every-enumerator", PDB_TYPE_RECORDS, PDB_TYPES_TEST,
     "(isSigned ? signed(output, value) : unsigned(output, value))", "signed(output, value)"),
    ("types-keep-enumerator-high-bits", PDB_TABLE, PDB_TYPES_TEST,
     "long value = enumeration.signed() ? bits >> unused : bits >>> unused;", "long value = enumerator.value();"),
    ("types-skip-enumerator-sign-extension", PDB_TABLE, PDB_TYPES_TEST,
     "long value = enumeration.signed() ? bits >> unused : bits >>> unused;",
     "long value = enumeration.signed() ? bits >>> unused : bits >>> unused;"),
    ("types-sign-extend-unsigned-enumerators", PDB_TABLE, PDB_TYPES_TEST,
     "long value = enumeration.signed() ? bits >> unused : bits >>> unused;",
     "long value = enumeration.signed() ? bits >> unused : bits >> unused;"),
    ("type-records-allow-oversized-records", PDB_TYPE_RECORDS, PDB_TYPES_TEST,
     "if (padded > MAX_RECORD) {", "if (padded > 0xFFFF + 2) {"),
    ("type-records-swap-bit-position", PDB_TYPE_RECORDS, PDB_TYPES_TEST,
     "new LittleEndianOutput().u32(type).u8(length).u8(position)",
     "new LittleEndianOutput().u32(type).u8(position).u8(length)"),
    ("types-accept-unnamed-scalars", PDB_TYPES, PDB_TYPES_TEST,
     "if (member.name().isEmpty() && !embeddable) {", "if (false) {"),
    ("mapper-keeps-ghidra-bit-storage", PDB_MAPPER, PDB_MAPPER_TEST,
     "if (position + member.bitSize() <= 8 * unit) {", "if (false) {"),
    ("mapper-moves-straddling-bit-fields", PDB_MAPPER, PDB_MAPPER_TEST,
     "if (position + member.bitSize() <= 8 * unit) {", "if (true) {"),
    ("mapper-records-default-conventions", PDB_MAPPER, PDB_MAPPER_TEST, "if (!nonDefault) {", "if (false) {"),
    ("mapper-keeps-hidden-return-pointer", PDB_MAPPER, PDB_MAPPER_TEST,
     "filter(parameter -> !parameter.returnStorage())", "filter(parameter -> true)"),
    ("mapper-keeps-float-padding", PDB_MAPPER, PDB_MAPPER_TEST,
     "case TypeGraph.BaseType base -> base.valueByteSize() == base.byteSize()", "case TypeGraph.BaseType base -> true"),
    ("mapper-splits-equal-signatures", PDB_MAPPER, PDB_MAPPER_TEST,
     "String key = shared.get(shape);", "String key = null;"),
    ("mapper-reuses-graph-keys", PDB_MAPPER, PDB_MAPPER_TEST, "} while (keys.contains(key));", "} while (false);"),
    ("mapper-passes-odd-pointers", PDB_MAPPER, PDB_MAPPER_TEST,
     "pointer.byteSize() == 4 || pointer.byteSize() == 8", "true"),
    ("lines-bridge-gaps", PDB_LINES, PDB_LINES_TEST,
     "if (previous == null || range != runRange || line.start() != previous.end()) {",
     "if (previous == null || range != runRange) {"),
    ("lines-join-procedure-ranges", PDB_LINES, PDB_LINES_TEST,
     "if (previous == null || range != runRange || line.start() != previous.end()) {",
     "if (previous == null || line.start() != previous.end()) {"),
    ("lines-keep-instruction-rows", PDB_LINES, PDB_LINES_TEST,
     "if (last != null && last.file().equals(line.file()) && last.number() == line.number()) {", "if (false) {"),
    ("lines-join-other-files", PDB_LINES, PDB_LINES_TEST,
     "if (last != null && last.file().equals(line.file()) && last.number() == line.number()) {",
     "if (last != null && last.number() == line.number()) {"),
    ("lines-accept-overlaps", PDB_LINES, PDB_LINES_TEST,
     "if (previous != null && Long.compareUnsigned(line.start(), previous.end()) < 0) {", "if (false) {"),
    ("lines-accept-unknown-files", PDB_LINES, PDB_LINES_TEST, "if (!files.contains(line.file())) {", "if (false) {"),
    ("lines-accept-code-outside-functions", PDB_LINES, PDB_LINES_TEST,
     "if (range < 0 || Long.compareUnsigned(line.end(), ranges.get(range).end()) > 0) {", "if (false) {"),
    ("lines-exclude-range-end", PDB_LINES, PDB_LINES_TEST,
     "Long.compareUnsigned(line.end(), ranges.get(range).end()) > 0) {",
     "Long.compareUnsigned(line.end(), ranges.get(range).end()) >= 0) {"),
    ("lines-skip-range-starting-at-line", PDB_LINES, PDB_LINES_TEST,
     "Long.compareUnsigned(ranges.get(range + 1).start(), line.start()) <= 0) {",
     "Long.compareUnsigned(ranges.get(range + 1).start(), line.start()) < 0) {"),
    ("lines-search-every-range", PDB_LINES, PDB_LINES_TEST,
     "            while (range + 1 < ranges.size()", "            range = -1;\n            while (range + 1 < ranges.size()"),
    ("lines-accept-overlapping-ranges", PDB_LINES, PDB_LINES_TEST,
     "if (Long.compareUnsigned(after.range().start(), before.range().end()) < 0) {", "if (false) {"),
    ("lines-reject-touching-ranges", PDB_LINES, PDB_LINES_TEST,
     "if (Long.compareUnsigned(after.range().start(), before.range().end()) < 0) {",
     "if (Long.compareUnsigned(after.range().start(), before.range().end()) <= 0) {"),
    ("lines-skip-line-cancellation", PDB_LINES, PDB_LINES_TEST,
     "            check.run();\n            if (!files.contains(line.file())) {", "            if (!files.contains(line.file())) {"),
    ("lines-skip-run-cancellation", PDB_LINES, PDB_LINES_TEST,
     "            check.run();\n            var lines = new LittleEndianOutput()", "            var lines = new LittleEndianOutput()"),
    ("writer-skips-procedure-cancellation", PDB_WRITER, PDB_LINES_TEST,
     "                checkCancelled(cancelled);\n                SectionTable.Location location",
     "                SectionTable.Location location"),
    ("lines-swap-checksum-kind", PDB_LINES, PDB_LINES_TEST,
     ".u8(digest.length).u8(file.kind().code)", ".u8(file.kind().code).u8(digest.length)"),
    ("lines-extend-code-size", PDB_LINES, PDB_LINES_TEST,
     ".u32(run.end() - run.start());", ".u32(run.end() - run.start() + 1);"),
    ("lines-drop-block-header-size", PDB_LINES, PDB_LINES_TEST,
     "BLOCK_HEADER + LINE_ENTRY * (last - first)", "LINE_ENTRY * (last - first)"),
    ("lines-set-statement-flag", PDB_LINES, PDB_LINES_TEST,
     ".u32(entry.number());", ".u32(entry.number() | 0x80000000);"),
    ("lines-drop-files-without-lines", PDB_LINES, PDB_LINES_TEST,
     "if (module.files().isEmpty()) {", "if (module.lines().isEmpty()) {"),
    ("dbi-file-info-first-index-zero", PDB_DBI, PDB_LINES_TEST,
     "output.u16(references & 0xffff);", "output.u16(0);"),
    ("dbi-module-file-count-zero", PDB_DBI, PDB_LINES_TEST,
     ".u16(module.files().size()).u16(0).u32(0)", ".u16(0).u16(0).u32(0)"),
    ("dbi-module-line-bytes-zero", PDB_DBI, PDB_LINES_TEST, ".u32(module.lineBytes())", ".u32(0)"),
    ("records-separated-code-parent", PDB_RECORDS, PDB_LINES_TEST,
     ".u32(0).u32(at + SEPARATED_CODE_LENGTH)", ".u32(start).u32(at + SEPARATED_CODE_LENGTH)"),
    ("records-separated-code-parent-offset", PDB_RECORDS, PDB_LINES_TEST,
     ".u32(part.offset()).u32(location.offset())", ".u32(part.offset()).u32(part.offset())"),
    ("records-procedure-ends-before-its-variables", PDB_RECORDS, PDB_LINES_TEST,
     "long end = start + output.size();", "long end = start + record.length;"),
    ("records-procedure-omits-its-end", PDB_RECORDS, PDB_LINES_TEST,
     "long end = start + output.size();\n        output.bytes(end());", "long end = start + output.size();"),
    ("records-nest-separated-code", PDB_RECORDS, PDB_LINES_TEST,
     "byte[] block = output.toByteArray();", "byte[] block = output.bytes(end()).toByteArray();"),
    ("writer-omits-separated-contributions", PDB_WRITER, PDB_LINES_TEST,
     "contributions.add(new DbiStream.Contribution(part.section(), part.offset(),",
     "List.of(new DbiStream.Contribution(part.section(), part.offset(),"),
    ("writer-leaves-names-empty", PDB_WRITER, PDB_LINES_TEST,
     "ipi.stream(), new byte[0], names.encode(),", "ipi.stream(), new byte[0], new PdbStringTable().encode(),"),
    ("content-skips-separated-code-location", PDB_CONTENT, PDB_LINES_TEST,
     "table.locate(range.start(), range.end() - range.start());", "Long.hashCode(range.start());"),
    ("content-accepts-line-zero", PDB_CONTENT, PDB_LINES_TEST,
     "if (number < 1 || number > LAST_LINE) {", "if (number < 0 || number > LAST_LINE) {"),
    ("content-accepts-reserved-lines", PDB_CONTENT, PDB_LINES_TEST,
     "if (number < 1 || number > LAST_LINE) {", "if (number < 1 || number > 0xffffff) {"),
    ("content-accepts-wrong-checksum-length", PDB_CONTENT, PDB_LINES_TEST,
     "if (checksum.length != kind.length) {", "if (false) {"),
    ("content-shares-checksum", PDB_CONTENT, PDB_LINES_TEST, "return checksum.clone();", "return checksum;"),
    ("content-accepts-repeated-files", PDB_CONTENT, PDB_LINES_TEST,
     "if (files.stream().map(SourceFile::name).distinct().count() != files.size()) {", "if (false) {"),
    ("locals-drop-parameter-flag", PDB_LOCALS, PDB_LOCALS_TEST,
     "(local.parameter() ? LOCAL_PARAMETER : 0)", "(local.parameter() ? 0 : 0)"),
    ("locals-drop-optimized-out-flag", PDB_LOCALS, PDB_LOCALS_TEST,
     "(local.optimizedOut() ? LOCAL_OPTIMIZED_OUT : 0)", "0"),
    ("locals-flag-every-unavailable-value", PDB_LOCALS, PDB_LOCALS_TEST,
     "(local.optimizedOut() ? LOCAL_OPTIMIZED_OUT : 0)", "(local.locations().isEmpty() ? LOCAL_OPTIMIZED_OUT : 0)"),
    ("content-accepts-optimized-out-locations", PDB_CONTENT, PDB_LOCALS_TEST,
     "if (optimizedOut && !locations.isEmpty()) {", "if (false) {"),
    ("registers-find-every-slice", PDB_REGISTERS, PDB_LOCALS_TEST,
     "return encoding == null ? OptionalInt.empty() : OptionalInt.of(encoding.number());",
     "return encoding == null ? OptionalInt.of(0) : OptionalInt.of(encoding.number());"),
    ("registers-scalar-width-is-the-slice", PDB_REGISTERS, PDB_LOCALS_TEST,
     "table.put(key(base, 0, bits), new Encoding(xmm, 128));", "table.put(key(base, 0, bits), new Encoding(xmm, bits));"),
    ("registers-width-is-the-number", PDB_REGISTERS, PDB_LOCALS_TEST,
     "OptionalInt.of(encoding.bits())", "OptionalInt.of(encoding.number())"),
    ("locals-swap-frame-bases", PDB_LOCALS, PDB_LOCALS_TEST,
     "frame.locals().code << LOCAL_BASE_SHIFT | frame.parameters().code << PARAMETER_BASE_SHIFT",
     "frame.parameters().code << LOCAL_BASE_SHIFT | frame.locals().code << PARAMETER_BASE_SHIFT"),
    ("locals-drop-callee-saved-bytes", PDB_LOCALS, PDB_LOCALS_TEST, ".u32(frame.calleeSavedBytes())", ".u32(0)"),
    ("locals-block-points-at-itself", PDB_LOCALS, PDB_LOCALS_TEST,
     "SymbolRecords.record(S_BLOCK32, new LittleEndianOutput().u32(parent)",
     "SymbolRecords.record(S_BLOCK32, new LittleEndianOutput().u32(at)"),
    ("locals-block-ends-before-its-children", PDB_LOCALS, PDB_LOCALS_TEST,
     ".u32(at + BLOCK_LENGTH + children.length)", ".u32(at + BLOCK_LENGTH)"),
    ("locals-nested-blocks-keep-the-outer-parent", PDB_LOCALS, PDB_LOCALS_TEST,
     "scope(block.scope(), null, frame, machine, types, table, at, at + BLOCK_LENGTH)",
     "scope(block.scope(), null, frame, machine, types, table, parent, at + BLOCK_LENGTH)"),
    ("locals-drop-frame-offset", PDB_LOCALS, PDB_LOCALS_TEST,
     "new LittleEndianOutput().u32(relative.offset()), relative.ranges(), table);",
     "new LittleEndianOutput().u32(0), relative.ranges(), table);"),
    ("locals-drop-piece-offset", PDB_LOCALS, PDB_LOCALS_TEST, ".u32(piece.byteOffset())", ".u32(0)"),
    ("locals-gap-offsets-from-the-section", PDB_LOCALS, PDB_LOCALS_TEST,
     "record.u16((int) (gapStart - begin.offset()))", "record.u16((int) gapStart)"),
    ("locals-join-past-the-longest-range", PDB_LOCALS, PDB_LOCALS_TEST,
     "starts.get(next).offset() + lengths.get(next) - begin.offset() <= MAX_DEF_RANGE",
     "starts.get(next).offset() + lengths.get(next) - begin.offset() <= MAX_DEF_RANGE + 8"),
    ("locals-keep-touching-ranges-apart", PDB_LOCALS, PDB_LOCALS_TEST,
     "&& starts.get(last).offset() + lengths.get(last) == location.offset()) {", "&& false) {"),
    ("locals-split-long-ranges-in-halves", PDB_LOCALS, PDB_LOCALS_TEST,
     "bias += MAX_DEF_RANGE)", "bias += MAX_DEF_RANGE / 2)"),
    ("locals-accept-frame-relative-without-a-base", PDB_LOCALS, PDB_LOCALS_TEST,
     "if (base == PdbContent.FrameBase.NONE) {", "if (false) {"),
    ("locals-use-the-local-base-for-parameters", PDB_LOCALS, PDB_LOCALS_TEST,
     ": local.parameter() ? frame.parameters() : frame.locals();", ": frame.locals();"),
    ("locals-accept-locations-outside-the-procedure", PDB_LOCALS, PDB_LOCALS_TEST,
     "if (!inside(procedure.ranges(), range)) {", "if (false) {"),
    ("locals-let-pieces-overlap-whole-values", PDB_LOCALS, PDB_LOCALS_TEST,
     "if ((first < 0 || other[0] < 0 || first < other[1] && other[0] < last)",
     "if ((first < other[1] && other[0] < last)"),
    ("locals-let-pieces-share-bytes", PDB_LOCALS, PDB_LOCALS_TEST,
     "|| first < other[1] && other[0] < last)", "|| first == other[0])"),
    ("locals-size-pieces-by-one-byte", PDB_LOCALS, PDB_LOCALS_TEST,
     "? first + (piece.register().bitSize() + 7) / 8 : -1;", "? first + 1 : -1;"),
    ("locals-reject-pieces-touching-above", PDB_LOCALS, PDB_LOCALS_TEST,
     "|| first < other[1] && other[0] < last)", "|| first <= other[1] && other[0] < last)"),
    ("locals-reject-pieces-touching-below", PDB_LOCALS, PDB_LOCALS_TEST,
     "|| first < other[1] && other[0] < last)", "|| first < other[1] && other[0] <= last)"),
    ("locals-accept-overlapping-locations", PDB_LOCALS, PDB_LOCALS_TEST,
     "&& Long.compareUnsigned(range.start(), other[3]) < 0", "&& false"),
    ("scope-accepts-global-statics", "ghidradwarfforge/pdb/PdbContent.java", PDB_LOCALS_TEST,
     "if (data.global()) {", "if (false) {"),
    ("locals-accept-blocks-outside-their-parent", PDB_LOCALS, PDB_LOCALS_TEST,
     "if (!inside(parent, range)) {", "if (false) {"),
    ("locals-accept-overlapping-blocks", PDB_LOCALS, PDB_LOCALS_TEST,
     'throw new IllegalArgumentException("blocks overlap in " + procedure.name());', "assert true;"),
    ("locals-accept-unknown-variable-types", PDB_LOCALS, PDB_LOCALS_TEST,
     "if (local.type() != null && !types.contains(local.type())) {", "if (false) {"),
    ("locals-accept-unknown-static-types", PDB_LOCALS, PDB_LOCALS_TEST,
     "if (data.type() != null && !types.contains(data.type())) {", "if (false) {"),
    ("registers-low-byte-for-high-byte", PDB_REGISTERS, PDB_LOCALS_TEST,
     "exact(table, name, 8, 8, (Integer) row[5]);", "exact(table, name, 8, 8, (Integer) row[4]);"),
    ("registers-word-for-double-word", PDB_REGISTERS, PDB_LOCALS_TEST,
     "exact(table, name, 0, 32, AMD64_R8D + index);", "exact(table, name, 0, 32, AMD64_R8W + index);"),
    ("registers-xmm8-follows-xmm7", PDB_REGISTERS, PDB_LOCALS_TEST,
     "index < 8 ? AMD64_XMM0 + index : AMD64_XMM8 + index - 8", "AMD64_XMM0 + index"),
    ("registers-ymm-off-by-one", PDB_REGISTERS, PDB_LOCALS_TEST,
     'exact(table, "YMM" + index, 0, 256, AMD64_YMM0 + index);',
     'exact(table, "YMM" + index, 0, 256, AMD64_YMM0 + index + 1);'),
    ("registers-for-every-machine", PDB_REGISTERS, PDB_MACHINES_TEST, "default -> Map.of();",
     "default -> AMD64_TABLE;"),
    ("content-accepts-wide-piece-offsets", PDB_CONTENT, PDB_LOCALS_TEST,
     "if (byteOffset < 0 || byteOffset > LAST_OFFSET) {", "if (byteOffset < 0) {"),
    ("content-accepts-unsorted-ranges", PDB_CONTENT, PDB_LOCALS_TEST,
     "if (Long.compareUnsigned(ranges.get(index).start(), ranges.get(index - 1).end()) < 0) {", "if (false) {"),
    ("content-accepts-empty-locations", PDB_CONTENT, PDB_LOCALS_TEST, "if (ranges.isEmpty()) {", "if (false) {"),
    ("content-accepts-locations-without-a-register", PDB_CONTENT, PDB_LOCALS_TEST, "if (register == null) {",
     "if (false) {"),
    ("records-body-starts-at-the-procedure", PDB_RECORDS, PDB_LOCALS_TEST,
     ".bytes(body.apply(start + record.length))", ".bytes(body.apply(start))"),
    ("writer-blocks-point-at-the-stream-start", PDB_WRITER, PDB_LOCALS_TEST,
     "LocalRecords.encode(procedure, content.machine(), types, table, start, body)",
     "LocalRecords.encode(procedure, content.machine(), types, table, 0, body)"),
    # M6: x86 and ARM64 registers, x86 frame data, and whole-function locals.
    ("registers-x86-uses-the-amd64-table", PDB_REGISTERS, PDB_MACHINES_TEST,
     "case I386 -> X86_TABLE;", "case I386 -> AMD64_TABLE;"),
    ("registers-x86-high-byte-is-the-low-byte", PDB_REGISTERS, PDB_MACHINES_TEST,
     "exact(table, name, 8, 8, (Integer) row[4]);", "exact(table, name, 8, 8, (Integer) row[3]);"),
    ("registers-x86-word-is-the-double-word", PDB_REGISTERS, PDB_MACHINES_TEST,
     "exact(table, name, 0, 16, (Integer) row[2]);", "exact(table, name, 0, 16, (Integer) row[1]);"),
    ("registers-x86-every-register-has-bytes", PDB_REGISTERS, PDB_MACHINES_TEST,
     "if ((Integer) row[3] != 0) {", "if (true) {"),
    ("registers-x86-vector-width-is-the-slice", PDB_REGISTERS, PDB_MACHINES_TEST,
     "table.put(key(base, 0, bits), new Encoding(X86_XMM0 + index, 128));",
     "table.put(key(base, 0, bits), new Encoding(X86_XMM0 + index, bits));"),
    ("registers-x86-st-off-by-one", PDB_REGISTERS, PDB_MACHINES_TEST,
     'exact(table, "ST" + index, 0, 80, X86_ST0 + index);', 'exact(table, "ST" + index, 0, 80, X86_ST0 + index + 1);'),
    ("registers-arm64-w-is-x", PDB_REGISTERS, PDB_MACHINES_TEST,
     "exact(table, name, 0, 32, ARM64_W0 + index);", "exact(table, name, 0, 32, ARM64_X0 + index);"),
    ("registers-arm64-wzr-is-zr", PDB_REGISTERS, PDB_MACHINES_TEST,
     'exact(table, "xzr", 0, 32, ARM64_WZR);', 'exact(table, "xzr", 0, 32, ARM64_ZR);'),
    ("registers-arm64-invents-wsp", PDB_REGISTERS, PDB_MACHINES_TEST,
     'exact(table, "sp", 0, 64, ARM64_SP);', 'exact(table, "sp", 0, 64, ARM64_SP); exact(table, "sp", 0, 32, ARM64_SP);'),
    ("registers-arm64-d-is-s", PDB_REGISTERS, PDB_MACHINES_TEST,
     "exact(table, name, 0, 64, ARM64_D0 + index);", "exact(table, name, 0, 64, ARM64_S0 + index);"),
    ("registers-arm64-h-is-b", PDB_REGISTERS, PDB_MACHINES_TEST,
     "exact(table, name, 0, 16, ARM64_H0 + index);", "exact(table, name, 0, 16, ARM64_B0 + index);"),
    ("registers-bprel-under-any-x86-base", PDB_REGISTERS, PDB_MACHINES_TEST,
     "return machine == I386 && base == PdbContent.FrameBase.FRAME_POINTER;", "return machine == I386;"),
    ("registers-bprel-on-every-machine", PDB_REGISTERS, PDB_MACHINES_TEST,
     "return machine == I386 && base == PdbContent.FrameBase.FRAME_POINTER;",
     "return base == PdbContent.FrameBase.FRAME_POINTER;"),
    ("frames-accepted-for-every-machine", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (!frames.isEmpty() && machine != CodeViewRegisters.I386) {", "if (false) {"),
    ("frames-accept-negative-parameter-bytes", PDB_FRAMES, PDB_MACHINES_TEST,
     "frame.parameterBytes() < 0", "frame.parameterBytes() < -1"),
    ("frames-accept-wide-parameter-bytes", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| frame.parameterBytes() > 0xffffffffL) {", "|| false) {"),
    ("frames-may-overlap", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (previous != null && Long.compareUnsigned(previous.address() + previous.size(), frame.address()) > 0) {",
     "if (false) {"),
    ("frames-prologue-ends-before-the-function", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (Long.compareUnsigned(frame.prologueEnd(), frame.address()) < 0", "if (false"),
    ("frames-prologue-ends-after-the-function", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| Long.compareUnsigned(frame.prologueEnd(), end) > 0) {", "|| false) {"),
    ("frames-first-row-anywhere", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (frame.rows().isEmpty() || frame.rows().get(0).address() != frame.address()) {",
     "if (frame.rows().isEmpty()) {"),
    ("frames-rows-may-repeat", PDB_FRAMES, PDB_MACHINES_TEST,
     "frame.rows().get(index - 1).address()) <= 0)", "frame.rows().get(index - 1).address()) < 0)"),
    ("frames-rows-past-the-end", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| Long.compareUnsigned(row.address(), end) >= 0) {", "|| Long.compareUnsigned(row.address(), end) > 0) {"),
    ("frames-search-rows-take-offsets", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (row.cfaOffset() != 0 || row.realignment() != null) {", "if (row.realignment() != null) {"),
    ("frames-search-rows-realign", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (row.cfaOffset() != 0 || row.realignment() != null) {", "if (row.cfaOffset() != 0) {"),
    ("frames-check-no-cfa-register", PDB_FRAMES, PDB_MACHINES_TEST,
     "name(row.cfa());", "row.cfa().getClass();"),
    ("frames-cfa-below-the-return-address", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (row.cfaOffset() < 4 || row.cfaOffset() > 0xffffffffL) {",
     "if (row.cfaOffset() < 0 || row.cfaOffset() > 0xffffffffL) {"),
    ("frames-check-no-saved-register", PDB_FRAMES, PDB_MACHINES_TEST,
     "name(saved.register());", "saved.register().getClass();"),
    ("frames-saved-register-at-the-return-address", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (saved.offset() > -8 || saved.offset() < -0xffffffffL) {",
     "if (saved.offset() > -4 || saved.offset() < -0xffffffffL) {"),
    ("frames-accept-many-saved-registers", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (row.saved().size() > 0xffff / 4 ||", "if (false ||"),
    ("frames-accept-negative-local-bytes", PDB_FRAMES, PDB_MACHINES_TEST,
     "row.localBytes() < 0", "row.localBytes() < -1"),
    ("frames-accept-long-prologues", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| prologue(frame, row) > 0xffff) {", "|| prologue(frame, row) > 0x10000) {"),
    ("frames-realign-inside-the-return-address", PDB_FRAMES, PDB_MACHINES_TEST,
     "realignment != null && (realignment.offset() < 4", "realignment != null && (realignment.offset() < 3"),
    ("frames-accept-alignment-one", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| realignment.alignment() < 2", "|| realignment.alignment() < 1"),
    ("frames-accept-any-alignment", PDB_FRAMES, PDB_MACHINES_TEST,
     "|| Long.bitCount(realignment.alignment()) != 1)) {", "|| false)) {"),
    ("frames-are-not-sorted", PDB_FRAMES, PDB_MACHINES_TEST,
     "sorted.sort(Comparator.comparing(PdbContent.FrameData::address, Long::compareUnsigned));", "sorted.getClass();"),
    ("frames-code-size-is-the-function", PDB_FRAMES, PDB_MACHINES_TEST,
     ".u32(frame.address() + frame.size() - row.address())", ".u32(frame.size())"),
    ("frames-drop-local-bytes", PDB_FRAMES, PDB_MACHINES_TEST, ".u32(row.localBytes())", ".u32(0)"),
    ("frames-drop-parameter-bytes", PDB_FRAMES, PDB_MACHINES_TEST, ".u32(frame.parameterBytes())", ".u32(0)"),
    ("frames-count-saved-registers", PDB_FRAMES, PDB_MACHINES_TEST,
     ".u16(4 * row.saved().size())", ".u16(row.saved().size())"),
    ("frames-mark-every-row-a-start", PDB_FRAMES, PDB_MACHINES_TEST,
     ".u32(row.address() == frame.address() ? FUNCTION_START : 0)", ".u32(FUNCTION_START)"),
    ("frames-prologue-from-the-start", PDB_FRAMES, PDB_MACHINES_TEST,
     "return Math.max(0, frame.prologueEnd() - row.address());", "return frame.prologueEnd() - frame.address();"),
    ("frames-prologue-goes-negative", PDB_FRAMES, PDB_MACHINES_TEST,
     "return Math.max(0, frame.prologueEnd() - row.address());", "return frame.prologueEnd() - row.address();"),
    ("frames-realigned-programs-use-t0", PDB_FRAMES, PDB_MACHINES_TEST,
     'String returnAddress = row.realignment() == null ? "$T0" : "$T1";', 'String returnAddress = "$T0";'),
    ("frames-program-cfa-is-the-return-address", PDB_FRAMES, PDB_MACHINES_TEST,
     ".append(row.cfaOffset() - 4)", ".append(row.cfaOffset())"),
    ("frames-program-realigns-from-the-cfa", PDB_FRAMES, PDB_MACHINES_TEST,
     ".append(row.realignment().offset() - 4)", ".append(row.realignment().offset())"),
    ("frames-program-saves-from-the-cfa", PDB_FRAMES, PDB_MACHINES_TEST,
     ".append(-saved.offset() - 4)", ".append(-saved.offset())"),
    ("frames-program-swaps-esi-and-edi", PDB_FRAMES, PDB_MACHINES_TEST,
     '23, "$esi", 24, "$edi"', '23, "$edi", 24, "$esi"'),
    ("frames-program-names-partial-registers", PDB_FRAMES, PDB_MACHINES_TEST,
     "String name = NAMES.get(CodeViewRegisters.number(CodeViewRegisters.I386, register));",
     'String name = "$" + CodeViewRegisters.number(CodeViewRegisters.I386, register);'),
    ("frames-program-accepts-unnamed-registers", PDB_FRAMES, PDB_MACHINES_TEST,
     "if (name == null) {", "if (false) {"),
    ("dbi-drops-frame-data-stream", PDB_DBI, PDB_MACHINES_TEST,
     ": slot == FRAME_DATA_SLOT ? streams.frameData() : NO_STREAM);", ": NO_STREAM);"),
    ("dbi-frame-data-in-the-old-fpo-slot", PDB_DBI, PDB_MACHINES_TEST,
     "static final int FRAME_DATA_SLOT = 9;", "static final int FRAME_DATA_SLOT = 0;"),
    ("writer-maps-ownership-to-the-frame-data", PDB_WRITER, PDB_MACHINES_TEST,
     "named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size());",
     "named.put(OWNERSHIP_STREAM, FIRST_MODULE_STREAM + moduleStreams.size() + hashStreams.size());"),
    ("writer-omits-frame-data", PDB_WRITER, PDB_MACHINES_TEST, "trailing.add(frameData);", "frameData.getClass();"),
    ("writer-frame-data-over-the-hashes", PDB_WRITER, PDB_MACHINES_TEST,
     "frameDataStream = FIRST_MODULE_STREAM + moduleStreams.size() + trailing.size();",
     "frameDataStream = FIRST_MODULE_STREAM + moduleStreams.size();"),
    ("content-skips-frame-checks", PDB_CONTENT, PDB_MACHINES_TEST,
     "FrameDataRecords.check(frames, machine, table);", "frames.getClass();"),
    ("locals-never-whole-function", PDB_LOCALS, PDB_MACHINES_TEST,
     "if (code == null || local.locations().size() != 1", "if (true || local.locations().size() != 1"),
    ("locals-single-records-in-every-scope", PDB_LOCALS, PDB_MACHINES_TEST,
     "List<PdbContent.Range> code = singleRecords(procedure, machine, types) ? procedure.ranges() : null;",
     "List<PdbContent.Range> code = procedure.ranges();"),
    ("locals-single-records-ignore-the-type", PDB_LOCALS, PDB_MACHINES_TEST,
     "if (types.parameters(procedure.type()) != parameters) {", "if (false) {"),
    ("locals-single-records-after-a-local", PDB_LOCALS, PDB_MACHINES_TEST,
     "if (!local.parameter() || wholeFunction(local, procedure.ranges()", "if (wholeFunction(local, procedure.ranges()"),
    ("locals-single-records-beside-ranged-parameters", PDB_LOCALS, PDB_MACHINES_TEST,
     "TypeTable.T_NOTYPE) == null) {", "TypeTable.T_NOTYPE) == null && false) {"),
    ("locals-bprel-parameters-from-the-locals-base", PDB_LOCALS, PDB_MACHINES_TEST,
     "local.parameter() ? frame.parameters() : frame.locals()) ->", "frame.locals()) ->"),
    ("locals-bprel-locals-from-the-parameters-base", PDB_LOCALS, PDB_MACHINES_TEST,
     "local.parameter() ? frame.parameters() : frame.locals()) ->", "frame.parameters()) ->"),
    ("types-variadic-parameters-counted", PDB_TABLE, PDB_MACHINES_TEST,
     "instanceof PdbTypes.Procedure procedure && !procedure.variadic()", "instanceof PdbTypes.Procedure procedure"),
    ("locals-whole-function-records-last", PDB_LOCALS, PDB_MACHINES_TEST,
     "var output = new LittleEndianOutput().bytes(single.toByteArray()).bytes(ranged.toByteArray());",
     "var output = new LittleEndianOutput().bytes(ranged.toByteArray()).bytes(single.toByteArray());"),
    ("locals-whole-function-from-part", PDB_LOCALS, PDB_MACHINES_TEST,
     "|| !local.locations().get(0).ranges().equals(code)) {", "|| false) {"),
    ("locals-whole-function-in-blocks", PDB_LOCALS, PDB_MACHINES_TEST,
     "scope(block.scope(), null, frame, machine, types, table, at, at + BLOCK_LENGTH)",
     "scope(block.scope(), List.of(new PdbContent.Range(block.start(), block.end())), frame, machine, types, table, "
     "at, at + BLOCK_LENGTH)"),
    ("locals-regrel-drops-the-register", PDB_LOCALS, PDB_MACHINES_TEST,
     ".u32(relative.offset()).u32(type).u16(CodeViewRegisters.number(machine, relative.base()))",
     ".u32(relative.offset()).u32(type).u16(0)"),
    ("locals-regrel-drops-the-offset", PDB_LOCALS, PDB_MACHINES_TEST,
     ".u32(relative.offset()).u32(type).u16(", ".u32(0).u32(type).u16("),
    ("locals-bprel-is-regrel", PDB_LOCALS, PDB_MACHINES_TEST,
     "SymbolRecords.record(S_BPREL32,", "SymbolRecords.record(S_REGREL32,"),
    ("locals-bprel-drops-the-offset", PDB_LOCALS, PDB_MACHINES_TEST,
     "new LittleEndianOutput().u32(relative.offset()).u32(type)\n", "new LittleEndianOutput().u32(0).u32(type)\n"),
    # M7: C++ classes and member functions.
    ("content-rejects-member-function-types", PDB_CONTENT, PDB_CLASSES_TEST,
     "&& !(type instanceof PdbTypes.MemberFunction)) {", ") {"),
    ("classes-accept-members-of-non-classes", PDB_TYPES, PDB_CLASSES_TEST,
     "if (!(keyed.get(function.classType()) instanceof Aggregate)) {", "if (false) {"),
    ("classes-accept-this-non-pointers", PDB_TYPES, PDB_CLASSES_TEST,
     "if (function.thisType() != null && !(keyed.get(function.thisType()) instanceof Pointer)) {", "if (false) {"),
    ("classes-skip-class-checks", PDB_TYPES, PDB_CLASSES_TEST,
     "if (type instanceof Aggregate aggregate && aggregate.cxx() != null) {",
     "if (type instanceof Aggregate aggregate && false) {"),
    ("classes-accept-union-bases-and-tables", PDB_TYPES, PDB_CLASSES_TEST,
     "if (aggregate.union() && (!cxx.bases().isEmpty() || !cxx.virtualBases().isEmpty() || cxx.tablePointer())) {",
     "if (false) {"),
    ("classes-accept-non-class-bases", PDB_TYPES, PDB_CLASSES_TEST,
     "if (!(keyed.get(base) instanceof Aggregate parent) || parent.union()) {",
     "if (keyed.get(base) instanceof Aggregate parent && parent.union()) {"),
    ("classes-accept-union-bases", PDB_TYPES, PDB_CLASSES_TEST,
     "if (!(keyed.get(base) instanceof Aggregate parent) || parent.union()) {",
     "if (!(keyed.get(base) instanceof Aggregate parent)) {"),
    ("classes-accept-methods-of-other-classes", PDB_TYPES, PDB_CLASSES_TEST,
     "|| !function.classType().equals(aggregate.key())) {", ") {"),
    ("classes-accept-static-methods-with-this", PDB_TYPES, PDB_CLASSES_TEST,
     "if ((method.kind() == MethodKind.STATIC) != (function.thisType() == null)) {", "if (false) {"),
    ("classes-skip-class-references", PDB_TYPES, PDB_CLASSES_TEST, "all.addAll(cxx.references());", ";"),
    ("classes-skip-static-member-references", PDB_TYPES, PDB_CLASSES_TEST,
     "statics.forEach(member -> all.add(member.type()));", ";"),
    ("classes-skip-nested-type-references", PDB_TYPES, PDB_CLASSES_TEST,
     "nested.forEach(type -> all.add(type.type()));", ";"),
    ("classes-skip-method-parameter-references", PDB_TYPES, PDB_CLASSES_TEST,
     "            all.addAll(parameters);\n            return all;", "            return all;"),
    ("classes-accept-table-pointers-without-slots", PDB_TYPES, PDB_CLASSES_TEST,
     "if (tableSlots < 0 || tableSlots > 0xFFFF || (tablePointer && tableSlots == 0)) {",
     "if (tableSlots < 0 || tableSlots > 0xFFFF) {"),
    ("classes-accept-any-table-offset", PDB_TYPES, PDB_CLASSES_TEST,
     "if (kind.introducing() ? tableOffset < 0 || tableOffset > 0xFFFF_FFFFL : tableOffset != -1) {",
     "if (false) {"),
    ("classes-accept-table-index-zero", PDB_TYPES, PDB_CLASSES_TEST, "tableIndex < 1", "tableIndex < 0"),
    ("classes-shape-one-kind-per-byte", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "fields.u8(SLOT_NEAR << 4 | SLOT_NEAR);", "fields.u8(SLOT_NEAR);"),
    ("classes-shape-drops-the-odd-slot", PDB_TYPE_RECORDS, PDB_CLASSES_TEST, "if (slots % 2 == 1) {", "if (false) {"),
    ("classes-shape-odd-slot-is-near", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "            fields.u8(0);\n", "            fields.u8(SLOT_NEAR << 4);\n"),
    ("classes-record-drops-the-shape", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "fields.u32(0).u32(shape);", "fields.u32(0).u32(0);"),
    ("classes-enum-drops-the-unique-name", PDB_TYPE_RECORDS, PDB_CLASSES_TEST, "output.cString(uniqueName);", ";"),
    ("classes-member-function-swaps-convention-and-options", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     ".u8(convention).u8(options).u16(parameters)", ".u8(options).u8(convention).u16(parameters)"),
    ("classes-member-function-drops-this-adjust", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     ".u32(argumentList).u32(thisAdjust));", ".u32(argumentList).u32(0));"),
    ("classes-member-function-id-swaps-class-and-type", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "new LittleEndianOutput().u32(classType).u32(type).cString(name)",
     "new LittleEndianOutput().u32(type).u32(classType).cString(name)"),
    ("classes-base-drops-the-offset", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "u16(LF_BCLASS).u16(attributes).u32(type), offset));", "u16(LF_BCLASS).u16(attributes).u32(type), 0));"),
    ("classes-virtual-bases-are-direct", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "indirect ? LF_IVBCLASS : LF_VBCLASS", "LF_VBCLASS"),
    ("classes-virtual-base-swaps-offset-and-index", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "unsigned(unsigned(fields, pointerOffset), tableIndex)", "unsigned(unsigned(fields, tableIndex), pointerOffset)"),
    ("classes-table-pointer-has-no-type", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "u16(LF_VFUNCTAB).u16(0).u32(pointer)", "u16(LF_VFUNCTAB).u16(0).u32(0)"),
    ("classes-static-member-has-no-access", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "u16(LF_STMEMBER).u16(attributes)", "u16(LF_STMEMBER).u16(0)"),
    ("classes-method-kind-overlaps-access", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "method.access().code | method.kind().code << 2", "method.access().code | method.kind().code"),
    ("classes-method-drops-the-slot-offset", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "fields.u32(method.tableOffset());", ";"),
    ("classes-overload-drops-the-slot-offset", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "list.u32(method.tableOffset());", ";"),
    ("classes-overload-drops-the-padding", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "list.u16(methodAttributes(method)).u16(0).u32(types.get(index));",
     "list.u16(methodAttributes(method)).u32(types.get(index));"),
    ("classes-overloads-count-one", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "u16(LF_METHOD).u16(count).u32(list)", "u16(LF_METHOD).u16(1).u32(list)"),
    ("classes-nested-type-drops-the-name", PDB_TYPE_RECORDS, PDB_CLASSES_TEST,
     "u16(LF_NESTTYPE).u16(0).u32(type).cString(name)", "u16(LF_NESTTYPE).u16(0).u32(type).cString(\"\")"),
    ("classes-are-structures", PDB_TABLE, PDB_CLASSES_TEST,
     "aggregate.cxx() != null && aggregate.cxx().isClass() ? TypeRecords.LF_CLASS : TypeRecords.LF_STRUCTURE",
     "TypeRecords.LF_STRUCTURE"),
    ("classes-nested-types-are-not-marked", PDB_TABLE, PDB_CLASSES_TEST,
     "| (nested.contains(key) ? TypeRecords.PROPERTY_NESTED : 0)", ""),
    ("classes-nested-types-are-not-collected", PDB_TABLE, PDB_CLASSES_TEST,
     "aggregate.cxx().nested().forEach(declared -> nested.add(declared.type()));", ";"),
    ("classes-drop-bases", PDB_TABLE, PDB_CLASSES_TEST,
     "members.add(TypeRecords.baseClass(base.access().code, reference(base.type()), base.offset()));", ";"),
    ("classes-virtual-bases-are-never-indirect", PDB_TABLE, PDB_CLASSES_TEST,
     "members.add(TypeRecords.virtualBase(base.indirect(),", "members.add(TypeRecords.virtualBase(false,"),
    ("classes-virtual-base-pointer-to-int", PDB_TABLE, PDB_CLASSES_TEST,
     "return add(tpi, TypeRecords.pointer(add(tpi, TypeRecords.modifier(T_INT4, 1)), plainPointer()));",
     "return add(tpi, TypeRecords.pointer(T_INT4, plainPointer()));"),
    ("classes-drop-the-shape", PDB_TABLE, PDB_CLASSES_TEST,
     "shape = add(tpi, TypeRecords.tableShape(cxx.tableSlots()));", ";"),
    ("classes-drop-the-table-pointer", PDB_TABLE, PDB_CLASSES_TEST,
     "members.add(TypeRecords.tablePointer(add(tpi, TypeRecords.pointer(shape, plainPointer()))));", ";"),
    ("classes-pointers-are-32-bit", PDB_TABLE, PDB_CLASSES_TEST,
     "return (pointerSize == 8 ? POINTER_64 : POINTER_NEAR32) | pointerSize << 13;",
     "return POINTER_NEAR32 | pointerSize << 13;"),
    ("classes-drop-static-members", PDB_TABLE, PDB_CLASSES_TEST,
     "members.add(TypeRecords.staticMember(member.access().code, reference(member.type()), member.name()));", ";"),
    ("classes-overloads-are-separate", PDB_TABLE, PDB_CLASSES_TEST,
     "if (methods.size() == 1) {", "if (true) {"),
    ("classes-overloads-count-once", PDB_TABLE, PDB_CLASSES_TEST, "overloads += methods.size() - 1;", ";"),
    ("classes-drop-nested-types", PDB_TABLE, PDB_CLASSES_TEST,
     "members.add(TypeRecords.nestedType(reference(type.type()), type.name()));", ";"),
    ("classes-never-have-structors", PDB_TABLE, PDB_CLASSES_TEST,
     "(cxx.constructorOrDestructor() ? TypeRecords.PROPERTY_CONSTRUCTOR_OR_DESTRUCTOR : 0)", "0"),
    ("classes-never-contain-nested-types", PDB_TABLE, PDB_CLASSES_TEST,
     "(cxx.nested().isEmpty() ? 0 : TypeRecords.PROPERTY_CONTAINS_NESTED)", "0"),
    ("classes-ignore-the-unique-name", PDB_TABLE, PDB_CLASSES_TEST,
     "return cxx != null && cxx.uniqueName() != null ? cxx.uniqueName() : uniqueName(aggregate.key(), aggregate.name());",
     "return uniqueName(aggregate.key(), aggregate.name());"),
    ("classes-this-is-not-const", PDB_TABLE, PDB_CLASSES_TEST,
     ": pointer((PdbTypes.Pointer) types.get(function.thisType()), true, false, false);",
     ": reference(function.thisType());"),
    ("classes-member-function-class-is-missing", PDB_TABLE, PDB_CLASSES_TEST,
     "int classType = reference(function.classType());", "int classType = T_NOTYPE;"),
    ("classes-constructors-are-unmarked", PDB_TABLE, PDB_CLASSES_TEST,
     "function.constructor() ? TypeRecords.FUNCTION_CONSTRUCTOR : 0", "0"),
    ("classes-variadic-methods-end-without-no-type", PDB_TABLE, PDB_CLASSES_TEST,
     "if (function.variadic()) {", "if (false) {"),
    ("classes-member-functions-are-thiscall", PDB_TABLE, PDB_CLASSES_TEST,
     "return add(tpi, TypeRecords.memberFunction(returnType, classType, thisType, convention(function.convention()),",
     "return add(tpi, TypeRecords.memberFunction(returnType, classType, thisType, 0x0b,"),
    ("classes-this-adjust-is-zero", PDB_TABLE, PDB_CLASSES_TEST, "function.thisAdjust()));", "0));"),
    ("classes-data-members-are-public", PDB_TABLE, PDB_CLASSES_TEST,
     "TypeRecords.dataMember(access.code, member.name(), type, offset)",
     "TypeRecords.dataMember(TypeRecords.ACCESS_PUBLIC, member.name(), type, offset)"),
    ("classes-flattened-members-keep-their-own-access", PDB_TABLE, PDB_CLASSES_TEST,
     "PdbTypes.Access access = member.access().code < limit.code ? member.access() : limit;",
     "PdbTypes.Access access = member.access();"),
    ("classes-flattened-members-take-the-wider-access", PDB_TABLE, PDB_CLASSES_TEST,
     "PdbTypes.Access access = member.access().code < limit.code ? member.access() : limit;",
     "PdbTypes.Access access = member.access().code > limit.code ? member.access() : limit;"),
    ("classes-flattening-forgets-the-holder-access", PDB_TABLE, PDB_CLASSES_TEST,
     "addMembers((PdbTypes.Aggregate) types.get(member.type()), offset, access, members);",
     "addMembers((PdbTypes.Aggregate) types.get(member.type()), offset, PdbTypes.Access.PUBLIC, members);"),
    ("classes-member-ids-are-function-ids", PDB_TABLE, PDB_CLASSES_TEST,
     "if (types.get(withoutTypedefs(typeKey)) instanceof PdbTypes.MemberFunction function) {",
     "if (types.get(withoutTypedefs(typeKey)) instanceof PdbTypes.MemberFunction function && false) {"),
    ("classes-member-ids-keep-the-class-name", PDB_TABLE, PDB_CLASSES_TEST,
     "String member = name.startsWith(className + \"::\") ? name.substring(className.length() + 2) : name;",
     "String member = name;"),
    ("classes-member-ids-have-no-class", PDB_TABLE, PDB_CLASSES_TEST,
     "TypeRecords.memberFunctionId(reference(function.classType()), type, member)",
     "TypeRecords.memberFunctionId(T_NOTYPE, type, member)"),
    ("writer-ids-ignore-member-functions", PDB_WRITER, PDB_CLASSES_TEST,
     "types.functionId(procedure.name(), procedure.type(), type);", "types.functionId(procedure.name(), type);"),
    ("registers-arm-general-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_R0 = 10;",
     "private static final int ARM_R0 = 11;"),
    ("registers-arm-stack-pointer", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_SP = 23;",
     "private static final int ARM_SP = 24;"),
    ("registers-arm-link-register", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_LR = 24;",
     "private static final int ARM_LR = 25;"),
    ("registers-arm-singles", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_FS0 = 50;",
     "private static final int ARM_FS0 = 51;"),
    ("registers-arm-doubles", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_ND0 = 300;",
     "private static final int ARM_ND0 = 301;"),
    ("registers-arm-quads", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int ARM_NQ0 = 400;",
     "private static final int ARM_NQ0 = 401;"),
    ("registers-arm-drop-r12", PDB_REGISTERS, PDB_TARGETS_TEST,
     "for (int index = 0; index <= 12; index++) {",
     "for (int index = 0; index < 12; index++) {"),
    ("registers-arm-odd-doubles-low", PDB_REGISTERS, PDB_TARGETS_TEST,
     "exact(table, name, 64, 64, ARM_ND0 + 2 * index + 1);",
     "exact(table, name, 0, 64, ARM_ND0 + 2 * index + 1);"),
    ("registers-arm-singles-in-every-quad", PDB_REGISTERS, PDB_TARGETS_TEST,
     "if (index < 8) {",
     "if (index < 16) {"),
    ("registers-arm-singles-reversed", PDB_REGISTERS, PDB_TARGETS_TEST,
     "exact(table, name, 32 * part, 32, ARM_FS0 + 4 * index + part);",
     "exact(table, name, 32 * (3 - part), 32, ARM_FS0 + 4 * index + part);"),
    ("registers-mips-general-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int MIPS_ZERO = 10;",
     "private static final int MIPS_ZERO = 11;"),
    ("registers-mips-floats-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int MIPS_F0 = 60;",
     "private static final int MIPS_F0 = 61;"),
    ("registers-mips-ra-before-s8", PDB_REGISTERS, PDB_TARGETS_TEST,
     "\"gp\", \"sp\", \"s8\", \"ra\"};",
     "\"gp\", \"sp\", \"ra\", \"s8\"};"),
    ("registers-mips-odd-floats-low", PDB_REGISTERS, PDB_TARGETS_TEST,
     "exact(table, pair, 32, 32, MIPS_F0 + index + 1);",
     "exact(table, pair, 0, 32, MIPS_F0 + index + 1);"),
    ("registers-ppc-general-from-ten", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int PPC_GPR0 = 1;",
     "private static final int PPC_GPR0 = 10;"),
    ("registers-ppc-floats-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int PPC_FPR0 = 42;",
     "private static final int PPC_FPR0 = 43;"),
    ("registers-ppc-floats-low-half", PDB_REGISTERS, PDB_TARGETS_TEST,
     "exact(table, \"vs\" + index, 64, 64, PPC_FPR0 + index);",
     "exact(table, \"vs\" + index, 0, 64, PPC_FPR0 + index);"),
    ("registers-sh-general-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int SH_R0 = 10;",
     "private static final int SH_R0 = 11;"),
    ("registers-sh-floats-off-by-one", PDB_REGISTERS, PDB_TARGETS_TEST,
     "private static final int SH_FPR0 = 80;",
     "private static final int SH_FPR0 = 81;"),
    ("registers-sh-floats-in-order", PDB_REGISTERS, PDB_TARGETS_TEST,
     "int position = index % 4 ^ 1;",
     "int position = index % 4;"),
    ("registers-arm-uses-no-table", PDB_REGISTERS, PDB_TARGETS_TEST,
     "case ARMNT -> ARM_TABLE;",
     "case ARMNT -> ARM64_TABLE;"),
    ("registers-mips-uses-powerpc", PDB_REGISTERS, PDB_TARGETS_TEST,
     "case R4000 -> MIPS_TABLE;",
     "case R4000 -> PPC_TABLE;"),
    ("registers-powerpc-uses-mips", PDB_REGISTERS, PDB_TARGETS_TEST,
     "case POWERPC -> PPC_TABLE;",
     "case POWERPC -> MIPS_TABLE;"),
    ("registers-sh4-uses-arm", PDB_REGISTERS, PDB_TARGETS_TEST,
     "case SH4 -> SH4_TABLE;",
     "case SH4 -> ARM_TABLE;"),
    ("registers-frame-bases-everywhere", PDB_REGISTERS, PDB_TARGETS_TEST,
     "return machine == I386 || machine == AMD64 || machine == ARM64;",
     "return true;"),
    ("registers-frame-bases-drop-arm64", PDB_REGISTERS, PDB_TARGETS_TEST,
     "return machine == I386 || machine == AMD64 || machine == ARM64;",
     "return machine == I386 || machine == AMD64;"),
    ("locals-frame-bases-unchecked", PDB_LOCALS, PDB_TARGETS_TEST,
     "if (frame != null && !CodeViewRegisters.frameBases(machine)",
     "if (frame != null && false"),
    ("locals-frame-bases-check-locals-only", PDB_LOCALS, PDB_TARGETS_TEST,
     "&& (frame.locals() != PdbContent.FrameBase.NONE || frame.parameters() != PdbContent.FrameBase.NONE)) {",
     "&& (frame.locals() != PdbContent.FrameBase.NONE)) {"),
]
REPORT_LEXICAL_MUTANTS = [
    ("report-limit-accepts-zero-" + field, REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     field + " < 1", field + " < 0")
    for field in ("bytes", "stringUnits", "depth", "values", "arrayItems", "coverageValues", "totalValues")
] + [
    ("report-null-spelling-ignored", REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     'character != "null".charAt(bareLength++)', 'bareLength++ < 0'),
    ("report-zero-read-enters-decoder", REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     'checkCancelled(cancelled);\n        if (length == 0)', 'checkCancelled(cancelled);\n        if (false)'),
    ("report-replaces-malformed-utf8", REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     '.onMalformedInput(CodingErrorAction.REPORT)', '.onMalformedInput(CodingErrorAction.REPLACE)'),
    ("report-accepts-unmatched-container-close", REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     'throw invalid("unmatched closing container");', 'depth = 0;'),
    ("report-accepts-unfinished-container", REPORT_LEXICAL, REPORT_LEXICAL_TEST,
     'inString || depth != 0', 'inString'),
]
I386_ALLOCATION = "ghidradwarfforge/targets/I386ParameterAllocation.java"
I386_ALLOCATION_TEST = "ghidradwarfforge.I386ParameterAllocationSmoke"
AARCH64_ALLOCATION = "ghidradwarfforge/targets/Aarch64ParameterAllocation.java"
AARCH64_ALLOCATION_TEST = "ghidradwarfforge.Aarch64ParameterAllocationSmoke"
AARCH64_ALLOCATION_MUTANTS = [
    ("aarch64-allocation-disowns-audited-prototype", AARCH64_ALLOCATION, AARCH64_ALLOCATION_TEST,
     '"6ad78c7504e89518ca8205c4b78b99177bd49726c966d46074888b31e50afa25"', '"' + "0" * 64 + '"'),
    ("aarch64-allocation-loses-typedef", AARCH64_ALLOCATION, AARCH64_ALLOCATION_TEST,
     'type = alias.getBaseDataType();', 'break;'),
    ("aarch64-allocation-rejects-nine-bytes", AARCH64_ALLOCATION, AARCH64_ALLOCATION_TEST,
     'type.getLength() < 9', 'type.getLength() < 10'),
    ("aarch64-allocation-rejects-sixteen-bytes", AARCH64_ALLOCATION, AARCH64_ALLOCATION_TEST,
     'type.getLength() > 16', 'type.getLength() > 15'),
]

MERGED_LIFETIME = "ghidradwarfforge/MergedLocalLifetime.java"
MERGED_LIFETIME_TEST = "ghidradwarfforge.MergedLocalLifetimeSmoke"
REGISTER_PROFILE = "ghidradwarfforge/GhidraVariableStorage.java"
PARAMETER_PREFIXES = "ghidradwarfforge/ParameterPrefixes.java"
LOCAL_PREFIXES = "ghidradwarfforge/LocalPrefixes.java"
REGISTER_PREFIX_ENDS = "ghidradwarfforge/RegisterPrefixEnds.java"
REGISTER_STABILITY = "ghidradwarfforge/RegisterStability.java"
INSTRUCTION_EFFECTS = "ghidradwarfforge/InstructionEffects.java"
REGISTER_MAPPING = "ghidradwarfforge/GhidraRegisterStorage.java"
REGISTER_PROFILE_TEST = "ghidradwarfforge.RegisterAliasSmoke"
ALLOCATION_OVERRIDE = "ghidradwarfforge/GhidraAllocationDecompiler.java"
ALLOCATION_OVERRIDE_TEST = "ghidradwarfforge.AllocationDecompilerSmoke"
ALLOCATION_OVERRIDE_MUTANTS = [
    ("allocation-override-accepts-unknown-parameter", ALLOCATION_OVERRIDE, ALLOCATION_OVERRIDE_TEST,
     'if (!parameter.id().equals(ELEM_PARAM))', 'if (false)'),
    ("allocation-override-discards-address-children", ALLOCATION_OVERRIDE, ALLOCATION_OVERRIDE_TEST,
     '!address.attributes().isEmpty() || !address.children().isEmpty()', '!address.attributes().isEmpty()'),
    ("allocation-view-omits-explicit-parameter", ALLOCATION_OVERRIDE, ALLOCATION_OVERRIDE_TEST,
     'if (!parameter.isAutoParameter())', 'if (false)'),
]
CALL_EVIDENCE = "ghidradwarfforge/calls/GhidraCallSiteEvidence.java"
CALL_EVIDENCE_TEST = "ghidradwarfforge.calls.GhidraCallSiteEvidenceSmoke"
CALL_EVIDENCE_MUTANTS = [
    ("call-evidence-accepts-delay-owner", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "instruction.getDelaySlotDepth() == 0 &&", "true &&"),
    ("call-evidence-accepts-delay-slot", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "!instruction.isInDelaySlot()", "true"),
    ("call-evidence-ignores-parsed-byte-count", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "parsed.length == instruction.getLength() &&", "true &&"),
    ("call-evidence-ignores-short-read", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "program.getMemory().getBytes(address, live) == live.length", "program.getMemory().getBytes(address, live) >= 0"),
    ("call-evidence-accepts-nonadjacent-return-pc", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "Objects.equals(instruction.getFallThrough(), instruction.getMaxAddress().next())", "true"),
    ("call-evidence-accepts-transfer-output", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "transfer.output() == null && !transfer.inputs().isEmpty()", "!transfer.inputs().isEmpty()"),
    ("call-evidence-accepts-extra-call-operand", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "transfer.inputs().size() == 1 &&", "true &&"),
    ("call-evidence-accepts-effects-after-call", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "operations.getLast() == transfer &&", "true &&"),
    ("call-evidence-ignores-conditional-internal-flow", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "operations.stream().noneMatch(operation -> operation.opcode() == PcodeOp.BRANCH ||\n"
     "                operation.opcode() == PcodeOp.CBRANCH)",
     "operations.stream().noneMatch(operation -> operation.opcode() == PcodeOp.BRANCH)"),
    ("call-evidence-trusts-contradictory-target", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "targets.getFirst().equals(transfer.inputs().getFirst().address()) &&", "true &&"),
    ("call-evidence-accepts-excess-raw-operations", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "raw.length > 4096", "raw.length > 4097"),
    ("call-evidence-ignores-branch-condition", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     "(opcode == PcodeOp.CBRANCH) == flow.isConditional()", "true"),
    ("call-evidence-rejects-exact-body-budget", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     'body.getNumAddresses() > 1_048_576', 'body.getNumAddresses() >= 1_048_576'),
    ("call-evidence-accepts-foreign-function", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     'if (function.getProgram() != program)', 'if (false)'),
    ("call-evidence-ignores-escaping-fallthrough", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     'instruction.fallThrough() != null && !starts.contains(instruction.fallThrough())', 'false'),
    ("call-evidence-accepts-interior-branch-boundary", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     'instruction.transfer().kind() == Kind.INTERNAL_BRANCH && !starts.contains(instruction.transfer().target())', 'false'),
    ("call-evidence-accepts-overridden-length", CALL_EVIDENCE, CALL_EVIDENCE_TEST,
     'instruction.getLength() == instruction.getParsedLength() && !instruction.isLengthOverridden()', 'true'),
]
DYNAMIC_STORAGE_TEST = "ghidradwarfforge.DynamicParameterStorageSmoke"
DYNAMIC_STORAGE_MUTANTS = [
    ("parameter-unnamed-slice-ignores-formal-width", REGISTER_PROFILE, DYNAMIC_STORAGE_TEST,
     'node.getSize() == parameter.getLength() &&\n'
     '                    storage.size() == parameter.getLength()', 'true'),
    ("parameter-named-register-ignores-required-width", REGISTER_MAPPING, DYNAMIC_STORAGE_TEST,
     'requiredBits > register.getBitLength() ||', ''),
    ("parameter-byte-slice-crosses-container", "ghidradwarfforge/RegisterByteSlice.java", DYNAMIC_STORAGE_TEST,
     'offset <= register.getMinimumByteSize() - node.getSize()',
     'offset <= register.getMinimumByteSize()'),
]
CLOSED_FLOW_TEST = "ghidradwarfforge.ClosedFlowBoundarySmoke"
COMPOSITE_FLOW = "ghidradwarfforge/CompositeValueFlow.java"
COMPOSITE_FLOW_TEST = "ghidradwarfforge.CompositeValueFlowSmoke"
COMPOSITE_FLOW_MUTANTS = [
    ("composite-metadata-ignores-owner", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'parameter.getFunction() != function ||', ''),
    ("composite-metadata-accepts-negative-ordinal", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'parameter.getOrdinal() < 0 ||', ''),
    ("composite-metadata-accepts-detached-parameter", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'function.getParameter(parameter.getOrdinal()) != parameter ||', ''),
    ("composite-metadata-ignores-first-use", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'parameter.getFirstUseOffset() != 0 ||', ''),
    ("composite-metadata-ignores-formal-size", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'formal.getLength() != bytes ||', ''),
    ("composite-emits-body-hole", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'if (!covered) continue;', 'if (false) continue;'),
    ("composite-merges-across-body-hole", COMPOSITE_FLOW, COMPOSITE_FLOW_TEST,
     'result.getLast().end() == start && result.getLast().storage().equals(value)',
     'result.getLast().storage().equals(value)'),
]
CLOSED_FLOW_MUTANTS = [
    ("closed-flow-accepts-negative-delay-depth", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "instruction.getDelaySlotDepth() < 0) {", "false) {"),
    ("closed-flow-accepts-shared-delay-slot", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "delayOwners.put(next, instruction.getAddress()) != null",
     "(delayOwners.put(next, instruction.getAddress()) != null && false)"),
    ("closed-flow-accepts-entry-in-delay-slot", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "if (delayOwners.containsKey(function.getEntryPoint()))", "if (false)"),
    ("closed-flow-accepts-orphan-delay-slot", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "!delayOwners.containsKey(instruction.getAddress())", "false"),
    ("closed-flow-ignores-slot-default-targets", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "(defaults != null && defaults.length != 0) ||\n"
     "                        (references != null && references.length != 0)",
     "(references != null && references.length != 0)"),
    ("closed-flow-accepts-branch-into-delay-slot", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "!decoded.containsKey(target) || delayOwners.containsKey(target)", "!decoded.containsKey(target)"),
    ("closed-flow-accepts-return-without-return-op", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     "operations[operations.length - 1].getOpcode() != PcodeOp.RETURN", "false"),
    ("closed-flow-accepts-conditional-return", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     'if (flow.isConditional() || flow.isJump() || flow.hasFallthrough() ||\n'
     '                        operations.length == 0 ||\n'
     '                        operations[operations.length - 1].getOpcode() != PcodeOp.RETURN)',
     'if (false)'),
    ("closed-flow-ignores-slot-references", REGISTER_STABILITY, CLOSED_FLOW_TEST,
     '(defaults != null && defaults.length != 0) ||\n'
     '                        (references != null && references.length != 0)',
     '(defaults != null && defaults.length != 0)'),
]
REGISTER_MAP = "ghidradwarfforge/locations/TargetRegisterMap.java"
DWARF_REGISTERS = "ghidradwarfforge/dwarf/DwarfRegisterTable.java"
ELF_REGISTER_PROFILE = "ghidradwarfforge/elf/ElfRegisterProfile.java"
LEXICAL_SCOPE = "ghidradwarfforge/types/LexicalScopeModel.java"
LEXICAL_SCOPE_TEST = "ghidradwarfforge.types.LexicalScopeBoundarySmoke"
CLASS_EVIDENCE_TEST = "ghidradwarfforge.types.ClassEvidenceBoundarySmoke"
CLASS_EVIDENCE_MUTANTS = [
    ("vtable-accepts-inferred-owner", "ghidradwarfforge/types/ClassScopeModel.java", CLASS_EVIDENCE_TEST,
     "binding.source() == BindingSource.EXPLICIT_SAVED", "true"),
    ("vtable-accepts-wrong-abi", "ghidradwarfforge/types/ClassScopeModel.java", CLASS_EVIDENCE_TEST,
     "table.abi() != inheritance.abi()", "false"),
    ("vtable-address-wraps", "ghidradwarfforge/types/VtableEvidence.java", CLASS_EVIDENCE_TEST,
     "UnsignedAddress.lastByte(address, byteSize);", "// Fault: unchecked address extent."),
    ("vtable-file-offset-wraps", "ghidradwarfforge/types/VtableEvidence.java", CLASS_EVIDENCE_TEST,
     "Math.addExact(fileOffset, byteSize);", "// Fault: unchecked file extent."),
]
LEXICAL_SCOPE_MUTANTS = [
    ("lexical-scope-extends-location-end", LEXICAL_SCOPE, LEXICAL_SCOPE_TEST,
     'long end = UnsignedAddress.min(visible.endExclusive(), old.end());',
     'long end = UnsignedAddress.max(visible.endExclusive(), old.end());'),
    ("lexical-scope-drops-unproved-prefix", LEXICAL_SCOPE, LEXICAL_SCOPE_TEST,
     'if (Long.compareUnsigned(cursor, start) < 0) ranges.add(unavailable(cursor, start));', ''),
]
REGISTER_MAP_TEST = "ghidradwarfforge.locations.VariableStorageSmoke"
RUNTIME_RELOCATIONS = "ghidradwarfforge/elf/ElfRuntimeRelocations.java"
RUNTIME_RELOCATIONS_TEST = "ghidradwarfforge.elf.ElfRuntimeRelocationsSmoke"
RELOCATION_EFFECTS = "ghidradwarfforge/elf/ElfRelocationEffects.java"
RELOCATION_EFFECTS_TEST = "ghidradwarfforge.elf.ElfRelocationEffectsSmoke"
ELF_READER = "ghidradwarfforge/elf/ElfImage.java"
ELF_READER_TEST = "ghidradwarfforge.elf.ElfImageReaderSmoke"
ALLOCATIONS = "ghidradwarfforge/elf/MatchedElfAllocations.java"
ALLOCATIONS_TEST = "ghidradwarfforge.elf.MatchedElfAllocationsSmoke"
ALLOCATION_CHANGE_MUTANTS = [
    ("allocation-misses-original-size-race", ALLOCATIONS, ALLOCATIONS_TEST,
     'before.fileSize() != originalState.size()', 'false'),
    ("allocation-misses-candidate-size-race", ALLOCATIONS, ALLOCATIONS_TEST,
     'after.fileSize() != candidateState.size()', 'false'),
    ("allocation-misses-late-size-change", ALLOCATIONS, ALLOCATIONS_TEST,
     'before.size() != after.size()', 'false'),
    ("allocation-misses-late-time-change", ALLOCATIONS, ALLOCATIONS_TEST,
     '!before.lastModifiedTime().equals(after.lastModifiedTime())', 'false'),
    ("allocation-misses-late-file-replacement", ALLOCATIONS, ALLOCATIONS_TEST,
     '!Objects.equals(before.fileKey(), after.fileKey())', 'false'),
    ("allocation-misses-name-table-start-change", ALLOCATIONS, ALLOCATIONS_TEST,
     'bytes[0] != 0', 'false'),
    ("allocation-misses-name-table-end-change", ALLOCATIONS, ALLOCATIONS_TEST,
     'bytes[bytes.length - 1] != 0', 'false'),
]
ALLOCATION_BOUNDARY_MUTANTS = [
    ("allocation-ignores-load-write-permission", ALLOCATIONS, ALLOCATIONS_TEST,
     '((segment.flags & 2) != 0 ? 1 : 0)', '0'),
    ("allocation-invents-load-execute-permission", ALLOCATIONS, ALLOCATIONS_TEST,
     '((segment.flags & 1) != 0 ? 4 : 0)', '4'),
    ("allocation-ignores-replaced-relocation-name", ALLOCATIONS, ALLOCATIONS_TEST,
     '(!relocation || section.name.startsWith(".debug_"))', '!relocation'),
    ("allocation-retains-expired-nonallocated-note", ALLOCATIONS, ALLOCATIONS_TEST,
     'nonallocated--;', ''),
    ("allocation-shrinks-merged-note-coverage", ALLOCATIONS, ALLOCATIONS_TEST,
     'end = Math.max(end, next.getValue());', 'end = Math.min(end, next.getValue());'),
]
GDB_COMPANION = "ghidradwarfforge/elf/GdbCompanion.java"
GDB_COMPANION_TEST = "ghidradwarfforge.elf.GdbCompanionSmoke"
GDB_COMPANION_MUTANTS = [
    ("companion-accepts-writable-executable", GDB_COMPANION, GDB_COMPANION_TEST,
     "(segment.flags & 2) != 0", "false"),
    ("companion-accepts-excess-loads", GDB_COMPANION, GDB_COMPANION_TEST,
     "loads.size() > MAX_SEGMENTS", "false"),
    ("companion-accepts-excess-probes", GDB_COMPANION, GDB_COMPANION_TEST,
     "probes.size() > MAX_SEGMENTS", "false"),
    ("companion-accepts-no-executable", GDB_COMPANION, GDB_COMPANION_TEST,
     "!executable ||", "false ||"),
    ("companion-ignores-runtime-byte-budget", GDB_COMPANION, GDB_COMPANION_TEST,
     "probe.size() > MAX_CHECK_BYTES - total", "false"),
    ("companion-skips-elf32-header-identity-byte", GDB_COMPANION, GDB_COMPANION_TEST,
     "{{32, 36}, {46, 52}}", "{{32, 37}, {46, 52}}"),
    ("companion-omits-mapped-header-identity", GDB_COMPANION, GDB_COMPANION_TEST,
     "segment.fileSize >= image.headerBytes().length", "false"),
]

DWARF_INPUT_TEST = "ghidradwarfforge.validation.DwarfOperandSmoke"
DWARF_INPUT_MUTANTS = [
    ("dwarf-input-reads-variable-length-relocation", "ghidradwarfforge/validation/DwarfInput.java", DWARF_INPUT_TEST,
     'require(!relocation.variableLength(), "ELF variable-length relocation at a fixed-width DWARF operand");', ""),
]

ELF_READER_MUTANTS = [
    ("elf-reader-ignores-magic-byte", ELF_READER, ELF_READER_TEST,
     "ident[2] != 'L'", 'false'),
    ("elf-reader-allows-header-overlap", ELF_READER, ELF_READER_TEST,
     'sectionOffset < encodedHeaderSize', 'false'),
    ("elf-reader-allows-dangling-name-index", ELF_READER, ELF_READER_TEST,
     'encodedCount != 0 || encodedNameIndex != 0', 'encodedCount != 0'),
    ("elf-reader-accepts-damaged-sidecar-table", ELF_READER, ELF_READER_TEST,
     'if (!original) throw rejected;', ''),
    ("elf-reader-refuses-damaged-original-table", ELF_READER, ELF_READER_TEST,
     'if (!original) throw rejected;', 'if (true) throw rejected;'),
    ("elf-reader-hides-section-table-fault", ELF_READER, ELF_READER_TEST,
     'fault = rejected;', ''),
    ("elf-reader-accepts-damaged-object", ELF_READER, ELF_READER_TEST,
     'if (fault != null && segments.stream().noneMatch(Segment::mapsMemory)) throw fault;', ''),
    ("elf-reader-keeps-elf32-section-past-limit", ELF_READER, ELF_READER_TEST,
     'fitsObject(start, size, elf64 ? 8 : 4)', 'fitsObject(start, size, 8)'),
    ("elf-reader-original-keeps-wrapping-section-table", ELF_READER, ELF_READER_TEST,
     'if (original && (section.flags & 2) != 0) {', 'if (exportAddresses && (section.flags & 2) != 0) {'),
    ("prefix-reads-candidate-as-original", "ghidradwarfforge/elf/MatchedElfPrefix.java", ELF_READER_TEST,
     'image = original ? ElfImage.readOriginal(path) : ElfImage.read(path);',
     'image = ElfImage.readOriginal(path);'),
    ("prefix-refuses-damaged-original", "ghidradwarfforge/elf/MatchedElfPrefix.java", ELF_READER_TEST,
     'image = original ? ElfImage.readOriginal(path) : ElfImage.read(path);',
     'image = ElfImage.read(path);'),
    ("allocations-read-candidate-as-original", ALLOCATIONS, ELF_READER_TEST,
     'result = original ? ElfImage.readOriginal(path) : ElfImage.read(path);',
     'result = ElfImage.readOriginal(path);'),
    ("allocations-refuse-damaged-original", ALLOCATIONS, ELF_READER_TEST,
     'result = original ? ElfImage.readOriginal(path) : ElfImage.read(path);',
     'result = ElfImage.read(path);'),
    ("sidecar-writer-refuses-damaged-original", "ghidradwarfforge/elf/MatchedElfSidecarWriter.java", ELF_READER_TEST,
     'write(ElfImage.readOriginal(input), output, debugSections, List.of(), cancelled);',
     'write(ElfImage.read(input), output, debugSections, List.of(), cancelled);'),
]
RELOCATION_EFFECTS_MUTANTS = [
    ("relocation-effects-assigns-file-bytes-to-bss", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     "Math.min(size, Math.max(0, selected.fileSize() - delta))", "size"),
    ("relocation-effects-rejects-weak-copy", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     "entry.info() >>> 4 == 2", "false"),
    ("relocation-effects-rejects-empty-file-query", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     "require(size == 0 || write.fileBytes() == 0 ||", "require(write.fileBytes() == 0 ||"),
    ("relocation-effects-invents-zero-size-write", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     "if (size == 0) continue;", "if (false) continue;"),
    ("relocation-effects-rejects-zero-absent-prefix", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     "count == 0 || table.isPresent()", "table.isPresent()"),
    ("relocation-effects-trusts-unqualified-sframe", RELOCATION_EFFECTS, RELOCATION_EFFECTS_TEST,
     '!section.name.equals(".sframe") || section.size == 0', 'true'),
]

RUNTIME_RELOCATION_MUTANTS = [
    ("runtime-dynamic-allows-trailing-byte", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'dynamic.fileSize % size == 0', 'dynamic.fileSize % size <= 1'),
    ("runtime-relocation-ignores-standalone-entry-size", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'require(tags.get(entry) == reader.entrySize(format), "wrong standalone relocation entry size");',
     'require(true, "wrong standalone relocation entry size");'),
    ("runtime-relocation-treats-plt-rel-as-rela", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'format == 7 ? Format.RELA : Format.REL', 'Format.RELA'),
    ("runtime-relocation-discards-empty-general-table", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'tables.add(reader.table(role, format, tags.get(pointer), tags.get(size)));',
     'if (tags.get(size) != 0) tables.add(reader.table(role, format, tags.get(pointer), tags.get(size)));'),
    ("runtime-relocation-fabricates-empty-file-offset", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'long offset = size == 0 ? 0 : locate(address, size);',
     'long offset = size == 0 ? address : locate(address, size);'),
    ("runtime-relocation-ignores-first-overlap-framing", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     '(start - a.offset()) % a.entrySize() == 0', 'true'),
    ("runtime-relocation-ignores-second-overlap-framing", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     '(start - b.offset()) % b.entrySize() == 0', 'true'),
    ("runtime-relocation-truncates-upper-target", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'new Relocation(at, value, unsigned(bytes),', 'new Relocation(at, value & Long.MAX_VALUE, unsigned(bytes),'),
    ("runtime-relocation-accepts-wrapping-relr-target", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'UnsignedAddress.fitsObject(value, width, width)', 'true'),
    ("runtime-relocation-overflows-elf32-bitmap", RUNTIME_RELOCATIONS, RUNTIME_RELOCATIONS_TEST,
     'width == 8 || target <= 0x1_0000_0000L - width', 'true'),
]
REGISTER_MAP_MUTANTS = [
    ("register-slice-overflows-physical-extent", REGISTER_MAP, REGISTER_MAP_TEST,
     '(long) byteOffset * 8 + bitSize', 'byteOffset * 8 + bitSize'),
    ("register-slice-overflows-logical-extent", REGISTER_MAP, REGISTER_MAP_TEST,
     '(long) valueBitOffset + bitSize', 'valueBitOffset + bitSize'),
    ("register-pair-allows-overlap-or-gap", REGISTER_MAP, REGISTER_MAP_TEST,
     'high.baseBitOffset() != low.bitSize()', 'false'),
    ("register-pair-allows-duplicate-child", REGISTER_MAP, REGISTER_MAP_TEST,
     'pieces.get(0).registerName().equals(pieces.get(1).registerName())', 'false'),
    ("register-pair-allows-unmapped-child", REGISTER_MAP, REGISTER_MAP_TEST,
     'pieces.stream().anyMatch(piece -> !sorted.contains(piece.registerName()))', 'false'),
    ("register-slice-allows-unmapped-parent", REGISTER_MAP, REGISTER_MAP_TEST,
     '!registerNames.contains(entry.getValue().parent())', 'false'),
    ("register-pair-sorts-away-object-order", REGISTER_MAP, REGISTER_MAP_TEST,
     'pairs.put(entry.getKey(), pieces);', 'pairs.put(entry.getKey(), List.of(low, high));'),
    ("register-pair-retains-caller-list", REGISTER_MAP, REGISTER_MAP_TEST,
     'var pieces = List.copyOf(entry.getValue());', 'var pieces = entry.getValue();'),
]
MIXED_PREFIX_TEST = "ghidradwarfforge.MixedParameterPrefixSmoke"
MIXED_PREFIX_MUTANTS = [
    ("mixed-metadata-ignores-first-use", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     'parameter.getFirstUseOffset() != 0 ||\n                bytes <= 0', 'bytes <= 0'),
    ("mixed-metadata-ignores-formal-size", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     'formal.getLength() != bytes ||\n                storage.size()', 'storage.size()'),
    ("mixed-prefix-admits-foreign-storage", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     "function.getProgram() != program || storage.getProgramArchitecture() != program ||",
     "function.getProgram() != program ||"),
    ("mixed-prefix-admits-detached-parameter", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     "parameter.getFunction() != function ||\n                parameter.getOrdinal() < 0 || function.getParameter(parameter.getOrdinal()) != parameter ||",
     ""),
    ("mixed-prefix-forgets-indirection", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     "storage.isForcedIndirect() || storage.isUnassignedStorage() ||", "storage.isUnassignedStorage() ||"),
    ("mixed-prefix-inverts-stack-depth", PARAMETER_PREFIXES, MIXED_PREFIX_TEST,
     "Math.subtractExact(stack.byteOffset(), (long) interval.depth()))\n                        : piece.storage();",
     "Math.addExact(stack.byteOffset(), (long) interval.depth()))\n                        : piece.storage();"),
]
FRAME_REREAD = "ghidradwarfforge/elf/OriginalFrameSources.java"
FRAME_REREAD_TEST = "ghidradwarfforge.elf.OriginalFrameSourcesSmoke"
STACK_SPILL = "ghidradwarfforge/StackSpillLifetime.java"
STACK_SPILL_TEST = "ghidradwarfforge.StackSpillSmoke"
STACK_SPILL_MUTANTS = [
    ('spill-admits-overlay-memory', "ghidradwarfforge/StackSpillLifetime.java", STACK_SPILL_TEST,
     'memory.isOverlaySpace()', 'false'),
    ('spill-admits-register-memory', "ghidradwarfforge/StackSpillLifetime.java", STACK_SPILL_TEST,
     'memory.getType() != AddressSpace.TYPE_RAM', 'false'),
    ('spill-admits-word-addressing', "ghidradwarfforge/StackSpillLifetime.java", STACK_SPILL_TEST,
     'memory.getAddressableUnitSize() != 1', 'false'),
    ('spill-admits-unregistered-memory', "ghidradwarfforge/StackSpillLifetime.java", STACK_SPILL_TEST,
     'program.getAddressFactory().getAddressSpace(memory.getSpaceID()) != memory', 'false'),
    ("stack-spill-ignores-instruction-space", STACK_SPILL, STACK_SPILL_TEST,
     "instruction.getAddress().getAddressSpace() != code ||", ""),
    ("stack-spill-ignores-instruction-extent", STACK_SPILL, STACK_SPILL_TEST,
     "next != UnsignedAddress.endExclusive(instruction.getAddress().getOffset(), instruction.getLength()) ||", ""),
    ("stack-spill-ignores-return-output", STACK_SPILL, STACK_SPILL_TEST,
     "index != operations.length - 1 || operation.getOutput() != null ||", "index != operations.length - 1 ||"),
    ("stack-spill-ignores-return-width", STACK_SPILL, STACK_SPILL_TEST,
     "operation.getInput(0).getSize() != code.getPointerSize()", "false"),
    ("stack-spill-accepts-extra-return-operand", STACK_SPILL, STACK_SPILL_TEST,
     "operation.getNumInputs() != 1 ||", "operation.getNumInputs() < 1 ||"),
    ("stack-spill-allows-effects-after-return", STACK_SPILL, STACK_SPILL_TEST,
     "index != operations.length - 1 ||", ""),
    ("spill-ignores-signed-pointer-width", STACK_SPILL, STACK_SPILL_TEST,
     'long delta = (second.getOffset() << shift) >> shift;', 'long delta = second.getOffset();'),
    ("spill-accepts-narrow-displacement-overflow", STACK_SPILL, STACK_SPILL_TEST,
     '((offset << shift) >> shift) == offset', 'true'),
    ("spill-subtraction-adds-displacement", STACK_SPILL, STACK_SPILL_TEST,
     'Math.subtractExact(base.offset(), delta)', 'Math.addExact(base.offset(), delta)'),
    ("spill-commutes-subtraction", STACK_SPILL, STACK_SPILL_TEST,
     'if (operation.getOpcode() == PcodeOp.INT_ADD && first.isConstant()) {',
     'if (first.isConstant()) {'),
]
TRUNCATED_DEPTH = "ghidradwarfforge/TruncatedStackDepth.java"
TRUNCATED_DEPTH_TEST = "ghidradwarfforge.TruncatedStackDepthSmoke"
TRUNCATED_DEPTH_MUTANTS = [
    ("truncated-depth-commutes-subtraction", TRUNCATED_DEPTH, TRUNCATED_DEPTH_TEST,
     'if (opcode == PcodeOp.INT_ADD && first.isConstant()) {', 'if (first.isConstant()) {'),
    ("truncated-depth-ignores-big-endian-low-word", TRUNCATED_DEPTH, TRUNCATED_DEPTH_TEST,
     'node.getAddress().add(program.getLanguage().isBigEndian() ? node.getSize() - addressBytes : 0)',
     'node.getAddress()'),
]
ORIGINAL_OBJECTS = "ghidradwarfforge/elf/OriginalSymbolTable.java"
ORIGINAL_OBJECTS_TEST = "ghidradwarfforge.elf.LocalSymbolMergeSmoke"
ORIGINAL_OBJECT_MUTANTS = [
    ("symbol-inventory-accepts-oversized-name", ORIGINAL_OBJECTS, ORIGINAL_OBJECTS_TEST,
     'end - nameIndex > ElfImage.MAX_NAME_BYTES ||', ''),
    ("symbol-inventory-ignores-decoded-name-budget", ORIGINAL_OBJECTS, ORIGINAL_OBJECTS_TEST,
     '(nameBytes += end - nameIndex) > ElfImage.MAX_NAME_TABLE_BYTES', 'false'),
    ("symbol-inventory-accepts-zero-extended-index", ORIGINAL_OBJECTS, ORIGINAL_OBJECTS_TEST,
     'extra == null || extendedIndex == 0 || extendedIndex >= image.sections().size()',
     'extra == null || extendedIndex >= image.sections().size()'),
    ("object-match-forgets-earlier-conflict", ORIGINAL_OBJECTS, ORIGINAL_OBJECTS_TEST,
     '(old, current) -> old == OriginalObjectMatch.CONFLICT ? old : current',
     '(old, current) -> current'),
    ("object-match-sign-extends-elf32-value", ORIGINAL_OBJECTS, ORIGINAL_OBJECTS_TEST,
     'Integer.toUnsignedLong(rows.getInt(at + 4))', '(long) rows.getInt(at + 4)'),
]
FRAME_RANGES = "ghidradwarfforge/unwind/OriginalFrameRanges.java"
ARM_MAPPING = "ghidradwarfforge/elf/Arm32SectionModes.java"
ARM_MAPPING_TEST = "ghidradwarfforge.elf.Arm32SectionModesSmoke"
ARM_MAPPING_MUTANTS = [
    ("arm-mapping-ignores-inherited-function-tag", ARM_MAPPING, ARM_MAPPING_TEST,
     'modes.floorEntry(entry.getKey()).getValue().equals(entry.getValue())', 'true'),
    ("arm-mapping-applies-end-marker-to-earlier-bytes", ARM_MAPPING, ARM_MAPPING_TEST,
     'if (b.getKey() == item.address() + item.size()) continue;', ''),
    ("arm-mapping-rejects-adjacent-allocation", ARM_MAPPING, ARM_MAPPING_TEST,
     'item.address() - other.address >= other.size', 'item.address() - other.address > other.size'),
    ("arm-mapping-ignores-reserved-name", ARM_MAPPING, ARM_MAPPING_TEST,
     '!reservedNames.contains(name) && ', ''),
    ("arm-mapping-allows-address-extent-overflow", ARM_MAPPING, ARM_MAPPING_TEST,
     'size > 0x1_0000_0000L - address', 'size > 0x1_0000_0000L'),
    ("arm-mapping-rejects-exact-boundary-count", ARM_MAPPING, ARM_MAPPING_TEST,
     'boundaries.size() > 65536', 'boundaries.size() >= 65536'),
    ("arm-mapping-accepts-duplicate-boundary", ARM_MAPPING, ARM_MAPPING_TEST,
     'boundary.offset() <= previous', 'boundary.offset() < previous'),
    ("arm-mapping-treats-allocated-data-as-code", ARM_MAPPING, ARM_MAPPING_TEST,
     '(s.flags & 6) == 6', '(s.flags & 2) == 2'),
]
LOCAL_OWNERSHIP = "ghidradwarfforge/RegisterDefinitionFlow.java"
LOCAL_OWNERSHIP_TEST = "ghidradwarfforge.LocalDefinitionFlowSmoke"
LOCAL_PREFIX_TEST = "ghidradwarfforge.LaterRegisterLocalSmoke"
LOCAL_PREFIX_ADMISSION = '        if (!(rejected instanceof UnavailableStorage unavailable) ||\n                unavailable.reason() != OmissionReason.UNKNOWN_LIFETIME ||\n                !(variable instanceof ghidra.program.model.listing.LocalVariable) ||\n                variable.getSource() != ghidra.program.model.symbol.SourceType.USER_DEFINED ||\n                variable.getProgram() != program || variable.getFunction() != function ||\n                function.getProgram() != program || variable.getFirstUseOffset() <= 0 ||\n                storage == null || !variable.isValid() || !variable.hasAssignedStorage() ||\n                storage.getProgramArchitecture() != program || !storage.isValid() ||\n                storage.isBadStorage() || storage.isForcedIndirect() || variable.getLength() <= 0 ||\n                variable.getDataType().getLength() != variable.getLength() ||\n                storage.size() != variable.getLength() ||\n                function.getBody().getNumAddressRanges() != 1 ||\n                !function.getEntryPoint().equals(function.getBody().getMinAddress())) {\n'
LOCAL_OWNERSHIP_MUTANTS = [
    ("local-definition-ignores-validity", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     '!variable.isValid() || ', ""),
    ("local-definition-ignores-assignment", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     '!variable.hasAssignedStorage() ||', ""),
    ("local-definition-ignores-type-extent", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'variable.getDataType().getLength() != variable.getLength() ||', ""),
    ("local-definition-ignores-foreign-storage", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'storage.getProgramArchitecture() != program || ', ""),
    ("local-definition-ignores-indirect-storage", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'storage.isForcedIndirect() || ', ""),
    ("local-prefix-ignores-validity", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST, LOCAL_PREFIX_ADMISSION, LOCAL_PREFIX_ADMISSION.replace('!variable.isValid() || ', "")),
    ("local-prefix-ignores-assignment", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST, LOCAL_PREFIX_ADMISSION, LOCAL_PREFIX_ADMISSION.replace('!variable.hasAssignedStorage() ||', "")),
    ("local-prefix-ignores-type-extent", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST, LOCAL_PREFIX_ADMISSION, LOCAL_PREFIX_ADMISSION.replace('variable.getDataType().getLength() != variable.getLength() ||', "")),
    ("local-prefix-ignores-foreign-storage", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST, LOCAL_PREFIX_ADMISSION, LOCAL_PREFIX_ADMISSION.replace('storage.getProgramArchitecture() != program || ', "")),
    ("local-prefix-ignores-indirect-storage", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST, LOCAL_PREFIX_ADMISSION, LOCAL_PREFIX_ADMISSION.replace('storage.isForcedIndirect() || ', "")),

    ("local-definition-ignores-curated-provenance", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'variable.getSource() != SourceType.USER_DEFINED ||', ''),
    ("local-definition-ignores-overlapping-register-identity", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'if (node.getAddress().getAddressSpace().equals(base.getAddress().getAddressSpace()) &&',
     'if (false && node.getAddress().getAddressSpace().equals(base.getAddress().getAddressSpace()) &&'),
    ("local-definition-confuses-adjacent-register", LOCAL_OWNERSHIP, LOCAL_OWNERSHIP_TEST,
     'node.getOffset() < Math.addExact(base.getOffset(), base.getMinimumByteSize())',
     'node.getOffset() <= Math.addExact(base.getOffset(), base.getMinimumByteSize())'),
    ("local-prefix-ignores-overlapping-register-identity", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST,
     'if (node.getAddress().getAddressSpace().equals(base.getAddress().getAddressSpace()) &&',
     'if (false && node.getAddress().getAddressSpace().equals(base.getAddress().getAddressSpace()) &&'),
    ("local-prefix-confuses-adjacent-register", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST,
     'node.getOffset() < Math.addExact(base.getOffset(), base.getMinimumByteSize())',
     'node.getOffset() <= Math.addExact(base.getOffset(), base.getMinimumByteSize())'),
    ("local-prefix-ignores-invalid-saved-owner", LOCAL_PREFIXES,
     LOCAL_PREFIX_TEST,
     'if (!otherStorage.isValid()) {', 'if (false) {'),
]
PUBLICATION_TIME_MUTANTS = [
    ("publication-loses-source-freshness", PUBLISH,
     'ghidradwarfforge.output.CompanionArtifactPublisherSmoke',
     'Files.setLastModifiedTime(stages[0], sourceTime);', ''),
]
FRAME_RANGES_TEST = "ghidradwarfforge.unwind.OriginalFrameRangesSmoke"
DWARF_CHECKER = "ghidradwarfforge/validation/"
DWARF_CHECKER_BOUNDS_TEST = "ghidradwarfforge.validation.DwarfCheckerBoundsSmoke"
DWARF_CHECKER_BOUNDS_MUTANTS = [
    ("dwarf-check-ignores-work-budget", DWARF_CHECKER + "DwarfBudget.java", DWARF_CHECKER_BOUNDS_TEST,
     "units < 0 || units > remaining", "units < 0"),
    ("dwarf-check-visits-attributes-free", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(1 + values.size());", "budget.spend(1);"),
    ("dwarf-check-parses-declarations-free", DWARF_CHECKER + "DwarfAbbreviations.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(DwarfBudget.ABBREVIATION);\n            int tag", "int tag"),
    ("dwarf-check-weighs-declarations-as-visits", DWARF_CHECKER + "DwarfAbbreviations.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(DwarfBudget.ABBREVIATION);\n            int tag", "budget.spend(1);\n            int tag"),
    ("dwarf-check-parses-attribute-specs-free", DWARF_CHECKER + "DwarfAbbreviations.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (name == 0 && form == 0) break;\n                budget.spend(DwarfBudget.ABBREVIATION);",
     "if (name == 0 && form == 0) break;"),
    ("dwarf-check-reruns-line-contexts-free", DWARF_CHECKER + "DwarfLineProgram.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(body.remaining());", "/* context reruns uncharged */"),
    ("dwarf-check-visits-line-entries-free", DWARF_CHECKER + "DwarfLineProgram.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(count * formats.length);", "/* entry visits uncharged */"),
    ("dwarf-check-rereads-lists-free", DWARF_CHECKER + "DwarfLists.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(1);", "/* list rereads uncharged */"),
    ("dwarf-check-reverifies-shared-list-expressions-free", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "budget.spend(bytes.remaining());", "/* list expressions uncharged */"),
    ("dwarf-check-accepts-wrong-sibling", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (sibling.target() != offset) {", "if (false) {"),
    ("dwarf-check-closes-sibling-at-children-end", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "(depth == nextSiblings.peek().depth() && tag != 0)", "depth == nextSiblings.peek().depth()"),
    ("dwarf-check-accepts-constant-sibling", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     'throw new IOException("DW_AT_sibling is not a reference within its unit");', "return sibling.value();"),
    ("dwarf-check-rejects-section-sibling", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (sibling.form() == DwarfValue.REF_ADDR && sibling.value() >= unit.offset() &&",
     "if (false && sibling.value() >= unit.offset() &&"),
    ("dwarf-check-offsets-section-sibling", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "            return sibling.value();\n        }\n        throw", "            return unit.offset() + sibling.value();\n        }\n        throw"),
    ("dwarf-check-section-sibling-before-unit", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "sibling.value() >= unit.offset() &&", "true &&"),
    ("dwarf-check-section-sibling-past-unit", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "sibling.value() < unit.entries().end()) {", "true) {"),
    ("dwarf-check-forgets-root-sibling", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (!visitor.nextSiblings.isEmpty()) throw", "if (false) throw"),
    ("dwarf-check-skips-expression-targets", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "DwarfExpressions.verify(value.block(), unit, this::operationTarget)", "DwarfExpressions.verify(value.block(), unit)"),
    ("dwarf-check-skips-list-expression-targets", DWARF_CHECKER + "DwarfUnits.java", DWARF_CHECKER_BOUNDS_TEST,
     "DwarfExpressions.verify(bytes, unit, this::operationTarget)", "DwarfExpressions.verify(bytes, unit)"),
    ("dwarf-check-skips-call-target", DWARF_CHECKER + "DwarfExpressions.java", DWARF_CHECKER_BOUNDS_TEST,
     "case 0x99, 0xfa -> references.target(op, offset(input, 4, false), true);", "case 0x99, 0xfa -> input.skip(4);"),
    ("dwarf-check-skips-call-ref-target", DWARF_CHECKER + "DwarfExpressions.java", DWARF_CHECKER_BOUNDS_TEST,
     "case 0x9a, 0xfd -> references.target(op, offset(input, unit.offsetWidth(), true), false);",
     "case 0x9a, 0xfd -> input.skip(unit.offsetWidth());"),
    ("dwarf-check-reads-call-ref-in-unit", DWARF_CHECKER + "DwarfExpressions.java", DWARF_CHECKER_BOUNDS_TEST,
     "case 0x9a, 0xfd -> references.target(op, offset(input, unit.offsetWidth(), true), false);",
     "case 0x9a, 0xfd -> references.target(op, offset(input, unit.offsetWidth(), true), true);"),
    ("dwarf-check-skips-convert-type", DWARF_CHECKER + "DwarfExpressions.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (type != 0) references.target(op, type, true);", "if (false) references.target(op, type, true);"),
    ("dwarf-check-resolves-generic-type", DWARF_CHECKER + "DwarfExpressions.java", DWARF_CHECKER_BOUNDS_TEST,
     "if (type != 0) references", "if (type >= 0) references"),
    ("dwarf-check-leaves-unit-for-operation", DWARF_CHECKER + "DwarfReferences.java", DWARF_CHECKER_BOUNDS_TEST,
     "offset >= 0 && offset < unit.entries().end() - unit.offset()", "offset >= 0"),
    ("dwarf-check-converts-to-any-type", DWARF_CHECKER + "DwarfReferences.java", DWARF_CHECKER_BOUNDS_TEST,
     "0xf4, 0xf5, 0xf6, 0xf7, 0xf9 -> tag == DW_TAG_BASE_TYPE;", "0xf4, 0xf5, 0xf6, 0xf7, 0xf9 -> tag != 0;"),
    ("dwarf-check-parameter-ref-to-any-entry", DWARF_CHECKER + "DwarfReferences.java", DWARF_CHECKER_BOUNDS_TEST,
     "case 0xfa -> tag == DW_TAG_FORMAL_PARAMETER;", "case 0xfa -> tag != 0;"),
    ("dwarf-check-calls-children-end", DWARF_CHECKER + "DwarfReferences.java", DWARF_CHECKER_BOUNDS_TEST,
     "tag == DW_TAG_BASE_TYPE;\n                default -> tag != 0;", "tag == DW_TAG_BASE_TYPE;\n                default -> true;"),
    ("frame-export-checks-every-mode", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "mode == DwarfUnits.Mode.EXPORT && elfType != 1 ? code : null", "elfType != 1 ? code : null"),
    ("frame-export-checks-relocatable-objects", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "mode == DwarfUnits.Mode.EXPORT && elfType != 1 ? code : null", "mode == DwarfUnits.Mode.EXPORT ? code : null"),
    ("frame-export-accepts-data-range", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "code.containsCode(begin, end, false)", "true"),
    ("frame-export-checks-empty-range", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "code != null && !begin.equals(end)", "code != null"),
    ("frame-export-accepts-overlap", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "first[index] <= last[index - 1]", "false"),
    ("frame-export-misses-one-shared-address", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "first[index] <= last[index - 1]", "first[index] < last[index - 1]"),
    ("frame-export-rejects-adjacent-ranges", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "ordered(end.subtract(BigInteger.ONE).longValue())", "ordered(end.longValue())"),
    ("frame-export-keeps-record-order", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "Arrays.sort(first, 0, size);\n            Arrays.sort(last, 0, size);", "/* record order kept */"),
    ("frame-export-sorts-first-addresses-only", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "Arrays.sort(last, 0, size);", "/* last addresses kept in record order */"),
    ("frame-export-signed-address-order", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "return value ^ Long.MIN_VALUE;", "return value;"),
    ("frame-export-joins-sections", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "described.clear();", "/* ranges carried into the next section */"),
    ("frame-export-drops-extended-ranges", DWARF_CHECKER + "DwarfFrames.java", DWARF_CHECKER_BOUNDS_TEST,
     "described.addAll(accepted.described);", "/* accepted reading's ranges dropped */"),
]


FRAME_RANGE_MUTANTS = [
    ("frame-rejects-exact-byte-budget", FRAME_RANGES, FRAME_RANGES_TEST,
     'data.length <= MAX_BYTES', 'data.length < MAX_BYTES'),
    ("frame-allows-extra-record", FRAME_RANGES, FRAME_RANGES_TEST,
     'records.size() < MAX_RECORDS', 'records.size() <= MAX_RECORDS'),
    ("frame-admits-unsupported-aligned-pointer", FRAME_RANGES, FRAME_RANGES_TEST,
     'application == 0x30 || application == 0x40',
     'application == 0x30 || application == 0x40 || application == 0x50'),
    ("frame-ignores-tenth-leb-overflow", FRAME_RANGES, FRAME_RANGES_TEST,
     'if (index == 9) require(signed ? payload == 0 || payload == 127 : payload <= 1,',
     'if (index == 9) require(true,'),
    ("frame-reads-signed-leb-as-unsigned", FRAME_RANGES, FRAME_RANGES_TEST,
     'case 9 -> leb(true);', 'case 9 -> leb(false);'),
]
REPORT_TEXT = "ghidradwarfforge/output/ExportReport.java"
REPORT_TEXT_TEST = "ghidradwarfforge.output.ExportReportSmoke"
REPORT_SIZE_TEST = "ghidradwarfforge.output.ExportReportCoverageSmoke"
REPORT_TEXT_MUTANTS = [
    ("report-emits-raw-control-character", REPORT_TEXT, REPORT_TEXT_TEST,
     'return output.toString(StandardCharsets.UTF_8);',
     r'return output.toString(StandardCharsets.UTF_8).replace("\\u001f", Character.toString(31));'),
    ("report-drops-backspace", REPORT_TEXT, REPORT_TEXT_TEST,
     'json.value(value);', r'json.value(value.replace("\b", ""));'),
    ("report-hides-decompilation-failure", REPORT_TEXT, REPORT_TEXT_TEST,
     'return !failures.isEmpty() ||', 'return'),
    ("report-hides-left-out-function", REPORT_TEXT, REPORT_TEXT_TEST,
     'skipped.stream().anyMatch(function -> !SkipReason.routine(function.reason()))', 'false'),
    ("report-hides-omitted-source", REPORT_TEXT, REPORT_TEXT_TEST,
     'unsupported.stream().anyMatch(construct -> construct.kind().equals(OMITTED_SOURCE))', 'false'),
    ("report-partial-for-routine-skip", REPORT_TEXT, REPORT_TEXT_TEST,
     '!SkipReason.routine(function.reason())', 'true'),
    ("report-partial-for-opaque-type", REPORT_TEXT, REPORT_TEXT_TEST,
     'construct.kind().equals(OMITTED_SOURCE)', 'true'),
    ("report-partial-for-unknown-location", REPORT_TEXT, REPORT_TEXT_TEST,
     'incomplete(failures, skippedFunctions, unsupported) ?', 'incomplete(failures, skippedFunctions, unsupported) || !omitted.isEmpty() ?'),
    ("report-partial-for-diagnostic", REPORT_TEXT, REPORT_TEXT_TEST,
     'incomplete(failures, skippedFunctions, unsupported) ?', 'incomplete(failures, skippedFunctions, unsupported) || !diagnostics.isEmpty() ?'),
    ("report-ignores-repeated-cleanup-warning", REPORT_TEXT, REPORT_TEXT_TEST,
     'if (!messages.contains(warning)) messages.add(warning);', 'if (messages.contains(warning)) return this;\n        messages.add(warning);'),
    ("report-lists-cleanup-warning-twice", REPORT_TEXT, REPORT_TEXT_TEST,
     'if (!messages.contains(warning)) messages.add(warning);', 'messages.add(warning);'),
    ("report-reader-ignores-left-out-function", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_TEXT_TEST,
     'leftOut |= name.equals("reason") && !SkipReason.routine(value);', ''),
    ("report-reader-ignores-omitted-source", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_TEXT_TEST,
     'leftOut |= name.equals("kind") && value.equals(ExportReport.OMITTED_SOURCE);', ''),
    ("report-reader-refuses-earlier-partial", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_TEXT_TEST,
     'inventoryTotal() != 0 : !incomplete', 'incomplete : !incomplete'),
    ("report-reader-accepts-empty-partial", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_TEXT_TEST,
     'inventoryTotal() != 0 : !incomplete', 'true : !incomplete'),
    ("report-accepts-negative-static-count", REPORT_TEXT, REPORT_TEXT_TEST,
     'functionStaticVariables < 0', 'false'),
    ("report-accepts-invalid-artifact-hash", REPORT_TEXT, REPORT_TEXT_TEST,
     '!value.matches("[0-9a-fA-F]{64}")', 'false'),
    ("report-accepts-empty-omitted-range", REPORT_TEXT, REPORT_TEXT_TEST,
     'Long.compareUnsigned(endAddress, startAddress) <= 0', 'Long.compareUnsigned(endAddress, startAddress) < 0'),
    ("report-accepts-unsupported-address-size", REPORT_TEXT, REPORT_TEXT_TEST,
     'addressBits != 32 && addressBits != 64', 'false'),
]
DELAY_CONTRACT_MUTANTS = [
    ("delay-contract-ignores-owner-length", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "owner.isFallThroughOverridden() || owner.getLength() <= 0 ||", "owner.isFallThroughOverridden() ||"),
    ("delay-contract-ignores-owner-parsed-length", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "owner.getLength() != owner.getParsedLength()", "false"),
    ("delay-contract-ignores-slot-adjacency", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "!next.equals(delayed.getAddress()) ||", ""),
    ("delay-contract-ignores-slot-extent", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "delayed.getMaxAddress().getOffset() + 1 != delayed.getAddress().getOffset() + delayed.getLength()", "false"),
    ("delay-contract-ignores-slot-fallthrough", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "if (!Objects.equals(next, delayed.getFallThrough())) return false;", ""),
    ("delay-contract-invents-undecoded-tail", REGISTER_PREFIX_ENDS, DELAY_CONTRACT_TEST,
     "return last != -1L && UnsignedAddress.endExclusive(last, 1) == end;", "return last != -1L;"),
]

COPY_CHAIN_CONDITION = 'while (Long.compareUnsigned(boundary, end) < 0 && backup.bits() != null &&\n                    function.getProgram() == program && storage.getProgramArchitecture() == program &&\n                    parameter.getFunction() == function && parameter.getOrdinal() >= 0 &&\n                    function.getParameter(parameter.getOrdinal()) == parameter && parameter.getFirstUseOffset() == 0 &&\n                    storage.isValid() && !storage.isBadStorage() && !storage.isForcedIndirect()) {'
COPY_CHAIN_IDENTITY_MUTANTS = [
    ("copy-chain-ignores-function-program", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('function.getProgram() == program && ', "")),
    ("copy-chain-ignores-storage-program", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('storage.getProgramArchitecture() == program &&', "")),
    ("copy-chain-ignores-parameter-function", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('parameter.getFunction() == function && ', "")),
    ("copy-chain-ignores-parameter-ordinal", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('parameter.getOrdinal() >= 0 &&', "")),
    ("copy-chain-ignores-saved-row", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('function.getParameter(parameter.getOrdinal()) == parameter && ', "")),
    ("copy-chain-ignores-first-use", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace('parameter.getFirstUseOffset() == 0 &&', "")),
    ("copy-chain-ignores-indirect-storage", PARAMETER_PREFIXES, COPY_CHAIN_IDENTITY_TEST,
        COPY_CHAIN_CONDITION, COPY_CHAIN_CONDITION.replace(' && !storage.isForcedIndirect()', "")),
]

TRUNCATED_AFFINE_MUTANTS = [
    ('truncated-affine-retains-temporaries', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'state.facts.keySet().removeIf(Varnode::isUnique);', ''),
    ('truncated-affine-accepts-shifted-subpiece', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'operation.getInput(1).getOffset() == 0 &&', ''),
    ('truncated-affine-accepts-equal-extension', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'input.getSize() >= output.getSize()', 'false'),
    ('truncated-affine-accepts-copy-width-mismatch', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'input.getSize() != output.getSize()', 'false'),
    ('truncated-affine-ignores-first-operand-width', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'first.getSize() != output.getSize() ||', ''),
    ('truncated-affine-uses-high-big-endian-bytes', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'program.getLanguage().isBigEndian() ? node.getSize() - addressBytes : 0', '0'),
    ('truncated-affine-treats-register-as-constant', "ghidradwarfforge/TruncatedStackDepth.java", TRUNCATED_AFFINE_TEST,
     'value == null || !second.isConstant()', 'value == null'),
]
REGISTER_CONTROL_MUTANTS = [
    ('register-control-ignores-condition-width', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     'operation.getInput(1).getSize() != 1', 'false'),
    ('register-control-ignores-return-width', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     'operation.getInput(0).getSize() != instruction.getAddress().getAddressSpace().getPointerSize() ||', ''),
    ('register-control-ignores-branch-output', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     'if (++branches != 1 || index != operations.length - 1 || operation.getOutput() != null ||',
     'if (++branches != 1 || index != operations.length - 1 ||'),
    ('register-control-ignores-return-output', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     'if (++returns != 1 || index != operations.length - 1 || operation.getOutput() != null ||',
     'if (++returns != 1 || index != operations.length - 1 ||'),
    ('register-control-ignores-branch-target', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     '!defaults[0].equals(operation.getInput(0).getAddress()) ||', ''),
    ('register-control-allows-effects-after-branch', "ghidradwarfforge/RegisterDefinitionFlow.java", REGISTER_CONTROL_TEST,
     'if (++branches != 1 || index != operations.length - 1 ||', 'if (++branches != 1 ||'),
]
FORMATTER_SELECTION_MUTANTS = [
    ('formatter-selection-accepts-129', "ghidradwarfforge/output/FormatterSelection.java", FORMATTER_SELECTION_TEST,
     'modes.size() > 128', 'modes.size() > 129'),
    ('formatter-selection-rejects-128', "ghidradwarfforge/output/FormatterSelection.java", FORMATTER_SELECTION_TEST,
     'modes.size() > 128', 'modes.size() >= 128'),
    ('formatter-selection-ignores-blank-key', "ghidradwarfforge/output/FormatterSelection.java", FORMATTER_SELECTION_TEST,
     'entry.getKey().isBlank() ||', ''),
    ('formatter-selection-ignores-duplicate', "ghidradwarfforge/output/FormatterSelection.java", FORMATTER_SELECTION_TEST,
     'modes.putIfAbsent(row.get("key"), row.get("mode")) != null',
     'modes.putIfAbsent(row.get("key"), row.get("mode")) != null && false'),
]
REPORT_INVENTORY_MUTANTS = [
    ('report-inventory-ignores-failed', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     'counts.functionsFailed() != failedFunctions.size() ||', ''),
    ('report-inventory-ignores-skipped', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     'counts.functionsSkipped() != skippedFunctions.size() ||', ''),
    ('report-inventory-ignores-omitted', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     'counts.omittedLocationRanges() != omittedLocations.size() ||', ''),
    ('report-inventory-ignores-unsupported', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     'counts.unsupportedConstructs() != unsupportedConstructs.size() ||', ''),
    ('report-inventory-ignores-diagnostics', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     'counts.diagnostics() != diagnostics.size()', 'false'),
    ('report-inventory-ignores-status', "ghidradwarfforge/output/ExportReportClaims.java", REPORT_INVENTORY_TEST,
     '!claims.statusAgrees(ExportReport.incomplete(failedFunctions, skippedFunctions, unsupportedConstructs))', 'false'),
]
FIRMWARE_INPUT_MUTANTS = [
    ('firmware-input-accepts-129', "ghidradwarfforge/output/FirmwareInputs.java", FIRMWARE_INPUT_TEST,
     'inputs.size() > 128', 'inputs.size() > 129'),
    ('firmware-input-rejects-128', "ghidradwarfforge/output/FirmwareInputs.java", FIRMWARE_INPUT_TEST,
     'inputs.size() > 128', 'inputs.size() >= 128'),
    ('firmware-input-ignores-index-alias', "ghidradwarfforge/output/FirmwareInputs.java", FIRMWARE_INPUT_TEST,
     ' || !indices.add(input.fileBytesIndex())', ''),
    ('firmware-input-retains-caller-list', "ghidradwarfforge/output/FirmwareInputs.java", FIRMWARE_INPUT_TEST,
     'inputs = List.copyOf(inputs);', ''),
]
FRAME_APPEND_MUTANTS = [
    ('frame-append-forgets-enclosing-tail', "ghidradwarfforge/dwarf/DwarfDebugFrame.java", "ghidradwarfforge.unwind.FrameAppendCoverageSmoke",
     'Long.compareUnsigned(end, prior.getValue()) > 0', 'false'),
    ('frame-append-reserves-empty-range', "ghidradwarfforge/dwarf/DwarfDebugFrame.java", "ghidradwarfforge.unwind.FrameAppendCoverageSmoke",
     'if (frame.size() == 0) continue;', ''),
    ('frame-append-allows-prior-last-byte', "ghidradwarfforge/dwarf/DwarfDebugFrame.java", "ghidradwarfforge.unwind.FrameAppendCoverageSmoke",
     'if ((prior != null && Long.compareUnsigned(prior.getValue(), frame.address()) >= 0)',
     'if ((prior != null && Long.compareUnsigned(prior.getValue(), frame.address()) > 0)'),
    ('frame-append-allows-next-first-byte', "ghidradwarfforge/dwarf/DwarfDebugFrame.java", "ghidradwarfforge.unwind.FrameAppendCoverageSmoke",
     'Long.compareUnsigned(next.getKey(), frame.address() + frame.size() - 1) <= 0',
     'Long.compareUnsigned(next.getKey(), frame.address() + frame.size() - 1) < 0'),
]
FRAME_REREAD_MUTANTS = [
    ("frame-compression-sign-extends-alignment", FRAME_REREAD, FRAME_REREAD_TEST,
     'long alignment = wide ? fields.getLong() : Integer.toUnsignedLong(fields.getInt());',
     'long alignment = wide ? fields.getLong() : fields.getInt();'),
    ("frame-compression-rejects-zero-alignment", FRAME_REREAD, FRAME_REREAD_TEST,
     'alignment >= 0 && (alignment == 0 ||', 'alignment > 0 && (alignment == 0 ||'),
    ("frame-reread-ignores-stored-hash", FRAME_REREAD, FRAME_REREAD_TEST,
     'require(hash(stored, cancelled).equals(selected.storedSha256()), "original stored frame bytes changed");',
     ''),
    ("frame-reread-ignores-decoded-hash", FRAME_REREAD, FRAME_REREAD_TEST,
     'hash(plain, cancelled).equals(selected.decodedSha256())', 'true'),
    ("frame-reread-ignores-decoded-size", FRAME_REREAD, FRAME_REREAD_TEST,
     'plain.length == selected.decodedBytes() &&', ''),
    ("frame-reread-accepts-ambiguous-section", FRAME_REREAD, FRAME_REREAD_TEST,
     'require(section == null, "ambiguous original debug-frame section");', ''),
    ("frame-reread-accepts-duplicate-inventory", FRAME_REREAD, FRAME_REREAD_TEST,
     'require(selected == null, "multiple original debug-frame sources");', ''),
]
REGISTER_PROFILE_MUTANTS = [
    ("vfp-bank-keeps-first-absent-double", ELF_REGISTER_PROFILE, REGISTER_PROFILE_TEST,
     'number - 256 < doubleRegisters', 'number - 256 <= doubleRegisters'),
    ("riscv-map-shifts-floating-arguments", DWARF_REGISTERS, REGISTER_PROFILE_TEST,
     'putRange(result, 42, 8, "fa", 0);', 'putRange(result, 43, 8, "fa", 0);'),
    ("riscv-map-omits-saved-floating", DWARF_REGISTERS, REGISTER_PROFILE_TEST,
     'putRange(result, 50, 10, "fs", 2);', ''),
    ("register-pair-admits-incomplete-child-coverage", REGISTER_MAPPING, REGISTER_PROFILE_TEST,
     "if (bits != requiredBits)", "if (false)"),
    ("register-slice-ignores-parent-width", REGISTER_MAPPING, REGISTER_PROFILE_TEST,
     "parent.getBitLength() != logicalSlice.parentBits() ||", ""),
    ("register-slice-ignores-physical-offset", REGISTER_MAPPING, REGISTER_PROFILE_TEST,
     "register.getAddress().subtract(parent.getAddress()) != logicalSlice.byteOffset()", "false"),
    ("register-pair-ignores-child-offset", REGISTER_MAPPING, REGISTER_PROFILE_TEST,
     "child.getLeastSignificantBitInBaseRegister() != expected.baseBitOffset() ||", ""),
    ("register-pair-ignores-child-width", REGISTER_MAPPING, REGISTER_PROFILE_TEST,
     "child.getBitLength() != expected.bitSize()", "false"),
]
STACK_TRANSFER_MUTANTS = [
    ("stack-load-accepts-extra-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     "if (opcode == PcodeOp.LOAD && operation.getNumInputs() == 2 &&", "if (opcode == PcodeOp.LOAD && operation.getNumInputs() >= 2 &&"),
    ("stack-load-truncates-space-id", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     "(id != (int) id && id != Integer.toUnsignedLong((int) id)) ||", ""),
    ("stack-load-ignores-space-id", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     "(int) id != memory.getSpaceID()) return null;", "false) return null;"),
    ("stack-load-wraps-relative-window", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     "Math.subtractExact(slot, source.offset())", "(slot - source.offset())"),
    ("stack-load-treats-value-as-address", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     "address != null && address.kind() == Kind.STACK_ADDRESS ? address : null", "address != null ? address : null"),
    ("stack-transfer-accepts-extra-copy-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     'if ((opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ZEXT || opcode == PcodeOp.INT_SEXT) &&\n                operation.getNumInputs() == 1 &&', 'if ((opcode == PcodeOp.COPY || opcode == PcodeOp.INT_ZEXT || opcode == PcodeOp.INT_SEXT) &&\n                operation.getNumInputs() >= 1 &&'),
    ("stack-transfer-accepts-extra-subpiece-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     'if (opcode == PcodeOp.SUBPIECE && operation.getNumInputs() == 2 &&', 'if (opcode == PcodeOp.SUBPIECE && operation.getNumInputs() >= 2 &&'),
    ("stack-transfer-accepts-extra-piece-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     'if (opcode == PcodeOp.PIECE && operation.getNumInputs() == 2 &&', 'if (opcode == PcodeOp.PIECE && operation.getNumInputs() >= 2 &&'),
    ("stack-transfer-accepts-extra-shift-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     'if ((opcode == PcodeOp.INT_LEFT || opcode == PcodeOp.INT_RIGHT || opcode == PcodeOp.INT_SRIGHT) &&\n                operation.getNumInputs() == 2 &&', 'if ((opcode == PcodeOp.INT_LEFT || opcode == PcodeOp.INT_RIGHT || opcode == PcodeOp.INT_SRIGHT) &&\n                operation.getNumInputs() >= 2 &&'),
    ("stack-transfer-accepts-extra-join-operand", "ghidradwarfforge/StackValueFlow.java", STACK_TRANSFER_TEST,
     'if ((opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_OR) && operation.getNumInputs() == 2 &&', 'if ((opcode == PcodeOp.INT_ADD || opcode == PcodeOp.INT_OR) && operation.getNumInputs() >= 2 &&'),
    ("stack-transfer-copy-ignores-width", STACK_FLOW, STACK_TRANSFER_TEST,
     "opcode == PcodeOp.COPY ? input.getSize() != output.getSize() : input.getSize() >= output.getSize()",
     "opcode == PcodeOp.COPY ? false : input.getSize() >= output.getSize()"),
    ("stack-transfer-rejects-last-subpiece", STACK_FLOW, STACK_TRANSFER_TEST,
     "removed > operation.getInput(0).getSize() - output.getSize()",
     "removed >= operation.getInput(0).getSize() - output.getSize()"),
    ("stack-transfer-rounds-bit-shift", STACK_FLOW, STACK_TRANSFER_TEST,
     "bits % Byte.SIZE != 0 ||", ""),
    ("stack-transfer-places-high-piece-low", STACK_FLOW, STACK_TRANSFER_TEST,
     "shiftedValues(operation.getInput(0), operation.getInput(1).getSize(), output.getSize())",
     "shiftedValues(operation.getInput(0), 0, output.getSize())"),
    ("stack-transfer-retains-unique-temporaries", STACK_FLOW, STACK_TRANSFER_TEST,
     "facts.keySet().removeIf(Varnode::isUnique);", "facts.keySet().removeIf(node -> false);"),
    ("stack-transfer-right-shifts-left", STACK_FLOW, STACK_TRANSFER_TEST,
     "opcode == PcodeOp.INT_LEFT ? shift : -shift", "shift"),
]
STACK_LOCAL_MUTANTS = [
    ("stack-local-replaces-unrelated-omission", STACK_LOCAL, STACK_LOCAL_TEST,
     'unavailable.reason() != OmissionReason.UNKNOWN_LIFETIME ||', ''),
    ("stack-local-ignores-curated-source", STACK_LOCAL, STACK_LOCAL_TEST,
     'variable.getSource() != SourceType.USER_DEFINED ||', ''),
    ("stack-local-ignores-invalid-variable", STACK_LOCAL, STACK_LOCAL_TEST,
     '!variable.isValid() ||', ''),
    ("stack-local-ignores-unassigned-variable", STACK_LOCAL, STACK_LOCAL_TEST,
     '!variable.hasAssignedStorage() ||', ''),
    ("stack-local-ignores-type-extent", STACK_LOCAL, STACK_LOCAL_TEST,
     'variable.getDataType().getLength() != variable.getLength() ||', ''),
    ("stack-local-ignores-invalid-other-owner", STACK_LOCAL, STACK_LOCAL_TEST,
     'if (!otherStorage.isValid()) return List.of();', ''),
    ("stack-local-admits-detached-owner", STACK_LOCAL, STACK_LOCAL_TEST,
     'if (!attached || analysis == null)', 'if (analysis == null)'),
    ("stack-local-admits-foreign-storage", STACK_LOCAL, STACK_LOCAL_TEST,
     'storage.getProgramArchitecture() != program ||', ''),
]
STACK_CARRIER_MUTANTS = [
    ("scalar-metadata-ignores-first-use", STACK_FLOW, STACK_CARRIER_TEST,
     'parameter.getFirstUseOffset() != 0 ||', ''),
    ("scalar-metadata-ignores-formal-size", STACK_FLOW, STACK_CARRIER_TEST,
     '(!indirect && parameter.getFormalDataType().getLength() != bytes) ||', ''),
    ("scalar-metadata-accepts-detached-parameter", STACK_FLOW, STACK_CARRIER_TEST,
     'function.getParameter(parameter.getOrdinal()) != parameter ||', ''),
    ("indirect-metadata-ignores-pointee", STACK_FLOW, INDIRECT_METADATA_TEST,
     ' && effective.getDataType().isEquivalent(formal)', ''),
    ("indirect-metadata-accepts-empty-object", STACK_FLOW, INDIRECT_METADATA_TEST,
     'formal.getLength() <= 0 || ', ''),
    ("indirect-metadata-accepts-narrow-abi-pointer", STACK_FLOW, INDIRECT_METADATA_TEST,
     'bytes != memory.getPointerSize()', 'false'),
    ("indirect-correction-admits-scalar", STACK_FLOW, STACK_CARRIER_TEST,
     'return object instanceof Composite;', 'return true;'),
    ("stack-narrow-load-retires-intact-memory", STACK_FLOW, STACK_CARRIER_TEST,
     "if (opcode == PcodeOp.LOAD && operation.getNumInputs() == 2 && output.getSize() >= bytes) {",
     "if (opcode == PcodeOp.LOAD && output.getSize() < bytes) slots.clear();\n        if (opcode == PcodeOp.LOAD && operation.getNumInputs() == 2 && output.getSize() >= bytes) {"),
    ("stack-slot-touch-before-retires-value", STACK_FLOW, STACK_CARRIER_TEST,
     "slots.keySet().removeIf(start -> intersects(start, bytes, offset, end));",
     "slots.keySet().removeIf(start -> intersects(start, bytes, offset, end) || start == end);"),
    ("stack-slot-touch-after-retires-value", STACK_FLOW, STACK_CARRIER_TEST,
     "slots.keySet().removeIf(start -> intersects(start, bytes, offset, end));",
     "slots.keySet().removeIf(start -> intersects(start, bytes, offset, end) || Math.addExact(start, bytes) == offset);"),
    ("stack-carrier-admits-unsaved-parameter", STACK_FLOW, STACK_CARRIER_TEST,
     "parameter.getFunction() != function ||\n                parameter.getOrdinal() < 0 || function.getParameter(parameter.getOrdinal()) != parameter ||", ""),
    ("stack-carrier-admits-foreign-storage", STACK_FLOW, STACK_CARRIER_TEST,
     "storage.getProgramArchitecture() != program || !storage.isValid()", "!storage.isValid()"),
    ("stack-carrier-forgets-indirection", STACK_FLOW, STACK_CARRIER_TEST,
     "storage.isForcedIndirect() != indirect ||", ""),
]
MERGED_LIFETIME_MUTANTS = [
    ("merged-stack-metadata-ignores-validity", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'assigned == null || !variable.isValid()', 'assigned == null'),
    ("merged-register-metadata-ignores-validity", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     '!variable.isValid() || !variable.hasAssignedStorage() || variable.getRegister()', '!variable.hasAssignedStorage() || variable.getRegister()'),
    ("merged-stack-metadata-ignores-assignment", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     '!variable.hasAssignedStorage() || !assigned.isValid()', '!assigned.isValid()'),
    ("merged-register-metadata-ignores-assignment", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     '!variable.hasAssignedStorage() || variable.getRegister()', 'variable.getRegister()'),
    ("merged-stack-metadata-admits-foreign-storage", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'assigned.getProgramArchitecture() != program ||', ''),
    ("merged-stack-metadata-admits-indirect-storage", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'assigned.isForcedIndirect() ||', ''),
    ("merged-stack-metadata-admits-detached-member", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'if (attached != members.size()) return List.of();\n        var analysis =', 'var analysis ='),
    ("merged-register-metadata-admits-detached-member", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'if (attached != members.size()) return List.of();\n        Map<Address, Set<Address>> successors',
     'Map<Address, Set<Address>> successors'),
    ("merged-lifetime-ignores-invalid-stack-owner", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (!assigned.isValid()) return List.of();", ""),
    ("merged-lifetime-ignores-invalid-register-owner", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (!storage.isValid()) return List.of();", ""),
    ("merged-lifetime-allows-register-on-stack-canonical", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (mapping.register() != null || stackDefinition != null)", "if (stackDefinition != null)"),
    ("merged-stack-ignores-curated-provenance", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'variable.getSource() != SourceType.USER_DEFINED || assigned == null', 'assigned == null'),
    ("merged-register-ignores-curated-provenance", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     'variable.getSource() != SourceType.USER_DEFINED || variable.getVariableStorage() == null', 'variable.getVariableStorage() == null'),
    ("merged-register-ignores-formal-type", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "!variable.getDataType().equals(group.canonical().getDataType()) ||", ""),
    ("merged-stack-ignores-formal-type", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "!variable.getDataType().equals(canonical.getDataType()) ||", ""),
    ("merged-register-accepts-missing-definition", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "!RegisterStability.completeRegisterDefinition(instruction, register, variable.getLength()) ||", ""),
    ("merged-stack-accepts-missing-definition", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "!RegisterStability.completeRegisterDefinition(decoded.get(mapping.definition()),\n                            register, variable.getLength()) ||", ""),
    ("merged-register-loses-canonical-owner", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (!members.contains(group.canonical())) return List.of();", ""),
    ("merged-stack-claims-entire-frame", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (member.getVariableStorage().intersects(assigned)) return List.of();", "return List.of();"),
]

I386_ALLOCATION_MUTANTS = [
    ("i386-allocation-ignores-abi-revision", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "|| header[8] != 0", ""),
    ("i386-allocation-admits-relocatable-input", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "(image.type() != 2 && image.type() != 3)", "false"),
    ("i386-allocation-admits-extra-call-argument", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "signature.getArguments().length > 4095", "signature.getArguments().length > 4096"),
    ("i386-allocation-admits-extra-saved-argument", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "parameters.length > 4096", "parameters.length > 4097"),
    ("i386-allocation-uses-hidden-pointer-return", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "new SignatureResolution(adjusted[0], inputs)", "new SignatureResolution(expected[0], inputs)"),
    ("i386-allocation-loses-automatic-omission", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "new Resolution(changes, Set.of(parameters[0].getOrdinal()), adjusted[0])",
     "new Resolution(changes, Set.of(), adjusted[0])"),
    ("i386-allocation-rejects-unassigned-aggregate", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "if (prior.isUnassignedStorage() && replacement.isUnassignedStorage()) continue;", ""),
    ("i386-allocation-rejects-freed-input-slot", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "return !replacement.isForcedIndirect() && formalType.getLength() > 0 &&",
     "return replacement.isForcedIndirect() && formalType.getLength() > 0 &&"),
    ("i386-allocation-admits-partial-input-slot", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "replacement.size() == formalType.getLength();", "replacement.size() <= formalType.getLength();"),
    ("i386-allocation-invents-unassigned-call-input", I386_ALLOCATION, I386_ALLOCATION_TEST,
     "if (storage.isUnassignedStorage() && prior.isUnassignedStorage()) return null;",
     "if (storage.isUnassignedStorage() && prior.isUnassignedStorage()) { inputs.add(storage); continue; }"),
]


CALL_VALUE_MUTANTS = [
    ("call-value-folds-unsigned-shift-as-signed", CALL_VALUE, CALL_VALUE_TEST,
     "a.value() >>> b.value()", "a.value() >> b.value()"),
    ("call-value-uses-signed-shift-count-bound", CALL_VALUE, CALL_VALUE_TEST,
     "Long.compareUnsigned(b.value(), left.bytes() * 8L) >= 0 ? 0 : a.value() << b.value()",
     "b.value() >= left.bytes() * 8L ? 0 : a.value() << b.value()"),
    ("call-value-loses-nested-slice-offset", CALL_VALUE, CALL_VALUE_TEST,
     "part.lowBit() + lowBit", "lowBit"),
    ("call-value-loses-constant-sign-extension", CALL_VALUE, CALL_VALUE_TEST,
     "if (signed) value = signExtend(value, source.bytes());", "if (false) value = signExtend(value, source.bytes());"),
    ("call-value-reverses-constant-selection", CALL_VALUE, CALL_VALUE_TEST,
     "literal.value() != 0 ? yes : no", "literal.value() == 0 ? yes : no"),
    ("call-value-rejects-exact-node-budget", CALL_VALUE, CALL_VALUE_TEST,
     "nodes > 256", "nodes >= 256"),
]

CXX_PROFILE_MUTANTS = [
    ("cxx-profile-commits-preview", CXX_PROFILE, CXX_PROFILE_TEST,
     "commit = save;", "commit = true;"),
    ("cxx-profile-allows-retained-type-collision", CXX_PROFILE, CXX_PROFILE_TEST,
     "!types.add(result.binding().typeId())", "false"),
    ("cxx-profile-allows-stale-declaration", CXX_PROFILE, CXX_PROFILE_TEST,
     "if (GhidraDeclarationBindings.read(program, id, monitor, ignored -> { }).status() != GhidraDeclarationBindings.Status.VALID)",
     "if (false)"),
    ("cxx-profile-accepts-extra-candidate", CXX_PROFILE, CXX_PROFILE_TEST,
     "private static final int MAX_INVENTORY = 1024;", "private static final int MAX_INVENTORY = 1025;"),
    ("cxx-profile-accepts-extra-record", CXX_PROFILE, CXX_PROFILE_TEST,
     "private static final int MAX_RECORDS = 4096;", "private static final int MAX_RECORDS = 4097;"),
    ("cxx-profile-accepts-excess-saved-text", CXX_PROFILE, CXX_PROFILE_TEST,
     "chars > 16L * 1024 * 1024", "chars > 17L * 1024 * 1024"),
    ("cxx-table-ignores-lower-overlap", CXX_PROFILE, CXX_PROFILE_TEST,
     "lower != null && lower.getValue().compareTo(start) > 0", "false"),
    ("cxx-table-ignores-upper-overlap", CXX_PROFILE, CXX_PROFILE_TEST,
     "upper != null && upper.getKey().compareTo(end) < 0", "false"),
    ("cxx-table-rejects-touching-lower-boundary", CXX_PROFILE, CXX_PROFILE_TEST,
     "lower.getValue().compareTo(start) > 0", "lower.getValue().compareTo(start) >= 0"),
    ("cxx-table-rejects-touching-upper-boundary", CXX_PROFILE, CXX_PROFILE_TEST,
     "upper.getKey().compareTo(end) < 0", "upper.getKey().compareTo(end) <= 0"),
    ("cxx-table-allows-duplicate-mangled-name", CXX_PROFILE, CXX_PROFILE_TEST,
     "!mangled.add(table.mangledName())", "false"),
    ("cxx-table-allows-ambiguous-lookup-owner", CXX_PROFILE, CXX_PROFILE_TEST,
     "prior != null && prior != table.classId()", "false"),
]

CALL_PARAMETERS_MUTANTS = [
    ('argument-slice-crosses-register-bank', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'owner.bank() == cell.bank()', 'true'),
    ('argument-slice-rejects-exact-extent', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'cell.offset() - owner.offset() <= owner.bytes() - cell.bytes()', 'cell.offset() - owner.offset() < owner.bytes() - cell.bytes()'),
    ('argument-slice-uses-bit-offset', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     '(int) (cell.offset() - owner.offset()) * 8', '(int) (cell.offset() - owner.offset())'),
    ('argument-state-rejects-exact-budget', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'values.size() > 1024', 'values.size() >= 1024'),
    ('argument-state-ignores-budget', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'values.size() > 1024', 'false'),
    ('argument-state-retains-mutable-input', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'values = Collections.unmodifiableMap(new LinkedHashMap<>(values));', 'values = Collections.unmodifiableMap(values);'),
    ('argument-subtracts-as-add', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_SUB -> Op.SUBTRACT;', 'case PcodeOp.INT_SUB -> Op.ADD;'),
    ('argument-multiplies-as-add', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_MULT -> Op.MULTIPLY;', 'case PcodeOp.INT_MULT -> Op.ADD;'),
    ('argument-and-as-or', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> Op.AND;', 'case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> Op.OR;'),
    ('argument-or-as-and', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> Op.OR;', 'case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> Op.AND;'),
    ('argument-xor-as-or', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> Op.XOR;', 'case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> Op.OR;'),
    ('argument-shifts-left-as-right', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_LEFT -> Op.SHIFT_LEFT;', 'case PcodeOp.INT_LEFT -> Op.SHIFT_RIGHT;'),
    ('argument-shifts-right-as-left', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'case PcodeOp.INT_RIGHT -> Op.SHIFT_RIGHT;', 'case PcodeOp.INT_RIGHT -> Op.SHIFT_LEFT;'),
    ('argument-loses-sign-extension', "ghidradwarfforge/calls/GhidraCallArgumentFlow.java", CALL_PARAMETERS_TEST,
     'CallValue.extend(a, opcode == PcodeOp.INT_SEXT, bytes)', 'CallValue.extend(a, false, bytes)'),
    ('entry-location-drops-prefix', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'if (Long.compareUnsigned(range.start(), elfEntryAddress) < 0) ranges.add', 'if (false) ranges.add'),
    ('entry-location-drops-suffix', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'if (Long.compareUnsigned(elfEntryAddress + 1, range.end()) < 0) ranges.add', 'if (false) ranges.add'),
    ('entry-location-expands-lifetime', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'new LocationRange(elfEntryAddress, elfEntryAddress + 1,', 'new LocationRange(elfEntryAddress, elfEntryAddress + 2,'),
    ('entry-location-includes-exclusive-end', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'Long.compareUnsigned(elfEntryAddress, range.end()) < 0', 'Long.compareUnsigned(elfEntryAddress, range.end()) <= 0'),
    ('entry-location-precedes-range', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'Long.compareUnsigned(range.start(), elfEntryAddress) <= 0', 'true'),
    ('entry-location-accepts-stale-owner', CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'entry.functionId() == function.getID()', 'true'),
    ("call-parameters-accept-stale-owner", CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     "entry.functionId() != callee.getID()", "false"),
    ("call-parameters-accept-duplicate-snapshot", CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     "snapshots.put(entry.ordinal(), entry) != null", "(snapshots.put(entry.ordinal(), entry) != null && false)"),
    ("call-parameters-assign-overlapping-carrier", CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     "if (counts.get(argument.dwarfRegister()) == 1) return false;", "if (counts.get(argument.dwarfRegister()) >= 1) return false;"),
    ("call-parameters-reject-qualified-integer", CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     "else if (node instanceof TypeGraph.QualifiedType qualified) node = graph.lookup(qualified.target().key());",
     "else if (node instanceof TypeGraph.QualifiedType qualified) return -1;"),
    ("call-parameters-bind-hidden-return", CALL_PARAMETERS, CALL_PARAMETERS_TEST,
     'require(!formal.returnStorage(), "hidden return carrier is not a formal argument");',
     '// hidden return guard omitted'),
]

STACK_FACTORY_GUARD = '        if (bytes <= 0 || pointer == null || pointer != pointer.getBaseRegister() ||\n                memory == null || memory.isOverlaySpace() || memory.getType() != AddressSpace.TYPE_RAM ||\n                memory.getAddressableUnitSize() != 1 || memory.getPointerSize() <= 0 ||\n                memory.getPointerSize() > Long.BYTES || pointer.getBitLength() != memory.getPointerSize() * 8 ||\n                program.getAddressFactory().getAddressSpace(memory.getSpaceID()) != memory) return null;'

CALL_MEMORY_MUTANTS = [
    ("stack-factory-admits-zero-width", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('bytes <= 0 || ', '')),
    ("stack-factory-admits-overlay", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('memory.isOverlaySpace() || ', '')),
    ("stack-factory-admits-register-space", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('memory.getType() != AddressSpace.TYPE_RAM ||', '')),
    ("stack-factory-admits-word-addressing", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('memory.getAddressableUnitSize() != 1 || ', '')),
    ("stack-factory-ignores-pointer-width", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('pointer.getBitLength() != memory.getPointerSize() * 8 ||', '')),
    ("stack-factory-admits-unregistered-space", STACK_FLOW, CALL_MEMORY_TEST,
     STACK_FACTORY_GUARD, STACK_FACTORY_GUARD.replace('program.getAddressFactory().getAddressSpace(memory.getSpaceID()) != memory', 'false')),
    ("incoming-piece-admits-stack-pointer-value", STACK_FLOW, CALL_MEMORY_TEST,
     'register == null || register.getBaseRegister() == state.pointer', 'register == null'),
    ("incoming-piece-invents-memory-value", STACK_FLOW, CALL_MEMORY_TEST,
     'else return null;\n        return state;', 'else state.slots.put(incoming.getOffset(), true);\n        return state;'),
    ("call-memory-profile-admits-overlay", CALL_MEMORY, CALL_MEMORY_TEST,
     'memory.isOverlaySpace() ||', ''),
    ("call-memory-profile-admits-register-space", CALL_MEMORY, CALL_MEMORY_TEST,
     'memory.getType() != AddressSpace.TYPE_RAM ||', ''),
    ("call-memory-profile-admits-word-addressing", CALL_MEMORY, CALL_MEMORY_TEST,
     'memory.getAddressableUnitSize() != 1 ||', ''),
    ("call-memory-profile-ignores-pointer-width", CALL_MEMORY, CALL_MEMORY_TEST,
     'pointer.getBitLength() != memory.getPointerSize() * 8', 'false'),
    ("call-memory-profile-assumes-downward-stack", CALL_MEMORY, CALL_MEMORY_TEST,
     'program.getCompilerSpec().stackGrowsNegative() ? derived.offset() > before.offset() : derived.offset() < before.offset()',
     'derived.offset() > before.offset()'),
    ("call-memory-accepts-extra-store-operand", CALL_MEMORY, CALL_MEMORY_TEST,
     "operation.getNumInputs() != 3 ||", "operation.getNumInputs() < 3 ||"),
    ("call-memory-truncates-space-id", CALL_MEMORY, CALL_MEMORY_TEST,
     "(id != (int) id && id != Integer.toUnsignedLong((int) id)) ||", ""),
    ("call-memory-ignores-offset-width", CALL_MEMORY, CALL_MEMORY_TEST,
     "second.getSize() != width", "false"),
    ("call-memory-retains-instruction-temporaries", CALL_MEMORY, CALL_MEMORY_TEST,
     "state.keySet().removeIf(Varnode::isUnique);", ""),
    ("call-memory-ignores-memory-output", CALL_MEMORY, CALL_MEMORY_TEST,
     "if (!fixedData) return null;", ""),
    ("call-memory-wraps-affine-addition", CALL_MEMORY, CALL_MEMORY_TEST,
     "Math.addExact(left.offset(), right.offset())", "(left.offset() + right.offset())"),
    ("call-memory-wraps-affine-subtraction", CALL_MEMORY, CALL_MEMORY_TEST,
     "Math.subtractExact(left.offset(), right.offset())", "(left.offset() - right.offset())"),
    ("call-memory-wraps-write-end", CALL_MEMORY, CALL_MEMORY_TEST,
     "Math.addExact(destination, operation.getInput(2).getSize())", "(destination + operation.getInput(2).getSize())"),
    ("call-memory-rejects-negative-affine-offset", CALL_MEMORY, CALL_MEMORY_TEST,
     "return fits(result, width) ?", "return result >= 0 && fits(result, width) ?"),
    ("call-memory-accepts-absolute-store", CALL_MEMORY, CALL_MEMORY_TEST,
     "address != null && address.stack() ? address.offset() : null",
     "address != null ? address.offset() : null"),
    ("call-memory-treats-stack-difference-as-pointer", CALL_MEMORY, CALL_MEMORY_TEST,
     "new Term(left.stack() != right.stack(), result)",
     "new Term(left.stack() || right.stack(), result)"),
    ("call-memory-accepts-narrow-offset-overflow", CALL_MEMORY, CALL_MEMORY_TEST,
     "return ((value << shift) >> shift) == value;", "return true;"),
    ("call-memory-does-not-translate-nested-write", CALL_MEMORY, CALL_MEMORY_TEST,
     "new Range(Math.addExact(calledSp.offset(), range.start()), Math.addExact(calledSp.offset(), range.end()))",
     "new Range(range.start(), range.end())"),
    ("call-memory-retains-released-stack-storage", CALL_MEMORY, CALL_MEMORY_TEST,
     "if (released) writes.add", "if (false) writes.add"),
]

CURATED_TYPE_MUTANTS = [
    ("target-descriptor-allows-empty-processor", "ghidradwarfforge/elf/DwarfTarget.java", TARGET_DESCRIPTOR_TEST,
     "ghidraProcessor == null || ghidraProcessor.isBlank()", "false"),
    ("target-descriptor-ignores-instruction-image", "ghidradwarfforge/elf/DwarfTarget.java", TARGET_DESCRIPTOR_TEST,
     'if (!equals(fromElf(elf))) throw new IllegalArgumentException("instruction target disagrees with ELF");',
     '// instruction image agreement omitted'),
    ("target-descriptor-ignores-call-origin-image", "ghidradwarfforge/elf/DwarfTarget.java", TARGET_DESCRIPTOR_TEST,
     'if (!equals(fromElf(image))) throw new IllegalArgumentException("call-origin target disagrees with ELF");',
     '// call origin image agreement omitted'),
    ("target-descriptor-swaps-riscv-classes", "ghidradwarfforge/elf/DwarfTarget.java", TARGET_DESCRIPTOR_TEST,
     'new TargetDescription("RV32", 4, "riscv32"', 'new TargetDescription("RV32", 4, "riscv64"'),
    ("type-identity-merges-conflicting-layouts", DATA_TYPES, TYPE_IDENTITY_TEST,
     "if (owner == null || owner.isEquivalent(type))", "if (true)"),
    ("type-identity-admits-ambiguous-collision", DATA_TYPES, TYPE_IDENTITY_TEST,
     "if (prior == null || prior.isEquivalent(type)) return candidate;", "if (true) return candidate;"),
    ("types-promote-ai-to-user-evidence", CURATED_TYPES, CURATED_TYPES_TEST,
     'case AI -> Confidence.DECOMPILER;', 'case AI -> Confidence.USER_DEFINED;'),
    ("types-erase-imported-evidence", CURATED_TYPES, CURATED_TYPES_TEST,
     'case IMPORTED -> Confidence.IMPORTED;', 'case IMPORTED -> Confidence.ANALYSIS;'),
    ("types-invert-character-signedness", DATA_TYPES, CURATED_TYPES_TEST,
     '? BaseEncoding.SIGNED_CHAR : BaseEncoding.UNSIGNED_CHAR',
     '? BaseEncoding.UNSIGNED_CHAR : BaseEncoding.SIGNED_CHAR'),
    ("types-hide-missing-signature", CURATED_TYPES, CURATED_TYPES_TEST,
     'diagnostic.accept("No Ghidra signature found for exported function " +\n'
     '                missing.name());', ''),
    ("curated-type-loses-utf-encoding", DATA_TYPES, CURATED_TYPES_TEST,
     "positiveSize(type), BaseEncoding.UTF", "positiveSize(type), BaseEncoding.UNSIGNED"),
    ("curated-type-changes-member-const", DATA_TYPES, CURATED_TYPES_TEST,
     "case MutabilitySettingsDefinition.CONSTANT -> TypeGraph.Qualifier.CONST;",
     "case MutabilitySettingsDefinition.CONSTANT -> TypeGraph.Qualifier.VOLATILE;"),
    ("curated-type-emits-zero-width-value", DATA_TYPES, CURATED_TYPES_TEST,
     "if (bitSize == 0)", "if (false)"),
    ("curated-type-uses-base-bitfield-storage", DATA_TYPES, CURATED_TYPES_TEST,
     "storageByteSize = bitField.getStorageSize();", "storageByteSize = memberType.getLength();"),
]

ARM_MODE_INVENTORY_MUTANTS = [
    ("arm-section-accepts-partial-code-unit", ARM_SECTION_EVIDENCE, ARM_SECTION_EVIDENCE_TEST,
     "unit.getLength() <= allocation.size() - offset", "true"),
    ("arm-section-ignores-file-backing", ARM_SECTION_EVIDENCE, ARM_SECTION_EVIDENCE_TEST,
     "allocation.fileSize() == allocation.size()", "true"),
    ("arm-section-rejects-exact-byte-budget", ARM_SECTION_EVIDENCE, ARM_SECTION_EVIDENCE_TEST,
     "allocation.size() <= MAX_BYTES - bytes", "allocation.size() < MAX_BYTES - bytes"),
    ("arm-saved-mode-ignores-renamed-owner", ARM_SAVED_MODES, ARM_SAVED_MODES_TEST,
     "function.getName().equals(symbol.name())", "true"),
    ("arm-saved-mode-ignores-resized-body", ARM_SAVED_MODES, ARM_SAVED_MODES_TEST,
     "symbol.ranges().get(0).size() == size", "true"),
    ("arm-saved-mode-accepts-thunk", ARM_SAVED_MODES, ARM_SAVED_MODES_TEST,
     "!function.isExternal() && !function.isThunk()", "!function.isExternal()"),
    ("arm-saved-mode-rejects-exact-alias-limit", ARM_SAVED_MODES, ARM_SAVED_MODES_TEST,
     "aliases.size() > 65536", "aliases.size() > 65535"),
    ("arm-mode-rejects-exact-dynamic-limit", ARM_MODE_SYMBOLS, ARM_MODE_SYMBOLS_TEST,
     "MAX_DYNAMIC_SYMBOLS = 262144", "MAX_DYNAMIC_SYMBOLS = 262143"),
    ("arm-mode-rejects-exact-comparison-budget", ARM_MODE_SYMBOLS, ARM_MODE_SYMBOLS_TEST,
     "extents.size() * cues.size() > 16L", "extents.size() * cues.size() >= 16L"),
    ("arm-mode-accepts-odd-thumb-extent", ARM_MODE_SYMBOLS, ARM_MODE_SYMBOLS_TEST,
     "thumb && (cue.size() & 1) != 0", "false"),
    ("arm-mode-accepts-malformed-extended-table", ARM_MODE_SYMBOLS, ARM_MODE_SYMBOLS_TEST,
     "other.entrySize != 4 || other.size != (long) count * 4", "false"),
    ("arm-inventory-accepts-conflicting-mode", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "old == null || old == mode", "true"),
    ("arm-inventory-rejects-section-end-marker", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "value - section.address <= section.size", "value - section.address < section.size"),
    ("arm-inventory-uses-nonexecutable-mappings", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "if ((section.flags & 6) == 6)", "if (true)"),
    ("arm-inventory-drops-sectionless-mirror", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "if (mirror != null)", "if (false)"),
    ("arm-inventory-rejects-maximum-cue-count", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "cues.size() > 65536", "cues.size() > 65535"),
    ("arm-inventory-ignores-comparison-budget", ARM_MODE_INVENTORY, ARM_MODE_INVENTORY_TEST,
     "(long) aliases.size() * reserved.size()", "0L"),
]

BOUNDED_SWITCH_MUTANTS = [
    ("switch-reads-low-byte-for-high-byte-index", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "return mask(entry.getValue() >>> (8 * (key.offset() - owner.offset())), key.bytes());",
     "return mask(entry.getValue(), key.bytes());"),
    ("switch-preserves-overwritten-register-alias", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "state.keySet().removeIf(key -> overlap(key, output));",
     "state.keySet().removeIf(key -> key.equals(output));"),
    ("switch-ignores-unbounded-right-operand", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "if (b == null) return null;", "if (b == null) return a;"),
    ("switch-accepts-conflicting-read-widths", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "old == null || old.equals(read)", "true"),
    ("switch-exceeds-dispatch-window", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "count < 32", "count < 33"),
    ("switch-adds-instead-of-subtracting-index", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "case PcodeOp.INT_SUB -> a - b;", "case PcodeOp.INT_SUB -> a + b;"),
    ("switch-shifts-index-in-wrong-direction", BOUNDED_SWITCH, BOUNDED_SWITCH_TEST,
     "? a << b : 0L", "? a >>> b : 0L"),
]

LEXICAL_RECORD_MUTANTS = [
    ('lexical-record-aliases-shifted-offset', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'if (Long.compareUnsigned(Math.max(high, 0) - Math.min(low, 0), extent) > 0) {', 'if (false) {'),
    ('lexical-record-bounds-high-offset-only', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'Math.max(high, 0) - Math.min(low, 0), extent)', 'Math.max(high, 0), extent)'),
    ('lexical-record-signed-extent', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'Long.compareUnsigned(Math.max(high, 0)', 'Long.compare(Math.max(high, 0)'),
    ('lexical-record-refuses-wrapped-rebase', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'body.add(function.getEntryPoint().addWrap(low), function.getEntryPoint().addWrap(high));',
     'if (Long.compareUnsigned(function.getEntryPoint().getOffset() + high, function.getEntryPoint().getAddressSpace().getMaxAddress().getOffset()) > 0) throw invalid("rebased lexical range overflow");\n                    body.add(function.getEntryPoint().addWrap(low), function.getEntryPoint().addWrap(high));'),
    ('lexical-record-ignores-type-id', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'function.getProgram().getDataTypeManager().getID(variable.getDataType()) != typeId ||', ''),
    ('lexical-record-ignores-size', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'variable.getLength() != size ||', ''),
    ('lexical-record-ignores-first-use', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'variable.getFirstUseOffset() != firstUse ||', ''),
    ('lexical-record-ignores-type-path', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     '!variable.getDataType().getPathName().equals(type) ||', ''),
    ('lexical-record-ignores-storage', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     '!variable.getVariableStorage().getSerializationString().equals(storage)', 'false'),
    ('lexical-record-accepts-missing-block', "ghidradwarfforge/GhidraLexicalScopes.java", LEXICAL_RECORD_TEST,
     'if (!local.block().isEmpty() && !byId.containsKey(local.block())) throw invalid("missing local block");', ''),
]
STATIC_RECORD_MUTANTS = [
    ('static-record-ignores-namespace', "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     'symbol.getParentNamespace().getID() != namespace ||', ''),
    ('static-record-ignores-offset', "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     'relative(symbol, owner) != offset ||', ''),
    ('static-record-ignores-size', "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     'data.getLength() != size ||', ''),
    ('static-record-ignores-type-path', "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     '!data.getDataType().getPathName().equals(typePath) ||', ''),
    ('static-record-ignores-universal', "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     '!java.util.Objects.equals(universal, currentUniversal == null ? null : currentUniversal.getValue())', 'false'),
    ('static-record-ignores-decoded-limit', "ghidradwarfforge/SavedEvidenceFormat.java", STATIC_BINDING_TEST,
     'checkSize(payload.length);', ''),
]
STATIC_RECOVERY_MUTANTS = [
    ("static-accepts-missing-lexical-block", "ghidradwarfforge/GhidraStaticBindings.java", STATIC_BINDING_TEST,
     'if (scopes.blocks().stream().noneMatch(candidate -> candidate.id().equals(block))) {',
     'if (false) {'),
    ("static-recovery-ignores-saved-symbol", STATIC_RECOVERY, STATIC_RECOVERY_TEST,
     "candidate.symbolId() != symbol.getID()", "false"),
    ("static-recovery-ignores-exact-extent", STATIC_RECOVERY, STATIC_RECOVERY_TEST,
     "exactSize > 0 && candidate.type().getLength() != exactSize", "false"),
    ("static-recovery-crosses-memory-block", STATIC_RECOVERY, STATIC_RECOVERY_TEST,
     "!block.contains(end)", "false"),
    ("memory-local-crosses-memory-block", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     'if (!memoryBlock.contains(memoryAddress.addNoWrap(type.getLength() - 1L))) continue;',
     'if (!memoryBlock.contains(memoryAddress.addNoWrap(0))) continue;'),
    ("memory-local-loses-address-normalization", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     'long memoryOffset = GhidraImageBase.toElfAddress(memoryAddress, rebaseDelta);',
     'long memoryOffset = memoryAddress.getOffset();'),
    ("memory-local-loses-inferred-provenance", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     '(inferred ? "DECOMPILER_INFERRED_TYPE; " : "")', '""'),
    ("memory-local-overrides-saved-type", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     'if (inferred) type = GhidraStaticRecovery.accept', 'if (true) type = GhidraStaticRecovery.accept'),
    ("memory-local-admits-mapped-address", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     'memoryBlock.isMapped()', 'false'),
    ("memory-local-flattens-overlay-address", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     'memoryBlock.isOverlay() || memoryBlock.isMapped() ||\n                        !memoryAddress.getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())',
     'memoryBlock.isMapped()'),
    ("memory-local-flattens-physical-address-space", "ghidradwarfforge/GhidraTypeGraph.java", STATIC_RECOVERY_TEST,
     '!memoryAddress.getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace())', 'false'),
]

VTABLE_BINDING_MUTANTS = [
    ("vtable-forgets-relocation-type", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "out.writeInt(relocation.getType());", "out.writeInt(0);"),
    ("vtable-forgets-relocation-status", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "out.writeUTF(relocation.getStatus().name());", 'out.writeUTF("ignored");'),
    ("vtable-forgets-relocation-values", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "for (long value : values) out.writeLong(value);", "for (long value : values) out.writeLong(0);"),
    ("vtable-accepts-excessive-relocation-values", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "values.length > 4096", "values.length > 4097"),
    ("vtable-accepts-excessive-relocation-bytes", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "bytes.length > MAX_TABLE_BYTES", "bytes.length > MAX_TABLE_BYTES + 1"),
    ("vtable-accepts-excessive-inventory", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "keys.size() > 4096", "keys.size() > 4097"),
    ("vtable-undercharges-encoded-records", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     'encodedBytes += Objects.toString(options.getString(key, ""), "").length();', "encodedBytes += 1;"),
    ("vtable-undercharges-byte-witnesses", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "inspectedBytes[0] += size;", "inspectedBytes[0] += 1;"),
    ("vtable-accepts-discontiguous-file-offsets", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "if (file != first || absolute != Math.addExact(firstOffset, index))", "if (file != first)"),
    ("vtable-merges-distinct-file-identities", VTABLE_BINDINGS, VTABLE_BINDINGS_TEST,
     "if (file != first || absolute != Math.addExact(firstOffset, index))",
     "if (absolute != Math.addExact(firstOffset, index))"),
]

STACK_FLOW_MUTANTS = [
    ("value-flow-unions-zero-bits-across-paths", STACK_FLOW, STACK_FLOW_TEST,
     "zeros.replaceAll((node, mask) -> mask & other.zeros.getOrDefault(node, 0L));",
     "zeros.replaceAll((node, mask) -> mask | other.zeros.getOrDefault(node, 0L));"),
    ("value-flow-retains-first-path-zero-bits", STACK_FLOW, STACK_FLOW_TEST,
     "zeros.replaceAll((node, mask) -> mask & other.zeros.getOrDefault(node, 0L));",
     "zeros.replaceAll((node, mask) -> mask);"),
    ("value-flow-loses-first-byte-with-unrelated-overlap", STACK_FLOW, STACK_FLOW_TEST,
     "if (disjoint || (secondZeros & mask) == mask) values.add(value);", "if (disjoint) values.add(value);"),
    ("value-flow-loses-second-byte-with-unrelated-overlap", STACK_FLOW, STACK_FLOW_TEST,
     "if (disjoint || (firstZeros & mask) == mask) values.add(value);", "if (disjoint) values.add(value);"),
    ("value-flow-caps-wide-shifts-at-host-long", STACK_FLOW, STACK_FLOW_TEST,
     "bits >= (long) output.getSize() * Byte.SIZE", "bits >= Long.SIZE"),
    ("value-flow-wraps-wide-carrier-byte-offset", STACK_FLOW, STACK_FLOW_TEST,
     "long offset = value.offset() + displacement;", "long offset = (value.offset() + displacement) & 7;"),
    ("value-flow-invents-zero-sign-extension", STACK_FLOW, STACK_FLOW_TEST,
     "operation.getOpcode() == PcodeOp.INT_SEXT && (known & (1L << (first.getSize() * Byte.SIZE - 1))) != 0",
     "operation.getOpcode() == PcodeOp.INT_SEXT"),
    ("value-flow-zeroes-oversized-arithmetic-shift", STACK_FLOW, STACK_FLOW_TEST,
     "if (count >= bits) return opcode != PcodeOp.INT_SRIGHT || signZero ? mask : 0;",
     "if (count >= bits) return mask;"),
    ("value-flow-allows-carry-between-overlapping-values", STACK_FLOW, STACK_FLOW_TEST,
     "boolean disjoint = (firstZeros | secondZeros) == bitMask(output.getSize());", "boolean disjoint = true;"),
    ("value-flow-loses-second-operand-byte", STACK_FLOW, STACK_FLOW_TEST,
     "if (disjoint || (firstZeros & mask) == mask) values.add(value);", "if (false) values.add(value);"),
]

MIPS_ALLOCATION_MUTANTS = [
    ("mips-allocation-accepts-unknown-record-flags", MIPS_ALLOCATION, MIPS_ALLOCATION_TEST,
     "(fields.flags1() & ~1L) != 0", "false"),
    ("mips-allocation-loses-direct-field-alias", MIPS_ALLOCATION, MIPS_ALLOCATION_TEST,
     "while (field instanceof TypeDef alias && aliases.add(field) && aliases.size() <= 64)",
     "while (field instanceof TypeDef alias && false && aliases.add(field) && aliases.size() <= 64)"),
    ("mips-allocation-drops-aligned-argument-hole", MIPS_ALLOCATION, MIPS_ALLOCATION_TEST,
     "if (aligned && (slots & 1) != 0)", "if (false)"),
]

STORAGE_REFINEMENT_MUTANTS = [
    ("storage-refinement-overwrites-established-location", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'if (interval.storage().available()) {', 'if (false) {'),
    ("storage-refinement-accepts-unavailable-evidence", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     '!extra.storage().available() || Long.compareUnsigned(extra.end(), cursor) <= 0', 'Long.compareUnsigned(extra.end(), cursor) <= 0'),
    ("storage-refinement-extends-before-original", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'long low = UnsignedAddress.max(cursor, extra.start());', 'long low = UnsignedAddress.min(cursor, extra.start());'),
    ("storage-refinement-extends-after-original", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'long high = UnsignedAddress.min(interval.end(), extra.end());', 'long high = UnsignedAddress.max(interval.end(), extra.end());'),
    ("storage-refinement-drops-unavailable-prefix", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'if (Long.compareUnsigned(cursor, low) < 0) append(result, cursor, low, interval.storage());', ''),
    ("storage-refinement-drops-unavailable-suffix", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'if (Long.compareUnsigned(cursor, interval.end()) < 0) append(result, cursor, interval.end(), interval.storage());', ''),
    ("storage-refinement-retains-stale-cursor", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'cursor = high;', 'cursor = low;'),
    ("storage-refinement-empty-proof-erases-existing", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'if (proven.isEmpty()) return List.copyOf(existing);', 'if (proven.isEmpty()) return List.of();'),
    ("storage-refinement-discards-new-proof", STACK_FLOW, STORAGE_REFINEMENT_TEST,
     'append(result, low, high, extra.storage());', 'append(result, low, high, interval.storage());'),
]

LOCAL_MAPPING_MUTANTS = [
    ('local-map-ignores-variable-owner', LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'variable.getFunction() != function', 'false'),
    ('local-map-ignores-variable-program', LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'variable.getProgram() != program', 'false'),
    ('local-map-ignores-register-identity', LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     '!storage.getFirstVarnode().getAddress().equals(register.getAddress())', 'false'),
    ('local-map-ignores-assignment', LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     '!variable.hasAssignedStorage()', 'false'),
    ("local-map-accepts-duplicate-definition-pc", LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'mapping.definition().equals(savedDefinition)', 'false'),
    ("local-map-accepts-nonpoint-definition", LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'first != null && first.equals(last)', 'first != null'),
    ("local-map-narrows-storage-width", LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'bytes <= 0 || bytes > Integer.MAX_VALUE', 'bytes <= 0'),
    ("local-map-ignores-pending-storage", LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'if (pending) valid = false;', ''),
    ("local-map-accepts-nested-storage", LOCAL_MAPPING, LOCAL_MAPPING_TEST,
     'if (path.size() > 2 && path.toArray()[path.size() - 2].equals(ElementId.ELEM_ADDR)) valid = false;', ''),
]


REPORT_CLAIMS_MUTANTS = [
    ("coverage-accepts-variable-across-function-gap", REPORT_CLAIMS, REPORT_CLAIMS_TEST,
     "outer.get(cursor).address() != end", "false"),
    ("coverage-invents-root-static-visibility", REPORT_CLAIMS, REPORT_CLAIMS_TEST,
     'require(!variable.location().scopeComplete(), "root static invents visibility");',
     'require(true, "root static invents visibility");'),
    ("coverage-emits-unrecovered-signature", REPORT_CLAIMS, REPORT_CLAIMS_TEST,
     'require(!emitted || recovered, "emitted signature has no recovered population");',
     'require(true, "emitted signature has no recovered population");'),
    ("coverage-wraps-type-union-upper-bound", REPORT_CLAIMS, REPORT_CLAIMS_TEST,
     "counts[i] > Long.MAX_VALUE - upper[i] ? Long.MAX_VALUE : upper[i] + counts[i]", "upper[i] + counts[i]"),
    ("coverage-accepts-duplicate-type-edge", REPORT_CLAIMS, TYPE_CLAIMS_TEST,
     'require(result.put(get(edge, "key"), (int) count) == null, "duplicate type edge");',
     'result.put(get(edge, "key"), (int) count);'),
]

REPORT_SIZE_MUTANTS = [
    ("report-size-stops-export", REPORT_TEXT, REPORT_SIZE_TEST,
     "reason = tooLarge.getMessage();", "reason = tooLarge.getMessage(); if (reason != null) throw tooLarge;"),
    ("report-size-hides-shorter-lists", REPORT_TEXT, REPORT_SIZE_TEST,
     'entries == Integer.MAX_VALUE ? ""', 'entries >= 0 ? ""'),
    ("report-size-accepts-uncounted-entry", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_SIZE_TEST,
     "shortened ? listed > counted : listed != counted", "!shortened && listed != counted"),
    ("report-size-accepts-missing-entry", "ghidradwarfforge/output/ExportReportClaims.java", REPORT_SIZE_TEST,
     "shortened ? listed > counted : listed != counted", "listed > counted"),
    ("report-size-accepts-totals-with-rows", REPORT_CLAIMS, REPORT_SIZE_TEST,
     'require(java.util.Collections.disjoint(root.keySet(), ROWS), "totals-only coverage carries rows");', ""),
    ("report-size-accepts-wrong-variable-total", REPORT_CLAIMS, REPORT_SIZE_TEST,
     'require(variables.equals(sum(summary.byKind().values())), "aggregate variable totals");', ""),
    ("report-size-adds-bytes-past-63-bits", REPORT_CLAIMS, REPORT_SIZE_TEST,
     "group.knownScopeBytes() > Long.MAX_VALUE - knownBytes", "false"),
    ("report-size-accepts-instruction-without-listing", REPORT_CLAIMS, REPORT_SIZE_TEST,
     "source.unavailableInstructionFunctions() < functions || source.decodedInstructions() == 0", "true"),
    ("report-size-accepts-anchor-without-tokens", REPORT_CLAIMS, REPORT_SIZE_TEST,
     "source.unavailableTokenFunctions() < functions || source.anchoredInstructions() == 0", "true"),
    ("report-size-accepts-parameter-without-scope", REPORT_CLAIMS, REPORT_SIZE_TEST,
     'require(summary.byKind().get(Kind.PARAMETER).unknownScopeVariables() == 0, "formal scope is unknown");', ""),
    ("report-size-accepts-variable-without-signature", REPORT_CLAIMS, REPORT_SIZE_TEST,
     "variables.recoveredVariables() == 0 && types.equals", "types.equals"),
    ("report-size-accepts-emitted-variable-without-signature", REPORT_CLAIMS, REPORT_SIZE_TEST,
     'require(variables.emittedVariables() == 0 || types.emittedRoots() > 0, "emitted variable without emitted signature");', ""),
    ("report-size-loses-failure-message", REPORT_TEXT, REPORT_SIZE_TEST,
     "if (failure != null) {", "if (false) {"),
    ("report-size-hides-shorter-failure-message", REPORT_TEXT, REPORT_SIZE_TEST,
     "readable.failure.equals(failure) ? null :", "readable.failure != null ? null :"),
]

SOURCE_FILES_MUTANTS = [
    ("source-bundle-accepts-wrong-dwarf-file-order", SOURCE_FILES, SOURCE_FILES_TEST,
     "if (!sourceNames().equals(dwarfFiles))", "if (false)"),
    ("source-bundle-misses-replaced-inventory", SOURCE_FILES, SOURCE_FILES_TEST,
     "!java.util.Objects.equals(before.fileKey(), state.key())", "false"),
    ("source-bundle-ignores-part-time-change", SOURCE_FILES, SOURCE_FILES_TEST,
     "!before.lastModifiedTime().equals(after.lastModifiedTime())", "false"),
    ("source-bundle-accepts-duplicate-function-identity", SOURCE_BUNDLE, SOURCE_BUNDLE_TEST,
     '!keys.add(function.address() + ":" + function.name())', "false"),
    ("source-bundle-accepts-function-outside-part", SOURCE_BUNDLE, SOURCE_BUNDLE_TEST,
     "last > part.last()", "false"),
    ("source-bundle-exceeds-function-budget", SOURCE_BUNDLE, SOURCE_BUNDLE_TEST,
     "functions.size() > 250000", "functions.size() > 250001"),
]


# Each edit names a specific safety/semantic guarantee. This is not a blanket
# mutation score: surviving, uncompilable or timed-out mutants fail this harness.
PE_IMAGE = "ghidradwarfforge/pe/PeImage.java"
PE_IMAGE_TEST = JUNIT + "ghidradwarfforge.pe.PeImageTest"
PE_CONTEXT = "ghidradwarfforge/pe/PeWriterContext.java"
PE_CONTEXT_TEST = JUNIT + "ghidradwarfforge.pe.PeWriterContextTest"
DWARF_INVENTORY_TEST = JUNIT + "ghidradwarfforge.dwarf.DwarfSymbolInventoryTest"
PE_BACKEND_MUTANTS = [
    ("inventory-reports-staged-input-as-emitted", "ghidradwarfforge/pe/PdbSymbolPlan.java", JUNIT + "ghidradwarfforge.pe.PdbBackendTest",
     'new ExportInventory(procedures.size(), globals.size()', 'new ExportInventory(model.program().functions().size(), globals.size()'),
    ("inventory-substitutes-parameter-ordinal", "ghidradwarfforge/export/ExportInventory.java", DWARF_INVENTORY_TEST,
     '"parameter[" + ordinal', '"parameter[" + (ordinal + 1)'),
    ("inventory-drops-source-failure", "ghidradwarfforge/dwarf/DwarfSymbolInventory.java", DWARF_INVENTORY_TEST,
     'if (function.failureDiagnostic() != null)', 'if (false)'),
    ("inventory-reports-local-as-static", "ghidradwarfforge/dwarf/DwarfSymbolInventory.java", DWARF_INVENTORY_TEST,
     'case LOCAL -> locals++;', 'case LOCAL -> statics++;'),
    ("pe-backend-uses-fixed-machine", "ghidradwarfforge/pe/PdbSymbolPlan.java", JUNIT + "ghidradwarfforge.pe.PdbBackendTest",
     'context.machine(), context.preferredImageBase(), sections', '0x14c, context.preferredImageBase(), sections'),
    ("pe-backend-swaps-identity-components", "ghidradwarfforge/pe/PdbSymbolPlan.java", JUNIT + "ghidradwarfforge.pe.PdbBackendTest",
     'identity.age(), identity.signature()', 'identity.signature(), identity.age()'),
    ("pe-backend-keeps-trailing-bytes", "ghidradwarfforge/pe/PdbBackend.java", JUNIT + "ghidradwarfforge.pe.PdbBackendTest",
     'StandardOpenOption.TRUNCATE_EXISTING, LinkOption.NOFOLLOW_LINKS', 'LinkOption.NOFOLLOW_LINKS'),
    ("pe-backend-publishes-wrong-target", "ghidradwarfforge/pe/PdbBackend.java", JUNIT + "ghidradwarfforge.pe.PdbBackendTest",
     'if (!target.equals(model.target()))', 'if (false)'),
    ("pe-ignores-recorded-name-for-nb10", "ghidradwarfforge/pe/PeOutputName.java", JUNIT + "ghidradwarfforge.pe.PeOutputPolicyTest",
     'identity.source() != PeImage.IdentitySource.IMAGE_SHA256', 'identity.source() == PeImage.IdentitySource.RSDS'),
    ("pe-allows-reserved-device-name", "ghidradwarfforge/pe/PeOutputName.java", JUNIT + "ghidradwarfforge.pe.PeOutputPolicyTest",
     'return !base.matches', 'return true || !base.matches'),
    ("pe-ignores-leaf-utf8-limit", "ghidradwarfforge/pe/PeOutputName.java", JUNIT + "ghidradwarfforge.pe.PeOutputPolicyTest",
     'name.getBytes(StandardCharsets.UTF_8).length > 255', 'false'),
    ("pe-truncates-stem-at-first-dot", "ghidradwarfforge/pe/PeOutputName.java", JUNIT + "ghidradwarfforge.pe.PeOutputPolicyTest",
     "moduleLeaf.lastIndexOf('.')", "moduleLeaf.indexOf('.')"),
    ("pe-ignores-machine-width", "ghidradwarfforge/pe/PeTarget.java", JUNIT + "ghidradwarfforge.pe.PeOutputPolicyTest",
     'image.is64Bit() != (target.addressBytes() == 8)', 'false'),
]
PE_SYMBOL_PLAN = "ghidradwarfforge/pe/PdbSymbolPlan.java"
PE_PLAN_TEST = JUNIT + "ghidradwarfforge.pe.PdbSymbolPlanTest"
PE_OWNERSHIP_TEST = JUNIT + "ghidradwarfforge.pe.PdbOwnershipTest"
PE_SECTION_TEST = JUNIT + "ghidradwarfforge.pe.PeSectionMappingTest"
WINDOWS_X64_ABI = "ghidradwarfforge/targets/WindowsX64CallingConvention.java"
WINDOWS_X64_TEST = "ghidradwarfforge.WindowsX64AllocationSmoke"
WINDOWS_X64_ABI_MUTANTS = [
    ("win64-union-carrier-uses-formal-width", STACK_FLOW, WINDOWS_X64_TEST,
     'indirect && !parameter.isForcedIndirect() && storage != null ? storage.size() : parameter.getLength()',
     'parameter.getLength()'),
    ("win64-union-carrier-requires-ghidra-pointer", STACK_FLOW, WINDOWS_X64_TEST,
     'if (!parameter.isForcedIndirect()) {', 'if (false) {'),
    ("win64-union-alias-not-resolved", STACK_FLOW, WINDOWS_X64_TEST,
     'while (object instanceof TypeDef alias) object = alias.getBaseDataType();', ''),
    ("win64-union-pointer-register-uses-formal-width", STACK_FLOW, WINDOWS_X64_TEST,
     'register.bitSize() == storage.size() * Byte.SIZE', 'register.bitSize() == parameter.getLength() * Byte.SIZE'),
    ("win64-drops-clangwindows", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     'compiler.equals("windows") || compiler.equals("clangwindows")', 'compiler.equals("windows")'),
    ("win64-first-home-overlaps-return", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "OptionalInt.of(i * slotBytes)", "OptionalInt.of((i - 1) * slotBytes)"),
    ("win64-drops-last-home", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "i <= INTEGER_SLOTS.size()", "i < INTEGER_SLOTS.size()"),
    ("win64-duplicates-fixed-floats", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "if (variadic && floating != null", "if (floating != null"),
    ("win64-duplicates-to-first-integer-register", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "program.getRegister(INTEGER_SLOTS.get(i - 1))", "program.getRegister(INTEGER_SLOTS.getFirst())"),
    ("win64-treats-five-byte-union-as-scalar", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "case 3, 5, 6, 7 -> true", "case 3, 6, 7 -> true"),
    ("win64-leaves-typedef-union-unadjusted", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "while (type instanceof TypeDef alias) type = alias.getBaseDataType();", ""),
    ("win64-skips-unknown-calling-convention", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "if (model != convention) return unchanged;", "if (function.getCallingConvention() != convention) return unchanged;"),
    ("win64-decompiler-skips-default-calling-convention", ALLOCATION_OVERRIDE, WINDOWS_X64_TEST,
     "var convention = GhidraParameterAllocation.effectiveCallingConvention(function);",
     "var convention = function.getCallingConvention();"),
    ("win64-drops-computed-result-pointer", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "new Resolution(changes, Set.of(), revised.result(), extra)", "new Resolution(changes, Set.of(), revised.result(), null)"),
    ("win64-drops-return-adjustment", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "new Resolution(changes, Set.of(), revised.result(), extra)", "new Resolution(changes, Set.of(), null, extra)"),
    ("win64-drops-final-simd-container", WINDOWS_X64_ABI, WINDOWS_X64_TEST,
     "for (int i = 0; i < 16; i++)", "for (int i = 0; i < 15; i++)"),
]
PE_TYPE_LINK_MUTANTS = [
    ("pe-type-loses-qualified-procedure-signature", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "new FunctionKey(symbol.address(), symbol.name())", "new FunctionKey(symbol.address(), name)"),
    ("pe-type-drops-global-type", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "global.address(), global.type().key()", "global.address(), null"),
    ("pe-type-indexes-signatures-at-zero", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "new FunctionKey(function.address(), function.name())", "new FunctionKey(0, function.name())"),
]

PE_INSTRUCTION_LINE = "ghidradwarfforge/source/InstructionLine.java"
PE_INSTRUCTION_TEST = JUNIT + "ghidradwarfforge.source.InstructionLineTest"
PE_LINE_MUTANTS = [
    ("pe-lines-pick-later-logical-row", PE_INSTRUCTION_LINE, PE_INSTRUCTION_TEST,
     "line.line() < previous.logicalLine()", "line.line() > previous.logicalLine()"),
    ("pe-lines-use-a-single-byte", PE_INSTRUCTION_LINE, PE_INSTRUCTION_TEST,
     "int size = instructionSize.applyAsInt(start);", "int size = instructionSize.applyAsInt(start) > 0 ? 1 : 0;"),
    ("pe-lines-admit-failed-decompilation", PE_INSTRUCTION_LINE, PE_INSTRUCTION_TEST,
     " || !span.decompiled()", ""),
    ("pe-lines-keep-overlapping-instructions", PE_INSTRUCTION_LINE, PE_INSTRUCTION_TEST,
     "Long.compareUnsigned(row.address(), end) < 0", "false"),
    ("pe-lines-ignore-cancellation", PE_INSTRUCTION_LINE, PE_INSTRUCTION_TEST,
     "if (cancelled.getAsBoolean()) throw", "if (false) throw"),
    ("pe-lines-drop-separated-rows", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "owner.separated().stream().anyMatch(", "java.util.stream.Stream.<PdbContent.Range>empty().anyMatch("),
    ("pe-lines-rebase-part-at-first-file", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "file = position.file() - 1;", "file = 0;"),
    ("pe-lines-number-in-logical-file", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "number = position.line();", "number = row.logicalLine();"),
    ("pe-lines-drop-last-instruction-byte", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "row.address() + row.byteLength()", "row.address() + row.byteLength() - 1"),
    ("pe-lines-drop-last-legal-line", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "number > PdbContent.Line.LAST_LINE", "number >= PdbContent.Line.LAST_LINE"),
    ("pe-lines-invent-zero-digest", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "PdbContent.ChecksumKind.SHA256, checksum", "PdbContent.ChecksumKind.SHA256, new byte[32]"),
    ("pe-lines-accepts-stale-source-part", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "!Arrays.equals(HexFormat.of().parseHex(part.sha256()), checksum)", "false"),
    ("pe-lines-accepts-misnamed-source-part", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "!leaf.equals(file.recordedName()) || !leaf.equals(file.logicalName())", "false"),
    ("pe-lines-accepts-stale-logical-source", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "partitions.requireSource(model.program().syntheticSource());", ""),
    ("pe-lines-omit-unmapped-range-diagnostic", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "else omissions.add(rangeOmission(name, symbol.address(), range.address(), separateLength));", ""),
]

PE_LOCATIONS = "ghidradwarfforge/pe/PdbStorageLowering.java"
PE_LOCAL_PLAN = "ghidradwarfforge/pe/PdbLocalPlan.java"
PE_LOCATION_INVENTORY = "ghidradwarfforge/pe/PdbLocationInventory.java"
PE_DECLARATIONS = "ghidradwarfforge/pe/PdbVariableDeclarations.java"
PE_SCOPES = "ghidradwarfforge/pe/PdbProcedureScopes.java"
JOINED_LOCAL = "ghidradwarfforge/CompositeLocalLifetime.java"
PE_STORAGE_TEST = "junit:ghidradwarfforge.pe.PdbStorageLoweringTest"
PE_INTERVAL_TEST = "junit:ghidradwarfforge.pe.PdbLocalPlanTest"
PE_VARIABLE_TEST = "junit:ghidradwarfforge.pe.PdbProcedureVariablesTest"
PE_FRAME_TEST = JUNIT + "ghidradwarfforge.pe.PdbProcedureFramesTest"
PE_CONVENTION_TEST = JUNIT + "ghidradwarfforge.pe.PdbMachineConventionTest"
PE_RELOCATION_TEST = JUNIT + "ghidradwarfforge.targets.WindowsI386InputTest"
CALLEE_PURGE_TEST = JUNIT + "ghidradwarfforge.unwind.CalleeStackPurgeTest"
PE_FRAME_INPUT = "ghidradwarfforge/targets/WindowsI386Input.java"
PE_CALLEE_PROOF = "ghidradwarfforge/unwind/UnwindCalls.java"
PE_CONVENTION_MAPPER = "ghidradwarfforge/pdbmodel/PdbTypeMapper.java"
PE_MACHINE_PIPELINE_MUTANTS = [
    ("pe-frame-accepts-mismatched-size", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "!Long.valueOf(frame.size()).equals(procedureSizes.get(frame.address()))", "!procedureSizes.containsKey(frame.address())"),
    ("pe-frame-uses-stack-register-at-cleanup", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "row.cleanupBoundary() ? null : stack", "stack"),
    ("pe-frame-invents-cleanup-offset", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "row.cleanupBoundary() ? 0 : row.callerOffset()", "row.callerOffset()"),
    ("pe-frame-loses-saved-slot", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "registerBits), reg.callerOffset()", "registerBits), reg.callerOffset() + 4"),
    ("pe-frame-loses-local-size", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "saved, row.localBytes(), null", "saved, 0, null"),
    ("pe-frame-loses-parameter-size", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "frame.size(), frame.stackParameterBytes()", "frame.size(), 0"),
    ("pe-frame-extends-prologue", PE_SYMBOL_PLAN, PE_FRAME_TEST,
     "frame.prologueEnd(), rows", "frame.prologueEnd() + 1, rows"),
    ("pe-convention-ignores-x86-default", PE_CONVENTION_MAPPER, PE_CONVENTION_TEST,
     "return convention(compilerDefault, true);", "return PdbTypes.CallingConvention.DEFAULT;"),
    ("pe-convention-omits-named-x86-default", PE_CONVENTION_MAPPER, PE_CONVENTION_TEST,
     "distinguishNamedConventions || nonDefault", "nonDefault"),
    ("pe-convention-splits-unified-targets", "ghidradwarfforge/pe/PeTarget.java", PE_CONVENTION_TEST,
     "return machine == 0x014c;", "return true;"),
    ("pe-callee-binds-purge-to-caller", PE_CALLEE_PROOF, CALLEE_PURGE_TEST,
     "contract.hypothesis(adjustments.get(target))", "contract.hypothesis(adjustments.get(key))"),
    ("pe-callee-reports-default-purge", PE_CALLEE_PROOF, CALLEE_PURGE_TEST,
     "returnAdjustments.get(callee), 0L", "contract.returnAdjustment(), 0L"),
    ("pe-callee-forgets-return-purge", PE_CALLEE_PROOF, CALLEE_PURGE_TEST,
     "new StackAddress(adjustments.get(item.getKey()),", "new StackAddress(contract.returnAdjustment(),"),
    ("pe-relocation-trusts-edited-bytes", PE_FRAME_INPUT, PE_RELOCATION_TEST,
     "if (!Arrays.equals(listing, bytes.array()))", "if (listing.length != bytes.array().length)"),
    ("pe-relocation-ignores-base-delta", PE_FRAME_INPUT, PE_RELOCATION_TEST,
     "bytes.putInt(1, (int) (operand + rebaseDelta));", "bytes.putInt(1, (int) operand);"),
    ("pe-relocation-ignores-overlap", PE_FRAME_INPUT, PE_RELOCATION_TEST,
     "!relocatedWords.subSet(rva - 3, true, rva + 3, true).isEmpty()", "relocatedWords.contains(rva)"),
    ("pe-relocation-accepts-unbound-absolute", PE_FRAME_INPUT, PE_RELOCATION_TEST,
     "direct && !image.baseRelocations().stripped()", "direct && image.baseRelocations().stripped()"),
    ("pe-relocation-writes-to-code", PE_FRAME_INPUT, PE_RELOCATION_TEST,
     "section.isExecutable() || (opcode == 0xa3 && !section.isWritable())", "opcode == 0xa3 && !section.isWritable() && !section.isExecutable()"),
]

PE_LOCATION_MUTANTS = [
    ("pe-amd64-counts-pushes-as-allocation", "ghidradwarfforge/targets/WindowsAmd64UnwindInfo.java",
     JUNIT + "ghidradwarfforge.targets.WindowsAmd64UnwindInfoTest",
     "return new WindowsAmd64UnwindInfo(prologueBytes, allocated, pushed);",
     "return new WindowsAmd64UnwindInfo(prologueBytes, allocated + pushed, pushed);"),
    ("pe-amd64-counts-xmm-saves-as-pushes", "ghidradwarfforge/targets/WindowsAmd64UnwindInfo.java",
     JUNIT + "ghidradwarfforge.targets.WindowsAmd64UnwindInfoTest",
     "return new WindowsAmd64UnwindInfo(prologueBytes, allocated, pushed);",
     "return new WindowsAmd64UnwindInfo(prologueBytes, allocated, pushed + 16 * xmmSlots.size());"),
    ("pe-i386-anchors-at-cleanup", "ghidradwarfforge/targets/WindowsI386StackFrames.java",
     JUNIT + "ghidradwarfforge.pe.WindowsI386StackFramesTest",
     "row.cleanupBoundary() || row.callerOffset()", "row.callerOffset()"),
    ("pe-i386-anchors-relative-to-caller", "ghidradwarfforge/targets/WindowsI386StackFrames.java",
     JUNIT + "ghidradwarfforge.pe.WindowsI386StackFramesTest",
     "RETURN_ADDRESS_BYTES - row.callerOffset()", "-row.callerOffset()"),
    ("pe-frame-drops-proven-register-frame", PE_LOCATIONS, PE_INTERVAL_TEST,
     "return frameRelative(memory.byteOffset(), ranges);", "return relative(register, memory.byteOffset(), ranges, false);"),
    ("pe-type-drops-formal-name", PE_SCOPES, PE_PLAN_TEST,
     "function, block, parameter.name(), parameter.name(),", 'function, block, parameter.name(), "",'),
    ("pe-type-relabels-formal-as-local", PE_SCOPES, PE_PLAN_TEST,
     "VariableKind.PARAMETER, visible,", "parameter.name().isEmpty() ? VariableKind.PARAMETER : VariableKind.LOCAL, visible,"),
    ("pe-type-lists-hidden-result-as-formal", PE_SCOPES, PE_PLAN_TEST,
     "if (!parameter.returnStorage())", "if (true)"),
    ("pe-joined-local-changes-elf-lifetime", LOCAL_PREFIXES, LOCAL_PREFIX_TEST,
     "if (!LocalLifetimeProofs.of(program).compositeRegisterLocals()) return List.of();", ""),
    ("pe-stack-assignment-changes-elf-lifetime", STACK_LOCAL, STACK_LOCAL_TEST,
     "LocalLifetimeProofs.of(program).analystStackStores() && owners.isEmpty()", "owners.isEmpty()"),
    ("lifetime-proofs-extend-elf", "ghidradwarfforge/LocalLifetimeProofs.java", STACK_LOCAL_TEST,
     "return PeLoader.PE_NAME.equals(program.getExecutableFormat()) ? PE : BASELINE;", "return PE;"),
    ("lifetime-proofs-drop-pe", "ghidradwarfforge/LocalLifetimeProofs.java", STACK_LOCAL_TEST,
     "return PeLoader.PE_NAME.equals(program.getExecutableFormat()) ? PE : BASELINE;", "return BASELINE;"),
    ("pe-merged-local-changes-elf-ownership", MERGED_LIFETIME, MERGED_LIFETIME_TEST,
     "if (parameterReuse && other instanceof ghidra.program.model.listing.Parameter", "if (other instanceof ghidra.program.model.listing.Parameter"),
    ("stack-assignment-uses-automatic-reference", STACK_LOCAL, STACK_LOCAL_TEST,
     "reference.getSource() == SourceType.USER_DEFINED && reference.isPrimary()", "reference.isPrimary()"),
    ("stack-assignment-revives-retired-slot", "ghidradwarfforge/StackValueFlow.java", STACK_LOCAL_TEST,
     "updates.contains(address) && state.slots.containsKey(state.localOffset)", "updates.contains(address)"),
    ("stack-assignment-ignores-saved-write", "ghidradwarfforge/StackValueFlow.java", STACK_LOCAL_TEST,
     "address.equals(definition) || update", "address.equals(definition)"),
    ("pe-variable-loses-physical-slice", PE_LOCATIONS, PE_STORAGE_TEST,
     "identity.ghidraName(), offset, bits", "identity.ghidraName(), 0, bits"),
    ("pe-variable-reverses-stack-depth", PE_LOCATIONS, PE_STORAGE_TEST,
     "Math.subtractExact(stack.byteOffset(), anchor.depth())", "Math.addExact(stack.byteOffset(), anchor.depth())"),
    ("pe-variable-relabels-indirect-pointer-slot", PE_LOCATIONS, PE_STORAGE_TEST,
     'Decision.omit("INDIRECT_MEMORY"', 'Decision.omit("ABSOLUTE_LOCAL_ADDRESS"'),
    ("pe-variable-truncates-stack-offset", PE_LOCATIONS, PE_STORAGE_TEST,
     "if (offset != (int) offset) return badDisplacement(offset);", "if (false) return badDisplacement(offset);"),
    ("pe-variable-places-all-pieces-at-zero", PE_LOCATIONS, PE_STORAGE_TEST,
     "new PdbContent.RegisterPiece(reg, (int) offset, ranges)", "new PdbContent.RegisterPiece(reg, 0, ranges)"),
    ("pe-variable-accepts-ambiguous-register-width", PE_LOCATIONS, PE_STORAGE_TEST,
     "physicalBits > piece.bitSize() && fieldBits.applyAsInt((int) offset) != piece.bitSize()", "false"),
    ("pe-variable-forces-optimized-on-any-gap", PE_LOCAL_PLAN, PE_INTERVAL_TEST,
     'observations.stream().allMatch(row -> "OPTIMIZED_AWAY".equals(row.reason()))',
     'observations.stream().anyMatch(row -> "OPTIMIZED_AWAY".equals(row.reason()))'),
    ("pe-variable-extents-ignore-lexical-end", PE_LOCAL_PLAN, PE_INTERVAL_TEST,
     "long end = UnsignedAddress.min(scope.end(), evidence.end());", "long end = evidence.end();"),
    ("pe-variable-ignores-stack-anchor-boundary", PE_LOCAL_PLAN, PE_INTERVAL_TEST,
     "end = UnsignedAddress.min(end, window.range().end());", "end = end;"),
    ("pe-variable-counts-every-form-as-lowered", PE_LOCATION_INVENTORY, PE_INTERVAL_TEST,
     "if (interval.lowered()) lowered =", "if (true) lowered ="),
    ("pe-variable-reuses-ambiguous-storage", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "if (variable != null && ambiguous.contains(key))", "if (false)"),
    ("pe-variable-admits-overlong-local-name", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "!fitsVariableName(owner, block, displayName, reportName, field, parameter, visible, MAX_LOCAL_NAME_BYTES)", "false"),
    ("pe-variable-ignores-register-relative-name-limit", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "relative.ranges().equals(visible) &&", "false &&"),
    ("pe-variable-admits-overlong-static-name", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "if (!fitsVariableName(owner, object.block(), object.name(), object.name(), \"function static\", false, visible,\n"
     "                PdbSymbolPlan.MAX_DATA_OR_PUBLIC_NAME_BYTES)) return false;", ""),
    ("pe-variable-discards-unmapped-scope-evidence", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "if (Long.compareUnsigned(cursor, end) < 0) report.accept(", "if (false) report.accept("),
    ("pe-variable-drops-outside-static", PE_DECLARATIONS, PE_VARIABLE_TEST,
     "for (var object : types.functionStatics())", "for (var object : List.<FunctionStaticVariable>of())"),
    ("pe-variable-forgets-scoped-static", PE_SCOPES, PE_VARIABLE_TEST,
     "if (declarations.fixedObject(function, object, visible, context))", "if (false)"),
    ("pe-variable-widens-inner-block", PE_SCOPES, PE_VARIABLE_TEST,
     "long start = UnsignedAddress.max(range.address(), parent.start());", "long start = parent.start();"),
    ("pe-variable-drops-static-count", PE_SCOPES, PE_VARIABLE_TEST,
     "statics = Math.addExact(statics, scope.statics().size());", "statics = statics;"),
    ("joined-local-publishes-incomplete-pieces", JOINED_LOCAL, LOCAL_PREFIX_TEST,
     "!wrotePiece || complete.size() != carriers.size()", "!wrotePiece"),
    ("joined-local-starts-before-definition", JOINED_LOCAL, LOCAL_PREFIX_TEST,
     "liveStart = next;", "liveStart = instruction.getAddress().getOffset();"),
    ("joined-local-survives-piece-overwrite", JOINED_LOCAL, LOCAL_PREFIX_TEST,
     "liveEnd = next;", "liveEnd = end;"),
    ("joined-local-flips-object-memory-order", JOINED_LOCAL, LOCAL_PREFIX_TEST,
     "new CompositeStorage(bigEndian ? pieces : pieces.reversed())", "new CompositeStorage(bigEndian ? pieces.reversed() : pieces)"),
]

PE_NAMES_MUTANTS = [
    ("pe-names-measures-utf16-units", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "name.getBytes(StandardCharsets.UTF_8).length", "name.length()"),
    ("pe-names-rejects-largest-fitting-name", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "bytes <= maxBytes", "bytes < maxBytes"),
    ("pe-names-ignores-entry-prefix", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "size = range.size() - separateLength;", "size = range.size();"),
    ("pe-names-marks-every-procedure-local", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "publicCode.contains(symbol.address())", "false"),
    ("pe-names-marks-every-global-local", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "publicData.contains(global.address())", "false"),
    ("pe-names-accepts-code-in-data", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "(!executable || context.sections().get(result.get().sectionNumber() - 1).isExecutable())", "true"),
    ("pe-names-drops-public-alias-deduplication", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "allPublicNames.stream().distinct()", "allPublicNames.stream()"),
    ("pe-names-forgets-discontiguous-range", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "separated.add(new PdbContent.Range(range.address(), range.address() + separateLength));", ""),
    ("pe-names-forces-c-language", PE_SYMBOL_PLAN, PE_PLAN_TEST,
     "model.moduleLanguage() == ExportModel.Language.CXX", "false"),
    ("pe-section-allows-crossing-end", PE_IMAGE, PE_SECTION_TEST,
     "length <= section.virtualExtent() - offset", "true"),
    ("pe-section-mixes-preferred-rva", PE_IMAGE, PE_SECTION_TEST,
     "long rva = preferredAddress - imageBase;", "long rva = preferredAddress;"),
    ("pe-section-uses-array-index-as-coff-number", PE_IMAGE, PE_SECTION_TEST,
     "new SectionAddress(section.number(), offset)", "new SectionAddress(section.number() - 1, offset)"),
    ("pe-marker-disregards-source", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     ".put(hashBytes(sourceSha256))", ".put(new byte[HASH_BYTES])"),
    ("pe-marker-disregards-file-snapshot", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     "!MessageDigest.isEqual(observed.digest(), hashBytes(previousPdbSha256))", "false"),
    ("pe-marker-disregards-sealed-contents", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     "!Arrays.equals(stored, SEAL, SIZE, computed, 0, HASH_BYTES)", "false"),
    ("pe-marker-disregards-input-path", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     "!Arrays.equals(stored, SIZE, PATH_SIZE, pathHash(inputPath), 0, HASH_BYTES)", "false"),
    ("pe-marker-legacy-disregards-image", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     "!Arrays.equals(stored, IMAGE_HASH, SOURCE_HASH, hashBytes(inputImageSha256), 0, HASH_BYTES)", "false"),
    ("pe-marker-legacy-disregards-module-name", "ghidradwarfforge/pe/PdbOwnership.java", PE_OWNERSHIP_TEST,
     "!streams.matchesModule(inputPath.getFileName().toString())", "false"),
]

PE_REPORT_TEST = JUNIT + "ghidradwarfforge.output.PdbExportReportTest"
PE_REPORT_MUTANTS = [
    ("pe-report-ignores-machine-architecture", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'require(architecture.equals(target.name()), "architecture disagrees with machine");', ""),
    ("pe-report-ignores-machine-width", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'require(addressBits == target.addressBytes() * Byte.SIZE, "addressBits disagrees with machine");', ""),
    ("pe-report-hides-source-failure", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'coverage.failed() != 0 || coverage.omitted() != 0 ||', ''),
    ("pe-report-hides-left-out-function", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'skipped.stream().anyMatch(function -> !function.reason().routine())', 'false'),
    ("pe-report-partial-for-routine-skip", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     '!function.reason().routine()', 'true'),
    ("pe-report-refuses-earlier-success", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'status.equals("SUCCESS") && !partialSource', 'status.equals("SUCCESS") && !partialSource && !skippedFunctions'),
    ("pe-report-accepts-empty-partial", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'partialSource || skippedFunctions', 'true'),
    ("pe-report-accepts-inconsistent-language-basis", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'basis.language().name().equals(values.get("language"))', "true"),
    ("pe-report-admits-unaccounted-source-reasons", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     '(long) counts.totalDetails + counts.additional == (long) counts.failed + counts.omitted + counts.skipped', "true"),
    ("pe-report-admits-missing-module-language", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'sourceSchema == fields.contains("moduleLanguage")', "true"),
    ("pe-report-admits-too-many-failed-source-reasons", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'kinds.getOrDefault("FAILED", 0) <= counts.failed', "true"),
    ("pe-report-admits-oversized-source-reasons", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'value.codePointCount(0, value.length()) <= PdbSourceCoverage.MAX_TEXT_CODE_POINTS', "true"),
    ("pe-report-discards-symbol-omissions", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "result.publicNamesExported(), result.inventory().omissions()", "result.publicNamesExported(), List.of()"),
    ("pe-report-emits-names-only-details", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'row.reason().equals("NAMES_ONLY_PDB") && NAMES_ONLY_FIELDS.contains(row.field())', "false"),
    ("pe-report-emits-grouped-variable-details", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "groupedFields != null && groupedFields.contains(row.field())", "false"),
    ("pe-report-omits-detail-row-bound", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "details.size() >= MAX_OMISSION_DETAILS", "false"),
    ("pe-report-omits-detail-byte-bound", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "size > MAX_OMISSION_DETAIL_BYTES - bytes", "false"),
    ("pe-report-omits-location-detail-bound", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "details.size() == MAX_OMISSION_DETAILS", "false"),
    ("pe-report-miscounts-summarized-locations", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "byReason.merge(row.reason(), 1, Integer::sum);", "byReason.merge(row.reason(), 2, Integer::sum);"),
    ("pe-report-ignores-summarized-location-totals", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "totals.unavailable == totals.rows + totals.summarized", "true"),
    ("pe-report-loses-supplemental-location-details", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "additional.add(row);", ""),
    ("pe-report-rebases-omission-address-to-zero", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "Long.toHexString(value)", 'Long.toHexString(0)'),
    ("pe-report-drops-omitted-name-suffix", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "start = end;", "start = name.length();"),
    ("pe-report-admits-unbounded-age", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'Long.parseLong(number) <= 0xffff_ffffL', 'true'),
    ("pe-report-ignores-artifact-digest", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'key.endsWith("Sha256")', 'false'),
    ("pe-report-admits-lines-without-functions", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "lineRecords == 0 || functionsExported != 0", "true"),
    ("pe-report-lists-locations-without-a-log", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     "if (keepsLog) writeAdditionalLocations(output);", "if (true) writeAdditionalLocations(output);"),
    ("pe-report-ignores-format", "ghidradwarfforge/output/PdbExportReport.java", PE_REPORT_TEST,
     'text(true).equals("PE_PDB")', '!text(true).isEmpty()'),
]

PE_CONTEXT_MUTANTS = [
    ("pe-context-allows-one-extra-source-file", PE_CONTEXT, PE_CONTEXT_TEST,
     "count > PdbContent.Module.MAX_SOURCE_FILES", "count > PdbContent.Module.MAX_SOURCE_FILES + 1"),
    ("pe-context-borrows-guid", PE_IMAGE, PE_CONTEXT_TEST,
     "this.guid = guid.clone();", "this.guid = guid;"),
    ("pe-context-borrows-recorded-path", PE_IMAGE, PE_CONTEXT_TEST,
     "this.recordedPath = recordedPath.clone();", "this.recordedPath = recordedPath;"),
    ("pe-context-borrows-section", PE_IMAGE, PE_CONTEXT_TEST,
     "littleEndian(headerBytes.clone())", "littleEndian(headerBytes)"),
    ("pe-context-borrows-checksum", PE_CONTEXT, PE_CONTEXT_TEST,
     "sha256 = sha256.clone();", ""),
    ("pe-context-exposes-checksum", PE_CONTEXT, PE_CONTEXT_TEST,
     "return sha256.clone();", "return sha256;"),
    ("pe-context-reorders-sections", PE_CONTEXT, PE_CONTEXT_TEST,
     "sections.get(index).number() != index + 1", "false"),
    ("pe-context-aliases-source-names", PE_CONTEXT, PE_CONTEXT_TEST,
     "!recordedNames.add(source.recordedName())", "false"),
]

RELEASE_VERSION_TEST = JUNIT + "ghidradwarfforge.output.ReleaseVersionTest"
RELEASE_VERSION_MUTANTS = [
    ("release-version-reads-absent-location", "ghidradwarfforge/output/ReleaseVersion.java", RELEASE_VERSION_TEST,
     "        if (jarLocation == null) return null;\n", ""),
    ("release-version-accepts-remote-scheme", "ghidradwarfforge/output/ReleaseVersion.java", RELEASE_VERSION_TEST,
     'if (!"file".equals(location.getScheme())) return null;', "if (false) return null;"),
]
REGISTER_RESOLUTION_TEST = JUNIT + "ghidradwarfforge.dwarf.DwarfRegisterResolutionTest"
REGISTER_RESOLUTION_MUTANTS = [
    ("neutral-register-drops-language", REGISTER_MAP, REGISTER_RESOLUTION_TEST,
     "registerStorageByteOrder, concreteLanguageId);", "registerStorageByteOrder, null);"),
    ("dwarf-register-accepts-wrong-target", DWARF_REGISTERS, REGISTER_RESOLUTION_TEST,
     'if (!register.target().equals(target) && !(target.equals("arm") && register.target().equals("arm32"))) return null;',
     'if (false) return null;'),
    ("dwarf-register-reuses-zero-for-unknown", DWARF_REGISTERS, REGISTER_RESOLUTION_TEST,
     "if (number == null) return null;", "if (number == null) number = 0;"),
    ("dwarf-register-gap-drops-proven-ranges", "ghidradwarfforge/dwarf/Dwarf5LocationLists.java", REGISTER_RESOLUTION_TEST,
     "omitted.reason() == OmissionReason.UNMAPPED_REGISTER", "false"),
]
PE_IMAGE_MUTANTS = [
    ("pe-guid-wire-bytes", PE_IMAGE, PE_IMAGE_TEST,
     "Arrays.copyOfRange(data.array(), 4, 20)", "Arrays.copyOfRange(data.array(), 5, 21)"),
    ("pe-nb10-unsigned-age", PE_IMAGE, PE_IMAGE_TEST,
     "u32(data, 12), path", "data.getInt(12), path"),
    ("pe-conflicting-records", PE_IMAGE, PE_IMAGE_TEST,
     "found != null && !found.sameRecord(record)", "false"),
    ("pe-debug-offset-disagreement", PE_IMAGE, PE_IMAGE_TEST,
     "raw != 0 && mapped != raw", "false"),
    ("pe-uses-raw-padding", PE_IMAGE, PE_IMAGE_TEST,
     "Math.min(section.rawSize(), section.virtualExtent())", "section.rawSize()"),
    ("pe-no-record-hash-signature", PE_IMAGE, PE_IMAGE_TEST,
     "u32(littleEndian(hash), 16)", "u32(littleEndian(hash), 0)"),
    ("pe-truncated-directory-count", PE_IMAGE, PE_IMAGE_TEST,
     "directories > (optionalSize - directoryOffset) / 8", "false"),
    ("pe-image-base-wrap", PE_IMAGE, PE_IMAGE_TEST,
     "Long.compareUnsigned(imageBase + imageSize - 1, imageBase) < 0", "false"),
    ("pe-section-table-bounds", PE_IMAGE, PE_IMAGE_TEST,
     "headerSize < sectionOffset + count * COFF_SECTION_SIZE", "headerSize < sectionOffset"),
    ("pe-mutable-section-header", PE_IMAGE, PE_IMAGE_TEST,
     "return header.array().clone();", "return header.array();"),
    ("pe-mutable-guid", PE_IMAGE, PE_IMAGE_TEST,
     "return guid.clone();", "return guid;"),
    ("pe-rejects-nameless-codeview", PE_IMAGE, PE_IMAGE_TEST,
     "end >= data.limit()", "end == pathStart || end >= data.limit()"),
    ("pe-does-not-check-path-end", PE_IMAGE, PE_IMAGE_TEST,
     "end >= data.limit() || end - pathStart > MAX_PATH_BYTES", "end - pathStart > MAX_PATH_BYTES"),
]

MUTANTS = [
    ("inheritance-loses-subobject-offset", INHERITANCE, INHERITANCE_TEST,
     "if (base.vptrOffset() != 0)", "if (false)"),
    ("inheritance-loses-signed-slot", INHERITANCE, INHERITANCE_TEST,
     "Leb128.writeSleb(out, base.slotOffset());", "Leb128.writeUlebBits(out, base.slotOffset());"),
    ("inheritance-accepts-excessive-slot", INHERITANCE, INHERITANCE_TEST,
     "slot >= 65536", "slot > 65536"),
    ("unit-offset-truncation", DWARF_OUTPUT, UNIT_TEST,
     "fixed(offset, 4);", "fixed(Integer.toUnsignedLong((int) offset), 4);"),
    ("unit-reference-off-by-one", UNIT, UNIT_TEST,
     "patch.putInt(reference.position, offset);", "patch.putInt(reference.position, offset + 1);"),
    ("unit-wrong-byte-order", DWARF_OUTPUT, UNIT_TEST,
     "order == ByteOrder.LITTLE_ENDIAN", "order == ByteOrder.BIG_ENDIAN"),
    ('relocation-rejects-exact-attribute-cap', RELOCATE, RELOCATE_TEST,
     'attributes.size() < 128', 'attributes.size() < 127'),
    ('relocation-allows-extra-attribute', RELOCATE, RELOCATE_TEST,
     'attributes.size() < 128', 'attributes.size() <= 128'),
    ('relocation-rejects-exact-abbreviation-cap', RELOCATE, RELOCATE_TEST,
     'codes.size() < 65536', 'codes.size() < 65535'),
    ('relocation-allows-extra-abbreviation', RELOCATE, RELOCATE_TEST,
     'codes.size() < 65536', 'codes.size() <= 65536'),
    ('relocation-rejects-exact-file-cap', RELOCATE, RELOCATE_TEST,
     'fileCount <= 65537', 'fileCount < 65537'),
    ('relocation-allows-extra-source-file', RELOCATE, RELOCATE_TEST,
     'fileCount <= 65537', 'fileCount <= 65538'),
    ('relocation-charges-characters-not-utf8-bytes', RELOCATE, RELOCATE_TEST,
     'encoded.remaining() < MAX_STRING', 'value.length() < MAX_STRING'),
    ('relocation-allows-extra-directory-byte', RELOCATE, RELOCATE_TEST,
     'encoded.remaining() < MAX_STRING', 'encoded.remaining() <= MAX_STRING'),
    ("relocation-wrong-directory-reference", RELOCATE, RELOCATE_TEST,
     "putInt(layout.directoryReference(), strings.length)", "putInt(layout.directoryReference(), 0)"),
    ("relocation-ignores-cancellation", RELOCATE, RELOCATE_TEST,
     "if (cancelled.getAsBoolean()) throw", "if (cancelled.getAsBoolean() && false) throw"),
    ("relocation-accepts-duplicate-file", RELOCATE, RELOCATE_TEST,
     "require(uniqueFiles.add(file.value()),", "require(uniqueFiles.add(file.value()) || true,"),
    ("publication-loses-primary-cleanup-diagnostic", PUBLISH, PUBLISH_TEST,
     "failure.addSuppressed(cleanupFailure);", "failure.getMessage();"),
    ("publication-loses-previous-generation", PUBLISH, PUBLISH_TEST,
     "if (!replaced[index]) continue;", "if (!replaced[index] || backups[index] != null) continue;"),
    ("publication-ignores-final-cancellation", PUBLISH,
     "ghidradwarfforge.output.CompanionArtifactPublisherSmoke",
     "hook.afterInstall(index);\n            }\n            check.check();",
     "hook.afterInstall(index);\n            }\n            // Mutant drops the final cancellation check."),
    ("firmware-ignores-cancellation", FIRMWARE, FIRMWARE_TEST,
     'if (Objects.requireNonNull(cancelled, "cancelled").getAsBoolean())', 'if (false)'),
    ("firmware-leaks-failed-carriers", FIRMWARE, FIRMWARE_TEST,
     "try { remove(directory); }", "try { if (directory == null) remove(directory); }"),
    ("firmware-ignores-input-provenance", FIRMWARE, FIRMWARE_TEST,
     "digest.byteCount() != input.size() || !digest.sha256().equals(input.sha256())", "false"),
    ("firmware-confuses-file-offset", FIRMWARE, FIRMWARE_TEST,
     "long offset = span.fileOffset();", "long offset = 0;"),
]

PROJECT_MUTANTS = [
    ("project-allows-descendant", PROTECT, PROTECT_TEST,
     "if (path.startsWith(directory))", "if (false)"),
    ("project-misses-file-alias", PROTECT, PROTECT_TEST,
     "ghidradwarfforge.output.FileSystemPaths.aliases(output, path)",
     "output.equals(path)"),
    ("project-skips-linked-file", PROTECT, PROTECT_TEST,
     "Files.isRegularFile(path)", "Files.isRegularFile(path, java.nio.file.LinkOption.NOFOLLOW_LINKS)"),
    ("project-ignores-cancellation", PROTECT, PROTECT_TEST,
     "var file = program.getDomainFile();", "monitor = TaskMonitor.DUMMY; var file = program.getDomainFile();"),
]


UNWIND_REPORT_MUTANTS = [
    ("unwind-report-accepts-wrong-byte-address", UNWIND_REPORT, UNWIND_REPORT_TEST,
     "bytes.address() == normalized && bytes.fileOffset() >= 0", "bytes.fileOffset() >= 0"),
    ("unwind-report-shifts-file-offset", UNWIND_REPORT, UNWIND_REPORT_TEST,
     "hex(bytes.fileOffset())", "hex(bytes.fileOffset() + 1)"),
    ("unwind-report-widens-elf32-pointer", UNWIND_REPORT, UNWIND_REPORT_TEST,
     "AddressNormalizer.toElfAddress(pointer.value(), rebaseDelta, addressBits)",
     "AddressNormalizer.toElfAddress(pointer.value(), rebaseDelta)"),
]

FUNCTION_ALIAS_BUDGET_MUTANTS = [
    ("alias-budget-allows-one-extra-candidate", "ghidradwarfforge/GhidraFunctionAliases.java", FUNCTION_ALIASES_TEST,
     "if (candidates.size() > limits.aliases()) {", "if (candidates.size() > limits.aliases() + 1) {"),
    ("alias-budget-ignores-candidate-name-bytes", "ghidradwarfforge/GhidraFunctionAliases.java", FUNCTION_ALIASES_TEST,
     "(nameBytes += name.getBytes(StandardCharsets.UTF_8).length) > limits.nameBytes()) {",
     "(nameBytes += name.getBytes(StandardCharsets.UTF_8).length) < 0) {"),
    ("alias-collisions-ignore-other-symbols", "ghidradwarfforge/GhidraFunctionAliases.java", FUNCTION_ALIASES_TEST,
     "if (candidateNames.contains(name) && !seen.add(name)) {", "if (false) {"),
]

DECOMPILER_SHARED_READ_MUTANTS = [
    ("parallel-pool-skips-shared-read-preparation", "ghidradwarfforge/GhidraDecompilerPool.java",
     DECOMPILER_SHARED_READS_TEST, "        if (width > 1) prepareSharedReads(program);\n", ""),
    ("shared-read-preparation-reads-no-setting", "ghidradwarfforge/GhidraDecompilerPool.java",
     DECOMPILER_SHARED_READS_TEST,
     "program.getDataTypeManager().getLongSettingsValue(data.next(), MutabilitySettingsDefinition.MUTABILITY);",
     "data.next();"),
]

RECOVERY_CONTRACT_MUTANTS = [
    ('recovery-allows-missing-parameter-type', "ghidradwarfforge/GhidraSyntheticSource.java", RECOVERY_CONTRACT_TEST,
     'name.isBlank() || type == null', 'name.isBlank()'),
    ('recovery-retains-mutable-parameter-list', "ghidradwarfforge/GhidraSyntheticSource.java", RECOVERY_CONTRACT_TEST,
     'parameters = List.copyOf(parameters);', 'parameters = parameters;'),
    ('recovery-ignores-scope-display-names', "ghidradwarfforge/GhidraTypeGraph.java", RECOVERY_CONTRACT_TEST,
     '.forEach(local -> names.add(local.displayName())));', '.forEach(local -> { }));'),
    ('recovery-yields-to-nested-display-names', "ghidradwarfforge/GhidraTypeGraph.java", RECOVERY_CONTRACT_TEST,
     'saved.locals().stream().filter(local -> local.block().isEmpty())', 'saved.locals().stream()'),
    ('recovery-drops-saved-scope-diagnostics', "ghidradwarfforge/GhidraTypeGraph.java", RECOVERY_CONTRACT_TEST,
     '            scopeDiagnostics.forEach(diagnostic);\n', ''),
    ('recovery-reports-saved-scope-diagnostics-early', "ghidradwarfforge/GhidraTypeGraph.java", RECOVERY_CONTRACT_TEST,
     'GhidraLexicalScopes.read(function, monitor, scopeDiagnostics::add)', 'GhidraLexicalScopes.read(function, monitor, diagnostic)'),
]

FUNCTION_EXTRACTION_MUTANTS = [
    ('function-extraction-drops-foreign-range', "ghidradwarfforge/GhidraFunctionSymbols.java", FUNCTION_EXTRACTION_TEST,
     'if (!range.getMinAddress().isMemoryAddress()) {\n                    rejection = SkipReason.UNSUPPORTED_RANGE;',
     'if (!range.getMinAddress().isMemoryAddress()) {\n                    rejection = null;'),
    ('function-extraction-invents-namespace-kind', "ghidradwarfforge/GhidraFunctionSymbols.java", FUNCTION_EXTRACTION_TEST,
     'scope.getType() != Namespace.Type.NAMESPACE && scope.getType() != Namespace.Type.CLASS', 'false'),
]

REGISTER_SLICE_MUTANTS = [
    ('register-slice-allows-bit-container', "ghidradwarfforge/RegisterByteSlice.java", REGISTER_SLICE_TEST,
     'register.getBitLength() % Byte.SIZE != 0', 'false'),
    ('register-slice-loses-big-endian-offset', "ghidradwarfforge/RegisterByteSlice.java", REGISTER_SLICE_TEST,
     'candidate.getMinimumByteSize() - delta - node.getSize()', 'delta'),
]


DIRECT_CALL_SHAPE_MUTANTS = [
    ('direct-call-allows-output', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'operation.getOutput() != null', 'false'),
    ('direct-call-allows-foreign-space', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     '!targets[0].getAddressSpace().equals(instruction.getAddress().getAddressSpace())', 'false'),
    ('direct-call-allows-empty-transfer', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'return calls == 1;', 'return true;'),
    ('leaf-graph-skips-callee-conventions', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'for (int target : componentCalls[c]) unaffected.retainAll(reachableUnaffected.get(target));',
     '// callee conventions skipped'),
    ('leaf-graph-keeps-unreachable-conventions', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     '.filter(reachable::contains)', ''),
    ('leaf-graph-ignores-callee-writes', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'if (known[target]) {', 'if (false) {'),
    ('leaf-graph-ignores-own-writes', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'if (writes(bodies.get(member), base, monitor)) return true;', 'if (false) return true;'),
    ('leaf-graph-loses-cycle-links', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'low[node] = Math.min(low[node], order[target]);', 'low[node] = Math.min(low[node], order[node]);'),
    ('leaf-graph-loses-child-links', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'low[caller] = Math.min(low[caller], low[node]);', 'low[caller] = Math.min(low[caller], order[caller]);'),
    ('leaf-graph-lists-shared-callees-twice', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'if (!visited.add(node)) continue;', 'visited.add(node);'),
    ('leaf-memory-never-resolves', "ghidradwarfforge/DirectLeafCalls.java", DIRECT_CALL_SHAPE_TEST,
     'resolved[node] = true;', 'resolved[node] = false;'),
    ('call-returns-at-the-return-address', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     'instruction.getDefaultFallThroughOffset() - 1L', 'instruction.getDefaultFallThroughOffset()'),
    ('call-returns-ignore-delay-slots', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     'instruction.getDefaultFallThroughOffset() - 1L', 'instruction.getLength() - 1L'),
    ('call-returns-ignore-rebase', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     '.getOffset(), rebaseDelta, addressBits);', '.getOffset(), 0, addressBits);'),
    ('call-returns-change-the-stack-pointer', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     'pointer == null || !register.getBaseRegister().equals(pointer.getBaseRegister())', 'true'),
    ('call-returns-keep-unknown-registers', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     'if (register == null) {', 'if (register == null) { if (true) continue;'),
    ('call-returns-keep-every-register', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     '!RegisterDefinitionFlow.preserves(instruction, register, inspected, monitor)', 'false'),
    ('call-returns-rebuild-unchanged-variables', CALL_RETURNS, DIRECT_CALL_SHAPE_TEST,
     'limited.equals(variable.locations()) ? variable :', 'false ? variable :'),
    ('stack-call-ignores-the-last-byte', STACK_FLOW, DIRECT_CALL_SHAPE_TEST,
     'sameValueAcross(row.getValue(), address, definition, assignments, updates)', 'false'),
    ('stack-call-takes-the-state-before', STACK_FLOW, DIRECT_CALL_SHAPE_TEST,
     'both.intersect(after);', ';'),
]


SUSPENDED_CALLER_MUTANTS = [
    ('suspended-caller-call-without-registers', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'changed == null || changed.isEmpty()', 'changed == null'),
    ('suspended-caller-skips-register-relative', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'case RegisterRelativeStorage relative -> result.add(relative.register());', 'case RegisterRelativeStorage relative -> { }'),
    ('suspended-caller-skips-indirect-pointer', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'case IndirectMemoryStorage indirect -> collect(indirect.pointerLocation(), result);', 'case IndirectMemoryStorage indirect -> { }'),
    ('suspended-caller-skips-pieces', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'collect(piece.storage(), result);', ';'),
    ('suspended-caller-limits-kept-registers', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'if (!reads(before.storage(), call.changed())) return;', ''),
    ('suspended-caller-keeps-the-last-byte', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'new LocationRange(before.start(), last, before.storage()', 'new LocationRange(before.start(), last + 1, before.storage()'),
    ('suspended-caller-takes-a-distant-range', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'ranges.get(index + 1).start() == last + 1', 'true'),
    ('suspended-caller-clobbers-before-unavailable', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'after.storage() instanceof UnavailableStorage ||', 'false ||'),
    ('suspended-caller-takes-memory', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'registersOnly(after.storage()) && ', ''),
    ('suspended-caller-takes-changed-registers', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'registersOnly(after.storage()) && !reads(after.storage(), call.changed())', 'registersOnly(after.storage())'),
    ('suspended-caller-drops-the-rest', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'if (Long.compareUnsigned(before.end(), last + 1) > 0) {', 'if (false) {'),
    ('suspended-caller-misses-range-starts', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'Long.compareUnsigned(range.start(), address) <= 0', 'Long.compareUnsigned(range.start(), address) < 0'),
    ('suspended-caller-includes-range-ends', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'Long.compareUnsigned(address, range.end()) < 0', 'Long.compareUnsigned(address, range.end()) <= 0'),
    ('suspended-caller-takes-memory-pieces', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'if (!registersOnly(piece.storage())) return false;', ';'),
    ('suspended-caller-applies-one-call', SUSPENDED_CALLER, SUSPENDED_CALLER_TEST,
     'for (Call call : calls) {', 'for (Call call : calls.subList(0, Math.min(1, calls.size()))) {'),
]

MMIO_PROFILE_MUTANTS = [
    ("mmio-profile-allows-cross-block-register", "ghidradwarfforge/GhidraMmioProfile.java", MMIO_PROFILE_TEST,
     'r.width() - 1 > block.getEnd().subtract(address)', 'false'),
    ("mmio-profile-allows-conflicting-witness", "ghidradwarfforge/GhidraMmioProfile.java", MMIO_PROFILE_TEST,
     'previous != null && !previous.equals(node)', 'false'),
    ("mmio-profile-ignores-render-target-width", "ghidradwarfforge/GhidraMmioProfile.java", MMIO_PROFILE_TEST,
     '.compareTo(java.math.BigInteger.ONE.shiftLeft(elf.is64Bit() ? 64 : 32)) > 0',
     '.compareTo(java.math.BigInteger.ONE.shiftLeft(64)) > 0'),
]

MMIO_MUTANTS = [
    ("mmio-accepts-unsupported-access-width", MMIO, MMIO_TEST,
     "Set.of(1, 2, 4, 8).contains(r.width())", "true"),
    ("mmio-loses-analyst-read-effect", MMIO, MMIO_TEST,
     'words.get("read_effect"), views', '"none", views'),
    ("mmio-accepts-outside-register-view", MMIO, MMIO_TEST,
     "v.offset() >= 0 && v.offset() < r.width()", "v.offset() >= 0 && v.offset() <= r.width()"),
]

CXX_SELECTION_MUTANTS = [
    ("cxx-selection-rounds-decimal-identity", CXX_SELECTION, CXX_SELECTION_TEST,
     "return Long.parseLong(spelling);", "return (long) Double.parseDouble(spelling);"),
    ("cxx-selection-applies-removed-table", CXX_SELECTION, CXX_SELECTION_TEST,
     "!Collections.disjoint(tableIds, remove.vtables())", "false"),
    ("cxx-selection-exceeds-table-budget", CXX_SELECTION, CXX_SELECTION_TEST,
     ".sum() > 64L * 1024 * 1024", ".sum() > 65L * 1024 * 1024"),
]

PROGRAM_TYPE_MUTANTS = [
    ("type-model-leaks-location-outside-block", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "? location : scope.restrict(location)", "? location : location"),
    ("type-model-matches-owner-by-name-only", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "owners.getOrDefault(location.functionAddress(), List.of()).stream()", "functions.stream()"),
    ("type-model-accepts-wrong-value-width", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "declaredSize > 0 && declaredSize != location.byteSize()", "false"),
    ("type-model-accepts-ambiguous-static-names", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "variable.name())) > 1).collect", "variable.name())) > 2).collect"),
    ("type-model-borrows-namespace-list", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "namespace = List.copyOf(namespace);", ""),
    ("type-model-allows-blank-namespace", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "part -> part == null || part.isBlank()", "part -> part == null"),
    ("type-model-allows-blank-external-identity", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "key == null || key.isBlank() || name == null", "key == null || name == null"),
    ("type-model-allows-zero-sized-local", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "byteSize <= 0", "byteSize < 0"),
    ("type-model-loses-local-first-use-order", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "Comparator.comparingInt(LocalVariable::firstUseOffset)\n                    .thenComparing(LocalVariable::name)",
     "Comparator.comparing(LocalVariable::name)"),
    ("type-model-exposes-mutable-global-list", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     ".thenComparing(GlobalVariable::name))\n            .toList();",
     ".thenComparing(GlobalVariable::name))\n            .collect(java.util.stream.Collectors.toCollection(java.util.ArrayList::new));"),
    ("type-model-sorts-abi-parameters-by-name", PROGRAM_TYPES, PROGRAM_TYPES_TEST,
     "parameters = List.copyOf(parameters);\n            validateObjectParameterCount(parameters);\n            locals = locals.stream()",
     "parameters = parameters.stream().sorted(Comparator.comparing(Parameter::name)).toList();\n            validateObjectParameterCount(parameters);\n            locals = locals.stream()"),
]

FIRMWARE_TARGET_MUTANTS = [
    ('firmware-target-accepts-wide-machine', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'machine > 0xffff ||', ''),
    ('firmware-target-accepts-bad-address-width', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     '(addressBits != 32 && addressBits != 64)', 'false'),
    ('firmware-target-accepts-bad-pointer-width', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     '(pointerBits != 32 && pointerBits != 64)', 'false'),
    ('firmware-target-accepts-wide-flags', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'elfFlags > 0xffff_ffffL', 'false'),
    ('firmware-target-accepts-nul-identity', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     "value.indexOf('\\0') >= 0", 'false'),
    ('firmware-target-checks-only-profile-name', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'row == null || !equals(row.target())', 'row == null'),
    ('cortex-m-profile-omits-fp-arch', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'if (row.fpArch() != 0) tags.put(10, row.fpArch());', ''),
    ('cortex-m-profile-omits-dsp-extension', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'if (row.dsp()) tags.put(46, 1);', ''),
    ('cortex-m33-selects-v7m-language', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     'cortexM("cortex-m33", "ARMv8-M.main+DSP", false, V8M)', 'cortexM("cortex-m33", "ARMv8-M.main+DSP", false, CORTEX)'),
    ('cortex-m4f-admits-double-precision', "ghidradwarfforge/firmware/FirmwareTarget.java", FIRMWARE_MAP_TEST,
     '13, 2, 6, 1, false, single)', '13, 2, 6, 1, false, dual)'),
]
CORTEX_M_CODE_MUTANTS = [
    ('cortex-m0-admits-wide-thumb2', CORTEX_M_CODE, CORTEX_M_CODE_TEST,
     '(instruction.getLength() != 2 ? !ARMV6M_WIDE.contains(base)', '(instruction.getLength() != 2 ? false'),
    ('cortex-m0-admits-it-block', CORTEX_M_CODE, CORTEX_M_CODE_TEST,
     'Pattern.compile("cbn?z|it[te]{0,3}")', 'Pattern.compile("cbn?z")'),
    ('cortex-m-without-fpu-admits-vfp', CORTEX_M_CODE, CORTEX_M_CODE_TEST,
     'if (limits.vfpDoubleRegisters() == 0) {', 'if (false) {'),
    ('cortex-m-single-precision-admits-f64', CORTEX_M_CODE, CORTEX_M_CODE_TEST,
     '!limits.doublePrecision() && mnemonic.contains(".f64")', 'false'),
    ('cortex-m-d16-admits-upper-doubles', CORTEX_M_CODE, CORTEX_M_CODE_TEST,
     'OUTSIDE_D16.matcher(register.getName().toLowerCase(Locale.ROOT)).matches()', 'false'),
]
FIRMWARE_MAP_MUTANTS = [
    ('firmware-map-rejects-adjacent-regions', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     'region.address() < previousEnd', 'region.address() <= previousEnd'),
    ('firmware-map-rejects-last-32bit-byte', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     'limit > 0x1_0000_0000L', 'limit >= 0x1_0000_0000L'),
    ('firmware-map-rejects-largest-offset-end', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     'start > Long.MAX_VALUE - length', 'start >= Long.MAX_VALUE - length'),
    ('firmware-map-accepts-invalid-unicode-name', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     '!java.nio.charset.StandardCharsets.UTF_8.newEncoder().canEncode(name)', 'false'),
    ('firmware-map-allows-no-inputs', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     'if (inputs.isEmpty())', 'if (false)'),
    ('firmware-map-exposes-mutable-spans', FIRMWARE_MAP, FIRMWARE_MAP_TEST,
     'spans = List.copyOf(ordered);', 'spans = ordered;'),
]

MIPS_AGGREGATE_MUTANTS = [
    ('mips-o32-reverses-call-reasons', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'return floating + "; " + aggregate;', 'return aggregate + "; " + floating;'),
    ('mips-o32-admits-elf64-container', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'image.is64Bit() ||', 'false ||'),
    ('mips-o32-admits-core-image', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     '(image.type() != 2 && image.type() != 3)', '(image.type() != 2 && image.type() != 3 && image.type() != 4)'),
    ('mips-o32-rejects-pic-flags', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     '(image.flags() & ~7L)', '(image.flags() & ~3L)'),
    ('mips-o32-ignores-isa-revision', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'fields.isaRevision() == 2', 'true'),
    ('mips-o32-ignores-gpr-width', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'fields.gprSize() == 1', 'true'),
    ('mips-o32-ignores-coprocessor', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'fields.cpr2Size() == 0', 'true'),
    ('mips-o32-ignores-ase-extension', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     'fields.ases() == 0', 'true'),
    ('mips-o32-ignores-unknown-abi-flags', MIPS_AGGREGATE, MIPS_AGGREGATE_TEST,
     '(fields.flags1() & ~1L) == 0', 'true'),
]

MIPS_SIGNATURE_MUTANTS = [
    ('mips-signature-rejects-exact-wrapper-cap', CALL_TYPE_ALIASES, MIPS_SIGNATURE_TEST,
     'visited.size() > 64', 'visited.size() >= 64'),
    ('mips-signature-allows-extra-wrapper', CALL_TYPE_ALIASES, MIPS_SIGNATURE_TEST,
     'visited.size() > 64', 'visited.size() > 65'),
    ('mips-signature-admits-small-result-carrier', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     'returned.byteSize() <= 16', 'returned.byteSize() < 16'),
    ('mips-signature-admits-duplicate-result-carrier', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     '++hidden > 1', '++hidden > 2'),
    ('mips-signature-admits-reference-result-carrier', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     'pointer.kind() != TypeGraph.IndirectionKind.POINTER', 'false'),
    ('mips-signature-admits-short-aggregate-field', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     'base.byteSize() != 8', 'false'),
    ('mips-signature-admits-unknown-automatic-role', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     'parameter.artificial() || !transfer', 'false || !transfer'),
    ('mips-signature-admits-quad-float', MIPS_SIGNATURE, MIPS_SIGNATURE_TEST,
     '(base.byteSize() == 4 || base.byteSize() == 8)', '(base.byteSize() == 4 || base.byteSize() == 8 || base.byteSize() == 16)'),
]

ARM_SIGNATURE_MUTANTS = [
    ('arm-signature-rejects-exact-parameter-cap', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'parameters.size() > 4096', 'parameters.size() >= 4096'),
    ('arm-signature-allows-extra-parameter', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'parameters.size() > 4096', 'parameters.size() > 4097'),
    ('arm-signature-rejects-exact-wrapper-cap', CALL_TYPE_ALIASES, ARM_SIGNATURE_TEST,
     'visited.size() > 64', 'visited.size() >= 64'),
    ('arm-signature-allows-extra-wrapper', CALL_TYPE_ALIASES, ARM_SIGNATURE_TEST,
     'visited.size() > 64', 'visited.size() > 65'),
    ('arm-signature-allows-two-result-pointers', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     '++hidden > 1', '++hidden > 2'),
    ('arm-signature-allows-reference-result-carrier', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'pointer.kind() != TypeGraph.IndirectionKind.POINTER', 'false'),
    ('arm-signature-homogenizes-mixed-float-widths', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'else if (floatingWidth != base.byteSize()) homogeneous = false;', 'else if (false) homogeneous = false;'),
    ('arm-signature-ignores-aggregate-tail-padding', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'offset == aggregate.byteSize() && offset % alignment == 0', 'offset % alignment == 0'),
    ('arm-signature-trusts-unknown-automatic-role', ARM_SIGNATURE, ARM_SIGNATURE_TEST,
     'if (parameter.artificial())', 'if (false)'),
]

ARM_ABI_METADATA_MUTANTS = [
    ('arm-call-abi-ignores-machine', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'image.machine() != 40', 'false'),
    ('arm-call-abi-admits-elf64', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'image.is64Bit()', 'false'),
    ('arm-call-abi-admits-abi-revision', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'header[8] != 0', 'header[8] != 0 && header[8] != 1'),
    ('arm-call-abi-selects-first-attribute-section', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'sections.size() == 1', '!sections.isEmpty()'),
    ('arm-call-abi-rejects-exact-attribute-cap', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'section.size <= 65536', 'section.size < 65536'),
    ('arm-call-abi-allows-extra-attribute-byte', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'section.size <= 65536', 'section.size <= 65537'),
    ('arm-call-abi-parses-foreign-vendor', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'if (!vendor.equals("aeabi"))', 'if (false)'),
    ('arm-call-abi-rejects-max-optional-tag', ARM_ABI_METADATA, ARM_ABI_METADATA_TEST,
     'tag <= Integer.MAX_VALUE', 'tag < Integer.MAX_VALUE'),
]

SOURCE_DISPOSITION_MUTANTS = [
    ('declaration-line-follows-entry-token', "ghidradwarfforge/dwarf/DwarfDeclarationIndex.java",
     "ghidradwarfforge.dwarf.FunctionEntrySmoke", 'if (function.declarationLine() != 0) {', 'if (false) {'),
    ('source-allows-no-disposition', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     '(omissionDiagnostic == null ? 0 : 1) != 1', '(omissionDiagnostic == null ? 0 : 1) > 1'),
    ('source-maps-failed-decompilation', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'if (c == null && !mappedLines.isEmpty())', 'if (false)'),
    ('source-maps-comment-opening', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'text.startsWith("/*", i)', 'false'),
    ('source-maps-comment-continuation', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'text.indexOf("*/", i + 2)', 'text.indexOf("\\n", i + 2)'),
    ('source-maps-line-comment', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'text.startsWith("//", i)', 'false'),
    ('source-prefers-later-comment', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "text.indexOf('\\n', i + 2)", 'text.indexOf("/*", i + 2)'),
    ('source-drops-code-after-comment', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'i = end + 1;', 'i = text.length();'),
    ('source-joins-code-across-comment', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "code.append(' ');\n                for (; i < end; i++)", 'for (; i < end; i++)'),
    ('source-maps-body-call', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "if (c == '{') break;", "if (c == '}') break;"),
    ('source-maps-ambiguous-signature', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'return match.find() ? null : declaration;', 'return declaration;'),
    ('source-drops-pointer-return-declarator', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "first == '*' || first == '&'", "first == '&'"),
    ('source-maps-nested-parameter-declarator', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "if (code.charAt(i) != '\\n') code.setCharAt(i, ' ');", ''),
    ('source-displaces-token-with-split-declaration', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     '!declaration.split() ||', 'true ||'),
    ('source-maps-split-name-to-parenthesis', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'code.substring(0, match.start())', 'code.substring(0, match.end())'),
    ('source-declarator-inside-identifier', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     '"(?<![A-Za-z0-9_$])" + Pattern.quote(functionName)', 'Pattern.quote(functionName)'),
    ('source-declarator-without-parenthesis', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     '+ "\\\\s*\\\\(");', ');'),
    ('source-declarator-as-regex', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'Pattern.quote(functionName) + "', 'functionName + "'),
    ('source-maps-row-past-body', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'mapping.line() <= textLines', 'mapping.line() <= textLines + 1'),
    ('source-borrows-mutable-token-addresses', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     'List.copyOf(addresses)', 'addresses'),
    ('source-retains-trailing-tab', SOURCE_DISPOSITION, SOURCE_DISPOSITION_TEST,
     "normalized.charAt(end - 1) == '\\t'", 'false'),
]


UNWIND_PROFILE_METADATA_MUTANTS = [
    ('unwind-profile-ignores-pointer-width', "ghidradwarfforge/targets/UnwindAbiProfile.java", UNWIND_PROFILE_METADATA_TEST,
     'program.getDefaultPointerSize() != 8', 'false'),
    ('unwind-profile-accepts-register-alias', "ghidradwarfforge/targets/UnwindAbiProfile.java", UNWIND_PROFILE_METADATA_TEST,
     'if (cells.containsValue(cell))', 'if (false)'),
    ('unwind-profile-accepts-external', "ghidradwarfforge/targets/UnwindAbiProfile.java", UNWIND_PROFILE_METADATA_TEST,
     'function.isExternal()', 'false'),
    ('unwind-profile-invents-convention-fallback', "ghidradwarfforge/targets/UnwindAbiProfile.java", UNWIND_PROFILE_METADATA_TEST,
     'convention == null && function.hasUnknownCallingConventionName()', 'convention == null'),
]


CONDITIONAL_EFFECT_MUTANTS = [
    ('conditional-effects-retain-register-identity', "ghidradwarfforge/unwind/GhidraUnwindInstructions.java", CALL_EVIDENCE_TEST,
     'effects.add(new Kill(cell(operation.getOutput())))',
     'effects.add(new Copy(cell(operation.getOutput()), cell(operation.getOutput())))'),
    ('conditional-effects-allow-trailing-machine-effects', "ghidradwarfforge/unwind/GhidraUnwindInstructions.java", CALL_EVIDENCE_TEST,
     '!internal && index != operations.length - 1', 'false'),
]

ANNOTATION_COMPOSITION_TEST = "ghidradwarfforge.source.AnnotatedSourceSmoke"
ANNOTATION_COMPOSITION_MUTANTS = [
    ('annotation-allows-empty-key', "ghidradwarfforge/source/AnnotatedSourceFile.java", ANNOTATION_COMPOSITION_TEST,
     'key.isBlank()', 'false'),
    ('annotation-allows-catalog-address', "ghidradwarfforge/source/AnnotatedSourceFile.java", ANNOTATION_COMPOSITION_TEST,
     '(beforeLine == 0) != (tokenAddress == null)', 'false'),
    ('annotation-allows-nonterminated-source', "ghidradwarfforge/source/AnnotatedSourceFile.java", ANNOTATION_COMPOSITION_TEST,
     "(!decoded.isEmpty() && decoded.charAt(decoded.length() - 1) != '\\n')", '(false)'),
]

SOURCE_CONTAINER_MUTANTS = [
    ('source-container-treats-nobits-as-file-payload', "ghidradwarfforge/elf/SyntheticSourceSidecar.java", RELOCATE_TEST,
     'other.type != 0 && other.type != 8 && other.size != 0', 'other.type != 0 && other.size != 0'),
    ('source-container-treats-empty-as-file-payload', "ghidradwarfforge/elf/SyntheticSourceSidecar.java", RELOCATE_TEST,
     'other.type != 0 && other.type != 8 && other.size != 0', 'other.type != 0 && other.type != 8'),
    ('source-container-allows-trailing-compressed-input', "ghidradwarfforge/elf/DebugSectionCompression.java", RELOCATE_TEST,
     'inflater.getRemaining() != 0', 'false'),
    ('source-container-erases-elf32-alignment', "ghidradwarfforge/elf/SyntheticSourceSidecar.java", RELOCATE_TEST,
     'else header.putInt(plain.length).putInt(alignment);', 'else header.putInt(plain.length).putInt(0);'),
    ('source-container-forces-little-endian-header', "ghidradwarfforge/elf/SyntheticSourceSidecar.java", RELOCATE_TEST,
     'ByteBuffer.allocate(headerSize).order(order).putInt(1)', 'ByteBuffer.allocate(headerSize).order(ByteOrder.LITTLE_ENDIAN).putInt(1)'),
]

UNWIND_CONDITION_BOUNDARY_MUTANTS = [
    ('condition-allows-unapproved-fixed-pointers', "ghidradwarfforge/unwind/UnwindOptions.java", UNWIND_OPTIONS_TEST,
     'if (!fixedRelocatedPointers) throw', 'if (false) throw'),
    ('condition-allows-too-many-regions', "ghidradwarfforge/unwind/UnwindStackSeparation.java", "ghidradwarfforge.unwind.UnwindStackSeparationSmoke",
     'regions.size() > (splitAtZero ? 129 : 128)', 'false'),
    ('condition-allows-too-many-pointers', "ghidradwarfforge/unwind/UnwindStackSeparation.java", "ghidradwarfforge.unwind.UnwindStackSeparationSmoke",
     'fixedPointers.size() > 64', 'false'),
]

CODE_MAPPING_MUTANTS = [
    ('code-mapping-stops-at-ended-nested-load', "ghidradwarfforge/elf/ElfCodeBytes.java", "ghidradwarfforge.elf.ElfCodeBytesSmoke",
     'if (Long.compareUnsigned(candidate.end(), address) < 0) continue;', 'if (Long.compareUnsigned(candidate.end(), address) < 0) break;'),
    ('code-mapping-allows-writable-table', "ghidradwarfforge/elf/ElfCodeBytes.java", "ghidradwarfforge.elf.ElfCodeBytesSmoke",
     '(load.flags() & 2) != 0', 'false'),
]

VTABLE_ADMISSION_BOUNDARY_MUTANTS = [
    ('vtable-counts-tls-zero-fill-as-an-allocation', "ghidradwarfforge/elf/VtableSymbols.java", "ghidradwarfforge.elf.VtableSymbolsSmoke",
     'if (section.type == ElfImage.SHT_NOBITS && (section.flags & 0x400) != 0) continue;', ''),
    ('vtable-ignores-canonical-budget', "ghidradwarfforge/elf/VtableSymbols.java", "ghidradwarfforge.elf.VtableSymbolsSmoke",
     'classes.scopes().size() + tables.size() + model.globals().size()) > 16L * 1024 * 1024',
     'classes.scopes().size() + tables.size() + model.globals().size()) > 32L * 1024 * 1024'),
    ('vtable-ignores-allocation-budget', "ghidradwarfforge/elf/VtableSymbols.java", "ghidradwarfforge.elf.VtableSymbolsSmoke",
     '(long) allocations.size() * tables.size() > 16L * 1024 * 1024',
     '(long) allocations.size() * tables.size() > 32L * 1024 * 1024'),
]

COMPRESSION_ALIGNMENT_MUTANTS = [
    ('compression-allows-nonpower-alignment', "ghidradwarfforge/elf/DebugSectionCompression.java", "ghidradwarfforge.elf.DebugCompressionSmoke",
     '(plainAlignment & (plainAlignment - 1)) != 0', 'false'),
    ('compression-allows-oversized-alignment', "ghidradwarfforge/elf/DebugSectionCompression.java", "ghidradwarfforge.elf.DebugCompressionSmoke",
     'plainAlignment > 8', 'false'),
]

PREFIX_OBSERVATION_MUTANTS = [
    ('prefix-observation-accepts-incomplete-match', "ghidradwarfforge/elf/MatchedElfPrefix.java", "ghidradwarfforge.elf.MatchedElfPrefixSmoke",
     'comparedExtent != originalByteCount', 'false'),
    ('prefix-observation-accepts-wrong-difference', "ghidradwarfforge/elf/MatchedElfPrefix.java", "ghidradwarfforge.elf.MatchedElfPrefixSmoke",
     'firstDifferentOffset.getAsLong() != comparedExtent - 1', 'false'),
    ('prefix-observation-accepts-nonshorter-candidate', "ghidradwarfforge/elf/MatchedElfPrefix.java", "ghidradwarfforge.elf.MatchedElfPrefixSmoke",
     'candidateByteCount >= originalByteCount', 'false'),
]

SYMBOL_LOCATION_MODEL_MUTANTS = [
    ('register-model-allows-partial-byte-piece', DWARF_REGISTERS, "ghidradwarfforge.locations.VariableStorageSmoke",
     'lowBytePieceBits % Byte.SIZE != 0', 'false'),
    ('function-symbol-accepts-empty-extent', "ghidradwarfforge/elf/ElfLocalFunctionSymbol.java", "ghidradwarfforge.elf.LocalSymbolMergeSmoke",
     '!UnsignedAddress.fitsObject(value, size, Long.BYTES)', '(size != 0 && !UnsignedAddress.fitsObject(value, size, Long.BYTES))'),
    ('mapping-symbol-accepts-negative-address', "ghidradwarfforge/elf/ElfLocalMappingSymbol.java", "ghidradwarfforge.elf.LocalSymbolMergeSmoke",
     'value < 0', 'false'),
    ('object-model-accepts-zero-section', "ghidradwarfforge/elf/ElfLocalObjectSymbol.java", "ghidradwarfforge.elf.LocalSymbolMergeSmoke",
     'sectionIndex <= 0', 'sectionIndex < 0'),
    ('mode-cue-accepts-overflow', "ghidradwarfforge/elf/ElfFunctionModeCue.java", "ghidradwarfforge.elf.Arm32ModeSymbolsSmoke",
     'size > Long.MAX_VALUE - address', 'false'),
    ('location-expression-accepts-wide-opcode', "ghidradwarfforge/dwarf/DwarfLocationExpression.java", "ghidradwarfforge.locations.VariableStorageSmoke",
     'opcode > 0xff', 'opcode > 0x100'),
    ('location-expression-exposes-mutable-operations', "ghidradwarfforge/dwarf/DwarfLocationExpression.java", "ghidradwarfforge.locations.VariableStorageSmoke",
     'operations = List.copyOf(operations);', 'operations = operations;'),
]

SOURCE_FRAME_BOUNDARY_MUTANTS = [
    ('frame-plan-rejects-exact-register-count', "ghidradwarfforge/unwind/CallFramePlan.java", "ghidradwarfforge.unwind.CallFrameEncoderSmoke",
     'rules.size() > MAX_REGISTERS', 'rules.size() >= MAX_REGISTERS'),
    ('frame-plan-rejects-exact-row-count', "ghidradwarfforge/unwind/CallFramePlan.java", "ghidradwarfforge.unwind.CallFrameEncoderSmoke",
     'rows.size() > MAX_ROWS_PER_FRAME', 'rows.size() >= MAX_ROWS_PER_FRAME'),
    ('frame-plan-rejects-exact-frame-count', "ghidradwarfforge/unwind/CallFramePlan.java", "ghidradwarfforge.unwind.CallFrameEncoderSmoke",
     'frames.size() > MAX_FRAMES', 'frames.size() >= MAX_FRAMES'),
    ('partition-accepts-reversed-function', "ghidradwarfforge/source/SourcePartitionPlan.java", "ghidradwarfforge.source.SourcePartitionSmoke",
     'function.endLine() < function.startLine()', 'false'),
    ('partition-accepts-outside-function', "ghidradwarfforge/source/SourcePartitionPlan.java", "ghidradwarfforge.source.SourcePartitionSmoke",
     'function.endLine() > count', 'false'),
    ('partition-exposes-mutable-bytes', "ghidradwarfforge/source/SourcePartitionPlan.java", "ghidradwarfforge.source.SourcePartitionSmoke",
     'return utf8.clone();', 'return utf8;'),
    ('partition-ignores-source-digest', "ghidradwarfforge/source/SourcePartitionPlan.java", "ghidradwarfforge.source.SourcePartitionSmoke",
     '!sourceSha256.equals(digest(source.utf8()))', 'false'),
]

RELOCATION_PROFILE_MUTANTS = [
    ('relocation-profile-accepts-elf32', "ghidradwarfforge/targets/UnwindRelocationProfile.java", "ghidradwarfforge.elf.ElfRuntimeRelocationsSmoke",
     '!image.is64Bit()', 'false'),
    ('relocation-profile-ignores-abi-version', "ghidradwarfforge/targets/UnwindRelocationProfile.java", "ghidradwarfforge.elf.ElfRuntimeRelocationsSmoke",
     'header[8] != 0', 'false'),
    ('relocation-profile-allows-unknown-flags', "ghidradwarfforge/targets/UnwindRelocationProfile.java", "ghidradwarfforge.elf.ElfRuntimeRelocationsSmoke",
     '~0x1fL', '~0x3fL'),
    ('relocation-profile-allows-unreviewed-loader-mode', "ghidradwarfforge/targets/UnwindRelocationProfile.java", "ghidradwarfforge.elf.ElfRuntimeRelocationsSmoke",
     '~0x0800088bL', '~0x0800088fL'),
]

POLICY_ALIAS_MUTANTS = [
    ('frame-policy-rejects-exact-count', "ghidradwarfforge/unwind/UnwindFrameRows.java", "ghidradwarfforge.unwind.UnwindFrameRowsSmoke",
     'registers.size() > CallFramePlan.MAX_REGISTERS', 'registers.size() >= CallFramePlan.MAX_REGISTERS'),
    ('frame-policy-accepts-temporary', "ghidradwarfforge/unwind/UnwindFrameRows.java", "ghidradwarfforge.unwind.UnwindFrameRowsSmoke",
     'item.getValue().bank() != Bank.REGISTER', 'false'),
    ('frame-policy-accepts-width-mismatch', "ghidradwarfforge/unwind/UnwindFrameRows.java", "ghidradwarfforge.unwind.UnwindFrameRowsSmoke",
     'item.getValue().bytes() != registers.get(stack).bytes()', 'false'),
    ('frame-policy-aliases-stack-counter', "ghidradwarfforge/unwind/UnwindFrameRows.java", "ghidradwarfforge.unwind.UnwindFrameRowsSmoke",
     'stack == counter', 'false'),
    ('alias-ignores-utf8-budget', "ghidradwarfforge/elf/ElfFunctionAlias.java", "ghidradwarfforge.elf.FunctionAliasSymbolsSmoke",
     'name.getBytes(StandardCharsets.UTF_8).length > 65536', 'false'),
    ('alias-rejects-exact-range-count', "ghidradwarfforge/elf/ElfFunctionAlias.java", "ghidradwarfforge.elf.FunctionAliasSymbolsSmoke",
     'ranges.size() > 65536', 'ranges.size() >= 65536'),
    ('alias-retains-uppercase-hash', "ghidradwarfforge/elf/ElfFunctionAlias.java", "ghidradwarfforge.elf.FunctionAliasSymbolsSmoke",
     'codeSha256 = codeSha256.toLowerCase(Locale.ROOT);', 'codeSha256 = codeSha256;'),
    ('alias-retains-mutable-body', "ghidradwarfforge/elf/ElfFunctionAlias.java", "ghidradwarfforge.elf.FunctionAliasSymbolsSmoke",
     'ranges = List.copyOf(ranges);', 'ranges = ranges;'),
]

FUNCTION_MODEL_MUTANTS = [
    ('function-model-aliases-body', "ghidradwarfforge/model/FunctionSymbol.java", FUNCTION_MODEL_TEST,
     'ranges = List.copyOf(ranges);', 'ranges = ranges;'),
    ('function-model-aliases-namespace', "ghidradwarfforge/model/FunctionSymbol.java", FUNCTION_MODEL_TEST,
     'namespacePath = List.copyOf(namespacePath);', 'namespacePath = namespacePath;'),
    ('function-model-accepts-overlap', "ghidradwarfforge/model/FunctionSymbol.java", FUNCTION_MODEL_TEST,
     'if (Long.compareUnsigned(range.address(), previousEnd) < 0)', 'if (false)'),
    ('function-model-exclusive-end-inclusive', "ghidradwarfforge/model/FunctionRange.java", FUNCTION_MODEL_TEST,
     'Long.compareUnsigned(candidate - address, size) < 0', 'Long.compareUnsigned(candidate - address, size) <= 0'),
]

# The nativeapi package is a compatibility facade over the internal model.
# Each fault makes it accept, describe or convert differently from that model.
NATIVEAPI_FACADE_MUTANTS = [
    ('nativeapi-facade-aliases-body', "ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java", COMPATIBILITY_FACADE_TEST,
     'ranges = List.copyOf(ranges);', 'ranges = ranges;'),
    ('nativeapi-facade-aliases-namespace', "ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java", COMPATIBILITY_FACADE_TEST,
     'namespacePath = internal(name, address, ranges, namespacePath).namespacePath();',
     'internal(name, address, ranges, namespacePath);'),
    ('nativeapi-facade-range-end-shifted', "ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java", COMPATIBILITY_FACADE_TEST,
     'return internal().endExclusive();', 'return internal().endExclusive() - 1;'),
    ('nativeapi-facade-result-drops-target', "ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java", COMPATIBILITY_FACADE_TEST,
     'return new ExportResult(DwarfTarget.of(result.target()), result.functionCount(),',
     'return new ExportResult(null, result.functionCount(),'),
    ('nativeapi-facade-request-drops-functions', "ghidradwarfforge/nativeapi/MinimalDwarfSidecarExporter.java", COMPATIBILITY_FACADE_TEST,
     'return new ghidradwarfforge.export.ExportRequest(FunctionSymbol.internal(functions),',
     'return new ghidradwarfforge.export.ExportRequest(List.of(),'),
    ('nativeapi-facade-target-skips-validation', "ghidradwarfforge/nativeapi/DwarfTarget.java", COMPATIBILITY_FACADE_TEST,
     'public DwarfTarget {\n        internal(name, addressBytes, littleEndian, ghidraProcessor);', 'public DwarfTarget {'),
    ('nativeapi-facade-constant-drift', "ghidradwarfforge/nativeapi/DwarfConstants.java", COMPATIBILITY_FACADE_TEST,
     'DW_TAG_SUBPROGRAM = ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBPROGRAM;',
     'DW_TAG_SUBPROGRAM = ghidradwarfforge.encoding.DwarfConstants.DW_TAG_SUBPROGRAM + 1;'),
]

INHERITANCE_BUDGET_MUTANTS = [
    ('inheritance-ignores-bit-offset', "ghidradwarfforge/GhidraInheritanceBindings.java", INHERITANCE_PHYSICAL_TEST,
     'out.writeInt(field.getBitOffset());', 'out.writeInt(0);'),
    ('inheritance-ignores-bit-width', "ghidradwarfforge/GhidraInheritanceBindings.java", INHERITANCE_PHYSICAL_TEST,
     'out.writeInt(field.getBitSize());', 'out.writeInt(3);'),
    ('inheritance-ignores-alias-base', "ghidradwarfforge/GhidraInheritanceBindings.java", INHERITANCE_PHYSICAL_TEST,
     'else if (type instanceof TypeDef alias) queue.add(alias.getBaseDataType());', 'else if (type instanceof TypeDef alias) { }'),
    ('inheritance-ignores-pointer-target', "ghidradwarfforge/GhidraInheritanceBindings.java", INHERITANCE_PHYSICAL_TEST,
     'if (pointer.getDataType() != null) budget.identity(out, pointer.getDataType());', 'if (pointer.getDataType() != null) { }'),
    ('inheritance-rejects-exact-byte-cap', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     'length > MAX_BYTES - count', 'length >= MAX_BYTES - count'),
    ('inheritance-allows-extra-encoded-byte', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     'length > MAX_BYTES - count', 'length > MAX_BYTES - count + 1'),
    ('inheritance-trusts-base64-text-limit', "ghidradwarfforge/SavedEvidenceFormat.java", INHERITANCE_BUDGET_TEST,
     'checkSize(payload.length);', ''),
    ('inheritance-rejects-exact-layout-visits', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     '++budget.visits > 65536', '++budget.visits >= 65536'),
    ('inheritance-allows-extra-layout-visit', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     '++budget.visits > 65536', '++budget.visits > 65537'),
    ('inheritance-rejects-exact-layout-graph', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     'visited.size() > MAX_RECORDS', 'visited.size() >= MAX_RECORDS'),
    ('inheritance-allows-extra-layout-node', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     'visited.size() > MAX_RECORDS', 'visited.size() > MAX_RECORDS + 1'),
    ('inheritance-skips-component-budget', INHERITANCE_BUDGET, INHERITANCE_BUDGET_TEST,
     'count < 0 || count > 65536 - budget.components', 'count < 0'),
]

OMISSION_AUTHORITY_MUTANTS = [
    ('allocation-omits-explicit-definition', CURATED_TYPES, OMISSION_AUTHORITY_TEST,
     'for (Parameter parameter : function.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    if (!parameter.isAutoParameter()) throw new IllegalStateException("Cannot omit an explicit parameter");', 'for (Parameter parameter : function.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    // fault: trust policy omission'),
    ('allocation-retains-hidden-definition', CURATED_TYPES, OMISSION_AUTHORITY_TEST,
     'for (Parameter parameter : function.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    ', 'for (Parameter parameter : function.getParameters()) {\n                if (false) {\n                    '),
    ('allocation-omits-explicit-declaration', CURATED_TYPES, OMISSION_AUTHORITY_TEST,
     'for (Parameter parameter : external.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    if (!parameter.isAutoParameter()) throw new IllegalStateException("Cannot omit an explicit parameter");', 'for (Parameter parameter : external.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    // fault: trust policy omission'),
    ('allocation-retains-hidden-declaration', CURATED_TYPES, OMISSION_AUTHORITY_TEST,
     'for (Parameter parameter : external.getParameters()) {\n                if (allocationResult.omittedAutomaticParameters().contains(parameter.getOrdinal())) {\n                    ', 'for (Parameter parameter : external.getParameters()) {\n                if (false) {\n                    '),
]

INTRA_RAW_MUTANTS = [
    ("intra-flow-rejects-exact-operation-cap", INTRA_RAW, INTRA_RAW_TEST,
     'operations.length > 4096', 'operations.length >= 4096'),
    ("intra-flow-trusts-wide-condition", INTRA_RAW, INTRA_RAW_TEST,
     'operation.getInput(1).getSize() != 1', 'operation.getInput(1).getSize() > 2'),
    ("intra-flow-dereferences-null-operation", INTRA_RAW, INTRA_RAW_TEST,
     'if (operation == null) return null;', 'if (false) return null;'),
    ("intra-flow-admits-self-branch", INTRA_RAW, INTRA_RAW_TEST,
     'distance <= 0', 'distance < 0'),
    ("intra-flow-invents-branchless-proof", INTRA_RAW, INTRA_RAW_TEST,
     'return branched ? targets : null;', 'return targets;'),
    ("intra-flow-uses-next-operation-base", INTRA_RAW, INTRA_RAW_TEST,
     'targets[index] = index + (int) distance;', 'targets[index] = index + 1 + (int) distance;'),
]

CUSTOM_SCALAR_MUTANTS = [
    ("custom-scalar-rejects-enums", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     'type instanceof Enum', 'false'),
    ("custom-scalar-rejects-pointers", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     'type instanceof Pointer', 'false'),
    ("custom-scalar-rejects-floating-types", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     'type instanceof AbstractFloatDataType', 'false'),
    ("custom-scalar-rejects-typedefs", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     'type = alias.getBaseDataType();', 'return false;'),
    ("custom-scalar-bypasses-type-classification", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     'if (!scalar(types[index], index == 0))', 'if (false)'),
    ("custom-scalar-trusts-unassigned-storage", CUSTOM_SCALAR, CUSTOM_SCALAR_TEST,
     '!normal.isValid() || !actual.isValid() ||', 'false ||'),
]

FRAME_DISCOVERY_MUTANTS = [
    ("frame-discovery-rejects-exact-record-cap", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     '++records <= MAX_RECORDS', '++records < MAX_RECORDS'),
    ("frame-discovery-allows-extra-record", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     '++records <= MAX_RECORDS', '++records <= MAX_RECORDS + 1'),
    ("frame-discovery-accepts-equal-pcs", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     'Long.compareUnsigned(initialLocation, lastPc) > 0', 'Long.compareUnsigned(initialLocation, lastPc) >= 0'),
    ("frame-discovery-trusts-short-v4-cie", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     'version != 4 || length >= 11', 'version != 4 || length >= 10'),
    ("frame-discovery-drops-version-three", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     'version == 1 || version == 3 || version == 4', 'version == 1 || version == 4'),
    ("frame-discovery-shifts-initial-pc", FRAME_DISCOVERY, FRAME_DISCOVERY_TEST,
     'initialLocations.put(fde, initialLocation)', 'initialLocations.put(fde, initialLocation + 1)'),
]

RELOCATED_POINTER_MUTANTS = [
    ("relative-pointer-rejects-exact-candidate-cap", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     'result.size() <= 64', 'result.size() < 64'),
    ("relative-pointer-keeps-record-order", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     'result.sort((left, right) -> Long.compareUnsigned(left.address(), right.address()));', '/* incorrect record order */'),
    ("relative-pointer-hashes-invented-bytes", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     'sha256(bytes.array())', 'sha256(new byte[width])'),
    ("relative-pointer-trusts-duplicate-relro", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     'protections != 1', 'protections == 0'),
    ("relative-pointer-trusts-ambiguous-target", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     'targets != 1', 'targets == 0'),
    ("relative-pointer-trusts-write-only-slot", RELOCATED_POINTER, RELOCATED_POINTER_TEST,
     '(segment.flags & 6) == 6', '(segment.flags & 2) == 2'),
]

FIRMWARE_CAPTURE_MUTANTS = [
    ("firmware-capture-ignores-final-input-change", FIRMWARE_CAPTURE, FIRMWARE_CAPTURE_TEST,
     'if (!digests.get(binding.id()).equals(FileDigests.read(binding.path(), monitor::isCancelled)))',
     'if (!digests.get(binding.id()).equals(FileDigests.read(binding.path(), monitor::isCancelled)) && false)'),
    ("firmware-capture-ignores-program-change", FIRMWARE_CAPTURE, FIRMWARE_CAPTURE_TEST,
     'program.getModificationNumber() != modification', 'program.getModificationNumber() < modification'),
    ("firmware-capture-drops-import-file-offset", FIRMWARE_CAPTURE, FIRMWARE_CAPTURE_TEST,
     'Math.addExact(bytes.getFileOffset(), offset)', 'offset'),
    ("firmware-capture-trusts-modified-analysis-bytes", FIRMWARE_CAPTURE, FIRMWARE_CAPTURE_TEST,
     '!Arrays.equals(original, 0, count, current, 0, count)', 'false'),
]

ARM_HFA_MUTANTS = [
    ("arm-hfa-premature-correction", ARM_HFA, ARM_HFA_TEST,
     'messages.add("Expanded computed HFA', 'report.accept("Expanded computed HFA'),
    ("arm-hfa-rejects-exact-type-budget", ARM_HFA, ARM_HFA_TEST,
     '--budget[0] < 0', '--budget[0] <= 0'),
    ("arm-hfa-ignores-type-budget", ARM_HFA, ARM_HFA_TEST,
     '--budget[0] < 0', 'false'),
    ("arm-hfa-rejects-exact-parameter-cap", ARM_HFA, ARM_HFA_TEST,
     'parameters.length > 4096', 'parameters.length >= 4096'),
    ("arm-hfa-includes-hidden-parameter", ARM_HFA, ARM_HFA_TEST,
     'if (!parameter.isAutoParameter()) signature.add', 'if (true) signature.add'),
    ("arm-hfa-trusts-unaudited-compiler", ARM_HFA, ARM_HFA_TEST,
     '!program.getCompilerSpec().getCompilerSpecID().toString().equals("default") ||', 'false ||'),
    ("arm-hfa-reverses-big-endian-pieces", ARM_HFA, ARM_HFA_TEST,
     'big ? pieces : pieces.reversed()', 'pieces.reversed()'),
]

ARM_COMPOSITE_MUTANTS = [
    ("arm-composite-premature-correction", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     'messages.add("Normalized computed aggregate', 'report.accept("Normalized computed aggregate'),
    ("arm-composite-trusts-unaudited-compiler", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     '!program.getCompilerSpec().getCompilerSpecID().toString().equals("default") ||', 'false ||'),
    ("arm-composite-trusts-invalid-eabi", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     '!Arm32CallAbi.observe(image, monitor::isCancelled).valid()', 'false'),
    ("arm-composite-rejects-exact-parameter-cap", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     'parameters.length > 4096', 'parameters.length >= 4096'),
    ("arm-composite-includes-hidden-parameter", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     'if (!parameter.isAutoParameter()) signature.add', 'if (true) signature.add'),
    ("arm-composite-retains-stack-padding", ARM_COMPOSITE, ARM_COMPOSITE_TEST,
     'stack.getAddress().subtract(padding)', 'stack.getAddress()'),
]

UNWIND_CAPTURE_MUTANTS = [
    ("unwind-capture-applies-fallthrough-write-on-both-edges", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "(opcode == PcodeOp.BRANCH || opcode == PcodeOp.CBRANCH) && index != operations.length - 1", "false"),
    ("unwind-capture-ignores-parsed-length", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "instruction.getLength() != instruction.getParsedLength()", "false"),
    ("unwind-capture-ignores-parsed-byte-count", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "bytes.length != instruction.getLength()", "false"),
    ("unwind-capture-ignores-short-memory-read", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "program.getMemory().getBytes(address, live) != live.length", "program.getMemory().getBytes(address, live) < 0"),
    ("unwind-capture-trusts-stale-decoded-bytes", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "!Arrays.equals(bytes, live)", "false"),
    ("unwind-capture-trusts-nonadjacent-fallthrough", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "!next.equals(instruction.getMaxAddress().next())", "false"),
    ("unwind-capture-trusts-thunk-body", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "function.isExternal() || function.isThunk() || body.isEmpty()", "function.isExternal() || body.isEmpty()"),
    ("unwind-capture-trusts-changed-body", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "if (!body.equals(function.getBody()))", "if (false)"),
    ("unwind-capture-rejects-exact-instruction-cap", UNWIND_CAPTURE, UNWIND_CAPTURE_TEST,
     "if (graph.size() > 65_536)", "if (graph.size() >= 65_536)"),
]

SECTIONLESS_MUTANTS = [
    ("dynamic-requires-gnu-interleaved-verneed", DYNAMIC, DYNAMIC_TEST,
     "next >= 16 && next <= bytes.limit() - cursor - 16L", "next >= auxiliary + 16 && next <= bytes.limit() - cursor - 16L"),
    ("sectionless-requires-gnu-interleaved-verneed", SECTIONLESS, SECTIONLESS_TEST,
     "long boundary = requirements ? ElfImage.MAX_TABLE_BYTES : nextHeader;", "long boundary = nextHeader;"),
    ("sectionless-trusts-mismatched-named-width", SECTIONLESS, SECTIONLESS_TEST,
     "section.entrySize == width &&", "true &&"),
    ("sectionless-trusts-compressed-named-records", SECTIONLESS, SECTIONLESS_TEST,
     "(section.flags & 0x802) == 2", "(section.flags & 2) == 2"),
    ("sectionless-ignores-named-file-mapping", SECTIONLESS, SECTIONLESS_TEST,
     "reader.locate(section.address, section.size) == section.offset", "true"),
    ("sectionless-rejects-exact-named-record-cap", SECTIONLESS, SECTIONLESS_TEST,
     "section.size / width <= MAX_SYMBOLS", "section.size / width < MAX_SYMBOLS"),
    ("sectionless-trusts-conflicting-count-sources", SECTIONLESS, SECTIONLESS_TEST,
     'require(count == observed, "PT_DYNAMIC symbol count sources disagree");',
     'require(true, "PT_DYNAMIC symbol count sources disagree");'),
    ("sectionless-sign-extends-relocation-size", SECTIONLESS, SECTIONLESS_TEST,
     "Integer.toUnsignedLong(data.getInt(at + 8))", "(long) data.getInt(at + 8)"),
    ("sectionless-accepts-empty-sysv-buckets", SECTIONLESS, SECTIONLESS_TEST,
     "buckets > 0 && buckets <= MAX_SYMBOLS", "buckets >= 0 && buckets <= MAX_SYMBOLS"),
    ("sectionless-loses-zero-sized-end-marker", SECTIONLESS, SECTIONLESS_TEST,
     "if (selected == 0 && size == 0)", "if (false)"),
]

DYNAMIC_MUTANTS = [
    ("dynamic-name-allows-extra-byte", DYNAMIC, DYNAMIC_TEST,
     "++end - start <= ElfImage.MAX_NAME_BYTES", "++end - start <= ElfImage.MAX_NAME_BYTES + 1"),
    ("dynamic-name-forgets-aggregate", DYNAMIC, DYNAMIC_TEST,
     "(total += end - start)", "(total = end - start)"),
    ("dynamic-name-forgets-version-separator", DYNAMIC, DYNAMIC_TEST,
     "(long) name.length + separator + versionName.length <= ElfImage.MAX_NAME_BYTES",
     "(long) name.length + versionName.length <= ElfImage.MAX_NAME_BYTES"),
    ("dynamic-name-omits-scan-cancellation", DYNAMIC, DYNAMIC_TEST,
     "if ((end & 1023) == 0)", "if (false)"),
    ("dynamic-requalifies-absolute-version-node", DYNAMIC, DYNAMIC_TEST,
     "if (section == 0xfff1 && value == 0 && Arrays.equals(name, versionName))", "if (false)"),
    ("dynamic-duplicates-qualified-name", DYNAMIC, DYNAMIC_TEST,
     "Integer position = appended.get(key);", "Integer position = null;"),
    ("dynamic-accepts-versioned-null-symbol", DYNAMIC, DYNAMIC_TEST,
     'require(version == 0, "dynamic null symbol has a version");',
     'require(true, "dynamic null symbol has a version");'),
    ("dynamic-accepts-unexpected-extended-index", DYNAMIC, DYNAMIC_TEST,
     'escaped < input.sectionCount() : escaped == 0', 'escaped < input.sectionCount() : true'),
    ("dynamic-accepts-duplicate-version-table", DYNAMIC, DYNAMIC_TEST,
     'require(versionSection == null && section.size == count * 2L',
     'require(true && section.size == count * 2L'),
]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(argv):
    start = time.monotonic()
    result = subprocess.run(list(map(str, argv)), text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=40, check=False)
    if len(result.stdout.encode()) > 32768:
        raise RuntimeError("unexpectedly large mutation diagnostic")
    return result, round(time.monotonic() - start, 3)


def verify_outcome(label, run, mutant, oracle=None, junit=False):
    """Only a behavioral assertion detects a fault; setup and oracle I/O failures do not."""
    outputs = [run] + ([] if oracle is None else [oracle])
    if any(word in result.stdout for result in outputs
           for word in ("ClassNotFoundException", "NoClassDefFoundError", "LinkageError")):
        raise AssertionError(f"{label}: class-loading failure is not a behavioral detection")
    if junit:
        return verify_junit_outcome(label, run, mutant)
    if mutant:
        if run.returncode != 0 and "java.lang.AssertionError:" in run.stdout and oracle is None:
            return "java-assertion"
        if (run.returncode == 0 and oracle is not None and oracle.returncode != 0
                and re.search(r"(?m)^AssertionError(?::|$)", oracle.stdout)
                and "missing boundary/random profiles" not in oracle.stdout):
            return "independent-dwarf-oracle-assertion"
        raise AssertionError(f"{label}: no behavioral assertion detected mutation\n" +
                             "\n".join(result.stdout for result in outputs))
    if run.returncode != 0 or "=PASS" not in run.stdout:
        raise AssertionError(f"{label}: unchanged-source baseline failed\n{run.stdout}")
    if oracle is not None and (oracle.returncode != 0 or "call-value-dwarf-vm=PASS" not in oracle.stdout):
        raise AssertionError(f"{label}: independent DWARF baseline failed\n{oracle.stdout}")
    return "baseline-pass"


def verify_junit_outcome(label, run, mutant):
    """A JUnit test detects a fault only by failing an assertion; a crash or an empty run does not."""
    tests = {kind: int(count) for count, kind in
             re.findall(r"\[\s*(\d+) tests (successful|failed|aborted|skipped)\s*\]", run.stdout)}
    if set(tests) != {"successful", "failed", "aborted", "skipped"}:
        raise AssertionError(f"{label}: JUnit summary missing\n{run.stdout}")
    failures = re.findall(r"(?m)^\s+=> ([\w.$]+)(?::|$)", run.stdout)
    if mutant:
        if (run.returncode != 0 and tests["failed"] > 0 and
                any(name in ("java.lang.AssertionError", "org.opentest4j.AssertionFailedError") for name in failures)):
            return "junit-assertion"
        raise AssertionError(f"{label}: no JUnit assertion detected mutation\n{run.stdout}")
    if run.returncode != 0 or tests["successful"] == 0 or tests["failed"] or tests["aborted"] or tests["skipped"]:
        raise AssertionError(f"{label}: unchanged-source JUnit baseline failed\n{run.stdout}")
    return "baseline-pass"


ZERO_LENGTH_GRAPH = "ghidradwarfforge/types/TypeGraph.java"
ZERO_LENGTH_GRAPH_TEST = "ghidradwarfforge.types.TypeGraphSmoke"
ZERO_LENGTH_DIES = "ghidradwarfforge/dwarf/DwarfTypeDies.java"
ZERO_LENGTH_MUTANTS = [
    ("zero-length-arrays-take-ghidras-byte", DATA_TYPES, TYPE_IDENTITY_TEST,
     "return new ArrayType(key, name, size(type),", "return new ArrayType(key, name, type.getLength(),"),
    ("zero-length-typedefs-take-ghidras-byte", DATA_TYPES, TYPE_IDENTITY_TEST,
     "return new TypedefType(key, name, size(type),", "return new TypedefType(key, name, type.getLength(),"),
    ("zero-length-qualified-types-take-ghidras-byte", DATA_TYPES, TYPE_IDENTITY_TEST,
     "size(type), qualifiers, base));", "type.getLength(), qualifiers, base));"),
    ("zero-length-aggregates-take-ghidras-byte", DATA_TYPES, TYPE_IDENTITY_TEST,
     "size(composite), kind, members,", "composite.getLength(), kind, members,"),
    ("zero-length-size-ignores-zero-length-types", DATA_TYPES, TYPE_IDENTITY_TEST,
     "if (type.isZeroLength() || type.isNotYetDefined()) {", "if (type.isNotYetDefined()) {"),
    ("zero-length-undefined-structures-are-defined", DATA_TYPES, TYPE_IDENTITY_TEST,
     "kind, members, composite.isNotYetDefined());", "kind, members, false);"),
    ("zero-length-declarations-keep-sizes", ZERO_LENGTH_GRAPH, ZERO_LENGTH_GRAPH_TEST,
     "if (declaration && (byteSize != 0 || !members.isEmpty())) {", "if (false) {"),
    ("zero-length-declarations-look-defined-in-dwarf", ZERO_LENGTH_DIES, UNIT_TEST,
     "if (aggregate.declaration()) {", "if (false) {"),
    ("zero-length-pdb-declarations-keep-sizes", PDB_TYPES, PDB_TYPES_TEST,
     "if (declaration && (size != 0 || !members.isEmpty())) {", "if (false) {"),
    ("zero-length-pdb-declarations-are-defined", PDB_TABLE, PDB_TYPES_TEST,
     "case PdbTypes.Aggregate aggregate when aggregate.declaration() -> reference(key);", ""),
    ("zero-length-pdb-mapper-defines-declarations", PDB_MAPPER, PDB_MAPPER_TEST,
     "                aggregate.declaration());", "                false);"),
    ("zero-length-class-without-layout-is-defined", "ghidradwarfforge/pdbmodel/PdbClassLayouts.java",
     JUNIT + "ghidradwarfforge.pdbmodel.PdbClassLayoutsTest",
     "null, aggregate.declaration());", "null, false);"),
    ("zero-length-class-with-layout-is-defined", "ghidradwarfforge/pdbmodel/PdbClassLayouts.java",
     JUNIT + "ghidradwarfforge.pdbmodel.PdbClassLayoutsTest",
     "cxx,\n            aggregate.declaration());", "cxx,\n            false);"),
]
PE_CLASS_HIERARCHY = "ghidradwarfforge/targets/MsvcClassHierarchy.java"
PE_CLASS_HIERARCHY_TEST = JUNIT + "ghidradwarfforge.targets.MsvcClassHierarchyTest"
PE_CLASS_LAYOUT = "ghidradwarfforge/pdbmodel/PdbClassLayouts.java"
PE_CLASS_METHOD = "ghidradwarfforge/pdbmodel/PdbMemberFunctions.java"
PE_CLASS_LAYOUT_TEST = JUNIT + "ghidradwarfforge.pdbmodel.PdbClassLayoutsTest"
PE_CLASS_RECEIVER = "ghidradwarfforge/types/ClassScopeModel.java"
PE_CLASS_METHOD_TEST = JUNIT + "ghidradwarfforge.pdbmodel.PdbMemberFunctionsTest"
PE_NAMED_EXPORT = "ghidradwarfforge/pe/PeExportNames.java"
PE_NAMED_EXPORT_TEST = JUNIT + "ghidradwarfforge.pe.PeExportNamesTest"
PE_IMAGE_STORES = "ghidradwarfforge/targets/WindowsImageStores.java"
PE_IMAGE_STORES_TEST = JUNIT + "ghidradwarfforge.targets.WindowsImageStoresTest"
PE_CLASS_PIPELINE_MUTANTS = [
    ("pe-class-misses-rip-instruction-end", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     "instructionRva + bytes.length + displacement", "instructionRva + displacement"),
    ("pe-class-forgets-store-width", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     '(rex & 8) == 0 ? 4 : 8', '4'),
    ("pe-class-loses-page-sign", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     "immediate << 11 >> 11", "immediate"),
    ("pe-class-retains-clobbered-page", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     "pages.remove(operand);", "/* clobber ignored */"),
    ("pe-class-uses-unscaled-store-offset", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     "((word >>> 10) & 4095) * width", "((word >>> 10) & 4095)"),
    ("pe-class-keeps-page-across-unknown-instruction", PE_IMAGE_STORES, PE_IMAGE_STORES_TEST,
     "            clear();", "            /* unknown instruction ignored */"),
    ("pe-class-crossing-subtree", PE_CLASS_HIERARCHY, PE_CLASS_HIERARCHY_TEST,
     "end > open.peek().end()", "end > raw.size()"),
    ("pe-class-flattened-base", PE_CLASS_HIERARCHY, PE_CLASS_HIERARCHY_TEST,
     "open.isEmpty() ? -1 : open.peek().index()", "open.isEmpty() ? -1 : 0"),
    ("pe-class-misaligned-vbtable", PE_CLASS_HIERARCHY, PE_CLASS_HIERARCHY_TEST,
     "(descriptor.vbtableDisplacement() & 3) != 0", "false"),
    ("pe-class-accepts-virtual-root", PE_CLASS_HIERARCHY, PE_CLASS_HIERARCHY_TEST,
     "root.memberDisplacement() != 0 || root.virtual()", "root.memberDisplacement() != 0"),
    ("pe-class-publishes-hidden-base", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "(descriptor.attributes() & 0x0d) != 0", "false"),
    ("pe-class-uses-vbtable-bytes-as-slot", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "descriptor.vbtableDisplacement() / 4", "descriptor.vbtableDisplacement()"),
    ("pe-class-indirect-base-as-direct", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "new PdbTypes.VirtualBase(key, base.parent() != 0", "new PdbTypes.VirtualBase(key, false"),
    ("pe-class-base-inside-virtual-base-as-virtual", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "if (parent.virtual() && parent.vbptrDisplacement()", "if (false && parent.vbptrDisplacement()"),
    ("pe-class-merges-virtual-bases-by-pointer", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "parent.vbtableDisplacement() == descriptor.vbtableDisplacement()) continue;", "true) continue;"),
    ("pe-class-merges-virtual-bases-by-slot", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "parent.vbptrDisplacement() == descriptor.vbptrDisplacement() &&", ""),
    ("pe-class-keeps-named-base-member", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "filter(member -> bases.stream().noneMatch(", "filter(member -> !member.name().isEmpty() || bases.stream().noneMatch("),
    ("pe-class-drops-every-member-of-a-base-type", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "base.type().equals(member.type()) && base.offset() == member.offset()", "base.type().equals(member.type())"),
    ("pe-class-starts-base-at-end", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "descriptor.memberDisplacement() < aggregate.size()", "descriptor.memberDisplacement() <= aggregate.size()"),
    ("pe-class-starts-vbptr-at-end", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "descriptor.vbptrDisplacement() >= aggregate.size()", "descriptor.vbptrDisplacement() > aggregate.size()"),
    ("pe-class-invents-introduced-vfptr", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "slots > 0 && layout.bases().size() == 1", "slots > 0"),
    ("pe-class-retains-conflicting-rtti", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "conflicts.forEach(hierarchies::remove);", "conflicts.clear();"),
    ("pe-class-loses-type-namespace", PE_CLASS_LAYOUT, PE_CLASS_LAYOUT_TEST,
     "parent + \"::\" + scope.name()", "scope.name()"),
    ("pe-class-lists-this-as-argument", PE_CLASS_METHOD, PE_CLASS_LAYOUT_TEST,
     "!p.objectPointer() && !p.returnStorage()", "!p.returnStorage()"),
    ("pe-class-promotes-secondary-virtual-method", PE_CLASS_METHOD, PE_CLASS_LAYOUT_TEST,
     "filter(table -> table.objectOffset() == 0)", "filter(table -> table.objectOffset() >= 0)"),
    ("pe-class-removes-method-const", PE_CLASS_METHOD, PE_CLASS_LAYOUT_TEST,
     "new PdbTypes.Qualified(qualifiers, entry.isConst(),", "new PdbTypes.Qualified(qualifiers, false,"),
    ("pe-class-loses-method-access", PE_CLASS_METHOD, PE_CLASS_LAYOUT_TEST,
     "PdbTypes.Access.valueOf(entry.access().name())", "PdbTypes.Access.PUBLIC"),
    ("pe-class-accepts-foreign-receiver", PE_CLASS_RECEIVER, PE_CLASS_METHOD_TEST,
     "if (!object.key().equals(binding.type().key())) {", "if (false) {"),
    ("pe-class-refuses-aliased-receiver", PE_CLASS_RECEIVER, PE_CLASS_METHOD_TEST,
     "var object = unqualified(indirection.target(), types);", "var object = types.get(indirection.target().key());"),
    ("pe-class-retains-thiscall-on-unified-abi", PDB_MAPPER, PE_CLASS_LAYOUT_TEST,
     "!distinguishNamedConventions && convention == PdbTypes.CallingConvention.THISCALL", "false"),
    ("pe-class-removes-x86-thiscall", PDB_MAPPER, PE_CLASS_LAYOUT_TEST,
     "!distinguishNamedConventions && convention == PdbTypes.CallingConvention.THISCALL",
     "convention == PdbTypes.CallingConvention.THISCALL"),
    ("pe-export-indexes-name-order", PE_NAMED_EXPORT, PE_NAMED_EXPORT_TEST,
     "functionTable + 4 * ordinal", "functionTable + 4 * i"),
    ("pe-export-emits-forwarder", PE_NAMED_EXPORT, PE_NAMED_EXPORT_TEST,
     "rva == 0 || (rva >= directoryRva && rva - directoryRva < bytes.limit())", "rva == 0"),
    ("pe-export-overruns-ordinal-table", PE_NAMED_EXPORT, PE_NAMED_EXPORT_TEST,
     "ordinal >= functions", "ordinal > functions"),
    ("pe-export-ignores-cancel", PE_NAMED_EXPORT, PE_NAMED_EXPORT_TEST,
     "if (cancelled.getAsBoolean())", "if (false)"),
]


ELF_TARGET = "ghidradwarfforge/elf/DwarfTarget.java"
ELF_TARGET_BINDING_TEST = JUNIT + "ghidradwarfforge.elf.DwarfTargetBindingTest"
ELF_TARGET_BINDING_MUTANTS = [
    ("elf-target-forgets-abi-flags", ELF_TARGET, ELF_TARGET_BINDING_TEST,
     "image.machine(), image.flags(), image.osAbi()));", "image.machine(), 0, image.osAbi()));"),
    ("elf-target-forgets-os-abi", ELF_TARGET, ELF_TARGET_BINDING_TEST,
     "image.machine(), image.flags(), image.osAbi()));", "image.machine(), image.flags(), 0));"),
]


PE_TARGET_SCOPE_SOURCE = "ghidradwarfforge/output/PdbExportReport.java"
PE_EXPERIMENTAL_MUTANTS = [
    ("pe-scope-accepts-live-test-claim", PE_TARGET_SCOPE_SOURCE, PE_REPORT_TEST,
     "text(true).equals(STATIC_ONLY)", "!text(true).isEmpty()"),
    ("pe-scope-admits-unmarked-schema-eight", PE_TARGET_SCOPE_SOURCE, PE_REPORT_TEST,
     'schemaVersion >= SOURCE_SCHEMA && PeTarget.isExperimentalStatic(machine)) == hasScope, "experimental scope")',
     'schemaVersion >= SOURCE_SCHEMA && PeTarget.isExperimentalStatic(machine)) == hasScope || '
     'schemaVersion == EXPERIMENTAL_SCHEMA, "experimental scope")'),
    ("pe-scope-accepts-wrong-machine", PE_TARGET_SCOPE_SOURCE, PE_REPORT_TEST,
     'require(PeTarget.isExperimentalStatic(machine), "experimental machine")', 'require(machine > 0, "experimental machine")'),
    ("pe-scope-marks-a-live-profile-experimental", "ghidradwarfforge/pe/PeTarget.java", PE_REPORT_TEST,
     'new PeTarget(0xaa64, "aarch64", 8, "AARCH64")', 'new PeTarget(0xaa64, "aarch64", 8, "AARCH64", true)'),
    ("pe-scope-omits-superh", "ghidradwarfforge/pe/PeTarget.java", PE_REPORT_TEST,
     'new PeTarget(0x01a6, "sh4", 4, "SuperH4", true)', 'new PeTarget(0x01a6, "sh4", 4, "SuperH4")'),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--classes", type=Path, required=True)
    parser.add_argument("--tests", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ghidra", type=Path, help="also check project protection, records, unwind and analyst selections using Ghidra's API/Gson")
    parser.add_argument("--jna", type=Path, help="JNA JAR for publisher tests when running without --ghidra")
    parser.add_argument("--compiler-annotations", type=Path,
        help="compile-only Error Prone annotations for Ghidra's Gson: the jar support/ci/error-prone-annotations.sha256 pins")
    parser.add_argument("--portable-tests", type=Path, help="compiled portable JUnit tests, for junit: oracles")
    parser.add_argument("--junit", type=Path, help="JUnit Platform console launcher JAR, for junit: oracles")
    parser.add_argument("--only", action="append", help="run an exact mutation label and its baseline; repeatable")
    args = parser.parse_args()
    classes, tests, output = args.classes.resolve(), args.tests.resolve(), args.output.resolve()
    if not classes.is_dir() or not tests.is_dir():
        raise ValueError("compiled production and test directories are required")
    output.mkdir(parents=True, exist_ok=False)
    java, javac = args.java_home.resolve() / "bin/java", args.java_home.resolve() / "bin/javac"
    mutants = (
        COMPRESSION_ALIGNMENT_MUTANTS + VTABLE_ADMISSION_BOUNDARY_MUTANTS +
        PREFIX_OBSERVATION_MUTANTS + SOURCE_CONTAINER_MUTANTS + UNWIND_CONDITION_BOUNDARY_MUTANTS +
        CODE_MAPPING_MUTANTS + SYMBOL_LOCATION_MODEL_MUTANTS + SOURCE_FRAME_BOUNDARY_MUTANTS +
        RELOCATION_PROFILE_MUTANTS + POLICY_ALIAS_MUTANTS + UNWIND_CALL_MEMORY_MUTANTS +
        UNWIND_MEMORY_MUTANTS + UNWIND_ARITHMETIC_MUTANTS + FRAME_APPEND_MUTANTS +
        FIRMWARE_TARGET_MUTANTS + FIRMWARE_MAP_MUTANTS + MIPS_AGGREGATE_MUTANTS +
        MIPS_SIGNATURE_MUTANTS + ARM_SIGNATURE_MUTANTS + SOURCE_DISPOSITION_MUTANTS +
        FRAME_DISCOVERY_MUTANTS + RELOCATED_POINTER_MUTANTS + NATIVEAPI_FACADE_MUTANTS +
        PDB_WRITER_MUTANTS + MUTANTS + ALLOCATION_CHANGE_MUTANTS + ALLOCATION_BOUNDARY_MUTANTS +
        ELF_READER_MUTANTS + DWARF_INPUT_MUTANTS + GDB_COMPANION_MUTANTS +
        RUNTIME_RELOCATION_MUTANTS + RELOCATION_EFFECTS_MUTANTS + REGISTER_MAP_MUTANTS +
        PROGRAM_TYPE_MUTANTS + LEXICAL_SCOPE_MUTANTS + CLASS_EVIDENCE_MUTANTS +
        SECTIONLESS_MUTANTS + DYNAMIC_MUTANTS + FRAME_REREAD_MUTANTS + ORIGINAL_OBJECT_MUTANTS +
        FRAME_RANGE_MUTANTS + DWARF_CHECKER_BOUNDS_MUTANTS + PUBLICATION_TIME_MUTANTS +
        ARM_MAPPING_MUTANTS + (RECOVERY_CONTRACT_MUTANTS + FUNCTION_EXTRACTION_MUTANTS +
        REGISTER_SLICE_MUTANTS + DIRECT_CALL_SHAPE_MUTANTS + MMIO_PROFILE_MUTANTS +
        CONDITIONAL_EFFECT_MUTANTS + ANNOTATION_COMPOSITION_MUTANTS + DELAY_CONTRACT_MUTANTS +
        COPY_CHAIN_IDENTITY_MUTANTS + TRUNCATED_AFFINE_MUTANTS + REGISTER_CONTROL_MUTANTS +
        FORMATTER_SELECTION_MUTANTS + REPORT_INVENTORY_MUTANTS + FIRMWARE_INPUT_MUTANTS +
        LEXICAL_RECORD_MUTANTS + STATIC_RECORD_MUTANTS + STACK_TRANSFER_MUTANTS +
        ARM_ABI_METADATA_MUTANTS + UNWIND_PROFILE_METADATA_MUTANTS + FUNCTION_MODEL_MUTANTS +
        INHERITANCE_BUDGET_MUTANTS + OMISSION_AUTHORITY_MUTANTS + INTRA_RAW_MUTANTS +
        CUSTOM_SCALAR_MUTANTS + FIRMWARE_CAPTURE_MUTANTS + CORTEX_M_CODE_MUTANTS +
        ARM_HFA_MUTANTS + ARM_COMPOSITE_MUTANTS + UNWIND_CAPTURE_MUTANTS +
        STORAGE_REFINEMENT_MUTANTS + REPORT_LEXICAL_MUTANTS + PROJECT_MUTANTS +
        UNWIND_REPORT_MUTANTS + MMIO_MUTANTS + CXX_SELECTION_MUTANTS + SOURCE_FILES_MUTANTS +
        REPORT_CLAIMS_MUTANTS + REPORT_SIZE_MUTANTS + LOCAL_MAPPING_MUTANTS + MIPS_ALLOCATION_MUTANTS +
        STACK_FLOW_MUTANTS + VTABLE_BINDING_MUTANTS + STATIC_RECOVERY_MUTANTS +
        BOUNDED_SWITCH_MUTANTS + ARM_MODE_INVENTORY_MUTANTS + CURATED_TYPE_MUTANTS +
        CALL_MEMORY_MUTANTS + CALL_PARAMETERS_MUTANTS + CXX_PROFILE_MUTANTS + CALL_VALUE_MUTANTS +
        I386_ALLOCATION_MUTANTS + AARCH64_ALLOCATION_MUTANTS + MERGED_LIFETIME_MUTANTS +
        STACK_CARRIER_MUTANTS + STACK_LOCAL_MUTANTS + REGISTER_PROFILE_MUTANTS +
        DYNAMIC_STORAGE_MUTANTS + CALL_EVIDENCE_MUTANTS + ALLOCATION_OVERRIDE_MUTANTS +
        CLOSED_FLOW_MUTANTS + COMPOSITE_FLOW_MUTANTS + MIXED_PREFIX_MUTANTS + REPORT_TEXT_MUTANTS +
        STACK_SPILL_MUTANTS + TRUNCATED_DEPTH_MUTANTS + FUNCTION_ALIAS_BUDGET_MUTANTS +
        DECOMPILER_SHARED_READ_MUTANTS + LOCAL_OWNERSHIP_MUTANTS if args.ghidra else []))
    if args.portable_tests and args.junit:
        mutants += SUSPENDED_CALLER_MUTANTS + ELF_TARGET_BINDING_MUTANTS + PE_EXPERIMENTAL_MUTANTS + PE_CLASS_PIPELINE_MUTANTS + PE_MACHINE_PIPELINE_MUTANTS + PE_LOCATION_MUTANTS + PE_LINE_MUTANTS + PE_TYPE_LINK_MUTANTS + PE_NAMES_MUTANTS + PE_BACKEND_MUTANTS + PE_IMAGE_MUTANTS + PE_CONTEXT_MUTANTS + REGISTER_RESOLUTION_MUTANTS
        if args.ghidra:
            mutants += PE_REPORT_MUTANTS + RELEASE_VERSION_MUTANTS + WINDOWS_X64_ABI_MUTANTS + PUBLICATION_HOST_MUTANTS
    if args.ghidra and args.portable_tests and args.junit:
        mutants += ZERO_LENGTH_MUTANTS
    if args.only:
        selected = set(args.only)
        unknown = selected - {row[0] for row in mutants}
        if unknown:
            parser.error("unknown or unavailable mutation labels: " + ", ".join(sorted(unknown)))
        mutants = [row for row in mutants if row[0] in selected]
    if any(row[2].startswith(JUNIT) for row in mutants) and not (args.portable_tests and args.junit):
        parser.error("JUnit mutation oracles require --portable-tests and --junit")
    dependencies = sorted(args.ghidra.resolve().glob("Ghidra/**/lib/*.jar")) if args.ghidra else []
    if args.ghidra and not dependencies:
        raise ValueError("Ghidra installation libraries are required")
    jna = args.jna or next((jar for jar in dependencies if jar.name == "jna-5.14.0.jar"), None)
    if any(source == PUBLISH for _, source, *_ in mutants) and (jna is None or not jna.is_file()):
        parser.error("publisher mutation checks require --ghidra or --jna")
    sources = {row[1]: REPO / "src/main/java" / row[1] for row in mutants}
    original = {name: path.read_text() for name, path in sources.items()}
    hashes = {name: digest(path) for name, path in sources.items()}
    for label, name, _, before, _ in mutants:
        if original[name].count(before) != 1:
            raise AssertionError(f"{label}: mutation anchor is not unique; review source change")
    results = []
    peak = 0
    started = time.monotonic()

    def check(label, name, test, source, mutant):
        nonlocal peak
        with tempfile.TemporaryDirectory(prefix="classes-", dir=output) as temporary:
            root = Path(temporary)
            path = root / name
            path.parent.mkdir(parents=True)
            path.write_text(source)
            # The production publisher's private exception is never serialized;
            # its existing missing serialVersionUID is unrelated to these mutants.
            selected_dependencies = dependencies if test in (RECOVERY_CONTRACT_TEST, FUNCTION_ALIASES_TEST, DECOMPILER_SHARED_READS_TEST, FUNCTION_EXTRACTION_TEST, REGISTER_SLICE_TEST, DIRECT_CALL_SHAPE_TEST, MMIO_PROFILE_TEST, ANNOTATION_COMPOSITION_TEST, UNWIND_PROFILE_METADATA_TEST, FUNCTION_MODEL_TEST, DELAY_CONTRACT_TEST,COPY_CHAIN_IDENTITY_TEST,
                TRUNCATED_AFFINE_TEST,
                REGISTER_CONTROL_TEST,
                FORMATTER_SELECTION_TEST,


                REPORT_INVENTORY_TEST, PE_REPORT_TEST, RELEASE_VERSION_TEST, PE_PLAN_TEST, PE_VARIABLE_TEST, PE_FRAME_TEST, PE_CONVENTION_TEST,
                PUBLICATION_HOST_TEST, PUBLICATION_ACCESS_TEST, EXPORT_HOST_TEST,
                FIRMWARE_INPUT_TEST,
                STACK_TRANSFER_TEST, ARM_ABI_METADATA_TEST, INHERITANCE_BUDGET_TEST, INHERITANCE_PHYSICAL_TEST, OMISSION_AUTHORITY_TEST, INTRA_RAW_TEST, CUSTOM_SCALAR_TEST, FIRMWARE_CAPTURE_TEST, CORTEX_M_CODE_TEST, ARM_HFA_TEST, ARM_COMPOSITE_TEST, UNWIND_CAPTURE_TEST, ARM_SECTION_EVIDENCE_TEST, ARM_SAVED_MODES_TEST, LOCAL_MAPPING_TEST, TARGET_DESCRIPTOR_TEST, TYPE_IDENTITY_TEST, STORAGE_REFINEMENT_TEST, REPORT_LEXICAL_TEST, PROTECT_TEST, UNWIND_REPORT_TEST, MMIO_TEST, CXX_SELECTION_TEST,
                SOURCE_FILES_TEST, SOURCE_BUNDLE_TEST,
                REPORT_CLAIMS_TEST, REPORT_SIZE_TEST, TYPE_CLAIMS_TEST, MIPS_ALLOCATION_TEST, STACK_FLOW_TEST, VTABLE_BINDINGS_TEST, STATIC_RECOVERY_TEST, STATIC_BINDING_TEST, LEXICAL_RECORD_TEST, BOUNDED_SWITCH_TEST, ARM_MODE_INVENTORY_TEST, CURATED_TYPES_TEST, CALL_MEMORY_TEST, CALL_PARAMETERS_TEST, CXX_PROFILE_TEST, CALL_VALUE_TEST, WINDOWS_X64_TEST, I386_ALLOCATION_TEST, AARCH64_ALLOCATION_TEST, MERGED_LIFETIME_TEST, STACK_CARRIER_TEST, STACK_LOCAL_TEST, INDIRECT_METADATA_TEST, REGISTER_PROFILE_TEST, DYNAMIC_STORAGE_TEST, CALL_EVIDENCE_TEST, ALLOCATION_OVERRIDE_TEST, CLOSED_FLOW_TEST, COMPOSITE_FLOW_TEST, MIXED_PREFIX_TEST, REPORT_TEXT_TEST, STACK_SPILL_TEST, TRUNCATED_DEPTH_TEST, LOCAL_OWNERSHIP_TEST, LOCAL_PREFIX_TEST) else []
            if test == FRAME_REREAD_TEST:
                codec = REPO / "build/resources/test/test-runtime/frame-codec.jar"
                if not codec.is_file():
                    raise FileNotFoundError("run Gradle testClasses to prepare the original-frame codec")
                selected_dependencies = [*selected_dependencies, codec]
            compile_jars = [classes, *selected_dependencies]
            if any(jar.name.startswith("gson-") for jar in selected_dependencies):
                if args.compiler_annotations is None or not args.compiler_annotations.is_file():
                    raise FileNotFoundError("Gson mutants need --compiler-annotations: the jar support/ci/error-prone-annotations.sha256 pins")
                compile_jars.append(args.compiler_annotations.resolve())
            compile_path = os.pathsep.join(map(str, compile_jars))
            # Distributed Ghidra dependency manifests reference optional jars not
            # shipped beside them. Suppress only that path warning for API tests;
            # missing API classes and every other compiler warning remain fatal.
            lint = "-Xlint:all,-serial,-path" if selected_dependencies else "-Xlint:all,-serial"
            # DynamicSymbolMirror already casts its int locals count to int.
            # That unchanged redundant cast is unrelated to version-identity
            # mutations; retain all other warnings as errors for this source.
            if name == DYNAMIC:
                lint += ",-cast"
            compiled, compile_seconds = execute([javac, lint, "-proc:none", "-Werror", "-cp", compile_path,
                                                 "-d", root, path])
            if compiled.returncode:
                raise AssertionError(f"{label}: compilation failed, not a detected mutant\n{compiled.stdout}")
            runtime_dependencies = list(selected_dependencies)
            if jna is not None and jna not in runtime_dependencies:
                runtime_dependencies.append(jna.resolve())
            classpath = os.pathsep.join(map(str, [root, classes, tests, *runtime_dependencies]))
            if test in (GDB_COMPANION_TEST, FORMATTER_SELECTION_TEST):
                # Rendering requires the same checked-in runtime resources packaged by CI.
                classpath += os.pathsep + str(REPO / "src/main/resources")
            test_args = [args.ghidra.resolve()] if test in (RECOVERY_CONTRACT_TEST, FUNCTION_ALIASES_TEST, DECOMPILER_SHARED_READS_TEST, FUNCTION_EXTRACTION_TEST, REGISTER_SLICE_TEST, DIRECT_CALL_SHAPE_TEST, MMIO_PROFILE_TEST, UNWIND_PROFILE_METADATA_TEST, DELAY_CONTRACT_TEST,COPY_CHAIN_IDENTITY_TEST,TRUNCATED_AFFINE_TEST, REGISTER_CONTROL_TEST, STACK_TRANSFER_TEST, INHERITANCE_BUDGET_TEST, INHERITANCE_PHYSICAL_TEST, OMISSION_AUTHORITY_TEST, INTRA_RAW_TEST, CUSTOM_SCALAR_TEST, FIRMWARE_CAPTURE_TEST, CORTEX_M_CODE_TEST, ARM_HFA_TEST, ARM_COMPOSITE_TEST, UNWIND_CAPTURE_TEST, ARM_SECTION_EVIDENCE_TEST, ARM_SAVED_MODES_TEST, LOCAL_MAPPING_TEST, PROTECT_TEST, MIPS_ALLOCATION_TEST, STACK_FLOW_TEST, VTABLE_BINDINGS_TEST, STATIC_RECOVERY_TEST, STATIC_BINDING_TEST, LEXICAL_RECORD_TEST, BOUNDED_SWITCH_TEST, CURATED_TYPES_TEST, CALL_MEMORY_TEST, CALL_PARAMETERS_TEST, CXX_PROFILE_TEST, WINDOWS_X64_TEST, I386_ALLOCATION_TEST, AARCH64_ALLOCATION_TEST, MERGED_LIFETIME_TEST, STACK_CARRIER_TEST, STACK_LOCAL_TEST, INDIRECT_METADATA_TEST, REGISTER_PROFILE_TEST, DYNAMIC_STORAGE_TEST, CALL_EVIDENCE_TEST, ALLOCATION_OVERRIDE_TEST, CLOSED_FLOW_TEST, COMPOSITE_FLOW_TEST, MIXED_PREFIX_TEST, STACK_SPILL_TEST, TRUNCATED_DEPTH_TEST, LOCAL_OWNERSHIP_TEST, LOCAL_PREFIX_TEST) else []
            if test == UNWIND_PROFILE_METADATA_TEST:
                test_args.append(root / "profiles")
            if test == CALL_EVIDENCE_TEST:
                test_args.append(root / "call-fixtures")
            if test == BOUNDED_SWITCH_TEST:
                test_args.append(root / "fixtures")
            if test == CALL_VALUE_TEST:
                test_args.append(root / "vectors.json")
            if test == CALL_PARAMETERS_TEST:
                test_args.append(root / "argument-vectors")
            program = [test]
            if test.startswith(JUNIT):
                classpath += os.pathsep + os.pathsep.join(map(str, [args.portable_tests.resolve(), args.junit.resolve()]))
                program = ["org.junit.platform.console.ConsoleLauncher", "execute", "--disable-banner",
                           "--disable-ansi-colors", "--details=tree", "--fail-if-no-tests",
                           "--include-engine=junit-jupiter", "--select-class=" + test[len(JUNIT):]]
            run, run_seconds = execute([java, "-Djava.io.tmpdir=" + str(root),
                "-Dapplication.settingsdir=" + str(root / "settings"), "-Djava.awt.headless=true",
                "-cp", classpath, *program, *test_args])
            oracle, oracle_evidence = None, None
            if test in (CALL_VALUE_TEST, CALL_PARAMETERS_TEST) and run.returncode == 0:
                vectors_path = root / ("argument-vectors/vectors.json" if test == CALL_PARAMETERS_TEST else "vectors.json")
                oracle_command = [sys.executable, "-B", CALL_VALUE_ORACLE, vectors_path]
                if test == CALL_PARAMETERS_TEST:
                    oracle_command.extend(["--min-count", "576"])
                oracle, oracle_seconds = execute(oracle_command)
                oracle_evidence = {"source": str(CALL_VALUE_ORACLE.relative_to(REPO)),
                    "sha256": digest(CALL_VALUE_ORACLE), "vectorsSha256": digest(vectors_path),
                    "exitCode": oracle.returncode, "seconds": oracle_seconds}
                run_seconds += oracle_seconds
            (output / (label + ".log")).write_text(run.stdout + ("\nIndependent DWARF oracle:\n" + oracle.stdout if oracle else ""))
            detection = verify_outcome(label, run, mutant, oracle, junit=test.startswith(JUNIT))
            peak = max(peak, sum(p.stat().st_size for p in root.rglob("*") if p.is_file()))
            results.append({"label": label, "source": name, "test": test,
                            "status": "DETECTED" if mutant else "BASELINE_PASS",
                            "exitCode": run.returncode if oracle is None else oracle.returncode,
                            "detection": detection, "independentOracle": oracle_evidence,
                            "compileSeconds": compile_seconds, "testSeconds": run_seconds})

    for index, (name, test) in enumerate(dict.fromkeys((row[1], row[2]) for row in mutants)):
        check(f"baseline-{index}", name, test, original[name], False)
    for label, name, test, before, after in mutants:
        check(label, name, test, original[name].replace(before, after), True)
    if hashes != {name: digest(path) for name, path in sources.items()}:
        raise AssertionError("mutation run changed checkout sources")
    report = {"status": "PASS", "mutantsDetected": len(mutants), "sourceSha256": hashes,
              "elapsedSeconds": round(time.monotonic() - started, 3),
              "peakDisposableClassBytes": peak, "results": results,
              "scope": "Selected faults only; not a repository-wide mutation score"}
    (output / "result.json").write_text(json.dumps(report, indent=4) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "mutantsDetected", "elapsedSeconds", "peakDisposableClassBytes")}))


if __name__ == "__main__":
    main()
