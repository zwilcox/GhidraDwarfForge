# Export contract for ELF/DWARF and PE/PDB

**PLANNED.** This is the M0 contract for [#261](https://github.com/zwilcox/GhidraDwarfForge/issues/261). Track B owns the common model, image readers, extraction and publication. Track A owns the portable Java PDB writer and its tests. Either writer must accept a model built entirely in a portable test. Ghidra APIs belong on the extraction side. Format-specific encodings belong on the writer side. The [dependency inventory](PE-PDB-DEPENDENCIES.md) records the migration from main at `94c06606`.

## Inputs and addressing

The coordinator identifies the format from the observed input bytes and checks it against Ghidra's loader, processor, address space, width, byte order and image base. It rejects mismatches before publishing. Raw firmware retains its explicit target selection. Opening the original is read-only.

| Input to a writer | Representation and invariant |
| --- | --- |
| Target | An immutable description of processor, subarchitecture, address width in bits, byte order and ABI with their provenance. The image adapter translates a file's machine number. A processor name alone does not establish an ABI. |
| Addresses | Unsigned preferred-image virtual addresses at the target width. Remove Ghidra's rebase exactly once during extraction. Keep file offsets, RVAs, runtime load addresses and preferred VAs distinct. Preserve sorted, half-open discontiguous ranges and the actual entry point. Check arithmetic at both ends. |
| Functions, names and types | Use `FunctionSymbol`, `FunctionRange` and `ProgramTypeModel`. Keep the canonical `TypeGraph.TypeRef` identity across recursion, scopes, signatures, globals and locals. Preserve analyst-facing names, recorded linkage spellings and namespace/class paths separately. An addressless declaration carries no invented entry address. |
| Variable evidence | Carry storage in effect over each half-open interval, evidence provenance, gaps and explicit omission reasons. A register is identified by the target language, canonical register name and physical bit slice. Preserve object-piece order, logical bit position, stack-base semantics and signed offsets. Each backend maps this evidence to its own register numbers. A missing map or an inexpressible interval is reported per variable and interval. |
| Source | Pass the exact deterministic UTF-8/LF file bytes, relative logical names, function boundaries, line numbers (one-based) and per-line instruction evidence from one generation. With split source, pass the actual part and part-local line. Each backend derives its own file indices. Hash the published bytes for CodeView checksums. A line can map to several disjoint instruction ranges. Never extend it through a gap on the strength of a row start alone. |
| Frame information | Pass an optional proven frame plan with register identities, frame-base rules and valid PC intervals. ELF can emit DWARF unwind data. The PE adapter supplies x86 frame evidence to the writer when available. x64 and ARM64 use the image's existing unwind tables. |
| Other information | Preserve the synthetic constants and aliases with their evidence. A backend reports what it can represent. Keep ELF symbol-mode cues, ELF-specific aliases, DWARF call-site expressions, compression and GDB companions in the ELF adapter. Preserve the DWARF output and ordering when adapting existing callers. |

## Backend boundary

The following signatures describe the calls and ownership. The names are proposed for M1. A public API change that affects the writer requires agreement by both tracks.

```java
interface ExportBackend {
    StagedResult write(ExportModel model, Path stagedDebugFile,
            ExportControl control) throws IOException;
}
```

1. Preflight selects a backend bound to a read-only, consistency-checked image and its format-specific options. The coordinator prepares one immutable snapshot of the inputs above. Shared types are constructible without a Ghidra project or either encoding package.
2. The publisher allocates the debug and source stages. The backend writes only its assigned debug stage. For PE, Track B passes the neutral model and an immutable writer context to Track A. The context contains the COFF machine, chosen PDB identity, original ordered section descriptions, and module/source names. Section descriptions preserve the original 40-byte COFF section header data for DBI as well as checked section number, RVA and virtual extent for lookup. No parser handle, Ghidra object, final destination or wall-clock input reaches the writer.
3. For CodeView, compute RVA by subtracting the PE preferred image base. Map an address to a single original section and a zero-based offset within it. CodeView section numbers are one-based in original table order. A half-open end at a section boundary belongs to the interval it terminates. Split ranges where the format permits it. Diagnose ambiguous sections, gaps and unrepresentable offsets. Loading the process at a different address changes none of the emitted bytes.
4. `ExportControl` supplies cancellation and a diagnostic sink to the writer. Check cancellation before opening the stage, between bounded work units and before publication. Cancellation propagates as cancellation. Fatal parsing, consistency and writing errors abort the transaction. Per-function decompilation failure preserves the function symbol and diagnostic source comment, with no executable line rows for that function.
5. `StagedResult` records the format, target, producer, identity source, emitted counts and per-entity omissions with reasons. Counts describe records actually emitted. Backend-specific details such as ELF section names or PDB streams have separate report fields. Preserve the existing ELF report reader and address-domain meaning.
6. The coordinator stages the exact source bytes and validates the generation. The publisher rechecks input and output identities under its existing publication protocol before committing. Cancellation or failure removes this generation's stages or uses journal recovery following an interruption. Preserve a previously valid pair. Never reopen a caller-supplied path in the writer to replace the PE or an existing PDB.

### Identity, ownership and filenames

For RSDS use the recorded GUID and unsigned age. Specify the GUID as its 16 CodeView wire bytes across the adapter/writer boundary, preserving Windows GUID field endianness. For NB10 use the 32-bit signature and age. For an image without a debug record, Track B derives the identity from the original PE's SHA-256. It also supplies any remaining info-stream fields deterministically. Write the same age in DBI and the PDB info stream. Record the identity source (RSDS, NB10 or input hash) in the export report. Duplicate conflicting or malformed records are errors. A timestamp never comes from export time.

Write beside the original binary. Use the RSDS PDB's leaf name, recognizing Windows and Unix path separators on either host. Ignore recorded directories. Validate the result as a portable, non-reserved filename, rejecting invalid names and aliases of protected inputs. Without RSDS use the module stem and `.pdb` (for example, `probe.exe` yields `probe.pdb`). Write synthetic C alongside the PDB, using the PDB filename plus `.c` by default. A vendor's reference PDB can have exactly the same GUID and age as a Forge PDB. Before replacing a previous PDB require the Forge ownership evidence specified in M2, validated against the destination under the publication lock. A missing or invalid marker refuses replacement. Both lookup and forced loading use the original PE.

### Writer test vector

With preferred image base `0x140000000`, section 1 starting at RVA `0x1000` and Ghidra rebased to `0x180000000`, program address `0x180001020` normalizes to `0x140001020`. The PDB record uses section 1, offset `0x20`. Put a second function range at offset `0x40` with a gap after the first range. An unmapped source line and a register location that ends at offset `0x24` must stay absent in the gap and after the location endpoint, respectively. The equivalent ELF model retains its link-time addresses. An empty M1 model still has an explicit machine, section metadata and caller-supplied identity.

## Consumer and fixture policy

**CONFIRMED scope.** WinDbg is the PE consumer for C and C++. The shipped extension writes PDBs in Java. LLVM tools validate and prototype. The original PE is always preserved, including when it lacks a debug directory and requires forced loading in WinDbg. Linux and Windows static checks compare against reference symbols and a fresh Ghidra PDB import. Live evidence is obtained with `cdb` on hosted Windows x64, x86 under WOW64 and ARM64. Record runner, debugger version, commands, output and the merged writer revision for joint checks.

**PLANNED fixtures.** Build x64, x86, ARM64 and ARM32 fixtures with clang and lld-link. Keep reference PDBs separate from export destinations. ARM32, MIPS, PowerPC and SH4 are experimental, accepted only for the statically checked profile. The legacy fixture source will be repository-authored, relocation-free leaf assembly per ISA with an explicitly constructed PE32 fixture envelope. This allows static analysis without a legacy Windows SDK or proprietary sample. Assemble the text for the intended ISA, verify its instructions independently and import the resulting image into Ghidra. Include known section/offset, source, type and name expectations independent of the PDB writer. Track B owns implementation and round trips in #279. No legacy toolchain or debugger support is claimed by this choice.

The initial leaf for static decoding is a repository-authored `int forge_seven(void)`. Its entire instruction sequence is given below in execution order. MIPS uses a `.set noreorder` region for the explicit delay slot. The later static harness supplies a typed aggregate and line evidence in the saved program.

| Fixture | PE machine | Ghidra 12.2 PE loader opinion | Leaf assembly |
| --- | --- | --- | --- |
| MIPS R4000 | 0x0166 | MIPS, little endian, 32-bit, Windows | `addiu $2,$0,7`, `jr $31`, `nop` |
| PowerPC | 0x01f0 | PowerPC, little endian, 32-bit, default compiler | `li 3,7`, `blr` |
| SH4 | 0x01a6 | SuperH4, little endian, 32-bit, Windows | `mov #7,r0`, `rts`, `nop` |

The source for these loader decisions is the Ghidra 12.2 SDK's `MIPS.opinion`, `PowerPC.opinion` and `SuperH4.opinion` under the corresponding processor's `data/languages`. The PE reader follows the PE/COFF header, machine and section definitions. The M0 debugger spike is owned by Track A. A reference PDB run can develop the harness. A milestone exit records the result on the merged Track A implementation for that milestone. [PE/COFF specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) · [LLVM PDB format](https://llvm.org/docs/PDB/index.html)
