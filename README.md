# GhidraDwarfForge

[![Buy Me a Coffee](https://raw.githubusercontent.com/pachadotdev/buymeacoffee-badges/main/bmc-donate-yellow.svg)](https://buymeacoffee.com/zwilcox)
[![Production CI status for main](https://github.com/zwilcox/GhidraDwarfForge/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/zwilcox/GhidraDwarfForge/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Java test line coverage — last validated main](https://raw.githubusercontent.com/zwilcox/GhidraDwarfForge/reports/test-coverage/test-coverage.svg)](https://github.com/zwilcox/GhidraDwarfForge/blob/reports/test-coverage/README.md)

See [test coverage scope and limitations](docs/TEST-CODE-COVERAGE.md). This metric is separate from exported evidence coverage.

<p align="center">
    <img src="docs/images/ghidra-dwarf-forge.jpg" alt="GhidraDwarfForge logo: a dragon surrounding a dwarf at an anvil" width="320">
</p>

Hammering debug sections straight into your ELF.

GhidraDwarfForge is a Ghidra 12.2 extension that exports
recovered program knowledge to a separate DWARF debug artifact and deterministic
synthetic C source. The original executable remains unchanged by default.

## Current status

For Linux x86-64 and Windows x86-64, download the ZIP for your Ghidra version from [GitHub Releases](https://github.com/zwilcox/GhidraDwarfForge/releases).
In Ghidra, open **File → Install Extensions**, click **+**, select the ZIP, and restart.
For manual installation, extract the matching tarball into your Ghidra user extensions directory and restart.

Each release includes `SHA256SUMS`. Download it with both archives into the same directory and run
`sha256sum -c SHA256SUMS`. The release page also lists the two digests and the tested commit.

After export, [load the sidecar directly in GDB](#load-the-sidecar-in-gdb).

### Experimental PE/PDB targets

Windows ARM32 (Thumb), MIPS R4000, 32-bit little-endian PowerPC and SuperH4 are experimental PE/PDB targets. These targets have not been live-tested in WinDbg. Their validation covers static inspection of generated PDBs, including function names, aggregate fields and synthetic source lines after importing the PDB into a fresh Ghidra program. Each PE export report records the experimental scope separately from validation of that particular export.


The installable extension now exports deterministic synthetic C and DWARF 5
functions, source rows, canonical recursive types, signatures, globals,
namespaces, discontiguous ranges, and evidence-backed variable locations.
Hosted end-to-end validation passes on x86-64, AArch64, ARM32, and MIPS32
big/little endian for non-PIE executables, PIE, shared objects, and inputs
without section headers. Native/QEMU GDB tests cover source stepping, types,
globals, stable registers, changing stack locations, composites, and honest
unavailable variables. Explicitly rebased Ghidra projects normalize back to
ELF link-time addresses. [Ghidra 12.2 validation run](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/45915714689)

Development builds also export little-endian RISC-V (`EM_RISCV`) RV32 and
RV64 ELF files. Integer registers `x0`–`x31` use DWARF numbers 0–31 and
floating registers `f0`–`f31` use 32–63, matching Ghidra's register maps and
the RISC-V psABI. The `riscv-profile` CI job builds a freestanding RV32GC/ILP32D
and RV64GC/LP64D fixture, each as a non-PIE executable and a static PIE. It
curates names and signatures in the stripped program and exports it twice.
The synthetic C and the sidecar must be byte-identical, and the original
must be unchanged. `forge-dwarf-check` and LLVM must accept each sidecar. Under QEMU user mode, GDB stops at
each recovered function on a line of the synthetic source. It reads integer,
`float`, `double` and pointer-to-structure values that match the compiler's
own DWARF. The following remain unvalidated on RISC-V: glibc-linked programs,
shared objects, sectionless inputs, synthesized unwind, vector registers,
big-endian RISC-V and debugger-injected calls.

Development builds can export ELF64 code in the upper half of the address
space. The x86-64 kernel-style fixture places code at `0xffffffff81000000`.
With the original ELF and its sidecar loaded, the static GDB test resolves a
function, its breakpoint and source lines, a global, and two register
parameters. It also checks the stack offset of a seventh integer argument
before and after the function saves the frame pointer. GDB registers the
generated loader companion. These checks run at the linked image base and
after rebasing the Ghidra project across bit 63. A second ELF places a
function across that boundary and checks source lookup on both sides.

For a shared library linked in the upper half and loaded at a lower address,
`forge-load` applies the negative load bias. A live x86-64 GDB test verifies
that the breakpoint matches `dlsym` each time the library is loaded.

On big- and little-endian MIPS64, a bare-metal Malta fixture runs upper-half
code in QEMU. GDB stops at `0xffffffff80002000`, reads both arguments, steps
the addition, and observes the result in a global after the function returns.

Address ranges may cross bit 63. If a function body includes the byte at
`0xffffffffffffffff`, its exclusive end is 2⁶⁴. Forge skips that function
and reports `UNSUPPORTED_RANGE` because the DWARF line table needs a
representable end address.

The extension generates DWARF in Java. Windows CI exercises ELF export, file publication, locking and structural validation.
Linux CI runs debugger tests on native targets and under QEMU. Curated
external prototypes emit as addressless declarations. Uncurated thunks remain
omitted. Original ELF spellings and validated supplemental analyst aliases
preserve lookup beside curated DWARF names. See the development
[P1.7 acceptance record](docs/P17-ACCEPTANCE.md) for exact evidence and limits.

For exports with at least 1,000 selected functions, Forge uses up to four of
Ghidra’s decompiler processes. Smaller exports use one. When running
`analyzeHeadless`, use `-max-cpu 1` to keep decompilation single-threaded.
Forge collects source, annotations and diagnostics in function order.

Analyst-named memory thunks
retain their names, ranges and formal types. Their source is deliberately
omitted because Ghidra can substitute the destination body. GDB can resolve
the thunk and its signature without invented lines or variable locations. See
[the thunk policy and validation](docs/CURATED-THUNKS.md).

Development exports also preserve typed memory labels explicitly owned by a
Ghidra function as function-scoped static variables. GDB can distinguish
`first_scope::private_count`, `second_scope::private_count`, and a same-named
global. This uses the recorded function owner and memory address; it does not
infer lexical blocks from datatype categories or decompiler formatting.
See [the focused validation record](docs/STATIC-SCOPE-EVIDENCE.md)
for tested profiles and debugger limitations.

Development builds retain recorded analyst namespace/class paths as qualified
display names, such as `analysis_left::nested::curated_same`. Use the full name for a
breakpoint and quote it in C11 type/value expressions; a static variable uses
`print 'analysis_left::nested::curated_same'::private_count`. Global short names
remain unchanged. This is a display policy, not reconstructed C++ scope or
linkage. See [function naming](docs/FUNCTION-NAMING.md) and its
[validation status](docs/FUNCTION-NAMING.md).

Development scalar floating locations now use audited logical register aliases.
Hosted GDB tests cover float/double arguments on x86-64, AArch64 and ARM32,
including ARM32 upper register slices, and float arguments on MIPS32 in both
byte orders, before and after memory stores. Whole MIPS double-register aliases
pass the complete PR59 hosted gate when explicit FP32 ABI metadata and the
loaded register hierarchy agree, including sectionless inputs. Other pair profiles remain unproven. See
[the FP32 pair profile](docs/MIPS-FP32-PAIR-PROFILE.md).
Bounded ARM32 terminal-return prefixes pass model, runtime and full hosted
validation through PR59; see
[terminal-return lifetimes](docs/TERMINAL-RETURN-PREFIX.md). See also
[the bounded FP validation record](docs/TARGET-PROFILES.md).

Bounded incoming register/stack pieces pass ARM computed/custom
exec/PIE/rebase tests and the full PR59 hosted gate. Their complete value
becomes unavailable after the first possible memory or register write; general
storage migration remains incomplete. See [mixed incoming storage](docs/MIXED-INCOMING-PREFIX.md).
A single proven scalar stack save passes x86-64/AArch64 exec/PIE/rebase
tests and the complete PR60 hosted gate; later memory or stack-pointer writes
end its location. See [stack-save lifetimes](docs/STACK-SPILL-LIFETIMES.md).
Curated register locals with an exact later read pass x86-64/AArch64
exec/PIE/rebase tests and the full PR61 hosted gate, with unavailable prefixes
and overwrite tails. Original lexical scopes and general
lifetimes remain incomplete. See [later register locals](docs/LATER-REGISTER-LOCALS.md).
A local whose recorded first use initializes its register becomes available
only after that instruction completes; the [definition-boundary tests](docs/LOCAL-DEFINITION-BOUNDARIES.md)
pass on both targets through PR62's complete hosted gate and artifact review.

Explicit nondefault calling conventions use a conservative
[debugger-call policy](docs/CALLING-CONVENTION-POLICY.md): signatures and ordinary
entry values remain available, while unsupported injected calls and automatic
return-value presentation are disabled. Definitions, declarations and typed
pointers apply the documented convention, compiler, custom-storage and MIPS
restrictions. The combined P1.7 gate validates supported calls and refusals
before target state changes; it does not certify arbitrary ABIs.

Stable register locations also require [contained control flow](docs/REGISTER-BODY-CONTROL-FLOW.md).
An excluded branch block cannot silently clobber an allegedly stable register;
unproven lifetimes retain names and types without locations.

The [i386 integer/stack profile](docs/I386-INTEGER-PROFILE.md) retains its
stripped exec, sectionless, PIE and rebase coverage. The accepted expansion adds
shared-library loading and selected libc-backed x87/SSE/vector/aggregate cases;
see the [ABI matrix and consumer limits](docs/I386-ABI-MATRIX.md) and the
[combined acceptance audit](docs/TARGET-ABI-ACCEPTANCE.md).

The exporter replaces existing compiler DWARF rather than merging
it with the recovered view. Old compressed debug sections, indexes, and debug
file links are retired inside the sidecar; the original ELF stays unchanged.

ELF handling also covers extended section/program counts and
section tables without names. Original bytes are streamed, with explicit
[metadata and size bounds](docs/ADR-0001-ELF-SIDECAR.md); inputs larger than
2 GiB have compiler-oracle and real-export tests. Import-mode wrappers select
Ghidra's ELF loader explicitly to avoid unrelated format probes. Large
program-header tables can be imported and exported even when Linux/QEMU
cannot execute that layout directly; see the exact validation limits below.

## Build

Build with JDK 25 and the official Ghidra 12.2 SDK. The SDK requires Gradle 9.1
or newer. The repository wrapper supplies Gradle 9.8.0.

```bash
export JAVA_HOME=/path/to/jdk-25
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.2_PUBLIC
./gradlew clean buildExtension
```

The extension ZIP is written to `dist/`.

Run `./gradlew test` for the portable exporter and DWARF reader tests. Select
one check with `./gradlew test --tests 'ghidradwarfforge.PortableExportTest.addressNormalization'`.
Open `build/reports/tests/test/index.html` for the results. The CI artifact
`extension-build-diagnostics` includes the JUnit XML under `junit/`. CI also
runs the same JUnit classes with `./gradlew portableJUnitTests`, a single
JavaExec program that the published coverage report measures. A mutation-check
oracle written as `junit:<class>` runs that class through the same launcher.

Linux Gradle smoke tests use `C.UTF-8` when the invoking JVM has a non-UTF-8
path encoding. Use `LC_ALL=C.UTF-8 java ...` when running a Unicode filesystem
fixture directly. The debug-link encoding test also exercises a POSIX locale
to verify rejection of unrepresentable names.

## Install the CI package

Download `ghidra-dwarf-forge-extension` from the run's **Artifacts** section and
unpack the downloaded archive. Inside is `GhidraDwarfForge-<version>-ghidra-12.2.zip`.
With Ghidra closed, extract this inner ZIP into the `Ghidra/Extensions` directory
of a fresh, matching Ghidra installation. On either host, the installed module
contains `Ghidra/Extensions/GhidraDwarfForge/extension.properties`, the scripts,
and the Java JAR containing the exporter and standalone DWARF checker. Open an analyzed program in Ghidra's CodeBrowser,
then run `ExportGhidraDwarfForge.java` from **Script Manager**.

## Headless entry point

The extension packages Bash and PowerShell headless wrappers under `support/`.

Each function gets 60 seconds to decompile by default. For a large function,
set `--decompile-timeout=180` (PowerShell `-DecompileTimeout 180`). A timed-out
function keeps its symbol and a diagnostic in the synthetic source. Export
continues with the remaining functions. The separate `--analysis-timeout`
option controls Ghidra's initial analysis when importing a file.
For a fresh temporary import on Linux:

```bash
support/ghidra-dwarf-forge-headless \
    --ghidra-dir=/path/to/ghidra_12.2_PUBLIC \
    --import=/path/to/program.elf \
    --output=/path/to/program.elf.dbg
```

To export curated analysis without modifying the Ghidra project, select an
existing project and program:

```bash
support/ghidra-dwarf-forge-headless \
    --ghidra-dir=/path/to/ghidra_12.2_PUBLIC \
    --project-dir=/path/to/projects --project-name=Firmware \
    --program=/folder/program
```

The PowerShell equivalent is `support/ghidra-dwarf-forge-headless.ps1` with
`-GhidraDirectory`, `-Import`, `-ProjectDirectory`, `-ProjectName`, `-Program`,
`-Input`, `-Output`, and `-Log` parameters.

Saved-program export opens the project through a read-only handle from a
disposable host project, preserving its database and index/journal backups.
`--program=program` selects a root file; `--program=/folder/program` selects one
exact nested project file. It does not run analysis or save analyst changes.

Development builds also offer explicit raw-firmware export for a saved
Cortex-M program: add `--raw-firmware=<profile> --input=/path/to/firmware.bin`
in existing-project mode (PowerShell `-RawFirmware <profile> -Input ...`). The
saved memory map supplies runtime addresses; multiple original files require
an explicit input descriptor. The synthetic ELF is for remote debugger symbols,
not programming the device. The `<sidecar>.firmware.json` manifest records the
Ghidra project location and the paths of the input files, sidecar, and synthetic
source. These paths travel with the manifest when you share it.

### Raw Cortex-M firmware profiles

A raw image does not say which core it was built for, so you must name the
profile. Forge does not guess it. The profile sets the sidecar's ARM build
attributes and ELF flags. GDB uses them to choose the M-profile architecture
and the floating-point calling convention.

| Profile | Architecture | FPU | GCC equivalent | Ghidra language |
|---|---|---|---|---|
| `cortex-m0`, `cortex-m0plus` | ARMv6-M | none | `-mcpu=cortex-m0` / `-mcpu=cortex-m0plus` | `ARM:LE:32:Cortex` |
| `cortex-m3` | ARMv7-M | none | `-mcpu=cortex-m3` | `ARM:LE:32:Cortex` |
| `cortex-m4`, `cortex-m7` | ARMv7E-M | none | `-mcpu=cortex-m4` / `-mcpu=cortex-m7`, `-mfloat-abi=soft` | `ARM:LE:32:Cortex` |
| `cortex-m4f` | ARMv7E-M | FPv4-SP-D16, single precision | `-mcpu=cortex-m4 -mfpu=fpv4-sp-d16 -mfloat-abi=hard` | `ARM:LE:32:Cortex` |
| `cortex-m7f` | ARMv7E-M | FPv5-D16, double precision | `-mcpu=cortex-m7 -mfpu=fpv5-d16 -mfloat-abi=hard` | `ARM:LE:32:Cortex` |
| `cortex-m33` | ARMv8-M Mainline + DSP | none | `-mcpu=cortex-m33 -mfloat-abi=soft` | `ARM:LE:32:v8-m` |
| `cortex-m33f` | ARMv8-M Mainline + DSP | FPv5-SP-D16, single precision | `-mcpu=cortex-m33 -mfpu=fpv5-sp-d16 -mfloat-abi=hard` | `ARM:LE:32:v8-m` |

Import the image with the language in the table and compiler spec `default`.
Choose the profile from the part's datasheet, or from the CPUID PARTNO field at
`0xE000ED00`: `0xC20` M0, `0xC60` M0+, `0xC23` M3, `0xC24` M4, `0xC27` M7 and
`0xD21` M33. Choose an `f` profile only if the firmware was built for the FPU
with hard-float arguments. A part with an FPU that runs soft-float firmware uses
the plain profile. Export refuses decoded code that the selected core cannot
execute and names the instruction:
- Thumb-2 or `IT`/`CBZ` on `cortex-m0` or `cortex-m0plus`
- VFP instructions on a profile without an FPU
- `.f64` arithmetic on a single-precision FPU
- `d16`–`d31` or `q` registers on any profile

Fix the profile or the disassembly and export again. FPU profiles map only
`d0`–`d15` (`s0`–`s31`) to DWARF registers, and profiles without an FPU map
none. Variable locations outside that bank are omitted as unavailable, never
guessed.

Load the sidecar with `file` so GDB reads its attributes. With `symbol-file`
alone, GDB 15 falls back to the legacy APCS calling convention and decodes
hard-float return values incorrectly. On a Linux host, `gdb-multiarch` defaults
to the GNU/Linux OS ABI. That ABI's ARM prologue unwinder stops below address
`0x8000`, so select the bare-metal ABI first. Instruction and data bytes still
come from the target; never `load` the sidecar.

```gdb
set osabi none
file /path/to/firmware.bin.dbg
target remote localhost:1234
break recovered_function
continue
```

The `cortex-m-profiles` CI job runs each profile end to end, using GCC
13.2.rel1, QEMU 8.2.2 and GDB 15.1, with this mapping of profiles to boards:

| Boards | Profiles |
|---|---|
| `microbit` | `cortex-m0`, `cortex-m0plus` |
| `lm3s6965evb` | `cortex-m3` |
| `mps2-an386` | `cortex-m4`, `cortex-m4f` |
| `mps2-an500` | `cortex-m7`, `cortex-m7f` |
| `mps2-an505` | `cortex-m33`, `cortex-m33f`; code at the Secure alias `0x10000000` |

For each profile it:
- builds a freestanding fixture and imports `objcopy -O binary` output with
  Ghidra's `BinaryLoader`
- applies the memory map, names, signatures and one read-only System Control
  Block CPUID register
- checks that the export refuses a deliberately wrong profile
- exports twice and requires byte-identical outputs
- runs `forge-dwarf-check` and LLVM against each sidecar
- requires the sidecar's profile attributes to equal the compiler's

Under QEMU, GDB must then match the compiler's own DWARF on the following:
- the reset vector and Thumb state
- each function's address, source line and caller
- integer, pointer, `float` and `double` parameters
- `s0`/`s1` or `d0`/`d1` on FPU profiles
- return values
- final globals

`forge-mmio` must read and decode CPUID through the gdbstub. QEMU has no
Cortex-M0+ model, so `cortex-m0plus` runs on the Cortex-M0 model, which has the
same ARMv6-M instruction set. M0+-specific hardware is not exercised.
Exception entry and MSP/PSP exception frames are validated only for
`cortex-m3`. Synthesized unwind is not validated on the added profiles. The
following are not offered:
- a single-precision FPv5-SP-D16 `cortex-m7` variant
- softfp firmware (FPU instructions with core-register arguments)
- TrustZone Non-secure images
- big-endian Cortex-M
- `--target-profile` for profiles other than `cortex-m3`

Development builds offer optional multi-file synthetic source with
`--source-lines=1000` (PowerShell `-SourceLines 1000`). The value is a positive
line target; whole functions and the declaration preamble stay together, so a
large function can exceed it. Without this option, export still writes one
synthetic source file. In multi-file mode, `<sidecar>.c` becomes an index beside
the `forge-src-*.c` parts and a `forge-src-*.json` manifest. Keep the index,
manifest and all referenced parts together when moving an export. Explicit logs
cannot use those generated filenames in the output directory or alias existing
parts, including parts from an earlier export. On POSIX systems, new parts and
the manifest inherit the source index’s owner, group, permissions, and Linux
access ACL where available. If an existing part has different access, choose a
separate output directory or explicitly reconcile its permissions before retrying. See
[multi-file source design and validation status](docs/MULTIFILE-SOURCE.md).

Development builds offer opt-in ELF debug-section compression with
`--compress-debug-sections=zlib` (PowerShell `-CompressDebugSections zlib`).
The default is `none`. The source file and recovered DWARF content are unchanged;
sections stay plain when compression would increase their size. See
[compression usage and validation status](docs/ELF-COMPRESSION.md).

Development builds can include diagnostic instruction context with
`--source-context=off|assembly|pcode|both` (PowerShell `-SourceContext`). The
default is `off`. Context explains native warnings, intrinsic operations and
decompilation failures using bounded observations of existing instructions.
It does not create executable source lines. The opt-in Script Manager launcher
`ExportGhidraDwarfForgeWithContext.java` offers the same four choices; its GUI
interaction and Windows acceptance remain under validation. See
[annotation and context limits](docs/ANALYST-ANNOTATIONS.md#optional-instruction-context-checkpoint-114).

Development builds can additionally generate an explicitly invoked GDB loader
with `--gdb-loader` (PowerShell `-GdbLoader`). It produces `<sidecar>.gdb.py`
alongside the sidecar/source pair. Select the option again to regenerate the
loader when replacing the sidecar. An export that finds an existing loader
without this option prints its path in the completion summary and preserves any analyst edits.

`forge-load` reports how many executable bytes it verifies at each debugger stop.
Remote debugging pays the cost of transferring those bytes. Companions that
cover the same runtime range share one read and SHA-256 calculation during a
stop. At the next stop, Forge checks again so a target-side change invalidates
symbols bound to the previous image.

Formatter development adds `--formatters=<selection.json>` (PowerShell
`-Formatters`) for explicitly selected flag enums and aggregate summaries in GDB
and LLDB. It is disabled by default. The companion preserves raw values and
native fields, rejects stale sidecars, and never interprets analyst labels as
Python. The generated `forge_formatters_*.py` script includes the absolute
paths of the original executable and sidecar in its embedded manifest.
On POSIX, Forge publishes the loader and formatter scripts with mode
`0600`, owned by the exporting account. Load them from a directory where only
trusted accounts can replace files. See [formatter choices, loading and acceptance status](docs/DEBUGGER-FORMATTERS.md).

Exit `0` means the export completed as either `SUCCESS` or `PARTIAL`; inspect
the schema-versioned JSON report for semantic omissions. Exit `10` means
`FATAL`, `11` means `CANCELLED`, `12` means Ghidra failed or omitted a valid
report, and `64` means invalid wrapper arguments. Existing-project mode always
uses `-readOnly -noanalysis` and never deletes or saves the project.

Explicit log paths must not alias the input, any output artifact or companion, installed
extension libraries, or project data (including symlinks and hard links). In existing-
project mode, `--log` additionally requires `--input` (`-Log` requires
`-OriginalElf`/`-Input` in PowerShell), because the wrapper cannot discover the
project's recorded original path safely before starting Ghidra. Omit the log
option to use its private temporary capture when the original path is unknown.
PowerShell log paths are literal filesystem paths; Windows alternate data
streams are rejected.

In CodeBrowser, open the analyzed program and choose **Window → Script Manager**.
Under **DWARF**, run **ExportGhidraDwarfForge.java** to export the current program
with the packaged Java writer. Open **Window → Console** for
the output paths, coverage diagnostics, hashes, and final JSON report. If the
original directory is unwritable, choose a writable directory when prompted;
Cancel leaves no output pair. The current development build's Linux and Windows
Script Manager selection, export and cancellation journeys are covered by CI.
Re-export preserves the owner, group and permissions of an existing regular
sidecar and source file on Linux. If your account cannot set those on the
replacement, choose a fresh output directory.

The coverage window shows per-function static source, variable and type evidence,
with complete report saving and comparison. On POSIX systems, reports saved
from this window are private to your account. The read-only CLI supports the same
reports; see [coverage scorecards](docs/COVERAGE-SCORECARDS.md) and their
[acceptance record](docs/COVERAGE-ACCEPTANCE.md). These percentages describe
exported knowledge, not execution coverage or confidence in correctness.

The separate **ExportGhidraDwarfForgeWithGdbLoader.java** launcher opts into the
companion as well. Its current Linux and Windows GUI journeys pass the same
validated export and report workflow.

**ExportCompressedGhidraDwarfForge.java** selects zlib compression from Script
Manager. Its current Linux and Windows GUI journeys pass. It uses the same
output chooser and artifact-pair publication.

**ExportGhidraDwarfForgeMultiFile.java** asks for a source-line target (initially
1000) and exports the same current program into deterministic source parts.
Cancel stops before export. The ordinary **ExportGhidraDwarfForge.java** launcher
keeps its single-file behavior. This feature's broader host/target acceptance is
still in progress; see the multi-file validation record linked above.

The underlying `GhidraDwarfForge.java` script remains available from Script
Manager for metadata preflight, or directly through
`analyzeHeadless` for argument-driven export. Script Manager's ordinary Run
action supplies no script arguments, so use the separate **Export** launcher
for GUI export. The underlying script's opt-in export accepts:

```text
--export
--input=/optional/path/to/original-when-Ghidra-path-is-stale
--output=/optional/path/to/binary.dbg
--compress-debug-sections=none|zlib
--source-context=off|assembly|pcode|both
--source-lines=<positive-integer>
--decompile-timeout=<seconds-per-function>
```

The installed wrappers select the Java exporter automatically.

With no `--output`, the exporter writes `<original>.dbg` and
`<original>.dbg.c` beside the original ELF. Headless mode fails with a clear
instruction when that location is unavailable; an opt-in GUI invocation offers
a directory chooser. An explicit `--input` must match the executable SHA-256
recorded at Ghidra import. The original executable is never modified by this
workflow.

The development exporter records the absolute artifact directory in its line
table, so loading the sidecar from another working directory finds `.dbg.c`
without extra GDB commands. Moving the files to another machine/directory, or
using the older alpha, may require `directory /path/to/artifacts` or a GDB
`set substitute-path` rule. Output is deterministic for the same destination;
changing the destination changes the recorded source directory.

## Load a PE export in WinDbg

Open the original executable in WinDbg, or attach to a process that has loaded the original module. The PE exporter writes a PDB and its synthetic C source. It opens the original executable read-only. For a saved Ghidra project on Windows, an explicit output directory can keep the recovered symbols separate from compiler or vendor PDBs.

```powershell
.\support\ghidra-dwarf-forge-headless.ps1 -GhidraDirectory C:\ghidra_12.2_PUBLIC `
    -ProjectDirectory C:\projects -ProjectName Analysis -Program sample.exe `
    -Input C:\originals\sample.exe -Output C:\forge\sample.pdb
```

With default output names, both RSDS and NB10 use the recorded PDB filename. For example, if `sample.exe` records `product.pdb`, the exporter writes `product.pdb` and `product.pdb.c`. An empty filename or missing CodeView record selects `sample.pdb` and `sample.pdb.c`. Forge can replace an intact PDB and source pair carrying its ownership marker. If the destination contains a compiler PDB or an unmarked prototype export, select another output directory and use the same recorded filename. Keep the source files under their published names. For split source, include their directory in the source path. [Hosted PDB filename checks](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47754309204) · [Source lookup checks](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47687288758)

For example, if the original records `sample.pdb` and the published PDB and source are in `C:\forge`, enter the following debugger commands. The two paths serve different purposes. The symbol path finds the PDB, and the source path finds the files named by its line records.

```text
.sympath C:\forge
.srcpath C:\forge
.lines -e
.symopt-0x40
.symopt+0x400
.reload /f sample.exe
lm v m sample
```

Check that `lm v m sample` shows PDB symbols and the path to the exported PDB. If WinDbg displays a different module name, use `.reload /f`, then `lm v a <loaded-image-base>` with the address from the executable’s initial `ModLoad` event. RSDS matching uses the GUID and age. NB10 matching uses the signature and age. The sample commands set paths for an isolated session. Use `.sympath+` and `.srcpath+` to append a directory to an existing session, then verify which PDB loaded. [Symbol path](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-sympath--set-symbol-path-) · [Source path](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-srcpath---lsrcpath--set-source-path-)

**For an original image without a CodeView record**, use its module-stem PDB and the input SHA-256 recorded by the exporter. Compare that hash to the original executable. In the session above, run the following commands to force loading for this module, check the loaded path, and restore strict matching.

```text
.symopt-0x400
.reload /i sample.exe
lm v m sample
.symopt+0x400
```

The generated PDB identity is deterministic for the input bytes. Forced loading skips the debugger's identity match, so the input hash and loaded path matter. [Microsoft's reload command](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-reload--reload-module-) · [Hosted forced-load checks](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47713844129)

**For a build-ID-only CodeView record**, the PE has a GUID and age but no recorded PDB filename. WinDbg on x64 and ARM64 displayed the executable as `.exe`, and ordinary and forced reloads left its symbols unloaded. Use `!chksym <loaded-image-base> C:\forge\sample.pdb` to verify the exported PDB against the running image. The command reports the two GUIDs and ages. Source-level debugging remains unavailable with the tested reload commands. [Explicit match and mismatch](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47755351967) · [Reload results](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/47755254379)

To inspect a recovered function, substitute names from your saved Ghidra analysis. At a breakpoint, `ln @$ip` shows the nearest symbol, `k` shows the call stack, and `dv /t /v` shows the available typed variables and their locations. With source-line mode enabled, `p` steps to the next source statement for which the export has instruction evidence.

```text
x sample!*
bp sample!recovered_function
g
dt sample!RecoveredType
dv /t /v
ln @$ip
l+t
lsa @$ip
p
```

The source is deterministic decompiler output. A function whose decompilation fails can still have a name and address. A local with uncertain storage can have a name and type without a live value. The export report records omitted location evidence. The experimental ARM32, MIPS, PowerPC and SH4 profiles have static validation only.

For large exports, `locations.summarizedOmissions` counts additional omissions by reason. Use `--log=<new-path>` on Linux or `-Log <new-path>` in PowerShell with the explicit input path to keep the corresponding `GhidraDwarfForge PE location omission:` lines with their original ranges and evidence.

Release checks run `llvm-pdbutil dump` and `llvm-pdbutil pretty` on Ubuntu and Windows against the compiler and Forge fixture PDBs. Fresh Ghidra imports compare function names, parameter types and member offsets with the original PE fixture. The live WinDbg matrix covers x64, x86 under WOW64 and ARM64. [PE/PDB release evidence and target matrix](docs/PE-PDB-RELEASE.md#target-coverage)

## Load the sidecar in GDB

Open GDB in the directory containing `program.elf`, `program.elf.dbg`, and
`program.elf.dbg.c`. Load the executable and its exported symbols in order.

```shell
$ gdb -q
(gdb) file ./program.elf
(gdb) set auto-solib-add off
(gdb) symbol-file ./program.elf.dbg
(gdb) info sources
```

Look for `program.elf.dbg.c` in the source list. You can now use `break` or
`list` with a recovered function name. This works without a build ID, a
debug link, or a running Ghidra instance.

On little-endian x86-64 and AArch64 binaries using the Itanium C++ ABI, saved
class relationships let GDB display inherited members and virtual dispatch.
Use `ptype struct ClassName` to inspect a recovered layout and
`info vtbl *base_ptr` to inspect an object's vtable. Earlier Forge versions
included a session-specific ID when a method used Ghidra's generic undefined
type. If Forge reports a stale older snapshot after restarting Ghidra, review
the relationships, reapply the selection with `GhidraDwarfForgeCxxProfile.java`,
and save the program.

### Add a GNU debug link to a copy

To have GDB find the sidecar automatically, use GNU `objcopy` for your target
architecture. For an ELF with a section table and no existing debug link,
choose a new output filename beside the sidecar.

```bash
objcopy --add-gnu-debuglink=./program.elf.dbg ./program.elf ./program-linked.elf
gdb -q ./program-linked.elf
```

The command leaves `program.elf` untouched. The copy records the sidecar's
filename and CRC, so keep the matching `.dbg` beside it. If you re-export
the sidecar, make a fresh linked copy. [GDB separate debug files](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Separate-Debug-Files.html)

Forge carries the original ELF build ID into the sidecar when present.

### Recover an interrupted export

If an export stops while publishing its files, the next export identifies a
claim beside an output. Its `inventory` field points to `generation.properties`.
Run recovery as the OS account that performed the export. Preview the repair
using that inventory and **all public outputs in recorded order**.

```bash
support/ghidra-dwarf-forge-recover-export --inventory="$inventory" \
    --output="$sidecar" --output="$source"
```

Include an additional `--output` for each recorded companion. Add `--apply` to
restore the previous generation, including the absence of files that were new.
If the writer recorded a commit, recovery verifies the completed generation
and releases its claims. PowerShell accepts `-Inventory`, `-OutputPath`
(an ordered array), and `-Apply`. Both launchers use `GHIDRA_INSTALL_DIR`.

Recovery checks who owns the journal and who can modify it before using its
backups. If an older or shared journal fails those checks, keep the outputs
and backups for manual inspection. Changing ownership or permissions after
an interruption cannot establish who wrote the records.

Recovery checks the recorded file content and metadata and refuses to repair a
divergent output. A live writer holds the publication lock. For older version 1
inventories, confirm the original writer has exited on its host before adding
`--legacy-writer-stopped` or `-LegacyWriterStopped`. A legacy claim with no owner record requires manual inspection. Recovery retains the
inventory, stages and private backup paths for inspection. A successful repair
allows subsequent exports to use the public names again.

## Verify an exported sidecar by hand

The extension includes a standalone Java checker. With the JDK 25 used by
Ghidra, run this command after extracting the release or installing the
extension. Set `extension` to the directory containing `extension.properties`.

```bash
extension="/path/to/GhidraDwarfForge"
sidecar="/path/to/program.elf.dbg"
java -cp "$extension/lib/GhidraDwarfForge.jar" ghidradwarfforge.validation.StrictDwarfChecker --verify-export "$sidecar"
```

A successful check exits with status zero and prints the number of DWARF units,
source rows, locations, and frames. Use `--verify-original` to check an ELF
that still contains compiler-generated DWARF. For extended-length `.eh_frame` records,
LLVM 18 uses the Linux ABI's four-byte CIE reference and GNU GDB 15.1 reads
an eight-byte reference. Forge checks both layouts and reports ambiguity when
the bytes do not establish which unwind rules apply. Check the backtrace in
the debugger you will use.

You can verify a sidecar outside Ghidra with GNU `readelf`, LLVM
`llvm-dwarfdump`, and the project's independent Rust checker, `forge-dwarf-check`. With Rust and
Cargo installed, build and install the checker from this repository.

```bash
cargo install --locked --git https://github.com/zwilcox/GhidraDwarfForge forge-dwarf-check
forge-dwarf-check --version
```

On Linux, Cargo installs the command in `~/.cargo/bin` by default. Include
that directory in your `PATH`. A prebuilt checker is also available in the
`forge-dwarf-check-linux` artifact from the extension's CI run. If you use
that download, run `chmod +x bin/forge-dwarf-check` in the extracted directory
and use the executable's full path in the last command below.

```bash
sidecar="/path/to/program.elf.dbg"

readelf -W -h -S -n --debug-dump=no-follow-links --debug-dump=info,decodedline -- "$sidecar" &&
    llvm-dwarfdump --verify "$sidecar" &&
    forge-dwarf-check --verify "$sidecar"
```

`readelf` displays the ELF headers, debug entries, and decoded source lines.
On a clean sidecar, LLVM ends with `No errors.` and the Forge checker prints
a summary beginning with `forge-dwarf-check 1 units=`. Review any diagnostics
above that summary. To verify a recovered function address or variable value,
load the executable and sidecar together in GDB.

## Required integration matrix

The first supported release requires end-to-end pipeline lanes for x86-64 and
AArch64 targets. Both lanes must run headless Ghidra export, independent
ELF/DWARF validation, and scripted GDB behavior checks. The AArch64 lane may use
a native ARM64 worker or documented emulation; cross-compilation alone does not
count as an integration pass.

The architecture is intentionally broader than those first release gates.
ARM32/AArch32 now has a hosted end-to-end ARMv7 hard-float, little-endian
ARM-state lane. MIPS is explicitly in scope as the first ELF32/big-endian
target. Architecture-specific ABI and register mappings remain isolated and
table-driven so additional Ghidra-supported ELF processors can follow.
The selected ARM/Thumb, BE8 and base/VFP profiles now have separate runtime
validation; this does not imply arbitrary ARM ABI or BE32 support.

[The target-profile contract](docs/TARGET-PROFILES.md) records the accepted
P2.3–P2.3c expansion: AArch64 ABI/SIMD selection; distinct MIPS O32/N32/N64
profiles in both byte orders; ARM/Thumb, BE8 and per-function base/VFP behavior;
and libc-backed i386 x87/SSE/vector/aggregate/convention cases. It identifies
each tested layout and the limits of the debugger and recovered storage.
[The ABI acceptance audit](docs/TARGET-ABI-ACCEPTANCE.md) links the complete
requirements, combined hosted checks and independent artifact review.

CI has Linux lanes for x86-64, AArch64, ARM32, and both MIPS byte orders, plus
a Windows-hosted x86-64 ELF export lane. Linux runs real headless export,
independent DWARF validators, input-hash preservation, deterministic reruns,
and native/QEMU GDB behavior for non-PIE, PIE, shared, and no-section-header
inputs. The complete P2.12 matrix and ARM32 target lane passed on GitHub-hosted
runners on 2026-09-03.

See [`docs/VALIDATION.md`](docs/VALIDATION.md) for the exact local commands,
validator results, and scope boundaries.

## License

GhidraDwarfForge is licensed under the [MIT License](LICENSE). Bundled and
host-provided dependencies retain their respective upstream licenses. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the dependency inventory. CI builds the independent Rust checker
from [its test sources](src/test/validation/forge-dwarf-check/).

The accepted bounded [i386 shared-library
follow-up](docs/I386-SHARED-PROFILE.md) adds ordinary/rebased library exports from non-PIE and
PIE drivers, exact typed values and curated/original symbol lookup. It uses the
unchanged production exporter and does not establish broader libc or ABI support.
