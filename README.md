# GhidraDwarfForge

[![Production CI status for main](https://github.com/zwilcox/GhidraDwarfForge/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/zwilcox/GhidraDwarfForge/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush)
[![Java test line coverage — last validated main](https://raw.githubusercontent.com/zwilcox/GhidraDwarfForge/reports/test-coverage/test-coverage.svg)](https://github.com/zwilcox/GhidraDwarfForge/blob/reports/test-coverage/README.md)
[![Buy Me a Coffee](https://raw.githubusercontent.com/pachadotdev/buymeacoffee-badges/main/bmc-donate-yellow.svg)](https://buymeacoffee.com/zwilcox)

See [test coverage scope and limitations](docs/TEST-CODE-COVERAGE.md). This metric is separate from exported evidence coverage.

<p align="center">
    <img src="docs/images/ghidra-dwarf-forge.jpg" alt="GhidraDwarfForge logo: a dragon surrounding a dwarf at an anvil" width="320">
</p>

Hammering debug sections straight into your ELF.

GhidraDwarfForge is a Ghidra 12.2 extension that exports
recovered program knowledge to a separate DWARF debug artifact and deterministic
synthetic C source. The original executable remains unchanged by default.

## Current status

Download the installable extension from a successful
[production CI run](https://github.com/zwilcox/GhidraDwarfForge/actions/workflows/ci.yml?query=branch%3Amain+event%3Apush).
The run's `ghidra-dwarf-forge-extension` artifact contains the extension ZIP
for Linux x86-64 and Windows x86-64. Its filename identifies the Ghidra version it supports.

The extension includes its Java DWARF checker. Debug-link attachment and
build-ID installation use it to validate the selected files. For scripted
requests, set `validatorTools.helper` (attachment) or `tools.helper`
(build-ID installation) to the absolute path of the installed
`lib/GhidraDwarfForge.jar`. Older requests that explicitly select GNU and
LLVM tools also run those readers. Each validator has a 32 MiB limit per
output stream. If the full GNU DWARF dump reaches that limit, prepare a new
request with the bundled checker, which emits a short verification report.

The installable extension now exports deterministic synthetic C and DWARF 5
functions, source rows, canonical recursive types, signatures, globals,
namespaces, discontiguous ranges, and evidence-backed variable locations.
Hosted end-to-end validation passes on x86-64, AArch64, ARM32, and MIPS32
big/little endian for non-PIE executables, PIE, shared objects, and inputs
without section headers. Native/QEMU GDB tests cover source stepping, types,
globals, stable registers, changing stack locations, composites, and honest
unavailable variables. Explicitly rebased Ghidra projects normalize back to
ELF link-time addresses. [Ghidra 12.2 validation run](https://github.com/zwilcox/GhidraDwarfForge/actions/runs/45915714689)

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

The extension generates DWARF in Java. Its JAR also supervises external
validators on Linux x86-64 and Windows x86-64. On Linux the supervisor needs
a readable process filesystem (`/proc`). On older glibc systems, including
the tested UBI 8.10 userspace, the helper uses an unprivileged `unshare` call
to isolate its launch thread's file descriptors and working directory.
The host must permit `CLONE_FILES | CLONE_FS` for this fallback. If the
kernel omits per-thread child lists, the supervisor uses the JDK to find
its adopted children. On older Linux kernels, attachment and build-ID installation
read the mount ID from the open directory’s procfs entry when `statx` omits it.
Windows CI exercises ELF export, file publication, locking and structural validation.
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
`extension-build-diagnostics` includes the JUnit XML under `junit/`.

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
and the Java JAR containing the exporter, DWARF checker, and validator supervisor. Open an analyzed program in Ghidra's CodeBrowser,
then run `ExportGhidraDwarfForge.java` from **Script Manager**.

## Headless entry point

Opt-in executable attachment has passed native Linux/Windows CLI and GUI
acceptance; final protected integration is tracked in PR158 and
[the acceptance record](docs/DEBUGLINK-ATTACHMENT-ACCEPTANCE.md). The Linux
`support/ghidra-dwarf-forge-attach` and PowerShell7
`support/ghidra-dwarf-forge-attach.ps1` launchers provide read-only preview and
explicit attachment/recovery commands; see [the invocation guide](docs/ATTACHMENT-HELPER.md).
Script Manager provides `ExportAndAttachGhidraDwarfForge.java` to export the
current program to a fresh pair and prepare the request/report. Use
`AttachGhidraDwarfForge.java` for an existing request and
`RecoverGhidraDwarfForgeAttachment.java` for saved recovery selections. Each
reviews the selected files and requires confirmation before launching the
modifying helper. Cancel is the default.
Attachment requires a supported local ext4 or NTFS metadata profile, live
validators and a sidecar beside the target or in its `.debug` directory. It
retains verified backups and previous generations for recovery. Ordinary export
continues to leave the executable unchanged.

For Linux OS authorization, an administrator provisions `/usr/libexec/ghidra-dwarf-forge/`
from verified distributions. Install `support/forge-authorized-attach` as executable
`attach`, a self-contained Java 25 runtime under `jdk/`, the matching Forge
`GhidraDwarfForge.jar`, and the Ghidra JNA and Gson libraries as `jna.jar` and
`gson.jar`. The tree must be root-owned, with regular files and directories and
write access restricted to root. Prepared requests use the packaged Java checker.
For requests selecting external validators, the administrator also installs the
matching executables as `validators/readelf`, `validators/llvm` and `validators/strict`
with trusted dependencies. Grant authorization per target change. Ordinary
export, preview and current-permission attachment use the user's installation.

On 64-bit Windows, UAC uses the system Windows Script Host and a dedicated
`GhidraDwarfForge` directory under the machine's Program Files folder on NTFS.
Install `support/forge-authorized-attach.js` as `attach.js` with the same three
JARs and Java 25 layout. Optional validators use the names `readelf.exe`,
`llvm.exe` and `strict.exe` under `validators`. Grant write access and ownership
only to Administrators, SYSTEM or TrustedInstaller and use regular directories
and files throughout. Create a `temp` directory for private per-invocation JVM
files. Administrators and SYSTEM need full access. Ordinary users need permission
to read the directory's attributes and ACL. The broker passes the approved
request, digest, operation and cancellation path to the helper.

The extension packages Bash and PowerShell headless wrappers under `support/`.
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

Development builds also offer explicit raw-firmware export for a saved Cortex-M3
program: add `--raw-firmware=cortex-m3 --input=/path/to/firmware.bin` in
existing-project mode (PowerShell `-RawFirmware cortex-m3 -Input ...`). The
saved memory map supplies runtime addresses; multiple original files require
an explicit input descriptor. The synthetic ELF is for remote debugger symbols,
not programming the device. See [raw firmware usage and validation bounds](docs/RAW-FIRMWARE.md).

Development builds offer optional multi-file synthetic source with
`--source-lines=1000` (PowerShell `-SourceLines 1000`). The value is a positive
line target; whole functions and the declaration preamble stay together, so a
large function can exceed it. Without this option, export still writes one
synthetic source file. In multi-file mode, `<sidecar>.c` becomes an index beside
the `forge-src-*.c` parts and a `forge-src-*.json` manifest. Keep the index,
manifest and all referenced parts together when moving an export. Explicit logs
cannot use those generated filenames in the output directory or alias existing
parts, including parts from an earlier export. See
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
Python. See [formatter choices, loading and acceptance status](docs/DEBUGGER-FORMATTERS.md).

Exit `0` means the export completed as either `SUCCESS` or `PARTIAL`; inspect
the schema-versioned JSON report for semantic omissions. Exit `10` means
`FATAL`, `11` means `CANCELLED`, `12` means Ghidra failed or omitted a valid
report, and `64` means invalid wrapper arguments. Existing-project mode always
uses `-readOnly -noanalysis` and never deletes or saves the project.

Explicit log paths must not alias the input, any output artifact or companion, installed
extension libraries or validator supervisors, or project data (including symlinks and hard links). In existing-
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
The coverage window shows per-function static source, variable and type evidence,
with complete report saving and comparison. The read-only CLI supports the same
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

For automatic GDB association without modifying the executable, a sidecar may
be installed under the standard `.build-id/xx/rest.debug` tree for its copied
build ID. Local integration proves discovery and rejects a sidecar carrying a
different image's build ID. The development
[`ghidra-dwarf-forge-build-id` command](docs/BUILD-ID-INSTALLATION.md) explicitly
installs, updates or removes a verified export while retaining its source.
On x86-64 Linux, the build-ID command accepts local ext4, XFS, Btrfs and
ZFS filesystems for the export and debug directory. ZFS datasets must be
case-sensitive with POSIX ACLs and extended attributes enabled. Forge
accepts ZFS files carrying only the ordinary archive flag and reports any
other DOS flag combination before installing the file. Files can be copied
between these filesystems. The publisher preserves ordinary permissions, ownership,
modification times, visible user attributes and access ACLs. It checks inode
policy before publishing. Executable attachment on Linux requires ext4.
On Windows, both operations use local NTFS.
Inputs without build IDs make no identity claim and remain supported through
explicit `symbol-file` loading.

On a little-endian AArch64 Linux host, the standalone build-ID command accepts
local ext4 for both the export and the debug directory. Its host test exercises
installation, update, removal, and GDB source discovery on Ubuntu 24.04.
Linux executable attachment requires an x86-64 host.

### Recover an interrupted export

If an export stops while publishing its files, the next export identifies a
claim beside an output. Its `inventory` field points to `generation.properties`.
Preview the repair using that inventory and **all public outputs in recorded order**.

```bash
support/ghidra-dwarf-forge-recover-export --inventory="$inventory" \
    --output="$sidecar" --output="$source"
```

Include an additional `--output` for each recorded companion. Add `--apply` to
restore the previous generation, including the absence of files that were new.
If the writer recorded a commit, recovery verifies the completed generation
and releases its claims. PowerShell accepts `-Inventory`, `-OutputPath`
(an ordered array), and `-Apply`. Both launchers use `GHIDRA_INSTALL_DIR`.

Recovery checks the recorded file content and metadata and refuses to repair a
divergent output. A live writer holds the publication lock. For older version 1
inventories, confirm the original writer has exited on its host before adding
`--legacy-writer-stopped` or `-LegacyWriterStopped`. A legacy claim with no owner record requires manual inspection. Recovery retains the
inventory, stages and private backup paths for inspection. A successful repair
allows subsequent exports to use the public names again.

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
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the dependency inventory
and [the Java supervisor sources](src/main/java/ghidradwarfforge/supervisor/)
for the process owner included in the extension JAR. CI builds the independent Rust checker
from [its test sources](src/test/validation/forge-dwarf-check/).

The accepted bounded [i386 shared-library
follow-up](docs/I386-SHARED-PROFILE.md) adds ordinary/rebased library exports from non-PIE and
PIE drivers, exact typed values and curated/original symbol lookup. It uses the
unchanged production exporter and does not establish broader libc or ABI support.
