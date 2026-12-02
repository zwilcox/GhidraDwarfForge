# Validation tools

## Independent ELF and DWARF checker

CI uses a Rust checker as an independent test oracle for the shipped Java checker. Build the test oracle with `python3 src/test/validation/build-checker.py DIRECTORY` from the repository root.
The build uses the checked-in Cargo lockfile and records the compiler, dependency versions, sources,
licenses and SHA-256 manifest. Run `bin/forge-dwarf-check --verify FILE.dbg` from the bundle.
On Windows the executable is `bin/forge-dwarf-check.exe`. It accepts native paths, including Unicode.

The checker reads ELF with the Rust object crate and DWARF with gimli. It verifies references, range
bounds, line sequences, location expressions and call-frame records. A completed check prints counts.
Malformed input produces a diagnostic on standard error and a failing exit status.
For an original ELF that may have been stripped, use `--verify-original`.

Use `src/test/integration/check-dwarfdump.py SIDECAR LOG --tool CHECKER --original ORIGINAL`
to corroborate inherited frame alignment records against the original bytes. The integration pipeline
also checks sidecars with GNU readelf, LLVM and target-specific debugger oracles.

## Pinned target debugger profiles

`build-mips-gdb.py` also builds an isolated, unmodified GDB 17.1 executable from
a checksum-pinned GNU archive. Its default MIPS profile remains unchanged.
`--target-profile arm32` selects `arm-linux-gnueabihf` for the BE8 floating
register-piece tests; ordinary ARM tests continue using the system debugger.
`--target-profile i386` selects a native Linux x86-64 build capable of running
32-bit Linux inferiors; see `../../docs/I386-EXTENDED-RETURN.md` for retained
compiler-reference limitations. Each build records source/executable hashes, command logs, a Python smoke check
and its private data-directory path. It never installs over the system debugger.
See `../../docs/ARM-BE8-PROFILE.md` for the GDB 15.1 failure and the paired 17.1
reference. These debugger builds are validation tools, not shipped libraries.

Source downloads use GNU's server first, GDB's Sourceware release server after
a transport failure, then GNU for the final attempt. Every attempt must match
the same pinned SHA-256; a checksum or size failure stops immediately. Private
partial downloads are discarded and existing destination files are preserved.
The build receipt records the successful download URL, or `null` when the caller
supplied a local archive.

## Private ARM emulator reference

`build-arm-qemu.py` is a separate, optional compiler-reference tool builder. It
pins QEMU 8.2.2 and can apply only
`qemu-8.2.2-arm-d-register-byte-order.patch` (SHA-256
`e1b8d5a11ec610961c10bc2b6d2af9c65be86340bf1ecbadb837d98c26b07f2f`).
The one-line correction makes ARM D-register remote writes use the same target
byte order as reads. It does not change Q-register writes, shipped libraries or
the system QEMU installation. See `../../docs/research/ARM-PCS-CALL-REFERENCE.md`
for paired unmodified/corrected evidence and remaining per-function PCS limits.
Build prerequisites are a C/C++ toolchain, Python 3.12, Ninja, pkg-config, GLib
and zlib development files; an optional `--dependency-root` points to privately
extracted Ubuntu development packages. A fresh private directory is required.
