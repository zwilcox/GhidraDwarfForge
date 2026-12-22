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

`build-target-gdb.py` builds a private GDB 17.1 from a checksum-pinned GNU archive.
The default profile selects MIPS. Each build records its source and executable
hashes, command logs, Python smoke check and data-directory path.

- `--target-profile arm32` selects `arm-linux-gnueabihf` for the BE8 floating
  register-piece tests. The scalar fixture compares GDB observations from compiler
  DWARF and Forge output. [BE8 reference harness](../../src/test/integration/arm-be8-reference.py)
- `--target-profile i386` selects a native Linux x86-64 build that can run 32-bit
  Linux inferiors. The return-value fixture checks float, double and extended
  precision at the same breakpoints in both variants. [i386 GDB checks](../../src/test/integration/i386-extended-return-gdb.py)

Source downloads use GNU's server first, GDB's Sourceware release server after
a transport failure, then GNU for the final attempt. Every attempt must match
the same pinned SHA-256; a checksum or size failure stops immediately. Private
partial downloads are discarded and existing destination files are preserved.
The build receipt records the successful download URL, or `null` when the caller
supplied a local archive.

## Private ARM emulator reference

`build-arm-qemu.py` builds a private QEMU 8.2.2 for the ARM compiler-reference
tests. With `--correct-d-register-writes`, remote writes to ARM D registers
use the target byte order. Adding `--correct-q-register-aliases` enables the
Q-register patch as well. The builder verifies the SHA-256 of each selected
patch and records it in the build receipt. [QEMU builder](build-arm-qemu.py) ·
[ARM calling-convention comparison](../../src/test/integration/arm-pcs-call-reference.py)

Build in a fresh private directory with a C/C++ toolchain, Python 3.12, Ninja,
pkg-config, GLib and zlib development files. Use `--dependency-root` to select
privately extracted Ubuntu development packages.
