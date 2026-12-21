#!/usr/bin/env python3
"""Export x86-64 executables whose section table alone is damaged, then debug them in GDB.

Forge sets an original's invalid section table aside and exports from the program
headers, as it does for an executable without section headers. Each damaged copy
must export with a diagnostic naming the rejected field. GDB loads four of the seven
kinds, and those must debug normally through the exported GDB companion.
Usage: damaged-section-table-export.py GHIDRA_INSTALL_DIR [RESULTS_DIR]
Each run writes to a new run.* directory beneath RESULTS_DIR and leaves its other contents alone.
"""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

PROGRAM = r"""
volatile int sink;
__attribute__((noinline)) int scale(int value, int factor) {
    int product = value * factor;
    sink = product;
    return product + 1;
}
int main(int argc, char **argv) {
    (void)argv;
    return scale(argc + 6, 7) == 50 ? 0 : 1;
}
"""

# name: (expected ElfImage reason, whether GDB loads the executable)
DAMAGE = {
    "section-size-past-eof": ("range", True),
    "section-offset-past-eof": ("range", True),
    "name-index-past-table": ("invalid section-name table index", True),
    "section-zero-type": ("section zero must have SHT_NULL type", True),
    "table-past-eof": ("invalid section header zero range", False),
    "entry-size": ("invalid ELF section table metadata", False),
    "count-reserved": ("invalid ELF section table metadata", False),
}


def damaged(data, kind):
    """Change only the section table of an ELF64 little-endian executable."""
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1
    table, = struct.unpack_from("<Q", data, 40)
    entry_size, count, names = struct.unpack_from("<HHH", data, 58)
    assert table and entry_size == 64 and 0 < names < count
    strings, = struct.unpack_from("<Q", data, table + names * 64 + 24)
    rows = {}
    for index in range(count):
        offset, = struct.unpack_from("<I", data, table + index * 64)
        name = data[strings + offset:data.index(b"\0", strings + offset)].decode()
        rows[name] = table + index * 64
    beyond = len(data) + 0x1000
    copy = bytearray(data)
    edits = {
        "section-size-past-eof": ("<Q", rows[".comment"] + 32, 2 * len(data)),
        "section-offset-past-eof": ("<Q", rows[".text"] + 24, beyond),
        "name-index-past-table": ("<H", 62, count + 5),
        "section-zero-type": ("<I", table + 4, 1),
        "table-past-eof": ("<Q", 40, beyond),
        "entry-size": ("<H", 58, 32),
        "count-reserved": ("<H", 60, 0xff00),
    }
    form, offset, value = edits[kind]
    struct.pack_into(form, copy, offset, value)
    return bytes(copy)


def report(log):
    found = [json.JSONDecoder().raw_decode(line.split("GhidraDwarfForge report: ", 1)[1])[0]
        for line in log.read_text(errors="replace").splitlines() if "GhidraDwarfForge report: {" in line]
    assert len(found) == 1, f"{log}: expected one export report, found {len(found)}"
    return found[0]


def export(ghidra, wrapper, binary, output, config, log):
    environment = dict(os.environ, XDG_CONFIG_HOME=str(config))
    with log.open("w", encoding="utf-8") as stream:
        result = subprocess.run([str(wrapper), f"--ghidra-dir={ghidra}", f"--import={binary}", "--gdb-loader",
            f"--output={output}"], stdout=stream, stderr=subprocess.STDOUT, env=environment, timeout=600)
    assert result.returncode == 0, f"{log}: export exited {result.returncode}\n{log.read_text()[-2000:]}"
    return report(log)


def debug(binary, sidecar, function, transcript):
    commands = ["set pagination off", "set confirm off", "set debuginfod enabled off",
        f"file {binary}", f"source {sidecar}.gdb.py", "starti", "forge-load",
        f"break {function}", "continue", "bt 1", "finish", "kill"]
    arguments = ["gdb-multiarch", "-nx", "-q", "-batch"]
    for command in commands:
        arguments += ["-ex", command]
    result = subprocess.run(arguments, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=120)
    transcript.write_text(result.stdout)
    return result.returncode, result.stdout


def main():
    ghidra = Path(sys.argv[1]).resolve(strict=True)
    root = Path(sys.argv[2] if len(sys.argv) > 2 else "build/test-results/damaged-section-table").resolve()
    wrapper = ghidra / "Ghidra/Extensions/GhidraDwarfForge/support/ghidra-dwarf-forge-headless"
    root.mkdir(parents=True, exist_ok=True)
    results = Path(tempfile.mkdtemp(prefix="run.", dir=root))
    with tempfile.TemporaryDirectory(prefix="forge-damaged-sections-") as directory:
        work = Path(directory)
        source = work / "program.c"
        source.write_text(PROGRAM)
        reference = work / "program.reference"
        subprocess.run(["gcc", "-O0", "-g", "-fno-pie", "-no-pie", str(source), "-o", str(reference)], check=True)
        stripped = work / "program"
        shutil.copyfile(reference, stripped)
        subprocess.run(["strip", "--strip-all", str(stripped)], check=True)
        symbols = subprocess.check_output(["nm", str(reference)], text=True).split()
        function = "FUN_%08x" % int(symbols[symbols.index("scale") - 2], 16)
        original = stripped.read_bytes()
        outcomes = {}
        for kind, (reason, gdb_loads) in DAMAGE.items():
            case = results / kind
            case.mkdir()
            binary = work / kind / "program"
            binary.parent.mkdir()
            binary.write_bytes(damaged(original, kind))
            binary.chmod(0o755)
            before = binary.read_bytes()
            sidecar = case / "program.dbg"
            exported = export(ghidra, wrapper, binary, sidecar, work / kind / "config", case / "export.log")
            assert exported["failure"] is None, f"{kind}: {exported['failure']}"
            notice = [line for line in exported["diagnostics"]
                if line.startswith("Original ELF section table was not used (")]
            assert len(notice) == 1 and reason in notice[0], f"{kind}: missing or wrong fallback diagnostic {notice}"
            assert binary.read_bytes() == before, f"{kind}: export changed the original"
            for artifact in (sidecar, Path(f"{sidecar}.c"), Path(f"{sidecar}.gdb.py")):
                assert artifact.is_file(), f"{kind}: missing {artifact.name}"
            if gdb_loads:
                status, transcript = debug(binary, sidecar, function, case / "gdb.txt")
                assert status == 0, f"{kind}: GDB exited {status}\n{transcript[-2000:]}"
                assert f"Breakpoint 1, {function} (" in transcript, f"{kind}: breakpoint not reached\n{transcript[-2000:]}"
                assert f"#0  {function} (" in transcript, f"{kind}: backtrace lost the function\n{transcript[-2000:]}"
                assert "Value returned is $1 = 50" in transcript, f"{kind}: wrong return value\n{transcript[-2000:]}"
            outcomes[kind] = {"reason": notice[0], "gdb": "debugged" if gdb_loads else "not loaded by GDB"}
            print(f"damaged-section-table={kind} export=PASS gdb={outcomes[kind]['gdb']}", flush=True)
        (results / "summary.json").write_text(json.dumps(outcomes, indent=2, sort_keys=True) + "\n")
    print("damaged-section-table-export=PASS")


if __name__ == "__main__":
    main()
