#!/usr/bin/env python3
"""Which record makes cdb show a by-reference formal by value (#291, #269)?

An experiment, not a check. indirect-reference/ holds the x64 fixture that #291's native job
built with MSYS2 clang 23.1.7: types.exe and its PDB, in which cdb shows copy_odd,
transform and aggregate_arguments with their aggregates by value. Each variant patches that
PDB in place, changing one thing:

- control: nothing;
- no-location: the aggregate formals' S_DEFRANGE_REGISTER_REL_INDIR records become padding
  of their S_LOCAL records;
- language-c: S_COMPILE3's language is C, not C++;
- version-18: S_COMPILE3's front and back end are clang 18.1.3's;
- version-0: S_COMPILE3's front and back end are 0.0.0.0, as the Java writer's are;
- forge-compile: language C and version 0, both;
- local-procedures: S_GPROC32 records become S_LPROC32;
- no-procedure-flags: the procedures' flags are cleared.

`build` writes the variants; `run` loads each in cdb, prints `x /f /v` for the four
aggregate functions, and breaks where each formal's location starts to record
`dv /t /v` and `dx`.
"""

import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_prototype import DBI_STREAM, MsfFile, PeImage  # noqa: E402
from indirect_probe import find_cdb, section  # noqa: E402

HERE = Path(__file__).resolve().parent
MODULE = "types"
S_COMPILE3, S_GPROC32, S_LPROC32, S_LOCAL, S_END = 0x113C, 0x1110, 0x110F, 0x113E, 0x0006
S_DEFRANGE_REGISTER_REL_INDIR = 0x1177
DEFRANGES = {0x113F, 0x1140, 0x1141, 0x1142, 0x1143, 0x1144, 0x1145, 0x1177}
# The aggregate formals that Windows x64 passes by reference, by function.
FORMALS = {"copy_odd": "input", "transform": "input", "aggregate_arguments": "bytes"}
DISPLAYED = ("copy_odd", "transform", "aggregate_arguments", "box_float")
TIMEOUT_SECONDS = 180


def module_stream(pdb):
    """The symbol stream of the one module whose name ends in types.obj."""
    dbi = pdb.read(DBI_STREAM)
    module_bytes = struct.unpack_from("<i", dbi, 24)[0]
    cursor, end, found = 64, 64 + module_bytes, []
    while cursor < end:
        stream = struct.unpack_from("<H", dbi, cursor + 34)[0]
        name_end = dbi.index(b"\0", cursor + 64)
        if dbi[cursor + 64:name_end].decode("utf-8").replace("\\", "/").endswith("/types.obj"):
            found.append(stream)
        cursor = (dbi.index(b"\0", name_end + 1) + 1 + 3) & ~3
    if len(found) != 1:
        raise ValueError(f"expected one types.obj module, found {len(found)}")
    return found[0]


def records(symbols):
    """Each record's offset, length field and kind, from the stream's first record."""
    cursor = 4
    while cursor + 4 <= len(symbols):
        length, kind = struct.unpack_from("<HH", symbols, cursor)
        if length == 0:
            return
        yield cursor, length, kind
        cursor += 2 + length


def procedure_name(symbols, cursor):
    return symbols[cursor + 39:symbols.index(b"\0", cursor + 39)].decode("utf-8")


def patch(data, change):
    pdb = MsfFile(data)
    stream = module_stream(pdb)
    symbols = bytearray(pdb.read(stream))
    change(symbols)
    pdb.write(stream, 0, bytes(symbols))
    return bytes(pdb.data)


def drop_locations(symbols):
    """Make each aggregate formal's range records padding at the end of its S_LOCAL."""
    procedure, dropped = None, 0
    listing = list(records(symbols))
    for index, (cursor, length, kind) in enumerate(listing):
        if kind in (S_GPROC32, S_LPROC32):
            procedure = procedure_name(symbols, cursor)
        elif kind == S_LOCAL and FORMALS.get(procedure) == symbols[cursor + 10:symbols.index(b"\0", cursor + 10)].decode():
            end = cursor + 2 + length
            for following, following_length, following_kind in listing[index + 1:]:
                if following_kind not in DEFRANGES:
                    break
                end = following + 2 + following_length
            name_end = symbols.index(b"\0", cursor + 10) + 1
            symbols[name_end:end] = bytes(end - name_end)
            struct.pack_into("<H", symbols, cursor, end - cursor - 2)
            dropped += 1
    if dropped != len(FORMALS):
        raise ValueError(f"dropped {dropped} locations")


def compile_record(language=None, version=None):
    """Patch the module's S_COMPILE3: language low byte of the flags, front and back end versions."""
    def change(symbols):
        found = [cursor for cursor, _, kind in records(symbols) if kind == S_COMPILE3]
        if len(found) != 1:
            raise ValueError(f"expected one S_COMPILE3, found {len(found)}")
        cursor = found[0]
        if language is not None:
            symbols[cursor + 4] = language
        if version is not None:
            struct.pack_into("<4H4H", symbols, cursor + 10, *version)
    return change


def procedures(kind=None, clear_flags=False):
    def change(symbols):
        for cursor, _, record_kind in records(symbols):
            if record_kind in (S_GPROC32, S_LPROC32):
                if kind is not None:
                    struct.pack_into("<H", symbols, cursor + 2, kind)
                if clear_flags:
                    symbols[cursor + 38] = 0
    return change


VARIANTS = {
    "control": None,
    "no-location": drop_locations,
    "language-c": compile_record(language=0),
    "version-18": compile_record(version=(18, 1, 3, 0, 18013, 0, 0, 0)),
    "version-0": compile_record(version=(0, 0, 0, 0, 0, 0, 0, 0)),
    "forge-compile": compile_record(language=0, version=(0, 0, 0, 0, 0, 0, 0, 0)),
    "local-procedures": procedures(kind=S_LPROC32),
    "no-procedure-flags": procedures(clear_flags=True),
}


def formal_breaks(image, data):
    """Where each aggregate formal's S_DEFRANGE_REGISTER_REL_INDIR range starts, as an RVA."""
    pdb = MsfFile(data)
    symbols = pdb.read(module_stream(pdb))
    procedure, variable, found = None, None, {}
    for cursor, _, kind in records(symbols):
        if kind in (S_GPROC32, S_LPROC32):
            procedure = procedure_name(symbols, cursor)
        elif kind == S_LOCAL:
            variable = symbols[cursor + 10:symbols.index(b"\0", cursor + 10)].decode("utf-8")
        elif kind == S_DEFRANGE_REGISTER_REL_INDIR and FORMALS.get(procedure) == variable:
            start, number = struct.unpack_from("<IH", symbols, cursor + 16)
            found[procedure] = image.sections[number - 1]["address"] + start
    if set(found) != set(FORMALS):
        raise ValueError(f"found ranges for {sorted(found)}")
    return found


def build(options):
    image_bytes = (HERE / "indirect-reference" / "types.exe").read_bytes()
    pdb_bytes = (HERE / "indirect-reference" / "types.pdb").read_bytes()
    image = PeImage(image_bytes)
    breaks = formal_breaks(image, pdb_bytes)
    for name, change in VARIANTS.items():
        directory = options.out / "variants" / name
        directory.mkdir(parents=True)
        (directory / "types.exe").write_bytes(image_bytes)
        (directory / "types.pdb").write_bytes(pdb_bytes if change is None else patch(pdb_bytes, change))
    manifest = {"variants": list(VARIANTS), "breaks": {name: f"0x{rva:x}" for name, rva in breaks.items()}}
    (options.out / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    print(f"reference probe: {len(VARIANTS)} variants, breaks {manifest['breaks']}")


def commands(directory, breaks):
    lines = [".echo PROBE-BEGIN", f".sympath {directory}", f".reload /f {MODULE}.exe", f"lm v m {MODULE}"]
    for function in DISPLAYED:
        lines += [f".echo PROBE-X-{function}", f"x /f /v {MODULE}!{function}"]
    lines.append(".echo PROBE-X-END")
    for function, rva in breaks.items():
        formal = FORMALS[function]
        lines.append(f'bp {MODULE}+{rva} ".echo PROBE-{function};dv /t /v;.echo PROBE-{function}-DX;dx {formal};'
            f'.echo PROBE-{function}-END;g"')
    lines.append("g")
    return "\n".join(lines) + "\n"


def run_probe(options):
    manifest = json.loads((options.probe / "manifest.json").read_text(encoding="utf-8"))
    cdb = find_cdb()
    options.results.mkdir(parents=True, exist_ok=True)
    if cdb is None:
        print("cdb.exe for x64 was not found")
        return 0
    environment = {key: value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH")}
    results, report = {}, [f"## Reference probe ({cdb})", ""]
    for variant in manifest["variants"]:
        directory = (options.probe / "variants" / variant).resolve()
        script = options.results / f"{variant}.cdb.txt"
        script.write_text(commands(directory, manifest["breaks"]), encoding="utf-8")
        command = [str(cdb), "-G", "-y", str(directory), "-c", f"$<{script.resolve()}",
            str(directory / f"{MODULE}.exe")]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, errors="replace",
                timeout=TIMEOUT_SECONDS, cwd=options.results.resolve(), env=environment)
            log, code = completed.stdout + completed.stderr, completed.returncode
        except subprocess.TimeoutExpired as expired:
            log = expired.stdout.decode("utf-8", "replace") if isinstance(expired.stdout, bytes) else (expired.stdout or "")
            code = None
        (options.results / f"{variant}.log").write_text(log, encoding="utf-8")
        observed = {"exit": code, "x": {}, "values": {}}
        names = [f"PROBE-X-{function}" for function in DISPLAYED] + ["PROBE-X-END"]
        for function, start, end in zip(DISPLAYED, names, names[1:]):
            observed["x"][function] = section(log, start, end)
        for function in manifest["breaks"]:
            observed["values"][function] = {"dv": section(log, f"PROBE-{function}", f"PROBE-{function}-DX"),
                "dx": section(log, f"PROBE-{function}-DX", f"PROBE-{function}-END")}
        results[variant] = observed
        report += [f"### {variant} (exit {code})", "```", *(f"{text}" for text in observed["x"].values()), "```"]
        for function, value in observed["values"].items():
            report += [f"**{function}**", "```", f"{value['dv']}", f"{value['dx']}", "```"]
    (options.results / "results.json").write_text(json.dumps(results, indent=4) + "\n", encoding="utf-8")
    text = "\n".join(report) + "\n"
    (options.results / "summary.md").write_text(text, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(text)
    print(text)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands_ = parser.add_subparsers(dest="command", required=True)
    making = commands_.add_parser("build")
    making.add_argument("--out", required=True, type=Path)
    running = commands_.add_parser("run")
    running.add_argument("--probe", required=True, type=Path)
    running.add_argument("--results", required=True, type=Path)
    options = parser.parse_args()
    if options.command == "build":
        build(options)
        return 0
    return run_probe(options)


if __name__ == "__main__":
    sys.exit(main())
