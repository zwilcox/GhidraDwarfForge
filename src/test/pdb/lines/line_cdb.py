"""Exercise WinDbg's source search and three source steps using a relocated production export."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys

ADDRESS = r"[\da-fA-F]{8}`?[\da-fA-F]{8}"
MARKER = re.compile(r"^FORGE-LINES-([A-Z0-9]+)\s*$")
LABELS = ("MODULE", "MISSING", "STOP0", "STOP1", "STOP2", "STOP3", "END")


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def pick(lines, pattern, label):
    matches = [m for line in lines if (m := re.fullmatch(pattern, line, re.IGNORECASE))]
    if len(matches) != 1:
        raise ValueError(f"Expected one {label}, found {len(matches)}")
    return matches[0]


def observation(log, expected, pdb, function="curated_write_steps"):
    groups = {}
    block = None
    for raw in log.splitlines():
        line = re.sub(r"^(?:[0-9a-fA-F]+:[0-9a-fA-F]+> *)+", "", raw)
        marker = MARKER.fullmatch(line.strip())
        if marker:
            if marker[1] in groups:
                raise ValueError("Repeated debugger observation")
            block = groups[marker[1]] = []
        elif block is not None:
            block.append(line.rstrip())
    if tuple(groups) != LABELS:
        raise ValueError(f"Missing or disordered debugger observations: {list(groups)}")
    module = pick(groups["MODULE"], rf"\s*({ADDRESS})\s+({ADDRESS})\s+steps\s+(?:[A-Z]\s+)?"
        r"\((?:private )?pdb symbols\)\s+(.+?\.pdb)\s*", "loaded production PDB")
    base, end = (int(value.replace("`", ""), 16) for value in module.groups()[:2])
    if PureWindowsPath(module[3]) != PureWindowsPath(pdb):
        raise ValueError("Debugger loaded a different PDB")
    loaded = pick(groups["MODULE"], r"\s*Loaded symbol image file:\s+(.+?\.exe)\s*", "loaded image")
    if PureWindowsPath(loaded[1]) != PureWindowsPath(pdb).with_name("steps.exe"):
        raise ValueError("Debugger loaded a different executable")
    if len(expected) != 4 or len({(row["file"],row["line"]) for row in expected}) != 4:
        raise ValueError("Four distinct source positions are required")
    entry = base + expected[0]["rva"]
    stops = []
    for i, label in enumerate(("MISSING", "STOP0", "STOP1", "STOP2", "STOP3")):
        row = expected[max(0, i - 1)]
        lines = groups[label]
        # Limit the text check to the explicit source listing. Source-mode prompts can echo the same line.
        boundary = next((j for j,s in enumerate(lines) if s.strip() == "FORGE-LISTING"), None)
        if boundary is None or lines.count("FORGE-LISTING") != 1:
            raise ValueError(f"Missing listing marker at {label}")
        if lines.count("FORGE-LISTING-END") != 1 or lines.index("FORGE-LISTING-END") <= boundary:
            raise ValueError(f"Incomplete listing at {label}")
        names, listing = lines[:boundary], lines[boundary+1:lines.index("FORGE-LISTING-END")]
        ip = pick(names, rf"\s*FORGE-PC\s+({ADDRESS})\s*", "instruction pointer")
        address = int(ip[1].replace("`",""), 16)
        if not base <= address < end or address - base != row["rva"]:
            raise ValueError(f"{label} stopped at the wrong instruction RVA {address-base:#x}")
        location = pick(names, r"([^\s(].*?)\((\d+)\)\s*", "file and line")
        if PureWindowsPath(location[1]).name != row["file"] or int(location[2]) != row["line"]:
            raise ValueError(f"Unexpected source location at {label}: {location[0]}")
        symbol = pick(names, rf"\s*\(({ADDRESS})\)\s+steps!{re.escape(function)}"
            r"(?:\+0x([0-9a-f]+))?(?:\s+.*)?", "nearest recovered symbol")
        symbol_address = int(symbol[1].replace("`", ""), 16)
        displacement = int(symbol[2] or "0", 16)
        if symbol_address != entry or symbol_address + displacement != address:
            raise ValueError(f"The recovered function and offset do not explain the instruction pointer at {label}")
        current = [m for s in listing if (m := re.fullmatch(r">\s*(\d+):\s?(.*)", s))]
        if label == "MISSING":
            if any(re.match(r"^\s*>?\s*\d+:\s", s) or row["text"].strip() == s.strip() for s in listing):
                raise ValueError("Source unexpectedly displayed on the empty source path")
            continue
        if len(current) != 1 or int(current[0][1]) != row["line"] or current[0][2].strip() != row["text"].strip():
            raise ValueError(f"Wrong source text at {label}")
        stops.append(dict(rva=address-base, file=location[1], line=int(location[2]), text=current[0][2]))
    return stops


def commands(moved, empty, function="curated_write_steps"):
    result = [".lines -e", "l+t", "l+s", f".srcpath {empty}", ".symopt-0x40", ".symopt+0x400",
        ".reload /f steps.exe", ".echo FORGE-LINES-MODULE", "lm v m steps", f"bp steps!{function}", "g"]
    for label in LABELS[1:-1]:
        if label == "STOP0":
            result.append(f".srcpath {moved}")
        elif label != "MISSING":
            result.append("p")
        result.extend([f".echo FORGE-LINES-{label}", '.printf "FORGE-PC %p\\n", @$ip',
            "ln @$ip", ".echo FORGE-LISTING", "lsa @$ip", ".echo FORGE-LISTING-END"])
    return result + [".echo FORGE-LINES-END", "q"]


def run_case(cdb, inputs, out, function="curated_write_steps"):
    manifest = json.loads((inputs / "manifest.json").read_text(encoding="utf-8"))
    moved, empty = out / "relocated", out / "working"
    moved.mkdir(parents=True)
    empty.mkdir()
    for name, checksum in manifest["files"].items():
        # The package contains adjacent files with portable, recorded basenames.
        if PureWindowsPath(name).name != name or digest(inputs / name) != checksum:
            raise ValueError(f"Invalid debugger input {name}")
        shutil.copyfile(inputs / name, moved / name)
    steps = commands(moved, empty, function)
    script = out / "steps.cdb"
    script.write_text("\n".join(steps)+"\n", encoding="utf-8")
    env = {k:v for k,v in os.environ.items() if k.upper() not in (
        "_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH")}
    log = out / "cdb.log"
    # stdin supplies a new interactive command after each break. 'g' and 'p' can end a debugger command list.
    with log.open("wb") as output:
        subprocess.run([cdb, "-G", "-y", moved, "-srcpath", empty, moved / "steps.exe"], cwd=empty,
            env=env, input=("\r\n".join(steps)+"\r\n").encode("utf-8"), stdout=output, stderr=subprocess.STDOUT,
            timeout=180, check=True)
    stops = observation(log.read_text(encoding="utf-8", errors="replace"), manifest["stops"], moved / "steps.pdb", function)
    for name, checksum in manifest["files"].items():
        if digest(moved / name) != checksum:
            raise ValueError(f"Debugger changed input {name}")
    return {"files":manifest["files"], "stops":stops}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--cdb", type=Path)
    parser.add_argument("--compiler-reference-only", action="store_true", help="Check the independent compiler source and PDB")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
    from windbg_checks import find_cdb
    cdb = find_cdb(args.cdb, "x64")
    if cdb is None or cdb.parent.name.lower() != "x64":
        raise FileNotFoundError("Windows SDK x64 cdb.exe is required")
    out = args.out.resolve()
    out.mkdir(parents=True)
    if args.compiler_reference_only:
        result = run_case(cdb, args.inputs.resolve(), out / "compiler", "write_steps")
        (out / "steps.json").write_text(json.dumps(result, indent=4)+"\n", encoding="utf-8")
        print("The relocated compiler source matched at the breakpoint and three successive source steps")
        return
    results = {mode:run_case(cdb, args.inputs.resolve() / mode, out / mode) for mode in ("single", "split")}
    (out / "steps.json").write_text(json.dumps(results, indent=4)+"\n", encoding="utf-8")
    print("cdb recovered source display after moving both exports and made three verified source steps in each")


if __name__ == "__main__":
    main()
