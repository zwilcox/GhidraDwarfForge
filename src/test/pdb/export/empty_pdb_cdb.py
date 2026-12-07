"""Require the live Windows debugger to load the exported PDB and reject a different identity."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
from windbg_checks import find_cdb

CASES = ("matched-rsds", "matched-nb10", "matched-build-id", "forced-build-id", "forced-no-directory", "wrong-identity")
COMMANDS = """!sym noisy
.symopt-0x40
{symbol_options}
.echo FORGE-RELOAD
.reload {reload_option} fixture.exe
.echo FORGE-LM
lm v m fixture
.echo FORGE-LMI
!lmi fixture
.echo FORGE-END
q
"""


def observe(log, image, pdb, label):
    """Read the module row between executed markers. Echoed commands never count as evidence."""
    lines = log.splitlines()
    markers = ("FORGE-RELOAD", "FORGE-LM", "FORGE-LMI", "FORGE-END")
    if [line for line in lines if line in markers] != list(markers):
        raise ValueError("incomplete or out-of-order cdb transcript")
    reload_start, lm, lmi = (lines.index(marker) for marker in markers[:3])
    module = image.stem
    row_pattern = re.compile(r"[0-9a-f`]+\s+[0-9a-f`]+\s+" + re.escape(module) +
        r"\s+(?:[A-Z]\s+)?\(([^)]+)\)\s*(.*?)\s*$", re.IGNORECASE)
    rows = [match.groups() for line in lines[lm + 1:lmi] if (match := row_pattern.fullmatch(line.strip()))]
    if len(rows) != 1:
        raise ValueError(f"expected one loaded module row for {module}, got {rows}")
    state, filename = rows[0]
    loaded_images = [PureWindowsPath(match[1].strip()) for line in lines[lm + 1:lmi]
        if (match := re.fullmatch(r"\s*Loaded symbol image file:\s*(.+)", line, re.IGNORECASE))]
    if loaded_images != [image]:
        raise ValueError(f"Expected {image} in the loaded module row, got {loaded_images}")
    mismatch = any(
        PureWindowsPath(match[1]) == pdb
        for line in lines[reload_start + 1:lm]
        if (match := re.match(r"^DBGHELP:\s*(.+?\.pdb)\s+-\s+mismatched pdb\b", line, re.IGNORECASE)))
    if label == "wrong-identity":
        passed = state.lower() in ("no symbols", "export symbols") and not filename and mismatch
    else:
        passed = (state.lower() in ("pdb symbols", "private pdb symbols", "public pdb symbols") and
            PureWindowsPath(filename) == pdb and
            (label in ("forced-no-directory", "forced-build-id") or not mismatch))
    return {"state": state, "loadedImage": str(loaded_images[0]), "loadedFile": filename,
        "matchingPathRejected": mismatch, "passed": passed}


def test_case(cdb, inputs, manifest, label, results):
    case = (inputs / label).resolve(strict=True)
    image = case / "fixture.exe"
    row = manifest[label]
    pdb = case / row["pdb"]
    if {p.name for p in case.iterdir()} != {image.name, pdb.name}:
        raise ValueError(f"unexpected extra file in the debugger search directory {case}")
    for path, expected in ((pdb, row["pdbSha256"]), (image, row["imageSha256"])):
        if sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f"the debugger input differs from the exporter receipt: {path}")
    script = results / (label + ".cdb")
    forced = label in ("forced-no-directory", "forced-build-id")
    reload_option = "/i" if forced else "/f"
    script.write_text(COMMANDS.format(reload_option=reload_option,
        symbol_options=".symopt-0x400" if forced else ".symopt+0x400"), encoding="ascii")
    env = {key: value for key, value in os.environ.items()
        if key.upper() not in {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH"}}
    log_path = results / (label + ".log")
    with log_path.open("wb") as stream:
        process = subprocess.run([cdb, "-G", "-y", case, "-c", "$<" + str(script), image],
            cwd=results, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=180)
    log = log_path.read_text(encoding="utf-8", errors="replace")
    observed = observe(log, PureWindowsPath(image), PureWindowsPath(pdb), label)
    observed.update(exitCode=process.returncode, reloadOption=reload_option, expectedPdb=str(pdb), imageSha256=row["imageSha256"],
        pdbSha256=row["pdbSha256"])
    observed["passed"] = observed["passed"] and process.returncode == 0
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--results", required=True, type=Path)
    parser.add_argument("--arch", choices=("x64", "arm64"), required=True)
    args = parser.parse_args()
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    cdb = find_cdb(None, args.arch)
    if not cdb or cdb.parent.name.lower() != args.arch:
        raise SystemExit(f"cannot find the {args.arch} Windows SDK debugger")
    manifest = json.loads((args.inputs / "manifest.json").read_text(encoding="utf-8"))
    if set(manifest) != set(CASES):
        raise ValueError(f"Expected the debugger cases {CASES}, got {tuple(manifest)}")
    observations = {}
    for label in CASES:
        try:
            observations[label] = test_case(cdb, args.inputs, manifest, label, results)
        except (OSError, ValueError, subprocess.SubprocessError) as failure:
            observations[label] = {"passed": False, "error": str(failure)}
    record = {"arch": args.arch, "cdb": str(cdb), "cases": observations}
    (results / "results.json").write_text(json.dumps(record, indent=4) + "\n", encoding="utf-8")
    print(json.dumps(record, indent=4))
    if not all(row["passed"] for row in observations.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
