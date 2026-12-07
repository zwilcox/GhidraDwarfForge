"""Require the live Windows debugger to load the exported PDB and reject a different identity."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import struct
import subprocess
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
from build_prototype import MsfFile, PeImage
from windbg_checks import find_cdb

BUILD_ID_CASES = ("build-id-match", "build-id-mismatch")
CASES = ("matched-rsds", "matched-nb10", "forced-no-directory", "wrong-identity", *BUILD_ID_CASES)
COMMANDS = r"""!sym noisy
.symopt-0x40
{symbol_options}
.echo FORGE-RELOAD
{reload_command}
.echo FORGE-LM
lm v a (poi(@$peb+0x10))
.echo FORGE-LMI
!lmi poi(@$peb+0x10)
{identity_check}.echo FORGE-END
q
"""


def observe(log, image, pdb, label):
    """Read the module row between executed markers. Echoed commands never count as evidence."""
    lines = log.splitlines()
    markers = ["FORGE-RELOAD", "FORGE-LM", "FORGE-LMI"]
    if label in BUILD_ID_CASES:
        markers.append("FORGE-IDENTITY")
    markers.append("FORGE-END")
    if [line for line in lines if line in markers] != list(markers):
        raise ValueError("incomplete or out-of-order cdb transcript")
    reload_start, lm, lmi = (lines.index(marker) for marker in markers[:3])
    # DbgEng can name the executable after its CodeView PDB, including an empty name.
    # Bind the listing to the launched image and the first loader event's actual address range.
    launched = [PureWindowsPath(line.removeprefix("CommandLine: ").strip().strip('"'))
        for line in lines[:reload_start] if line.startswith("CommandLine: ")]
    if launched != [image]:
        raise ValueError(f"unexpected debugger command line for {image}: {launched}")
    address_pair = r"([0-9a-f`]+)\s+([0-9a-f`]+)"
    loader = next((re.fullmatch(r"ModLoad:\s+" + address_pair + r"\s+(.+)", line.strip(), re.IGNORECASE)
        for line in lines[:reload_start] if line.startswith("ModLoad: ")), None)
    if not loader:
        raise ValueError("missing initial image loader event")
    def bounds(match):
        return tuple(int(match[n].replace("`", ""), 16) for n in (1, 2))
    runtime = bounds(loader)
    pattern = re.compile(address_pair + r"\s+[^()]*\(([^)]+)\)\s*(.*?)\s*$", re.IGNORECASE)
    rows = [m for line in lines[lm + 1:lmi] if (m := pattern.fullmatch(line.strip()))]
    if len(rows) != 1 or bounds(rows[0]) != runtime or runtime[0] >= runtime[1]:
        raise ValueError(f"expected the loaded module at its actual range {runtime}")
    state, filename = rows[0].group(3, 4)
    loaded_images = [match[1].strip() for line in lines[lm + 1:lmi]
        if (match := re.fullmatch(r"\s*Loaded symbol image file:\s*(.+)", line, re.IGNORECASE))]
    mismatch = any(
        PureWindowsPath(match[1]) == pdb
        for line in lines[reload_start + 1:lm]
        if (match := re.match(r"^DBGHELP:\s*(.+?\.pdb)\s+-\s+mismatched pdb\b", line, re.IGNORECASE)))
    loaded = state.lower() in ("pdb symbols", "private pdb symbols", "public pdb symbols") and PureWindowsPath(filename) == pdb
    no_symbols = state.lower() in ("no symbols", "export symbols") and not filename
    result = {"state": state, "loadedImage": str(launched[0]), "imageBase": runtime[0],
        "imageEnd": runtime[1], "symbolImageFiles": loaded_images, "loadedFile": filename,
        "matchingPathRejected": mismatch}
    if label in BUILD_ID_CASES:
        # The linker supplies a GUID and age but no filename for DbgEng to look up.
        # Check the actual PDB against the loaded image with WinDbg's explicit-file command.
        check = lines[lines.index("FORGE-IDENTITY") + 1:lines.index("FORGE-END")]
        signatures = [str(UUID(match[1])) for line in check if (match := re.fullmatch(
            r"\s*pdb sig:\s*([a-fA-F0-9-]{36})\s*", line))]
        ages = [int(match[1]) for line in check if (match := re.fullmatch(r"\s*age:\s*(\d+)\s*", line))]
        alias = PureWindowsPath(loader[3].strip()).name
        verdicts = [line.strip() for line in check if re.match(r"\s*(?:MATCH|.* MISMATCH):", line)]
        positive = label == "build-id-match"
        verdict = ("MATCH" if positive else "sig MISMATCH") + f": {pdb.name} and {alias}"
        identity = len(signatures) == len(ages) == 2 and (signatures[0] == signatures[1]) == positive and ages[0] == ages[1]
        result.update(imageAndPdbGuids=signatures, imageAndPdbAges=ages, explicitVerdict=verdicts)
        result["passed"] = identity and verdicts == [verdict] and (no_symbols or (positive and loaded and not mismatch))
    elif label == "wrong-identity":
        result["passed"] = no_symbols and mismatch
    else:
        result["passed"] = loaded and (label == "forced-no-directory" or not mismatch)
    return result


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
    forced = label == "forced-no-directory"
    reload_command = ".reload /i fixture.exe" if forced else ".reload /f"
    # ImageBaseAddress is at PEB+0x10 on both PE32+ hosts in this test matrix.
    identity_check = ""
    if label in BUILD_ID_CASES:
        identity_check = (".echo FORGE-IDENTITY\nas /x ForgeImageBase poi(@$peb+0x10)\n"
            + "!chksym ${ForgeImageBase} " + subprocess.list2cmdline([str(pdb)]) + "\n")
    script.write_text(COMMANDS.format(reload_command=reload_command, identity_check=identity_check,
        symbol_options=".symopt-0x400" if forced else ".symopt+0x400"), encoding="ascii")
    env = {key: value for key, value in os.environ.items()
        if key.upper() not in {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH"}}
    log_path = results / (label + ".log")
    with log_path.open("wb") as stream:
        process = subprocess.run([cdb, "-G", "-y", case, "-c", "$<" + str(script), image],
            cwd=results, env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=180)
    log = log_path.read_text(encoding="utf-8", errors="replace")
    observed = observe(log, PureWindowsPath(image), PureWindowsPath(pdb), label)
    if label in BUILD_ID_CASES:
        guid, age, name = PeImage(image.read_bytes()).rsds()
        info = MsfFile(pdb.read_bytes()).read(1)
        expected_guids = [str(UUID(bytes_le=value)) for value in (guid, info[12:28])]
        observed["passed"] &= (name == "" and observed["imageAndPdbGuids"] == expected_guids
            and observed["imageAndPdbAges"] == [age, struct.unpack_from("<I", info, 8)[0]])
    observed.update(exitCode=process.returncode, reloadCommand=reload_command, expectedPdb=str(pdb), imageSha256=row["imageSha256"],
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
