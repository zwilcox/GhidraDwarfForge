"""Prepare isolated live debugger inputs from a PDB and a separately checked original executable."""
import argparse
import hashlib
import json
from pathlib import Path, PureWindowsPath
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "lines"))
from check_lines import read_c13, disk_sections
from machine_frames import check_frames
from machine_symbols import verify


def step_witness(tool, root, pdb, image, source, machine):
    yaml = root/"source-lines.yaml"
    with yaml.open("wb") as output:
        subprocess.run([tool,"pdb2yaml","--modules","--subsections=lines",pdb],stdout=output,check=True,timeout=120)
    _, lines = read_c13(yaml.read_text(encoding="utf-8"),disk_sections(image.read_bytes()))
    actual = source.read_text(encoding="utf-8").splitlines()
    seen = []
    for pc in machine["code"]["leafInstructions"]:
        if pc not in lines:
            continue
        recorded, line = lines[pc]
        if PureWindowsPath(recorded).name != source.name or not 1 <= line <= len(actual):
            raise ValueError("Incorrect source file or line for cdecl_calc")
        if not seen or line != seen[-1]["line"]:
            seen.append({"rva":pc,"line":line,"file":source.name,"text":actual[line-1]})
        if len(seen) == 2:
            return seen
    raise ValueError("Need distinct source statements at two real instructions in cdecl_calc")


def prepare(architecture, tool, target, pdb, source, report, folder, evidence, *, linker_evidence=None):
    folder.mkdir(parents=True)
    evidence.mkdir(parents=True)
    for origin, name in ((target, "machines.exe"), (pdb, "machines.pdb"), (source, source.name)):
        shutil.copyfile(origin, folder / name)
    steps = step_witness(tool, evidence, pdb, target, source, report)
    if architecture == "x86":
        frames = subprocess.check_output([tool, "dump", "-fpo", pdb], text=True, timeout=120)
        (evidence / "frames.txt").write_text(frames, encoding="utf-8")
        report["unwindAtStops"] = check_frames(frames, report["symbols"], report["code"])
    manifest = dict(report, source=source.name, sourceSha256=hashlib.sha256(source.read_bytes()).hexdigest(), steps=steps)
    if linker_evidence is not None:
        hashes = {}
        for name in ("machines.map", "instructions.txt"):
            path = folder / name
            shutil.copyfile(linker_evidence / name, path)
            hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest["linkerEvidenceSha256"] = hashes
    (folder / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pdbutil", required=True)
    args = parser.parse_args()
    for arch in ("x86", "arm64"):
        root = args.reference / arch
        pdb = root / "compiler.pdb"
        report = verify(root, arch, pdb)
        prepare(arch, args.pdbutil, root / "machines.exe", pdb, HERE / "machines.cpp", report,
            args.out / arch / "compiler", args.out / arch / "evidence", linker_evidence=root)


if __name__ == "__main__":
    main()
