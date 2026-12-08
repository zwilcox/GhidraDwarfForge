"""Prepare isolated compiler/Forge symbol paths with the identical original PE in both."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(compiler_dir, exported, out):
    facts = json.loads((compiler_dir / "facts.json").read_text(encoding="utf-8"))
    image = compiler_dir / "types.exe"
    if digest(image) != facts["imageSha256"]:
        raise ValueError("Compiler fixture changed")
    runs = []
    for attempt in ("first", "repeat"):
        log = (exported / (attempt + ".log")).read_text(encoding="utf-8")
        matches = re.findall(r"(?m)^INFO\s+GhidraDwarfForge\.java> GhidraDwarfForge report: (\{.*\})\s*\(GhidraScript\)\s*$", log)
        if len(matches) != 1:
            raise ValueError(f"Expected exactly one packaged exporter report for {attempt}")
        report = json.loads(matches[0])
        if (report["status"], report["format"], report["machine"], report["identitySource"]) != ("SUCCESS", "PE_PDB", 0x8664, "RSDS"):
            raise ValueError("Expected a successful RSDS x64 PE export")
        artifacts = report["artifacts"]
        if artifacts["inputSha256"] != facts["imageSha256"]:
            raise ValueError("Compiler and exporter used different inputs")
        for ext, field in ((".pdb", "outputSha256"), (".c", "sourceSha256")):
            if digest(exported / (attempt + ext)) != artifacts[field]:
                raise ValueError(f"{attempt} {field} differs from the saved output")
        runs.append(artifacts)
    if runs[0] != runs[1]:
        raise ValueError("Re-export changed the artifact paths or hashes")
    write_inputs(compiler_dir, facts, {"compiler": compiler_dir / "reference.pdb", "forge": exported / "first.pdb"}, out)


def write_inputs(compiler_dir, facts, symbols, out):
    image = compiler_dir / "types.exe"
    if digest(image) != facts["imageSha256"]:
        raise ValueError("The debugger input differs from the linked executable")
    out.mkdir()
    hashes = {}
    for name, pdb in symbols.items():
        path = out/name
        path.mkdir()
        shutil.copyfile(image, path/"types.exe")
        shutil.copyfile(pdb, path/"types.pdb")
        hashes[name] = digest(path/"types.pdb")
    if len(set(hashes.values())) != len(symbols):
        raise ValueError("Both symbol paths contain the compiler's PDB")
    (out / "pdb-hashes.json").write_text(json.dumps(hashes, indent=4)+"\n", encoding="utf-8")
    shutil.copyfile(compiler_dir / "facts.json", out / "facts.json")


if __name__ == "__main__":
    pack(*(Path(p) for p in sys.argv[1:]))
