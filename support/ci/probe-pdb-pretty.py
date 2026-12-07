"""Measure LLVM's semantic PDB reader and preserve the actual output for every proposed profile."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", type=Path, nargs="+")
    parser.add_argument("--pdbutil", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    inputs = sorted(p for root in args.inputs for p in root.rglob("*.pdb"))
    assert inputs
    args.out.mkdir(exist_ok=True, parents=True)
    invalid = args.out / "invalid.pdb"
    invalid.write_bytes(b"Invalid PDB for semantic reader control.\n")
    matrix = {}
    version = subprocess.check_output([args.pdbutil, "--version"], text=True).strip()
    for i, path in enumerate(inputs + [invalid]):
        before = sha256(path.read_bytes()).hexdigest()
        cases = {}
        for label, flags in (("identity", []), ("symbols", ["--compilands", "--externals"]),
                             ("types", ["--classes", "--class-definitions=none", "--enums"])):
            command = [args.pdbutil, "pretty", "--native", *flags, str(path)]
            p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
            text = p.stdout.decode("utf-8", errors="replace")
            name = f"{i:02d}-{label}.txt"
            (args.out / name).write_bytes(p.stdout)
            cases[label] = {"exit":p.returncode, "output":name, "lines":len(text.splitlines())}
        assert before == sha256(path.read_bytes()).hexdigest()
        matrix[str(i)] = {"path":str(path), "sha256":before, "cases":cases}
        print(path, [(k,c["exit"],c["lines"]) for k,c in cases.items()], flush=True)
    (args.out / "result.json").write_text(json.dumps({"version":version, "platform":os.name, "profiles":matrix},indent=4)+"\n")

if __name__ == "__main__":
    main()
