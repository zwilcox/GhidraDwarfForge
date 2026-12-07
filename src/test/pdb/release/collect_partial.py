"""Pack the four Windows-produced x64 suites and verify each against its exporter evidence."""
from hashlib import sha256
from pathlib import Path
import sys

from check_pretty import copy_compiler_pairs, name_compiler_pair, name_pdbs, read
import json

def collect(root, destination):
    hashes = {}
    def add(source, expected):
        raw = source.read_bytes()
        assert expected == sha256(raw).hexdigest(), source
        name = source.relative_to(root)
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        hashes[name.as_posix()] = expected

    for path, digest in name_pdbs(root):
        add(path, digest)
    types = root / "pdb-types/inputs"
    hashed_types = read(types / "pdb-hashes.json")
    locals_ = root / "pdb-locals/inputs"
    hashed_locals = read(locals_ / "manifest.json")["pdbSha256"]
    for kind in ("compiler", "forge"):
        add(types / kind / "types.pdb", hashed_types[kind])
        add(locals_ / kind / "locals.pdb", hashed_locals[kind])
    lines = root / "pdb-lines"
    for mode in ("single", "split"):
        group = lines / "inputs" / mode
        add(group / "steps.pdb", read(group / "manifest.json")["files"]["steps.pdb"])
    single = read(lines / "inputs/single/manifest.json")["files"]
    source_reference = ("pdb-lines/compiler/reference.pdb", lines / "compiler/steps.exe",
                        lines / "compiler/reference.pdb", single["steps.exe"], None, single["steps.pdb"])
    copy_compiler_pairs((name_compiler_pair(root), source_reference), destination, hashes)
    assert len(hashes) == 11
    (destination / "manifest.json").write_text(json.dumps(hashes, indent=4, sort_keys=True) + "\n")

if __name__ == "__main__":
    collect(Path(sys.argv[1]), Path(sys.argv[2]))
