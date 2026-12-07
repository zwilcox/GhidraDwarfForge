"""Collect existing CI fixture outputs into the inputs for the cross-platform reader check."""
from hashlib import sha256
import json
from pathlib import Path
import shutil

src = Path("build/input")
dest = Path("build/pdb-semantic-inputs")
dest.mkdir(parents=True)
manifest = {}

def add(path, name, expected):
    if sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError(f"Input PDB differs from the producer manifest: {path}")
    output = dest / name
    output.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(path, output)
    manifest[name] = expected

def one(root, pattern):
    items = list(root.rglob(pattern))
    if len(items) != 1:
        raise ValueError(f"Expected one {pattern} in {root}, found {items}")
    return items[0]

names = src / "names"
nf = json.loads(one(names, "manifest.json").read_bytes())
add(one(names, "fixture.pdb"), "pdb-names/case-0/fixture.pdb", nf["sha256"]["fixture.pdb"])
for arch in ("x64", "arm64"):
    path = one(src / "identities", arch + "/manifest.json")
    rows = json.loads(path.read_bytes())
    assert len(rows) == 6
    for case, record in rows.items():
        name = record["pdb"]
        add(path.parent / case / name, f"pdb-export/inputs/{arch}/{case}/{name}", record["pdbSha256"])
for arch in ("x86","arm64"):
    facts = one(src / "machines", arch + "/compiler/manifest.json")
    row = json.loads(facts.read_bytes())
    assert row["architecture"] == arch
    add(facts.parent / "machines.pdb", f"pdb-machines/{arch}/inputs/compiler/machines.pdb", row["pdbSha256"])
assert len(manifest) == 15
(dest / "manifest.json").write_text(json.dumps(manifest, indent=4, sort_keys=True) + "\n")
