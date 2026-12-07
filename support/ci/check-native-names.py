"""Collect the native Windows M2 artifacts with the same routines used by the release workflow."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path("src/test/pdb/release").resolve()))
from check_pretty import copy_compiler_pairs, name_compiler_pair, name_pdbs

root = Path("build/windows-export")
destination = Path("build/windows-names-bundle")
destination.mkdir(parents=True)
manifest = {}
for path, checksum in name_pdbs(root):
    name = path.relative_to(root).as_posix()
    assert sha256(path.read_bytes()).hexdigest() == checksum
    target = destination / name
    target.parent.mkdir(parents=True)
    shutil.copyfile(path, target)
    manifest[name] = checksum
copy_compiler_pairs([name_compiler_pair(root)], destination, manifest)
assert len(manifest) == 4 and len(set(manifest.values())) == 3
(destination / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n")
