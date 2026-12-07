"""Cross-check installed fixture PDBs with LLVM’s structural and semantic readers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
from uuid import UUID

def read(path):
    return json.loads(path.read_bytes())

def collect(root):
    inputs = {}
    def add(path, checksum):
        if not path.is_file() or sha256(path.read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Missing or changed fixture PDB: {path}")
        inputs[path.relative_to(root).as_posix()] = checksum
    for arch in ("x64", "arm64"):
        base = root / "pdb-export/inputs" / arch
        manifest = read(base / "manifest.json")
        expected = {"matched-rsds", "matched-nb10", "forced-no-directory", "build-id-match", "build-id-mismatch", "wrong-identity"}
        if set(manifest) != expected:
            raise ValueError(f"Incomplete identity fixture matrix for {arch}")
        for case, row in manifest.items():
            leaf = row["pdb"]
            if Path(leaf).name != leaf or "\\" in leaf:
                raise ValueError(f"Non-local PDB filename in {arch} {case}")
            add(base / case / leaf, row["pdbSha256"])
    base = root / "pdb-names"
    fact = read(base / "validation.json")
    for delta in ("0","0x2000000"):
        add(base / ("case-" + delta) / "fixture.pdb", fact["runs"][delta]["debugSha256"])
    base = root / "pdb-types/inputs"
    hashes = read(base / "pdb-hashes.json")
    for kind in ("compiler","forge"):
        add(base / kind / "types.pdb", hashes[kind])
    base = root / "pdb-lines/inputs"
    for mode in ("single","split"):
        add(base / mode / "steps.pdb", read(base / mode / "manifest.json")["files"]["steps.pdb"])
    base = root / "pdb-locals/inputs"
    hashes = read(base / "manifest.json")["pdbSha256"]
    for kind in ("compiler","forge"):
        add(base / kind / "locals.pdb", hashes[kind])
    for arch in ("x86","arm64"):
        for kind in ("compiler","forge"):
            base = root / "pdb-machines" / arch / "inputs" / kind
            add(base / "machines.pdb", read(base / "manifest.json")["pdbSha256"])
    for arch in ("x64","arm64"):
        base = root / "pdb-classes" / arch
        add(base / "generated/classes.pdb", read(base / "result.json")["pdbSha256"])
    for arch in ("arm32","mips","powerpc","sh4"):
        base = root / "pdb-experimental" / arch
        add(base / "generated/legacy.pdb", read(base / "result.json")["hashes"]["output"])
    return inputs

def write_bundle(root, destination):
    inputs = collect(root)
    destination.mkdir(parents=True)
    for name in inputs:
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, output)
    (destination / "manifest.json").write_text(json.dumps(inputs, indent=4, sort_keys=True) + "\n")
    return inputs


def checked_field(text, label, pattern):
    matches = re.findall(rf"^[ \t]*{label}:[ \t]*({pattern})[ \t]*$", text, re.MULTILINE | re.IGNORECASE)
    if len(matches) != 1:
        raise ValueError(f"Expected one LLVM {label} field, found {len(matches)}")
    return matches[0]


def identity(text):
    return (str(UUID(checked_field(text, "GUID", r"\{[a-f0-9-]{36}\}"))),
            int(checked_field(text, "Age", r"\d+")))


def expected_types(name):
    if name.startswith("pdb-types/"):
        return ("Chain", "Flags", "Pair", "Word")
    if name.startswith("pdb-machines/"):
        return ("Accumulator",) if "/x86/" in name else ("FloatPair",)
    if name.startswith("pdb-classes/"):
        return ("shapes::Drawing",)
    if name.startswith("pdb-experimental/"):
        return ("RecoveredPair",)
    return ()


def inspect_output(name, size, dump, pretty):
    reported = identity(pretty)
    if identity(dump) != reported:
        raise ValueError(f"LLVM structural and semantic identities disagree for {name}")
    if int(checked_field(pretty, "Size", r"\d+ bytes").split()[0]) != size:
        raise ValueError(f"Incorrect semantic PDB size for {name}")
    if not {"---COMPILANDS---", "---TYPES---"} <= set(pretty.splitlines()):
        raise ValueError(f"Missing semantic type or compiland listing for {name}")
    for typename in expected_types(name):
        # Some native reader versions concatenate adjacent class declarations on one line.
        if not re.search(r"(?:class|struct|union)\s+" + re.escape(typename) + r"(?=(?:class|struct|union)\s|\s|$)", pretty):
            raise ValueError(f"Missing semantic type {typename} in {name}")
    if name.startswith("pdb-types/") and not all(re.search(pattern, pretty, re.MULTILINE) for pattern in
            (r"\benum\s+Color\b", r"^\s*Red\s*=\s*3\s*$", r"^\s*Blue\s*=\s*11\s*$")):
        raise ValueError(f"Missing Color enum or values in {name}")
    return {"guid":reported[0], "age":reported[1], "bytes":size, "types":list(expected_types(name))}


def check_bundle(bundle, tool):
    manifest = read(bundle / "manifest.json")
    if not manifest or set(manifest) != {p.relative_to(bundle).as_posix() for p in bundle.rglob("*.pdb")}:
        raise ValueError("Fixture manifest and PDB bundle contents differ")
    results = {}
    for name, expected_hash in sorted(manifest.items()):
        relative = PurePosixPath(name)
        if relative.is_absolute() or ".." in relative.parts or "\\" in name or ":" in name:
            raise ValueError(f"Invalid fixture path {name}")
        path = bundle / relative
        if sha256(path.read_bytes()).hexdigest() != expected_hash:
            raise ValueError(f"Fixture digest changed for {name}")
        def invoke(*arguments):
            process = subprocess.run([tool, *arguments, str(path)], capture_output=True, text=True, errors="replace", timeout=60)
            if process.returncode or process.stderr.strip():
                raise RuntimeError(f"LLVM {arguments[0]} failed for {name}: {process.returncode} {process.stderr} {process.stdout}")
            return process.stdout
        structural = invoke("dump", "--summary")
        semantic = invoke("pretty", "--native", "--compilands", "--classes", "--class-definitions=none", "--enums")
        entry = inspect_output(name, path.stat().st_size, structural, semantic)
        entry["sha256"] = expected_hash
        if sha256(path.read_bytes()).hexdigest() != expected_hash:
            raise ValueError(f"LLVM changed fixture {name}")
        results[name] = entry
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pack-from", type=Path, help="Collect the validated fixture outputs into a new bundle")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--pdbutil", required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--compare-with", type=Path, help="Require the same PDB hashes, identities and types as the other host")
    args = parser.parse_args()
    if args.pack_from:
        write_bundle(args.pack_from, args.bundle)
    results = check_bundle(args.bundle, args.pdbutil)
    if args.compare_with and results != read(args.compare_with)["fixtures"]:
        raise ValueError("Windows and Linux semantic fixture results differ")
    args.results.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.results.parent) as tmp:
        invalid = Path(tmp) / "invalid.pdb"
        invalid.write_bytes(b"This file has no PDB records.\n")
        trial = subprocess.run([args.pdbutil, "pretty", "--native", str(invalid)], capture_output=True, timeout=60)
        if trial.returncode <= 0:
            raise ValueError("LLVM did not cleanly reject the invalid-file control")
    version = subprocess.check_output([args.pdbutil, "--version"], text=True).strip()
    args.results.write_text(json.dumps({"llvm":version,"fixtures":results,"invalidFileExit":trial.returncode}, indent=4) + "\n")
    print(f"LLVM's structural and semantic readers agreed on {len(results)} fixture PDBs.")


if __name__ == "__main__":
    main()
