"""Cross-check installed fixture PDBs with LLVM’s structural and semantic readers."""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from uuid import UUID

def read(path):
    return json.loads(path.read_bytes())

def name_pdbs(root):
    base = root / "pdb-names"
    fact = read(base / "validation.json")
    for delta in ("0","0x2000000"):
        yield base / ("case-" + delta) / "fixture.pdb", fact["runs"][delta]["debugSha256"]
    replacement = fact["ownedReplacement"]
    if replacement["beforePdbSha256"] == replacement["afterPdbSha256"]:
        raise ValueError("The analyst rename produced an unchanged PDB")
    yield base / "owned-replacement/fixture.pdb", replacement["afterPdbSha256"]


def name_compiler_pair(root):
    path = root / "pdb-names"
    names = read(path/"validation.json")
    return ("pdb-names/compiler/reference.pdb", path/"compiler/reference.exe", path/"compiler/reference.pdb",
           names["fixture"]["inputSha256"], sha256((path/"foreign/fixture.pdb").read_bytes()).hexdigest(),
           names["runs"]["0"]["debugSha256"])


def collect(root, *, windows_exports=False):
    inputs = {}
    def add(path, checksum):
        if not path.is_file() or sha256(path.read_bytes()).hexdigest() != checksum:
            raise ValueError(f"Missing or changed fixture PDB: {path}")
        inputs[path.relative_to(root).as_posix()] = checksum
    for path, checksum in name_pdbs(root):
        add(path, checksum)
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
    for arch in ("arm32","mips","powerpc","sh4"):
        base = root / "pdb-experimental" / arch
        add(base / "generated/legacy.pdb", read(base / "result.json")["hashes"]["output"])
    if windows_exports:
        return inputs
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
    for arch in ("x86","arm64"):
        for kind in ("compiler","forge"):
            base = root / "pdb-machines" / arch / "inputs" / kind
            add(base / "machines.pdb", read(base / "manifest.json")["pdbSha256"])
    for arch in ("x64","arm64"):
        base = root / "pdb-classes" / arch
        add(base / "generated/classes.pdb", read(base / "result.json")["pdbSha256"])
    return inputs

def compiler_pairs(root, class_reference, experimental_reference=None):
    if experimental_reference is None:
        experimental_reference = root / "pdb-experimental-reference"
    yield name_compiler_pair(root)
    path = experimental_reference / "arm32"
    report = read(root / "pdb-experimental/arm32/result.json")
    original = read(path / "original.json")
    if original["imageSha256"] != report["hashes"]["input"] or not report["compilerPdbSha256"]:
        raise ValueError("Different ARM32 compiler and exporter inputs")
    yield ("pdb-experimental/arm32/compiler/legacy.pdb", path / "legacy.exe", path / "compiler.pdb",
           original["imageSha256"], report["compilerPdbSha256"], report["hashes"]["output"])
    path = root / "pdb-lines"
    step_files = read(path/"inputs/single/manifest.json")["files"]
    yield ("pdb-lines/compiler/reference.pdb", path/"compiler/steps.exe", path/"compiler/reference.pdb",
           step_files["steps.exe"], None, step_files["steps.pdb"])
    if class_reference is None:
        return
    for arch in ("x64", "arm64"):
        path = root / "pdb-export/diagnostics" / arch
        rows = read(root / "pdb-export/inputs" / arch / "manifest.json")
        yield (f"pdb-export/diagnostics/{arch}/reference.pdb", path/"fixture.exe", path/"reference.pdb",
               rows["matched-rsds"]["imageSha256"], None, rows["matched-rsds"]["pdbSha256"])
    for arch in ("x64","arm64"):
        path = class_reference / arch
        generated = read(root / "pdb-classes" / arch / "result.json")
        manifest = read(path/"reference.json")
        if generated["compilerPdbSha256"] != manifest["pdbSha256"] or generated["imageSha256"] != manifest["imageSha256"]:
            raise ValueError(f"Different compiler and exporter inputs for MSVC {arch}")
        yield (f"pdb-classes/{arch}/compiler/classes.pdb", path/"classes.exe", path/"compiler.pdb",
               manifest["imageSha256"], manifest["pdbSha256"], generated["pdbSha256"])


def copy_compiler_pairs(pairs, destination, manifest):
    # Check the compiler PDB against the original PE before copying it into the bundle.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
    from build_prototype import MsfFile, PeImage

    for name, image, pdb, expected_image, expected_pdb, forge_digest in pairs:
        pe_bytes = image.read_bytes()
        raw = pdb.read_bytes()
        digest = sha256(raw).hexdigest()
        if expected_image != sha256(pe_bytes).hexdigest() or expected_pdb is not None and digest != expected_pdb:
            raise ValueError(f"Compiler inputs differ from the fixture evidence for {name}")
        if digest == forge_digest or name in manifest:
            raise ValueError(f"The compiler control duplicates another fixture input: {name}")
        pe = PeImage(pe_bytes)
        guid, age, _ = pe.rsds()
        msf = MsfFile(raw)
        info = msf.read(1)
        dbi = msf.read(3)
        if (info[12:28] != guid or int.from_bytes(info[8:12], "little") != age or
                int.from_bytes(dbi[8:12], "little") != age or int.from_bytes(dbi[58:60], "little") != pe.machine):
            raise ValueError(f"Compiler PDB GUID, age or machine differs from the original PE for {name}")
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        manifest[name] = digest


def write_bundle(root, destination, class_reference, experimental_reference=None):
    inputs = collect(root, windows_exports=class_reference is None)
    destination.mkdir(parents=True)
    for name in inputs:
        output = destination / name
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, output)
    copy_compiler_pairs(compiler_pairs(root, class_reference, experimental_reference), destination, inputs)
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
    if name == "pdb-experimental/arm32/compiler/legacy.pdb":
        return ("ForgePair",)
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


def check_renamed_procedure(symbols):
    names = re.findall(r"(?m)\bS_[GL]PROC32\s+\[size = \d+\] `([^`]+)`", symbols)
    if names.count("revised_scale") != 1 or "curated_scale" in names:
        raise ValueError("The PDB lacks the expected analyst rename")
    return "revised_scale"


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
        structural = invoke("dump", "--summary", "--types", "--symbols", "--globals", "--publics")
        semantic = invoke("pretty", "--native", "--compilands", "--classes", "--class-definitions=none", "--enums")
        entry = inspect_output(name, path.stat().st_size, structural, semantic)
        if name == "pdb-names/owned-replacement/fixture.pdb":
            entry["renamedProcedure"] = check_renamed_procedure(invoke("dump", "--symbols"))
        entry["sha256"] = expected_hash
        if sha256(path.read_bytes()).hexdigest() != expected_hash:
            raise ValueError(f"LLVM changed fixture {name}")
        results[name] = entry
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--pack-from", type=Path, help="Collect the full release fixture set")
    sources.add_argument("--pack-windows-from", type=Path, help="Collect the five fixture suites exported by Windows Ghidra")
    parser.add_argument("--experimental-reference", type=Path, help="Downloaded experimental PE and compiler PDB fixtures")
    parser.add_argument("--class-reference", type=Path, help="MSVC compiler reference directories for x64 and ARM64")
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--pdbutil", required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--compare-with", type=Path, help="Require the same PDB hashes, identities and types as the other host")
    args = parser.parse_args()
    if args.pack_from:
        if not args.class_reference:
            parser.error("--pack-from requires --class-reference")
        write_bundle(args.pack_from, args.bundle, args.class_reference)
    elif args.pack_windows_from:
        if not args.experimental_reference:
            parser.error("--pack-windows-from requires --experimental-reference")
        write_bundle(args.pack_windows_from, args.bundle, None, args.experimental_reference)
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
