"""Run the installed extension against the curated x86 and ARM64 PE programs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("names", "locals", "prototype", "abi", "lines")]
from build_prototype import PeImage
from export_dbi_fixture import Collection, export, run, write_json
from export_locals import observe_export
from machine_debugger_input import prepare
from machine_symbols import linker_symbols, verify
from verify_dbi import digest


def execute(args, arch, projects, coverage=None):
    reference = args.reference/arch
    root = args.out/arch
    root.mkdir(parents=True)
    isolated = root/"original"
    isolated.mkdir()
    target = isolated/"machines.exe"
    shutil.copyfile(reference/"machines.exe",target)
    original = digest(target)
    image = PeImage(target.read_bytes())
    original_symbols = linker_symbols(image,(reference/"machines.map").read_text())
    # The saved Ghidra analysis uses the original linked addresses and the authored declarations.
    # The compiler PDB remains separate and is read only by the independent verifier.
    facts = {"architecture":arch,"imageSha256":original,"linkerSymbols":original_symbols}
    write_json(root/"analysis.json",facts)
    project = "machine_"+arch
    headless = args.ghidra/"support"/("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    for mode in ("curate","observe"):
        action = ["-import",target] if mode=="curate" else ["-process",target.name,"-noanalysis","-readOnly"]
        log = run([headless,projects,project,*action,"-scriptPath",HERE,"-postScript",
                   "PrepareMachineFixture.java",mode,root/"analysis.json"],root/(mode+".log"))
        count = 5 if arch=="x86" else 3
        if f"Verified {count} saved signatures and original public names on {arch}" not in log:
            raise ValueError(f"Saved analysis did not pass the {mode} check for {arch}")
    generations = []
    out = root/"forge"
    out.mkdir()
    pdb = out/"machines.pdb"
    for label in ("first","repeat"):
        log = export(args, projects, target, out/(label+".log"), pdb, project_name=project,
            coverage=coverage, coverage_label=f"{arch}-{label}")
        generations.append(observe_export(out,target,pdb,log,original))
    if generations[0] != generations[1]:
        raise ValueError("The two exports differ")
    compiled = verify(reference,arch,reference/"compiler.pdb")
    generated = verify(reference,arch,pdb)
    if compiled["code"] != generated["code"] or compiled["imageSha256"] != generated["imageSha256"]:
        raise ValueError("PDBs disagree on the original call instructions or return addresses")
    if compiled["pdbSha256"] == generated["pdbSha256"]:
        raise ValueError("Expected independently generated PDBs")
    inputs = root/"inputs"
    manifests = {}
    for name,location,report,source in (
            ("compiler",reference/"compiler.pdb",compiled,HERE/"machines.cpp"),
            ("forge",pdb,generated,out/"machines.pdb.c")):
        prepare(arch, args.pdbutil, target, location, source, report, inputs / name, root / (name + "-lines"),
                linker_evidence=reference if name == "compiler" else None)
        manifests[name] = json.loads((inputs / name / "manifest.json").read_bytes())
    print(f"{arch}: paired exports verified with the original linker symbols, calling conventions and code bytes")
    hashes, _ = generations[0]
    return {"artifacts": hashes, "manifests": manifests}


def run_fixtures(args, coverage):
    failures = []
    measured = {}
    with tempfile.TemporaryDirectory(dir=args.projects, prefix="forge-machines-") as temp:
        for arch in ("x86", "arm64"):
            try:
                measured[arch] = execute(args, arch, Path(temp), coverage)
            except (ValueError, RuntimeError, subprocess.CalledProcessError) as error:
                failures.append(f"{arch}: {error}")
    if failures:
        raise SystemExit("\n".join(failures))
    if coverage is not None and coverage.enabled:
        receipt = args.out / "coverage-oracle.json"
        write_json(receipt, {"status": "PASS_HOST_PE_MACHINES", "targets": measured})
        coverage.finish(receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("reference","ghidra","wrapper","out","projects"):
        parser.add_argument("--"+flag,type=Path,required=True)
    parser.add_argument("--pdbutil",default="llvm-pdbutil" if os.name=="nt" else "llvm-pdbutil-18")
    args = parser.parse_args()
    for flag in ("reference","ghidra","wrapper","out","projects"):
        setattr(args,flag,getattr(args,flag).resolve())
    args.projects.mkdir(parents=True,exist_ok=True)
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-machines", installed, "headless") if os.name != "nt" else None
    run_fixtures(args, coverage)


if __name__ == "__main__":
    main()
