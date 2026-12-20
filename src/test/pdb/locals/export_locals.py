"""Build the x64 fixture, export the saved Ghidra program twice, and prepare the debugger inputs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from local_machine import machine_facts
from local_records import frame_fields, locations_at_stops, verify_values
from local_reference import compiler_locations

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "names"), str(HERE.parent / "prototype")]
from build_prototype import MsfFile, PeImage
from export_dbi_fixture import Collection, export, run, write_json
from verify_dbi import digest


def tool(command, directory, transcript):
    path = directory / transcript
    with path.open("wb") as output:
        subprocess.run(command, cwd=directory, stdout=output, stderr=subprocess.STDOUT, check=True, timeout=120)
    return path.read_text(encoding="utf-8", errors="replace")


def reference(args, root):
    directory = root / "reference"
    directory.mkdir()
    for stem in ("locals_witness", "locals_frame_witness"):
        tool([args.clang, "--target=x86_64-pc-windows-msvc", "-ffreestanding", "-fno-stack-protector",
              "-funwind-tables", "-g", "-gcodeview", "-O2", "-c", HERE/(stem + ".c"), "-o", stem + ".obj"],
             directory, stem + "-compile.log")
    tool([args.linker, "/nologo", "/machine:x64", "/entry:entry", "/subsystem:console", "/nodefaultlib",
          "/debug:full", "/brepro", "/map:locals.map", "/pdb:reference.pdb", "/pdbaltpath:locals.pdb",
          "/out:locals.exe", "locals_witness.obj", "locals_frame_witness.obj"], directory, "link.log")
    pe = PeImage((directory / "locals.exe").read_bytes())
    instructions = tool([args.objdump, "-d", "--x86-asm-syntax=intel", "locals.exe"], directory, "instructions.txt")
    machine = machine_facts(pe, (directory / "locals.map").read_text(), instructions)
    write_json(root / "instructions.json", machine)
    modules = tool([args.pdbutil, "pdb2yaml", "--modules", "--module-syms", "reference.pdb"], directory, "records.yaml")
    section_bounds = [(s["address"], s["virtual_size"]) for s in pe.sections]
    stops = [machine["rva"][name] for name in ("forge_locals_stop_one", "forge_locals_stop_two")]
    oracle = compiler_locations(modules, section_bounds, stops)
    independent = locations_at_stops(MsfFile((directory / "reference.pdb").read_bytes()), pe, machine)
    verify_values(independent, machine, oracle)
    write_json(directory / "locations.json", independent)
    return pe, machine, oracle


def observe_export(root, image, location, log, original):
    reports = [json.loads(m[1]) for m in re.finditer(r"GhidraDwarfForge report: (\{[^\n]+\})", log)]
    if len(reports) != 1:
        raise ValueError("Expected one structured production export report")
    report = reports[0]
    if (report["format"], report["status"], report["schemaVersion"]) != ("PE_PDB", "SUCCESS", 9):
        raise ValueError(f"Unexpected PE report: {report}")
    inventory = report["locations"]
    if inventory["emitted"] == 0 or inventory["lowered"] > inventory["emitted"] or inventory["unavailable"] != len(inventory["omissions"]):
        raise ValueError("Missing or inconsistent per-variable coverage")
    hashes = {}
    for role, path in (("input", image), ("source", location.with_suffix(".pdb.c")), ("output", location)):
        hashes[role] = digest(path)
        if not Path(report["artifacts"][role+"Path"]).samefile(path) or hashes[role] != report["artifacts"][role+"Sha256"]:
            raise ValueError(f"Wrong {role} path or checksum in the export report")
    if hashes["input"] != original:
        raise ValueError("The original executable changed")
    write_json(root / "export-report.json", report)
    return hashes, inventory


def verify(args, root, projects, coverage=None):
    pe, machine, oracle = reference(args, root)
    original = hashlib.sha256(pe.data).hexdigest()
    target = root / "target"
    target.mkdir()
    image = target / "locals.exe"
    shutil.copyfile(root / "reference/locals.exe", image)
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    for mode in ("curate", "observe"):
        action = ["-import", image] if mode == "curate" else ["-process", image.name, "-noanalysis", "-readOnly"]
        output = run([headless, projects, "LocalValues", *action, "-scriptPath", HERE, "-postScript",
                      "PrepareLocalFixture.java", mode, root/"instructions.json"], root/(mode+".log"))
        if "PrepareLocalFixture.java> Verified the five saved variables" not in output:
            raise ValueError(f"Ghidra did not verify the {mode} pass on the saved analysis")
    case = root / "exports"
    case.mkdir()
    pdb = case / "locals.pdb"
    runs = []
    for label in ("first", "repeat"):
        log = export(args, projects, image, case/(label+".log"), pdb, project_name="LocalValues", coverage=coverage)
        runs.append(observe_export(case, image, pdb, log, original))
    if runs[0] != runs[1]:
        raise ValueError("Repeated PE export changed the files or per-variable coverage")
    tool([args.pdbutil, "dump", "-symbols", "locals.pdb"], case, "symbols.txt")
    hashes, inventory = runs[0]
    forged = MsfFile(pdb.read_bytes())
    locations = locations_at_stops(forged, pe, machine, omissions=inventory["omissions"], require_frame=True)
    compiler = MsfFile((root / "reference/reference.pdb").read_bytes())
    original_frame = frame_fields(compiler, pe, "forge_frame_pushes")
    if original_frame[0] <= 0 or original_frame[1] <= 0 or original_frame[2:] != (1, 1):
        raise ValueError(f"Frame fixture did not produce an allocated area and saved registers: {original_frame}")
    actual_frame = frame_fields(forged, pe, "forge_frame_pushes")
    if actual_frame != original_frame:
        raise ValueError(f"Forge frame {actual_frame} disagrees with compiler frame {original_frame}")
    write_json(case / "frame-pushes.json", {"compiler": original_frame, "forge": actual_frame})
    write_json(case / "locations.json", locations)
    verify_values(locations, machine, oracle)
    manifest = package_inputs(root, image, original, machine, pdb)
    if coverage is not None and coverage.enabled:
        receipt = root / "coverage-oracle.json"
        write_json(receipt, {"status": "PASS_HOST_PE_LOCALS", "manifest": manifest, "artifacts": hashes,
            "locations": locations, "inventory": inventory})
        coverage.finish(receipt)


def package_inputs(root, image, original, machine, pdb=None):
    images = {"compiler": root/"reference/reference.pdb"}
    if pdb is not None:
        images["forge"] = pdb
    inputs = root / "inputs"
    pdb_hashes = {}
    for key, symbols in images.items():
        directory = inputs / key
        directory.mkdir(parents=True)
        shutil.copyfile(image, directory/"locals.exe")
        shutil.copyfile(symbols, directory/"locals.pdb")
        if digest(directory/"locals.exe") != original:
            raise ValueError("Wrong executable packaged for the debugger")
        pdb_hashes[key] = digest(directory/"locals.pdb")
    if len(set(pdb_hashes.values())) != len(images):
        raise ValueError("Expected two independently produced PDBs")
    known = {"incoming":7, "increment":11, "changing":46, "split_value.low":10, "split_value.high":9}
    manifest = {"rva":machine["rva"], "imageSha256":original, "pdbSha256":pdb_hashes,
        "stackDisplacement":machine["stackOffset"] + machine["frameSize"], "incrementCopy":machine["incrementCopy"],
        "stops":[dict(known, stack_value=18), dict(known, stack_value=31)]}
    write_json(inputs/"manifest.json", manifest)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--compiler-reference-only", action="store_true")
    for name in ("ghidra", "wrapper", "projects"):
        parser.add_argument("--"+name, type=Path)
    for flag, name in (("clang", "clang"), ("linker", "lld-link"), ("pdbutil", "llvm-pdbutil"), ("objdump", "llvm-objdump")):
        parser.add_argument("--"+flag, default=name if os.name == "nt" else name+"-18")
    args = parser.parse_args()
    root = args.out.resolve()
    if args.compiler_reference_only:
        root.mkdir(parents=True)
        pe, machine, _ = reference(args, root)
        package_inputs(root, root/"reference/locals.exe", hashlib.sha256(pe.data).hexdigest(), machine)
        return
    if any(value is None for value in (args.ghidra, args.wrapper, args.projects)):
        parser.error("The paired export requires --ghidra, --wrapper and --projects")
    args.wrapper = args.wrapper.resolve(strict=True)
    args.ghidra = args.ghidra.resolve(strict=True)
    root.mkdir(parents=True)
    args.projects.mkdir(parents=True, exist_ok=True)
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-locals", installed, "headless") if os.name != "nt" else None
    with tempfile.TemporaryDirectory(dir=args.projects.resolve(),prefix="forge-locals-") as projects:
        verify(args, root, Path(projects), coverage)
    print("Verified the five variable locations at both instructions in independent PDBs")


if __name__ == "__main__":
    main()
