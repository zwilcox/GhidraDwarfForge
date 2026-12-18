"""Build the linked fixture, curate it in Ghidra and package two repeatable exports for cdb."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from step_witness import machine_witness, package

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "names"))
from export_dbi_fixture import Collection, export, run, write_json
from verify_dbi import digest


def tool(command, directory, log):
    with log.open("wb") as stream:
        subprocess.run(command, cwd=directory, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=120)


def build(args, root):
    compiler = root / "compiler"
    compiler.mkdir()
    clang = [args.clang, "--target=x86_64-pc-windows-msvc"]
    tool([*clang, "-g", "-gcodeview", "-O0", "-ffreestanding", "-fno-stack-protector", "-c", HERE/"steps.c",
        "-o", "entry.obj"], compiler, compiler/"c.log")
    tool([*clang, "-c", HERE/"steps.s", "-o", "steps.obj"], compiler, compiler/"asm.log")
    tool([args.linker, "/nologo", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/machine:x64",
        "/debug:full", "/brepro", "/pdb:reference.pdb", "/pdbaltpath:steps.pdb", "/out:steps.exe",
        "/export:write_steps", "/export:missing_body", "/export:after_gap", "entry.obj", "steps.obj"],
        compiler, compiler/"link.log")
    dump = compiler / "original.txt"
    tool([args.readobj, "--sections", "--coff-exports", "steps.exe"], compiler, dump)
    exports = {name:int(rva,16) for name,rva in re.findall(r"(?m)^  Name: (\w+)\n  RVA: (0x[0-9a-fA-F]+)",
        dump.read_text(encoding="utf-8"))}
    if set(exports) != {"missing_body","after_gap","write_steps"} or exports["after_gap"] <= exports["missing_body"]:
        raise ValueError("Missing or unordered COFF fixture exports")
    image = root / "case" / "steps.exe"
    image.parent.mkdir()
    shutil.copyfile(compiler / image.name, image)
    machine_witness(image.read_bytes(), exports["write_steps"])
    write_json(root / "exports.json", exports)
    return image


def snapshot(case, report, image):
    pdb = case/"steps.pdb"
    source = case/"steps.pdb.c"
    if (report["format"], report["schemaVersion"], report["status"], report["identitySource"]) != (
            "PE_PDB", 9, "PARTIAL", "RSDS"):
        raise ValueError("Expected a published PE export with partial source coverage")
    coverage = report["sourceCoverage"]
    missing_counts = (coverage["failed"], coverage["omitted"], coverage["skipped"], coverage["additionalDetails"])
    if (coverage["state"] != "PARTIAL" or missing_counts != (1, 0, 0, 0)
            or coverage["decompiled"] <= 0 or coverage["lineRecords"] <= 0):
        raise ValueError(f"Unexpected source coverage for the deliberately incomplete fixture: {coverage}")
    failure, = coverage["details"]
    if (failure["kind"], failure["function"]) != ("FAILED", "curated_missing_body") or not failure["reason"].strip():
        raise ValueError(f"Missing failed-decompilation evidence for curated_missing_body: {failure}")
    for role,path in (("input",image),("source",source),("output",pdb)):
        artifacts = report["artifacts"]
        if not Path(artifacts[role+"Path"]).samefile(path) or digest(path) != artifacts[role+"Sha256"]:
            raise ValueError(f"Wrong {role} digest or path in export report")
    files = {p.name: digest(p) for p in case.iterdir() if p.suffix in (".pdb", ".c", ".json")}
    return {"files": files, "sourceCoverage": coverage}


def verify(args, root, project, coverage):
    image = build(args, root)
    original = digest(image)
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    curation = run([headless, project, "Steps", "-import", image, "-scriptPath", HERE,
        "-postScript", "PrepareStepFixture.java", root/"exports.json"], root/"curation.log")
    if "PrepareStepFixture.java> Saved the three stepping fixture functions" not in curation:
        raise ValueError("Ghidra did not save the curated fixture")
    listing = run([headless, project, "Steps", "-process", image.name, "-noanalysis", "-readOnly",
        "-scriptPath", HERE, "-postScript", "CapturePeRows.java", root, image], root/"capture.log")
    if "CapturePeRows.java> Captured independent PE listing extents and token line numbers" not in listing:
        raise ValueError("Missing independent Ghidra capture")
    result = {}
    for mode in ("single", "split"):
        case = root / mode
        case.mkdir()
        attempts = []
        for label in ("first","repeat"):
            log = export(args,project,image,case/(label+".log"),case/"steps.pdb", project_name="Steps",
                source_lines=1 if mode=="split" else None, coverage=coverage)
            report, = [json.loads(m[1]) for m in re.finditer(r"GhidraDwarfForge report: (\{[^\n]+\})",log)]
            attempts.append(snapshot(case,report,image))
            if digest(image) != original:
                raise ValueError("PE changed during export")
        if attempts[0] != attempts[1]:
            raise ValueError(f"{mode} re-export produced a different generation")
        tool([args.pdbutil, "pdb2yaml", "--modules", "--module-syms", "--subsections=lines", "--subsections=fc",
            "steps.pdb"], case, case/"rows.yaml")
        result[mode] = package(root,mode,root/"inputs"/mode)
    write_json(root/"validation.json",result)
    if coverage is not None and coverage.enabled:
        receipt = root / "coverage-oracle.json"
        write_json(receipt, {"status": "PASS_HOST_PE_LINES", "inputSha256": original, "layouts": result})
        coverage.finish(receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("ghidra","wrapper","projects","out"):
        parser.add_argument("--"+name,type=Path,required=True)
    for option,tool_name in (("clang","clang"),("linker","lld-link"),("pdbutil","llvm-pdbutil"),("readobj","llvm-readobj")):
        parser.add_argument("--"+option, default=tool_name if os.name=="nt" else tool_name+"-18")
    args = parser.parse_args()
    args.wrapper = args.wrapper.resolve(strict=True)
    args.ghidra = args.ghidra.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True)
    args.projects.mkdir(parents=True,exist_ok=True)
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-lines", installed, "headless") if os.name != "nt" else None
    with tempfile.TemporaryDirectory(dir=args.projects.resolve(),prefix="forge-source-") as temporary:
        verify(args,out,Path(temporary),coverage)
    print("Both exports retained the failed function and bound all published source rows and checksums to the compiled fixture")


if __name__ == "__main__":
    main()
