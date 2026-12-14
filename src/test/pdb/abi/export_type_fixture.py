"""Export the x64 Windows ABI fixture through the installed extension and compare both PDBs."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from compiler_reference import record_facts
from compiler_calls import verify as verify_call_sites
from debugger_inputs import digest, pack, write_inputs
from check_numeric_types import read as raw_signatures

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "names"))
from export_dbi_fixture import export, run, write_json
sys.path.insert(0, str(HERE.parent / "prototype"))
from build_prototype import MsfFile


def capture(command, directory, output):
    with (directory / output).open("wb") as stream:
        subprocess.run(command, cwd=directory, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=180)


def build_reference(args, directory):
    directory.mkdir()
    capture([args.clang, "--target=x86_64-pc-windows-msvc", "-x", "c++", "-std=c++17", "-ffreestanding",
        "-fno-exceptions", "-fno-rtti", "-fno-stack-protector", "-fno-inline", "-fasynchronous-unwind-tables",
        "-g", "-gcodeview", "-O0", "-Xclang", "-fdump-record-layouts", "-c", HERE / "types.cpp",
        "-o", "types.obj"], directory, "layouts.txt")
    capture([args.linker, "/nologo", "/machine:x64", "/entry:entry", "/subsystem:console", "/nodefaultlib",
        "/debug:full", "/brepro", "/pdb:reference.pdb", "/pdbaltpath:types.pdb", "/out:types.exe", "types.obj"],
        directory, "link.log")
    capture([args.pdbutil, "pdb2yaml", "--pdb-stream", "--dbi-stream", "--tpi-stream", "--ipi-stream",
        "--modules", "--module-syms", "--publics-stream", "reference.pdb"], directory, "reference.yaml")
    capture([args.pdbutil, "dump", "-types", "-ids", "-globals", "-publics", "-symbols", "reference.pdb"],
        directory, "reference.txt")
    capture([args.pdbutil, "dump", "-types", "reference.pdb"], directory, "reference.types")
    capture([args.objdump, "-dr", "--x86-asm-syntax=intel", "types.obj"], directory, "instructions.txt")
    facts = record_facts(directory)
    write_json(directory / "compiled-call-sites.json", verify_call_sites((directory / "instructions.txt").read_text(encoding="utf-8")))
    return facts


def verify_exports(args, work, project):
    compiler = work / "compiler"
    facts = build_reference(args, compiler)
    exported = work / "case"
    exported.mkdir()
    image = exported / "types.exe"
    shutil.copyfile(compiler / image.name, image)
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    curation = run([headless, project, "Types", "-import", image, "-scriptPath", HERE / "ghidra_scripts",
        "-postScript", "ApplyWindowsTypes.java", compiler / "facts.json", image], exported / "curation.log")
    if "ApplyWindowsTypes.java> Saved the typed x64 fixture and eight analyst signatures" not in curation:
        raise ValueError("Ghidra did not save the curated signatures")
    for attempt in ("first", "repeat"):
        export(args, project, image, exported / (attempt + ".log"), project_name="Types")
        shutil.copyfile(exported / "types.pdb", exported / (attempt + ".pdb"))
        shutil.copyfile(exported / "types.pdb.c", exported / (attempt + ".c"))
    if digest(image) != facts["imageSha256"]:
        raise ValueError("Export modified the original PE")
    pack(compiler, exported, work / "inputs")
    capture([args.pdbutil, "pdb2yaml", "--dbi-stream", "--modules", "--module-syms", "first.pdb"],
        exported, "production.modules")
    capture([args.pdbutil, "dump", "-types", "first.pdb"], exported, "production.types")
    carriers = {"compiler": {}, "forge": {}}
    before = raw_signatures(compiler / "reference.pdb", compiler / "reference.yaml", "", MsfFile, carriers["compiler"])
    after = raw_signatures(exported / "first.pdb", exported / "production.modules", "curated_", MsfFile, carriers["forge"])
    write_json(work / "inputs/abi-reference-formals.json", carriers)
    if before != after:
        raise ValueError("Compiler and Forge parameter or return types differ")
    comparison = run([args.java, "-cp", args.reader_classes, "ghidradwarfforge.pdb.WindowsTypeComparison",
        compiler / "reference.types", compiler / "reference.yaml", exported / "production.types",
        exported / "production.modules"], exported / "type-comparison.log")
    if "Eight prototypes and nine named type definitions match the compiler reference" not in comparison:
        raise ValueError("Missing compiler layout comparison")
    write_json(work / "validation.json", {"imageSha256": facts["imageSha256"],
        "compilerPdbSha256": digest(compiler / "reference.pdb"), "forgePdbSha256": digest(exported / "first.pdb"),
        "sourceSha256": digest(exported / "first.c"), "signatures":after, "definitions":sorted([*facts["layouts"], "Color"])})
    print("Verified the x64 compiler and Forge PDBs, eight recovered prototypes and nine named definitions")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path)
    parser.add_argument("--wrapper", type=Path)
    parser.add_argument("--projects", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--reader-classes", type=Path, default=Path("build/classes/java/portableTest"))
    parser.add_argument("--java", default="java")
    windows = os.name == "nt"
    parser.add_argument("--clang", default="clang" if windows else "clang-18")
    parser.add_argument("--linker", default="lld-link" if windows else "lld-link-18")
    parser.add_argument("--pdbutil", default="llvm-pdbutil" if windows else "llvm-pdbutil-18")
    parser.add_argument("--objdump", default="llvm-objdump" if windows else "llvm-objdump-18")
    parser.add_argument("--compiler-reference-only", action="store_true")
    args = parser.parse_args()
    if args.compiler_reference_only:
        root = args.out.resolve()
        root.mkdir(parents=True)
        compiler = root / "compiler"
        facts = build_reference(args, compiler)
        carriers = {}
        raw_signatures(compiler / "reference.pdb", compiler / "reference.yaml", "", MsfFile, carriers)
        write_inputs(compiler, facts, {"compiler": compiler / "reference.pdb"}, root / "inputs")
        write_json(root / "inputs/abi-reference-formals.json", {"compiler": carriers})
        return
    if None in (args.ghidra, args.wrapper, args.projects):
        parser.error("The paired export requires --ghidra, --wrapper and --projects")
    args.wrapper = args.wrapper.resolve(strict=True)
    args.ghidra = args.ghidra.resolve(strict=True)
    args.reader_classes = args.reader_classes.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True)
    args.projects.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.projects.resolve(), prefix="forge-pdb-types-") as project:
        verify_exports(args, out, Path(project))


if __name__ == "__main__":
    main()
