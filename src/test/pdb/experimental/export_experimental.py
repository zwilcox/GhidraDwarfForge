"""Export each saved program twice, then use Ghidra's PDB applicator on a separately imported original."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / n) for n in ("names", "prototype")]
from export_dbi_fixture import Collection, export, run, write_json
from check_fixture_symbols import inspect

PROFILES = {
    "arm32": ("ARM:LE:32:v8", "windows"),
    "mips": ("MIPS:LE:32:default", "windows"),
    "powerpc": ("PowerPC:LE:32:default", "default"),
    "sh4": ("SuperH4:LE:32:default", "windows"),
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run_profile(args, name, coverage=None):
    language, compiler = PROFILES[name]
    reference = args.reference.resolve() / name
    facts = json.loads((reference / "original.json").read_text())
    out = args.out.resolve() / name
    out.mkdir(parents=True)
    projects = args.projects.resolve()
    projects.mkdir(parents=True, exist_ok=True)
    project = "curated_" + name
    original = out / "original" / "legacy.exe"
    original.parent.mkdir()
    shutil.copyfile(reference / "legacy.exe", original)
    parameters = [language, hex(facts["functionRva"]), hex(facts["globalRva"])]
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    options = ["-processor", language, "-cspec", compiler, "-scriptPath", HERE]
    result = run([headless, projects, project, "-import", original, *options, "-postScript",
                  "PrepareExperimentalProgram.java", *parameters], out / "curate.log")
    if f"Curated static fixture {language}" not in result:
        raise ValueError(f"{name} did not save the original fixture analysis")
    directory = out / "generated"
    directory.mkdir()
    pdb = directory / "legacy.pdb"
    source = directory / "legacy.pdb.c"
    generations = []
    for label in ("first", "repeat"):
        log = export(args, projects, original, out/(label + ".log"), pdb, project_name=project, coverage=coverage)
        matches = re.findall(r"GhidraDwarfForge report: (\{[^\n]+\})", log)
        if len(matches) != 1:
            raise ValueError(f"Missing a single original export report for {name}")
        report = json.loads(matches[0])
        if (report["schemaVersion"], report["format"], report["status"], report["machine"], report["addressBits"]) != (
                9, "PE_PDB", "SUCCESS", facts["machine"], 32) or report["targetScope"] != (
                "Experimental target. Static validation only. This target has not been live-tested."):
            raise ValueError(f"Unlabeled experimental export for {name}")
        hashes = {role: sha(path) for role, path in (("input", original), ("output", pdb), ("source", source))}
        if hashes["input"] != facts["imageSha256"] or any(hashes[key] != report["artifacts"][key+"Sha256"] for key in hashes):
            raise ValueError(f"Original or generated artifact identity changed for {name}")
        generations.append(hashes)
    if generations[0] != generations[1]:
        raise ValueError(f"Non-deterministic paired export for {name}")
    image = original.read_bytes()
    observed = inspect(image, pdb.read_bytes(), facts)
    compiler_sha = None
    if name == "arm32":
        compiler_pdb = (reference / "compiler.pdb").read_bytes()
        if inspect(image, compiler_pdb, facts, compiler=True) != observed:
            raise ValueError("The ARM compiler and recovered PDB disagree on the leaf or its global")
        compiler_sha = hashlib.sha256(compiler_pdb).hexdigest()
    dump = run([args.pdbutil, "dump", "--summary", "--streams", "--modules", "--symbols", "--types", "--publics",
                "--files", "-l", pdb], out/"llvm-pdbutil.txt")
    if re.search(r"(?im)^\s*(?:error|warning):", dump) or any(word not in dump for word in
            ("curated_forge_seven", "curated_pair", "RecoveredPair", "first", "second", source.name)):
        raise ValueError(f"Independent LLVM inspection of {name} is missing fixture records")
    result = run([headless, projects, "fresh_" + name, "-import", original, "-noanalysis", *options, "-postScript",
                  "CheckExperimentalPdb.java", *parameters, pdb, source, "-deleteProject"], out/"fresh-import.log")
    if f"EXPERIMENTAL_STATIC_ROUND_TRIP {language}" not in result or sha(original) != facts["imageSha256"]:
        raise ValueError(f"Fresh Ghidra PDB application did not confirm all {name} assertions")
    evidence = {"profile": name, "hashes": generations[0], "machine": facts["machine"],
        "staticSymbols": observed, "compilerPdbSha256": compiler_sha,
        "language": language, "targetScope": report["targetScope"], "functionRva": facts["functionRva"],
        "globalRva": facts["globalRva"], "pdbutil": sha(out/"llvm-pdbutil.txt"), "ghidra": sha(out/"fresh-import.log")}
    write_json(out/"result.json", evidence)
    print(f"{name}: experimental static names, aggregate fields and synthetic line verified", flush=True)
    return evidence


def run_fixtures(args, coverage):
    targets = {name: run_profile(args, name, coverage) for name in PROFILES}
    if coverage is not None and coverage.enabled:
        receipt = args.out / "coverage-oracle.json"
        write_json(receipt, {"status": "PASS_HOST_PE_EXPERIMENTAL", "targets": targets})
        coverage.finish(receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("out", "projects", "reference", "ghidra", "wrapper"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--pdbutil", default="llvm-pdbutil")
    args = parser.parse_args()
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-experimental", installed, "headless") if os.name != "nt" else None
    run_fixtures(args, coverage)
