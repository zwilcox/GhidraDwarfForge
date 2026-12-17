"""Build, curate, export and independently validate the x64 PE fixture with the shipped extension."""
import argparse
from contextlib import nullcontext
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_dbi_fixture import build
from verify_dbi import digest, inspect

HERE = Path(__file__).resolve().parent
WINDOWS = os.name == "nt"
sys.path.insert(0, str(HERE.parents[1] / "integration"))
from integration_coverage import Collection


def run(command, transcript, success=True, *, coverage=None, label=None):
    measurement = coverage.jvm_option(label) if coverage is not None else nullcontext(None)
    with measurement as option:
        environment = None
        if option:
            if any(re.search(r'[\s"&|<>^()%!$\x60]', str(path)) for path in (coverage.agent, coverage.root)):
                raise ValueError("The headless launcher requires plain coverage paths")
            environment = os.environ.copy()
            environment["GHIDRA_HEADLESS_JAVA_OPTIONS"] = " ".join(filter(None, (
                environment.get("GHIDRA_HEADLESS_JAVA_OPTIONS"), option)))
        with transcript.open("wb") as file:
            process = subprocess.run(command, stdout=file, stderr=subprocess.STDOUT, timeout=300, env=environment)
        if (process.returncode == 0) != success:
            raise RuntimeError(f"Unexpected exit {process.returncode} for {command[0]}; see {transcript}")
    return transcript.read_text(encoding="utf-8", errors="replace")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=4) + "\n", encoding="utf-8")


def export(args, project, image, log, pdb=None, success=True, *, project_name="Names", source_lines=None,
           coverage=None, coverage_label=None, program_name=None, decompile_timeout=None, gdb_loader=False):
    program = program_name if program_name is not None else image.name
    if WINDOWS:
        command = ["pwsh", "-NoProfile", "-File", args.wrapper, "-GhidraDirectory", args.ghidra,
            "-ProjectDirectory", project, "-ProjectName", project_name, "-Program", program, "-Input", image,
            "-Log", log]
        if pdb:
            command.extend(["-Output", pdb])
        if source_lines is not None:
            command.extend(["-SourceLines", str(source_lines)])
        if decompile_timeout is not None:
            command.extend(["-DecompileTimeout", str(decompile_timeout)])
        if gdb_loader:
            command.append("-GdbLoader")
    else:
        command = [args.wrapper, f"--ghidra-dir={args.ghidra}", f"--project-dir={project}",
            f"--project-name={project_name}", f"--program={program}", f"--input={image}", f"--log={log}"]
        if pdb:
            command.append(f"--output={pdb}")
        if source_lines is not None:
            command.append(f"--source-lines={source_lines}")
        if decompile_timeout is not None:
            command.append(f"--decompile-timeout={decompile_timeout}")
        if gdb_loader:
            command.append("--gdb-loader")
    label = coverage_label or log.parent.name + "-" + log.stem
    run(command, log.with_suffix(".wrapper.log"), success, coverage=coverage, label=label)
    return log.read_text(encoding="utf-8", errors="replace")


def reader(headless, project, image, pdb, directory, label):
    output = directory / (label + ".json")
    run([headless, project, "Names", "-process", image.name, "-noanalysis", "-readOnly",
        "-scriptPath", HERE, "-postScript", "ReadDbiInventory.java", pdb, output], directory / (label + ".log"))
    return json.loads(output.read_text(encoding="utf-8"))


def verify_publication(args, headless, project, image, case, compiler_pdb, results, coverage):
    original = digest(image)
    outcomes = {}
    logs = results / "publication-logs"
    logs.mkdir()
    for failure in ("foreign", "lone-pdb", "edited-source", "orphan-source", "cancelled"):
        folder = results / failure
        folder.mkdir()
        pdb = folder / "fixture.pdb"
        source = folder / "fixture.pdb.c"
        if failure == "cancelled":
            log = run([headless, project, "Names", "-process", image.name, "-noanalysis", "-readOnly",
                "-scriptPath", HERE, "-postScript", "CancelStagedPeExport.java", "--export", "--input", image,
                "--output", pdb], folder / "cancel.log", coverage=coverage, label="cancelled-staged-source")
            assert '"status":"CANCELLED"' in log and "Verified PE cancellation after staged synthetic source bytes" in log
            assert not pdb.exists() and not source.exists()
            outcomes[failure] = "CANCELLED"
            continue
        if failure != "lone-pdb":
            shutil.copyfile(case / "first.c", source)
        if failure in ("foreign", "lone-pdb"):
            shutil.copyfile(compiler_pdb, pdb)
        elif failure == "edited-source":
            shutil.copyfile(case / "first.pdb", pdb)
            with source.open("ab") as stream:
                stream.write(b"/* analyst edit */\n")
        before = {path.name: digest(path) for path in folder.iterdir()}
        log = export(args, project, image, logs / (failure + ".log"), pdb, success=False,
                     source_lines=4, coverage=coverage)
        assert '"status":"FATAL"' in log
        after = {path.name: digest(path) for path in folder.iterdir()}
        assert before == after, failure
        outcomes[failure] = "FATAL"
    assert digest(image) == original
    return outcomes


def replace_owned_pair(args, headless, project, case, out, facts, coverage):
    folder = out / "owned-replacement"
    folder.mkdir()
    image = case / "fixture.exe"
    pdb = folder / "fixture.pdb"
    source = folder / "fixture.pdb.c"
    original = digest(image)
    export(args, project, image, folder / "before.log", pdb, coverage=coverage)
    before_pdb, before_source = digest(pdb), digest(source)
    assert "curated_scale" in source.read_text(encoding="utf-8")
    expected = reader(headless, project, image, pdb, folder, "original-inventory")["symbols"]
    previous, = [s for s in expected if s["kind"] == "procedure" and s["name"] == "curated_scale"]
    rva = facts["rvas"]["curated_scale"]
    edit = run([headless, project, "Names", "-process", image.name, "-noanalysis", "-scriptPath", HERE,
        "-postScript", "RenameDbiFixture.java", str(rva)], folder / "rename.log")
    assert "Renamed the recovered callee to revised_scale" in edit
    log = export(args, project, image, folder / "after.log", pdb, coverage=coverage)
    report, = [json.loads(row) for row in re.findall(r"GhidraDwarfForge report: (\{[^\n]+\})", log)]
    after_pdb, after_source = digest(pdb), digest(source)
    assert report["status"] == "SUCCESS" and report["format"] == "PE_PDB"
    assert original == digest(image) == report["artifacts"]["inputSha256"]
    assert before_pdb != after_pdb == report["artifacts"]["outputSha256"]
    assert before_source != after_source == report["artifacts"]["sourceSha256"]
    text = source.read_text(encoding="utf-8")
    assert "revised_scale" in text and "curated_scale" not in text
    inventory = reader(headless, project, image, pdb, folder, "replaced-inventory")["symbols"]
    revised, = [s for s in inventory if s["kind"] == "procedure" and s["name"] == "revised_scale"]
    assert all(revised[k] == previous[k] for k in ("section", "offset", "length"))
    assert not any(s["kind"] == "procedure" and s["name"] == "curated_scale" for s in inventory)
    return {"beforePdbSha256": before_pdb, "afterPdbSha256": after_pdb,
            "beforeSourceSha256": before_source, "afterSourceSha256": after_source,
            "oldName": previous["name"], "newName": revised["name"], "rva": rva}


def verify_shared_pdb_name(args, headless, project_root, original, out, coverage=None):
    folder = out / "shared-pdb-name"
    inputs = folder / "inputs"
    inputs.mkdir(parents=True)
    first = inputs / "fixture.exe"
    second = inputs / "different.exe"
    pdb = inputs / "fixture.pdb"
    source = inputs / "fixture.pdb.c"
    shutil.copyfile(original, first)
    alternate = folder / "different.c"
    alternate.write_text("volatile int different_value = 17;\nint entry(void) { return different_value; }\n",
                         encoding="utf-8")
    obj = folder / "different.obj"
    run([args.clang, "--target=x86_64-pc-windows-msvc", "-g", "-gcodeview", "-O0", "-ffreestanding",
         "-c", alternate, "-o", obj], folder / "compile.log")
    run([args.linker, "/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug:full", "/brepro",
         f"/pdb:{folder / 'compiler.pdb'}", "/pdbaltpath:fixture.pdb", f"/out:{second}", obj], folder / "link.log")
    first_image, second_image = digest(first), digest(second)
    assert first_image != second_image
    project = project_root / "shared-pdb-name"
    project.mkdir()
    run([headless, project, "Names", "-import", first, second], folder / "import.log")
    export(args, project, first, folder / "first.log", coverage=coverage)
    before = (digest(pdb), digest(source))
    alternate_spelling = first.with_name(first.name.upper())
    if alternate_spelling.exists() and first.samefile(alternate_spelling):
        export(args, project, alternate_spelling, folder / "alternate-spelling.log", pdb,
               coverage=coverage, program_name=first.name)
        assert before == (digest(pdb), digest(source))
    log = export(args, project, second, folder / "different.log", success=False, coverage=coverage)
    assert '"status":"FATAL"' in log and "different PE module" in log
    assert before == (digest(pdb), digest(source))
    assert (first_image, second_image) == (digest(first), digest(second))

    same_name = folder / "other-input" / first.name
    same_name.parent.mkdir()
    shutil.copyfile(second, same_name)
    run([headless, project, "SameName", "-import", same_name], folder / "same-name-import.log")
    log = export(args, project, same_name, folder / "same-name.log", pdb, success=False,
                 project_name="SameName", coverage=coverage)
    assert '"status":"FATAL"' in log and "different PE" in log
    assert before == (digest(pdb), digest(source))
    assert (first_image, second_image) == (digest(first), digest(same_name))

    shutil.copyfile(second, first)
    run([headless, project, "Rebuilt", "-import", first], folder / "rebuilt-import.log")
    export(args, project, first, folder / "rebuilt.log", project_name="Rebuilt", coverage=coverage)
    assert digest(first) == digest(second) == second_image
    assert all(old != new for old, new in zip(before, (digest(pdb), digest(source))))


def run_fixture(args, project_root, coverage=None):
    out = args.out.resolve()
    out.mkdir(parents=True)
    compiler = out / "compiler"
    facts = build(compiler, args.source, args.clang, args.linker, args.pdbutil, args.readobj)
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if WINDOWS else "analyzeHeadless")
    rvas = [str(facts["rvas"][name]) for name in ("curated_scale", "curated_entry", "curated_counter")]
    reports = {}
    for delta in ("0", "0x2000000"):
        case = out / ("case-" + delta)
        case.mkdir()
        project = project_root / ("case-" + delta)
        project.mkdir()
        image = case / "fixture.exe"
        shutil.copyfile(compiler / "input/fixture.exe", image)
        import_log = run([headless, project, "Names", "-import", image, "-scriptPath", HERE,
            "-postScript", "PrepareDbiFixture.java", str(facts["preferredBase"]), *rvas, delta], case / "curation.log")
        assert "PrepareDbiFixture.java> Prepared the recovered M2 PE symbols" in import_log
        for attempt, timeout in (("first", None), ("repeat", 37)):
            export(args, project, image, case / (attempt + ".log"), coverage=coverage, decompile_timeout=timeout)
            for ext, leaf in ((".pdb", "fixture.pdb"), (".c", "fixture.pdb.c")):
                shutil.copyfile(case / leaf, case / (attempt + ext))
        pdb = case / "fixture.pdb"
        run([args.pdbutil, "dump", "-summary", "-named-streams", "-modules", "-publics",
            "-globals", "-symbols", "-section-headers", pdb], case / "llvm.txt")
        reader(headless, project, image, pdb, case, "records")
        if delta == "0":
            reference = reader(headless, project, image, compiler / "reference.pdb", compiler, "reference-inventory")
            controls = verify_publication(args, headless, project, image, case, compiler / "reference.pdb", out, coverage)
            refused = out / "unsupported-pe-option"
            refused.mkdir()
            original = digest(image)
            log = export(args, project, image, out / "unsupported-pe-option.log", refused / "fixture.pdb",
                         success=False, coverage=coverage, coverage_label="unsupported-pe-option", gdb_loader=True)
            assert "The PE/PDB exporter does not support --gdb-loader" in log
            assert digest(image) == original and not any(refused.iterdir())
            controls["unsupported-pe-option"] = "FATAL"
        reports[delta] = inspect(case, facts, reference)
    assert reports["0"]["coordinates"] == reports["0x2000000"]["coordinates"]
    payload = out / "inputs" / "symbols"
    payload.mkdir(parents=True)
    hashes = {}
    for name in ("fixture.exe", "fixture.pdb"):
        shutil.copyfile(out / "case-0" / name, payload / name)
        hashes[name] = digest(payload / name)
    write_json(payload.parent / "manifest.json", {"pdb":"fixture.pdb", "rvas":facts["rvas"], "sha256":hashes})
    changed = replace_owned_pair(args, headless, project_root / "case-0", out / "case-0", out, facts, coverage)
    verify_shared_pdb_name(args, headless, project_root, compiler / "input/fixture.exe", out, coverage)
    result = {"ownedReplacement": changed, "fixture": facts, "runs": reports, "publication": controls}
    write_json(out / "validation.json", result)
    if coverage is not None and coverage.enabled:
        receipt = out / "names-coverage.json"
        write_json(receipt, {"status": "PASS_HOST_PE_NAMES", **result})
        coverage.finish(receipt)
    print("Verified both recovered functions, data and public names, repeat exports, rebasing, replacement and cancellation.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra", type=Path, required=True)
    parser.add_argument("--wrapper", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--projects", type=Path, required=True, help="temporary parent for Ghidra project directories")
    parser.add_argument("--source", type=Path, default=HERE.parent / "prototype/fixture.c")
    parser.add_argument("--clang", default="clang" if WINDOWS else "clang-18")
    parser.add_argument("--linker", default="lld-link" if WINDOWS else "lld-link-18")
    parser.add_argument("--pdbutil", default="llvm-pdbutil" if WINDOWS else "llvm-pdbutil-18")
    parser.add_argument("--readobj", default="llvm-readobj" if WINDOWS else "llvm-readobj-18")
    args = parser.parse_args()
    args.ghidra = args.ghidra.resolve(strict=True)
    args.wrapper = args.wrapper.resolve(strict=True)
    args.projects.mkdir(parents=True, exist_ok=True)
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-names", installed, "headless") if not WINDOWS else None
    with tempfile.TemporaryDirectory(dir=args.projects.resolve(), prefix="forge-dbi-") as projects:
        run_fixture(args, Path(projects), coverage)


if __name__ == "__main__":
    main()
