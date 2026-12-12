"""Apply both archived MSVC and installed Forge class PDBs to fresh Ghidra imports."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
REFERENCE = ROOT / "pdb-m7-277/hosted-reference-47747594128"
EXPORT = ROOT / "pdb-m7-277/cumulative-tree-380b03ef0f86/classes"
HEAD = "9b5a32b07b643dde7723667d9a742e9c4418304a"
LANGUAGES = {"x64": "x86:LE:64:default", "arm64": "AARCH64:LE:64:v8A"}
METHOD = "?adjust@Drawing@shapes@@QEBAHH@Z"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def apply_pdb(headless, projects, output, script, name, original, pdb, expected, facts, env):
    assert digest(pdb) == expected
    facts_path = output / f"{name}-facts.json"
    result = output / f"{name}.json"
    facts_path.write_text(json.dumps(facts), encoding="utf-8")
    with tempfile.TemporaryDirectory(dir=projects) as directory:
        fresh = Path(directory)
        image = fresh / original.name
        shutil.copyfile(original, image)
        with (output / f"{name}.log").open("wb") as log:
            subprocess.run([headless, fresh, "Fresh", "-import", image, "-noanalysis", "-scriptPath", output,
                            "-postScript", script.name, pdb.resolve(), facts_path, result, "-deleteProject"],
                           stdout=log, stderr=subprocess.STDOUT, env=env, timeout=240, check=True)
        assert digest(image) == facts["imageSha256"]
    assert digest(pdb) == expected
    return read(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("reference", "forge", "ghidra", "projects", "output", "reader"):
        parser.add_argument("--" + option, type=Path)
    args = parser.parse_args()
    env = dict(os.environ)
    if args.ghidra is None:
        cache = Path(env["FORGE_CACHE_DIR"])
        jdk = cache / "gui-jdk-25.0.5.1"
        env.update(JAVA_HOME=str(jdk), PATH=str(jdk / "bin") + os.pathsep + env["PATH"])
        args.ghidra = cache / "ghidra-12.2-baseline/ghidra_12.2_PUBLIC"
    headless = args.ghidra.resolve() / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    projects = (args.projects or Path(env["FORGE_GHIDRA_PROJECT_TMPDIR"])).resolve()
    projects.mkdir(parents=True, exist_ok=True)
    output = (args.output or Path(__file__).with_name("cxx-import-probe")).resolve()
    output.mkdir(parents=True, exist_ok=True)
    env["JAVA_TOOL_OPTIONS"] = (f'-Dapplication.settingsdir="{output / "settings"}" '
                                f'-Dapplication.cachedir="{output / "cache"}"')
    script = output / "ReadReleasePdb.java"
    script.write_bytes(args.reader.read_bytes() if args.reader else
                       subprocess.check_output(["git", "show", f"{HEAD}:src/test/pdb/release/{script.name}"]))
    reference = args.reference or REFERENCE
    installed_exports = args.forge or (EXPORT if args.reference is None else None)
    failures = []
    for arch, language in LANGUAGES.items():
        compiler = reference / arch
        original = compiler / "classes.exe"
        manifest = read(compiler / "reference.json")
        assert digest(original) == manifest["imageSha256"]
        matches = re.findall(r"(?m)^\s*[0-9a-f]+:[0-9a-f]+\s+" + re.escape(METHOD) + r"\s+([0-9a-f]+)\s+f\s+",
                             (compiler / "classes.map").read_text(), re.I)
        linked, = matches
        # The fixture linker map's preferred address is measured from its stated image base.
        base, = re.findall(r"Preferred load address is ([0-9a-f]+)", (compiler / "classes.map").read_text(), re.I)
        rva = int(linked, 16) - int(base, 16)
        cases = [("compiler", compiler / "compiler.pdb", manifest["pdbSha256"])]
        if installed_exports:
            forge = installed_exports / arch
            exported = read(forge / "result.json")
            assert exported["imageSha256"] == manifest["imageSha256"]
            assert original.read_bytes() == (forge / "classes.exe").read_bytes()
            assert rva == exported["decoratedMethods"][METHOD]
            cases.append(("forge", forge / "generated/classes.pdb", exported["pdbSha256"]))
        for kind, pdb, expected in cases:
            name = f"{arch}-{kind}"
            facts = dict(language=language, imageSha256=manifest["imageSha256"], aggregate="Drawing", functionRva=rva)
            try:
                observation = apply_pdb(headless, projects, output, script, name, original, pdb, expected, facts, env)
                print(name, json.dumps(observation), flush=True)
            except (OSError, subprocess.SubprocessError) as error:
                failures.append(f"{name}: {error}")
                log = output / f"{name}.log"
                if log.is_file():
                    print("\n".join(log.read_text(errors="replace").splitlines()[-22:]), flush=True)
    if failures:
        raise SystemExit("\n".join(failures))


if __name__ == "__main__":
    main()
