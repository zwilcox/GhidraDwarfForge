"""Check the installed PE writer's Java dependencies and trace an original-fixture export on Linux."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from urllib.parse import unquote, urlparse
from zipfile import ZipFile

WRITER = "ghidradwarfforge.pdb."
REPORT = re.compile(r"^INFO\s+GhidraDwarfForge\.java> GhidraDwarfForge report: (\{.*\})", re.M)
NATIVE = re.compile(r"lib(?:dwarfp?|LLVM|clang)(?:[-.][\w.-]+)?\.so(?:\.\d+)*$", re.I)
TOOLS = re.compile(r"(?:llvm(?:-.*)?|clang(?:\+\+|-.*)?|lld(?:-.*)?|ld\.lld|cv2pdb|dwarfdump|pdbcopy)(?:-\d+)?$", re.I)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def report(log):
    matches = REPORT.findall(log.read_text(encoding="utf-8", errors="replace"))
    if len(matches) != 1:
        raise ValueError(f"expected one installed export report in {log}")
    result = json.loads(matches[0])
    if (result["format"], result["status"], result["producer"]) != ("PE_PDB", "SUCCESS", "GhidraDwarfForge Java PDB"):
        raise ValueError(f"unexpected PE producer in {log}")
    return result


def writer_dependencies(jar, jdeps):
    with ZipFile(jar) as archive:
        classes = {name[:-6].replace("/", ".") for name in archive.namelist()
            if name.startswith(WRITER.replace(".", "/")) and name.endswith(".class")}
    process = subprocess.run([jdeps, "-q", "-verbose:class", "-filter:none", "--ignore-missing-deps",
        "-include", r"ghidradwarfforge\.pdb\..*", jar], text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=180)
    if process.returncode:
        raise ValueError(f"jdeps failed with exit code {process.returncode}: {process.stdout}")
    listing = process.stdout
    sources = set()
    for line in listing.splitlines():
        match = re.fullmatch(r"\s+(ghidradwarfforge\.pdb\.\S+)\s+->\s+(\S+)\s+(.+?)\s*", line)
        if match:
            source, target, library = match.groups()
            if target not in classes and library != "java.base":
                raise ValueError(f"packaged writer dependency outside java.base or the writer: {line}")
            sources.add(source)
    if WRITER + "PdbWriter" not in sources or sources != classes:
        raise ValueError(f"incomplete writer dependency analysis: {sorted(classes ^ sources)}")
    return len(sources)


def trace_export(trace):
    commands = set()
    with trace.open(encoding="utf-8", errors="replace") as stream:
        for line in stream:
            match = re.search(r'\bexecve(?:at\([^,]+,\s*|\()"([^"]+)"', line)
            if match:
                cmd = Path(match[1]).name
                if TOOLS.fullmatch(cmd):
                    raise ValueError(f"PE export attempted to run {match[1]}")
                commands.add(cmd)
            if re.search(r"\bopen(?:at2?)?\(", line):
                for filename in re.findall(r'"([^"]+)"', line):
                    if NATIVE.fullmatch(Path(filename).name):
                        raise ValueError(f"PE export tried to open {filename}")
    if not {"java", "decompile"} <= commands:
        raise ValueError(f"the trace did not cover headless Ghidra and the decompiler: {sorted(commands)}")
    return sorted(commands)


def check(ghidra, module, reference, result_path, jdk):
    jar = (module / "lib/GhidraDwarfForge.jar").resolve(strict=True)
    classes = writer_dependencies(jar, jdk / "bin/jdeps")
    baseline = report(reference / "export.log")
    original = Path(baseline["artifacts"]["inputPath"])
    artifacts = {key: reference / Path(baseline["artifacts"][key + "Path"]).name for key in ("output", "source")}
    if (sha(original) != baseline["artifacts"]["inputSha256"] or
            any(sha(path) != baseline["artifacts"][key + "Sha256"] for key, path in artifacts.items())):
        raise ValueError("the reference pair has changed since the installed export")
    result_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=result_path.parent, prefix="pdb-runtime-") as work:
        work = Path(work).resolve()
        # Keep the input path in the sealed ownership stream identical to the reference.
        output = work / artifacts["output"].name
        log, trace = work / "export.log", work / "runtime.trace"
        environment = os.environ.copy()
        logging = f"-Xlog:class+load=info:file={work}/classes-%p.log"
        environment["JAVA_TOOL_OPTIONS"] = (environment.get("JAVA_TOOL_OPTIONS", "") + " " + logging).strip()
        with log.open("wb") as stream:
            process = subprocess.run(["strace", "-f", "-qq", "-s", "2048", "-e", "trace=execve,execveat,open,openat,openat2",
                "-o", trace, module / "support/ghidra-dwarf-forge-headless", "--ghidra-dir=" + str(ghidra),
                "--import=" + str(original), "--output=" + str(output)],
                env=environment, cwd=work, stdout=stream, stderr=subprocess.STDOUT, timeout=360)
        if process.returncode:
            raise RuntimeError(f"traced PE export failed ({process.returncode}): " +
                "\n".join(log.read_text(errors="replace").splitlines()[-18:]))
        current = report(log)
        loaded = []
        for class_log in work.glob("classes-*.log"):
            loaded.extend(re.findall(r"\[class,load\]\s+ghidradwarfforge\.pdb\.PdbWriter source: ([^\r\n]+)",
                class_log.read_text(errors="replace")))
        if not loaded or any(urlparse(uri).scheme != "file" or not Path(unquote(urlparse(uri).path)).samefile(jar)
                for uri in loaded):
            raise ValueError(f"could not bind the active Java PDB writer to the installed artifact: {loaded}")
        expected_paths = {"input": original, **{key: work / path.name for key, path in artifacts.items()}}
        for key, expected in expected_paths.items():
            actual = Path(current["artifacts"][key + "Path"])
            if not actual.samefile(expected) or sha(actual) != baseline["artifacts"][key + "Sha256"]:
                raise ValueError(f"traced {key} differs from verified input or normal export")
        result = {"jarSha256": sha(jar), "writerClasses": classes, "externalJavaModules": ["java.base"],
            "observedCommands": trace_export(trace), "imageSha256": sha(original), "pdbSha256": sha(artifacts["output"]),
            "sourceSha256": sha(artifacts["source"]), "functionsExported": current["functionsExported"]}
    result_path.write_text(json.dumps(result, indent=4) + "\n", encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("ghidra", "module", "reference", "results", "jdk"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    check(args.ghidra.resolve(), args.module.resolve(), args.reference.resolve(), args.results.resolve(), args.jdk.resolve())
