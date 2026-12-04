#!/usr/bin/env python3
"""Select matching and different ELF builds against one saved Ghidra program, with and without its stored SHA."""
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(command, log, status=0):
    with log.open("w", encoding="utf-8") as output:
        result = subprocess.run(command, stdout=output, stderr=subprocess.STDOUT, timeout=300)
    if result.returncode != status:
        raise AssertionError(f"{log.name}: expected {status}, got {result.returncode}\n{log.read_text()[-1800:]}")
    return log.read_text()


def build_id(path):
    output = subprocess.check_output(["readelf", "-n", path], text=True)
    return re.search(r"Build ID: ([0-9a-f]+)", output).group(1)


def main():
    ghidra = Path(sys.argv[1]).resolve(strict=True)
    headless = ghidra / "support/analyzeHeadless"
    wrapper = ghidra / "Ghidra/Extensions/GhidraDwarfForge/support/ghidra-dwarf-forge-headless"
    scripts = Path(__file__).resolve().parent / "ghidra_scripts"
    with tempfile.TemporaryDirectory(prefix="forge-import-identity-", dir=os.environ.get("FORGE_GHIDRA_PROJECT_TMPDIR")) as directory:
        work = Path(directory)
        a, b = work / "a/input", work / "b/input"
        source = work / "sample.c"
        source.write_text("__attribute__((noinline)) int sample_value(void) { return VALUE; }\n"
                          "int main(void) { return sample_value(); }\n")
        for binary, value in ((a, 17), (b, 23)):
            binary.parent.mkdir()
            subprocess.run(["gcc", "-O0", "-g0", "-fno-pie", "-no-pie", "-Wl,--build-id", f"-DVALUE={value}",
                            source, "-o", binary], check=True)
        originals = {path: digest(path) for path in (a, b)}
        assert a.stat().st_size == b.stat().st_size and build_id(a) != build_id(b)
        project = work / "project"
        project.mkdir()
        setup = work / "scripts"
        setup.mkdir()
        shutil.copyfile(scripts / "ClearFixtureImportSha.java", setup / "ClearFixtureImportSha.java")
        run([headless, project, "identity", "-import", a], work / "import.log")
        out = work / "result.dbg"
        synthetic = Path(str(out) + ".c")
        select = [wrapper, f"--ghidra-dir={ghidra}", f"--project-dir={project}", "--project-name=identity", "--program=/input"]
        for state, why in (("sha", "imported executable SHA-256"), ("bytes", "retained import bytes")):
            if state == "bytes":
                changed = run([headless, project, "identity", "-process", "input", "-noanalysis",
                               "-scriptPath", setup, "-postScript", "ClearFixtureImportSha.java"], work / "change.log")
                assert "ClearFixtureImportSha.java> fixture-import-sha-cleared" in changed
            run([*select, f"--input={a}", f"--output={out}"], work / f"{state}-match.log")
            run(["llvm-dwarfdump", "--verify", out], work / f"{state}-llvm.log")
            assert build_id(out) == build_id(a)
            assert "sample_value" in synthetic.read_text()
            listing = run(["gdb", "-nx", "-q", "-batch", "-ex", "set auto-solib-add off", "-ex", f"file {a}", "-ex", f"symbol-file {out}",
                           "-ex", "list sample_value"], work / f"{state}-gdb.log")
            assert re.search(r"^\d+\s+.*sample_value", listing, re.MULTILINE), listing
            prior = {path: digest(path) for path in (out, synthetic)}
            for name, dest in (("existing", out), ("fresh", work / "absent.dbg")):
                failure = run([*select, f"--input={b}", f"--output={dest}"], work / f"{state}-{name}.log", 10)
                assert why in failure, failure[-1200:]
                assert all(digest(path) == expected for path, expected in (prior | originals).items())
                assert not (work / "absent.dbg").exists() and not (work / "absent.dbg.c").exists()
    print("elf-import-identity=PASS stored-sha=true retained-bytes=true old-pair-preserved=true fresh-pair-absent=true")


if __name__ == "__main__":
    main()
