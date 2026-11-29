#!/usr/bin/env python3
"""Verify the independent checker's frame diagnostic limit and exact original corroboration."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

CAPACITY = 65536

def require(condition, message):
    if not condition:
        raise AssertionError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(command, log):
    command = [str(value) for value in command]
    log.with_name(log.name + ".command.json").write_text(json.dumps(command, indent=4) + "\n")
    result = subprocess.run(command, capture_output=True, text=True,
        timeout=120)
    log.write_text(result.stdout)
    log.with_name(log.name + ".stderr").write_text(result.stderr)
    log.with_name(log.name + ".status").write_text(str(result.returncode) + "\n")
    return result


def clean_run(command, log):
    result = run(command, log)
    require(result.returncode == 0 and not result.stderr, "command failed: " + str(log))
    return result


def fixture(work, count):
    source = work / ("frames-" + str(count) + ".s")
    source.write_text(".text\n.globl _start\n_start:\n.rept " + str(count) +
        "\n.cfi_startproc\nnop\n.cfi_endproc\n.endr\n" +
        '.section .note.GNU-stack,"",@progbits\n')
    obj = source.with_suffix(".o")
    artifact = source.with_suffix(".dbg")
    original = source.with_suffix(".elf")
    clean_run(["as", "--gdwarf-5", "-o", obj, source], source.with_suffix(".as.txt"))
    clean_run(["ld", "-e", "_start", "-o", artifact, obj], source.with_suffix(".ld.txt"))
    clean_run(["objcopy", "--strip-debug", artifact, original], source.with_suffix(".strip.txt"))
    return original, artifact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checker", type=Path)
    parser.add_argument("--output", type=Path, default=Path("build/test-results/dwarfdump-diagnostic-capacity"))
    args = parser.parse_args()
    tool = args.checker.resolve(strict=True)
    helper = Path(__file__).with_name("check-dwarfdump.py")
    oracle = runpy.run_path(str(helper))
    args.output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run.", dir=args.output.resolve()))
    protected = {tool: digest(tool), helper: digest(helper)}
    for count in (50, 1572, CAPACITY, CAPACITY + 1):
        original, artifact = fixture(work, count)
        protected.update({original: digest(original), artifact: digest(artifact)})
        log = work / f"complete-{count}.txt"
        result = run([sys.executable, helper, artifact, log, "--tool", tool, "--original", original],
            work / f"runner-{count}.log")
        metadata = json.loads(log.with_name(log.name + ".check.json").read_text())
        if count > CAPACITY:
            require(result.returncode == 1 and metadata["status"] == "FAILED" and not log.read_bytes()
                and "exceeds 65536" in Path(metadata["stderr_log"]).read_text(), "limit did not fail closed")
            continue
        require(result.returncode == 0 and not result.stderr and metadata["status"] == "PASS"
            and metadata["reported_errors"] == count and metadata["uncorroborated_errors"] == 0,
            f"incomplete or uncorroborated diagnostic set at {count}")
        side = oracle["frame_diagnostics"](log.read_text())
        raw_original = Path(metadata["original_check"]["log"]).read_text()
        require(len(set(side)) == count and Counter(side) == Counter(oracle["frame_diagnostics"](raw_original)),
            "original and sidecar frame records differ")
        if count == 50:
            clean = log.read_text()
            for corrupt in (clean.replace(side[0] + "\n", "", 1), clean.replace(side[1], side[0], 1),
                    clean.replace("frame_alignment=50", "frame_alignment=49")):
                try:
                    oracle["forge_output"](corrupt, side)
                except oracle["ValidationFailure"]:
                    continue
                raise AssertionError("accepted incomplete or duplicate diagnostics")
    for path, expected in protected.items():
        require(digest(path) == expected, f"protected input changed: {path}")
    print(f"bounded-frame-diagnostics=PASS {work}")


if __name__ == "__main__":
    main()
