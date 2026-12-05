"""Run both isolated Java exporter probes and check their linked compiler input."""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="isolated.", dir=args.results)).resolve()
    llvm = shutil.which("llvm-dwarfdump") or shutil.which("llvm-dwarfdump-18")
    if not llvm:
        raise RuntimeError("LLVM DWARF verifier is required")
    checker = ["java", "-cp", args.jar.resolve(strict=True), "ghidradwarfforge.validation.StrictDwarfChecker"]

    def run(label, command):
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, timeout=180)
        (directory / (label + ".log")).write_text(result.stdout, encoding="utf-8")
        if result.returncode:
            raise RuntimeError(f"{label} failed ({result.returncode})\n{result.stdout}")
        return result.stdout

    reference = directory / "semantic.elf"
    binary = directory / "stripped.elf"
    run("compile", ["gcc", "-O0", "-gdwarf-5", "-fno-pie", "-no-pie",
        "src/test/fixtures/semantic.c", "-o", reference])
    run("strip", ["strip", "--strip-all", "-o", binary, reference])
    digest = hashlib.sha256(binary.read_bytes()).digest()

    # Exercise actual compiler-generated aranges, DIE children and references.
    aranges = directory / "aranges.bin"
    run("aranges", ["objcopy", "--dump-section", f".debug_aranges={aranges}", reference, directory / "copy.elf"])
    assert aranges.stat().st_size > 0
    report = run("compiler-reader", [*checker, "--verify-original", reference])
    counters = {name: int(value) for name, value in re.findall(r"(\w+)=(\d+)", report)}
    assert counters["entries"] > counters["units"] > 0 and counters["attributes"] > 0 and counters["references"] > 0
    symbols = run("symbols", ["nm", "-S", "--defined-only", reference])
    match = re.search(r"^([0-9a-fA-F]+) ([0-9a-fA-F]+) T main$", symbols, re.M)
    if not match or int(match[2], 16) < 0x40:
        raise ValueError("the x86-64 compiler fixture needs at least 64 bytes of main")
    address, size = (hex(int(value, 16)) for value in match.groups())

    for task, options in [("minimalDwarfSidecarSmoke", ["-PfunctionName=main"]),
                          ("lexicalScopeSmoke", ["-PfunctionSize=" + size])]:
        sidecar = directory / (task + ".dbg")
        run(task, ["./gradlew", "--offline", "--no-daemon", task, f"-PsidecarInput={binary}",
            f"-PsidecarOutput={sidecar}", "-PfunctionAddress=" + address, *options])
        # The lexical probe deliberately constructs one sidecar without synthetic source.
        # General DWARF verification covers that artifact, including its ranges and locations.
        outputs = [(sidecar, "--verify-export")]
        if task == "lexicalScopeSmoke":
            outputs = [(sidecar, "--verify"), (Path(str(sidecar) + ".failed"), "--verify-export")]
        for output, mode in outputs:
            run(output.name + ".llvm", [llvm, "--verify", output])
            run(output.name + ".java", [*checker, mode, output])
    assert hashlib.sha256(binary.read_bytes()).digest() == digest
    print("isolated-sidecars=PASS")


if __name__ == "__main__":
    main()
