"""Build the PE and check the COFF and linked addresses used for fixture curation."""
import argparse
import json
from pathlib import Path
import re
import subprocess


directory = Path(__file__).resolve().parent


def build(output, clang, linker, nm, readobj, objdump):
    output.mkdir(parents=True, exist_ok=True)

    def run(*command):
        return subprocess.check_output(command, cwd=output, text=True, timeout=90)

    run(clang, "--target=x86_64-pc-windows-msvc", "-c", directory / "split_body.s", "-o", "split_body.obj")
    run(linker, "/nologo", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/machine:x64", "/brepro",
        "/debug:full", "/pdb:reference.pdb", "/pdbaltpath:split_body.pdb", "/out:split_body.exe",
        "/export:split_body", "/export:gap_control", "split_body.obj")
    symbols = {row[0]: int(row[2], 16) for line in run(nm, "--format=posix", "split_body.obj").splitlines()
               if len(row := line.split()) >= 3 and row[1] == "T"}
    exports = {name: int(rva, 16) for name, rva in re.findall(r"(?m)^  Name: (\w+)\n  RVA: (0x[0-9A-Fa-f]+)$",
        run(readobj, "--coff-exports", "split_body.exe"))}
    names = ("split_body", "hot_end", "gap_control", "cold_start", "cold_store", "cold_end")
    base = exports["split_body"] - symbols["split_body"]
    anchors = {name: base + symbols[name] for name in names}
    assert exports == {name: anchors[name] for name in ("split_body", "gap_control")}
    assert (anchors["split_body"] < anchors["hot_end"] == anchors["gap_control"] < anchors["cold_start"]
        < anchors["cold_store"] < anchors["cold_end"])
    disassembly = run(objdump, "-d", "--no-show-raw-insn", "--print-imm-hex", "split_body.exe")
    branches = re.findall(r"(?m)^\s*([0-9a-fA-F]+):\s+jmp\s+(0x[0-9a-fA-F]+)\b", disassembly)
    assert len(branches) == 1
    jump, target = (int(field, 16) for field in branches[0])
    image_base = int(re.search(r"(?m)^  ImageBase: (0x[0-9a-fA-F]+)$", run(readobj, "--file-headers", "split_body.exe"))[1], 16)
    assert anchors["split_body"] < jump - image_base < anchors["hot_end"]
    assert target - image_base == anchors["cold_start"]
    anchors["jump"] = jump - image_base
    (output / "anchors.json").write_text(json.dumps(anchors, indent=4) + "\n", encoding="utf-8")
    (output / "instructions.txt").write_text(disassembly, encoding="utf-8")
    print(json.dumps(anchors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    for tool in ("clang", "linker", "nm", "readobj", "objdump"):
        parser.add_argument("--" + tool, required=True)
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.clang, arguments.linker, arguments.nm, arguments.readobj, arguments.objdump)
