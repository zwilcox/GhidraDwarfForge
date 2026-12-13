"""Prepare the compiler PDB control for the native Windows source-step instructions."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess

from check_lines import sha
from step_witness import machine_witness


def build(args):
    source = Path(__file__).resolve().with_name("compiler_steps.c")
    out = args.out.resolve()
    out.mkdir(parents=True)
    obj = out / "compiler.obj"
    for command in (
        [args.clang, "--target=x86_64-pc-windows-msvc", "-g", "-gcodeview", "-O2", "-ffreestanding",
         "-fno-stack-protector", "-c", source, "-o", obj],
        [args.linker, "/nologo", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/machine:x64",
         "/debug:full", "/brepro", "/pdb:steps.pdb", "/pdbaltpath:steps.pdb", "/out:steps.exe", obj],
    ):
        subprocess.run(command, cwd=out, check=True, timeout=120)
    image = out / "steps.exe"
    exports = subprocess.check_output([args.readobj, "--coff-exports", image], text=True)
    entry, = re.findall(r"(?m)^  Name: write_steps\n  RVA: (0x[\da-fA-F]+)$", exports)
    groups = machine_witness(image.read_bytes(), int(entry, 16))
    lines = source.read_text(encoding="utf-8").splitlines()
    stops = []
    for index, (value, addresses) in enumerate(zip((17, 29, 41, 53), groups, strict=True)):
        [(line, text)] = [(n, text) for n, text in enumerate(lines, 1)
                          if text.strip().startswith(f"slots[{index}] = ") and text.strip().endswith(f"{value};")]
        stops.append(dict(rva=addresses[0], file=source.name, line=line, text=text))
    moved = out / "inputs"
    moved.mkdir()
    for path in (image, out / "steps.pdb", source):
        shutil.copyfile(path, moved / path.name)
    manifest = dict(stops=stops, files={path.name: sha(path.read_bytes()) for path in sorted(moved.iterdir())})
    (moved / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--linker", default="lld-link-18")
    parser.add_argument("--readobj", default="llvm-readobj-18")
    build(parser.parse_args())
