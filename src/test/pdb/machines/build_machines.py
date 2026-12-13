"""Build source PDBs used as independent Windows x86 and ARM64 debugging oracles."""
import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
TARGETS = {
    "x86": ("i686-pc-windows-msvc", "x86"),
    "arm64": ("aarch64-pc-windows-msvc", "arm64"),
}


def run(directory, log, *command):
    with (directory/log).open("wb") as out:
        subprocess.run(command, cwd=directory, stdout=out, stderr=subprocess.STDOUT, check=True, timeout=180)


def build(args, arch, directory):
    triple, machine = TARGETS[arch]
    unwind = ["-funwind-tables"] if arch == "arm64" else []
    run(directory, "compile.log", args.clang, f"--target={triple}", "-ffreestanding", "-fno-stack-protector",
        "-fno-exceptions", "-fno-rtti", "-fomit-frame-pointer", "-fno-optimize-sibling-calls", "-O1", "-g",
        "-gcodeview", *unwind, "-c", HERE/"machines.cpp", "-o", "machines.obj")
    run(directory, "link.log", args.linker, "/nologo", f"/machine:{machine}", "/entry:entry",
        "/subsystem:console", "/nodefaultlib", "/debug:full", "/opt:noicf", "/brepro", "/map:machines.map",
        "/pdb:compiler.pdb", "/pdbaltpath:machines.pdb", "/out:machines.exe", "machines.obj")
    run(directory, "publics.txt", args.pdbutil, "dump", "-publics", "compiler.pdb")
    run(directory, "module.yaml", args.pdbutil, "pdb2yaml", "--modules", "--module-syms", "--subsections=lines",
        "compiler.pdb")
    run(directory, "abi.txt", args.pdbutil, "dump", "-types", "-symbols", "-section-contribs", "compiler.pdb")
    disassembly_flags = ["--x86-asm-syntax=intel"] if arch == "x86" else []
    run(directory, "instructions.txt", args.objdump, "-d", *disassembly_flags, "machines.exe")
    run(directory, "object-symbols.txt", args.readobj, "--symbols", "machines.obj")
    if arch == "x86":
        run(directory, "frames.txt", args.pdbutil, "dump", "-fpo", "compiler.pdb")
    else:
        run(directory, "unwind.txt", args.readobj, "--unwind", "machines.exe")
        if "RuntimeFunction {" not in (directory / "unwind.txt").read_text():
            raise ValueError("The original ARM64 fixture has no Windows runtime-function records")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    for flag, tool in (("clang", "clang"), ("linker", "lld-link"), ("pdbutil", "llvm-pdbutil"),
            ("objdump", "llvm-objdump"), ("readobj", "llvm-readobj")):
        parser.add_argument("--" + flag, default=tool)
    args = parser.parse_args()
    for arch in TARGETS:
        directory = args.out.resolve()/arch
        directory.mkdir(parents=True)
        build(args, arch, directory)


if __name__ == "__main__":
    main()
