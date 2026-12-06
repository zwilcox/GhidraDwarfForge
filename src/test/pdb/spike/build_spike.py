#!/usr/bin/env python3
"""Build the #261 risk-spike fixtures (R1-R3) and list each build.

Every build directory gets the image, lld-link's PDB and listing.txt. The listing has
each procedure's disassembly at module-relative addresses (RVAs) and the CodeView
records that say where each parameter and local lives. The stop sites in stops.json
are RVAs into these listings. With --check, every listing must equal the committed
copy in listings/, which shows that a hosted build produced the code the stops were
chosen from.
"""

import argparse
import difflib
import pathlib
import re
import struct
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
COMMON = ["-g", "-gcodeview", "-ffreestanding", "-fno-stack-protector"]
LINK = ["/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug", "/Brepro"]
TARGETS = {
    "x86_64": "x86_64-pc-windows-msvc",
    "aarch64": "aarch64-pc-windows-msvc",
    "i686": "i686-pc-windows-msvc",
}
CXX = ["-fno-rtti", "-fno-exceptions"]
# R3 reads the caller's locals, so its 64-bit images need .pdata for WinDbg to unwind to the
# caller; R1 stops only in the innermost frame and keeps the code its stops were chosen from.
UNWIND = ["-fasynchronous-unwind-tables"]
NO_TAIL_CALLS = ["-fno-optimize-sibling-calls"]


def builds():
    result = {}
    for arch in TARGETS:
        result[f"r1-{arch}-O0"] = ("r1.c", arch, ["-O0"])
        result[f"r1-{arch}-O2"] = ("r1.c", arch, ["-O2"])
        result[f"r3-{arch}"] = ("r3.cpp", arch, ["-O0", *CXX, *UNWIND])
    result["r2-i686-fpo"] = ("r2.c", "i686", ["-O2", "-fomit-frame-pointer", *NO_TAIL_CALLS])
    result["r2-i686-fp"] = ("r2.c", "i686", ["-O2", "-fno-omit-frame-pointer", *NO_TAIL_CALLS])
    return result


def run(command, cwd=None):
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True, check=True).stdout


def image_layout(image):
    """Return the preferred image base and the RVA of each section, numbered from 1."""
    data = image.read_bytes()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    sections, optional_size = struct.unpack_from("<H", data, header + 6)[0], struct.unpack_from("<H", data, header + 20)[0]
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    base = struct.unpack_from("<Q", data, optional + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, optional + 28)[0]
    table = optional + optional_size
    rvas = {index + 1: struct.unpack_from("<I", data, table + index * 40 + 12)[0] for index in range(sections)}
    return base, rvas


def records(pdbutil, pdb):
    """Yield (kind, text) for every symbol record in every module, in stream order."""
    kind, lines = None, []
    for line in run([pdbutil, "dump", "-symbols", str(pdb)]).splitlines():
        head = re.match(r"\s*\d+ \| (S_\w+) \[size = \d+\]\s*(.*)$", line)
        if head:
            if kind:
                yield kind, " ".join(lines)
            kind, lines = head.group(1), [head.group(2)]
        elif kind and line.strip():
            lines.append(line.strip())
    if kind:
        yield kind, " ".join(lines)


def procedures(pdbutil, pdb, rvas):
    """Return the procedures in RVA order, each with its frame and location records."""
    result, current = [], None

    def rva(section, offset):
        return rvas[int(section)] + int(offset)

    for kind, text in records(pdbutil, pdb):
        if kind in ("S_GPROC32", "S_LPROC32"):
            name = re.search(r"`([^`]*)`", text).group(1)
            where = re.search(r"addr = (\d+):(\d+), code size = (\d+)", text)
            start = rva(where.group(1), where.group(2))
            current = {"name": name, "kind": kind, "start": start, "end": start + int(where.group(3)), "notes": []}
            result.append(current)
        elif current is None:
            continue
        elif kind == "S_END":
            current = None
        elif kind == "S_FRAMEPROC":
            fields = re.search(r"(size = .*?offset to padding = \d+).*?(local fp reg = \w+, param fp reg = \w+)", text)
            flags = re.search(r"flags = (.*)$", text)
            current["notes"].append(f"  frame: {fields.group(1)}; {fields.group(2)}; flags = {flags.group(1) if flags else 'none'}")
        elif kind == "S_LOCAL":
            name = re.search(r"`([^`]*)`", text).group(1)
            current["notes"].append(f"  {name}: {text.split('`', 2)[2].strip()}")
        elif kind.startswith("S_DEFRANGE") or kind in ("S_REGREL32", "S_BPREL32"):
            span = re.search(r"range start = (\d+):(\d+), length = (\d+),? ?", text) or re.search(r"range = \[(\d+):(\d+),\+(\d+)\),? ?", text)
            detail = text
            if span:
                low = rva(span.group(1), span.group(2))
                detail = re.sub(r"(?<!,) gaps =", ", gaps =", text.replace(span.group(0), "").strip().rstrip(","))
                detail = f"[{low:#x}, {low + int(span.group(3)):#x}) {kind[2:]}: {detail}"
            else:
                detail = f"{kind[2:]}: {detail}"
            current["notes"].append(f"      {detail}")
    return sorted(result, key=lambda procedure: procedure["start"])


def disassemble(objdump, image, base, procedure):
    text = run([objdump, "-d", "--no-show-raw-insn", "--print-imm-hex",
        f"--start-address={base + procedure['start']:#x}", f"--stop-address={base + procedure['end']:#x}", str(image)])
    lines = []
    for line in text.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
        if match:
            lines.append(f"  {int(match.group(1), 16) - base:#06x}  {' '.join(match.group(2).split())}")
    return lines


def listing(name, source, arch, flags, version, objdump, pdbutil, image, pdb):
    base, rvas = image_layout(image)
    lines = [
        f"# {name}: {source}, {version}",
        f"# clang --target={TARGETS[arch]} {' '.join(flags + COMMON)}",
        f"# lld-link {' '.join(LINK)}",
        f"# image base {base:#x}; addresses are RVAs, except call and branch operands, which are VAs",
    ]
    for procedure in procedures(pdbutil, pdb, rvas):
        lines.append("")
        lines.append(f"{procedure['name']}  [{procedure['start']:#x}, {procedure['end']:#x})  {procedure['kind']}")
        lines.extend(procedure["notes"])
        lines.extend(disassemble(objdump, image, base, procedure))
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang", default="clang-18")
    parser.add_argument("--lld-link", dest="lld_link", default="lld-link-18")
    parser.add_argument("--pdbutil", default="llvm-pdbutil-18")
    parser.add_argument("--objdump", default="llvm-objdump-18")
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--check", action="store_true", help="fail unless every listing equals the committed one")
    parser.add_argument("--update", action="store_true", help="replace the committed listings")
    arguments = parser.parse_args()

    version = run([arguments.clang, "--version"]).splitlines()[0]
    differences = []
    for name, (source, arch, flags) in builds().items():
        directory = arguments.out / name
        directory.mkdir(parents=True, exist_ok=True)
        stem = pathlib.Path(source).stem
        run([arguments.clang, f"--target={TARGETS[arch]}", *flags, *COMMON, "-c", str(HERE / source), "-o", f"{stem}.obj"], cwd=directory)
        run([arguments.lld_link, *LINK, f"/pdb:{stem}.pdb", f"/out:{stem}.exe", f"{stem}.obj"], cwd=directory)
        text = listing(name, source, arch, flags, version, arguments.objdump, arguments.pdbutil,
            directory / f"{stem}.exe", directory / f"{stem}.pdb")
        (directory / "listing.txt").write_text(text)
        committed = HERE / "listings" / f"{name}.txt"
        if arguments.update:
            committed.parent.mkdir(exist_ok=True)
            committed.write_text(text)
        elif arguments.check and (not committed.exists() or committed.read_text() != text):
            old = committed.read_text().splitlines() if committed.exists() else []
            differences.append("".join(difflib.unified_diff(old, text.splitlines(), str(committed), name, lineterm="\n", n=1)))
        print(f"{name}: built")
    if differences:
        print("\n".join(differences)[:20000])
        print("FORGE-SPIKE-LISTING-MISMATCH: the hosted build differs from the committed listings", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
