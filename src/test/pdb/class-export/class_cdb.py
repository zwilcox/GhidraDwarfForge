"""Read the recovered class layout and the member's actual this pointer in the native Windows debugger."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
from build_prototype import PeImage
from windbg_checks import find_cdb

VALUES = {"id": 3, "height": 5, "code": 7, "first": 11, "second": 13, "version": 17,
          "left_tag.value": 19, "right_tag.value": 23, "right_tag.generation": 29}
ADDRESS = r"[0-9a-fA-F`]+"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique(pattern, text):
    matches = list(re.finditer(pattern, text, re.MULTILINE | re.IGNORECASE))
    if len(matches) != 1:
        raise ValueError(f"Expected one debugger or linker result matching {pattern}, found {len(matches)}")
    return matches[0]


def pointer(text):
    return int(text.replace("`", ""), 16)


def commands(target, rva):
    first = "@rcx" if target == "x64" else "@x0"
    lines = [".symopt-0x40", ".symopt+0x400", ".reload /f classes.exe", "lm v m classes",
             f"bp classes+0x{rva:x}", "g", f"r @$t0={first}", '.printf "CLASS-STOP %p %p\\n", @$ip, @$t0',
             ".echo CLASS-LAYOUT", "dt -r1 classes!shapes::Drawing @$t0", ".echo CLASS-LEFT",
             "dt classes!left::Tag", ".echo CLASS-RIGHT", "dt classes!right::Tag", ".echo CLASS-FRAME",
             "k 3", ".frame /r 1", "dv /t /v this", '.printf "CLASS-THIS %p\\n", @@c++(this)']
    for field in VALUES:
        # dt follows MSVC's virtual base table. The C++ evaluator cannot resolve the same
        # inherited member through this on either reference host.
        if field == "version":
            continue
        lines.append(f'.printf "CLASS-FIELD {field} %d\\n", @@c++(this->{field})')
    return [*lines, ".echo CLASS-END", "q"]


def observe(log, root, rva):
    # Redirected cdb prints some answers on the same line as its process/thread prompt.
    log = re.sub(r"(?m)^(?:[0-9a-fA-F]+:[0-9a-fA-F]+> *)+", "", log)
    module = unique(rf"^\s*({ADDRESS})\s+({ADDRESS})\s+classes\s+(?:[A-Z]\s+)?\(private pdb symbols\)\s+(.+?\.pdb)\s*$", log)
    binary = unique(r"^\s*Loaded symbol image file:\s*(.+?\.exe)\s*$", log)
    if PureWindowsPath(module[3]) != PureWindowsPath(root / "classes.pdb") or PureWindowsPath(binary[1]) != PureWindowsPath(root / "classes.exe"):
        raise ValueError("cdb used a different executable or PDB")
    stop = unique(rf"^CLASS-STOP ({ADDRESS}) ({ADDRESS})\s*$", log)
    address = pointer(stop[2])
    if pointer(stop[1]) != pointer(module[1]) + rva or not address:
        raise ValueError("cdb stopped at the wrong instruction or received a null object")
    actual = pointer(unique(rf"^CLASS-THIS ({ADDRESS})\s*$", log)[1])
    if actual != address:
        raise ValueError("The member's this differs from the object passed to record_class_values")
    def section(start, end):
        a = unique("^CLASS-" + start + r"\s*$", log)
        b = unique("^CLASS-" + end + r"\s*$", log)
        return log[a.end():b.start()]
    layout = section("LAYOUT", "LEFT")
    fields = {field: int(unique(r"^CLASS-FIELD " + re.escape(field) + r" (-?\d+)\s*$", log)[1])
              for field in VALUES if field != "version"}
    layout_values = {}
    for field in ("id", "height", "code", "first", "second", "version"):
        rows = {(int(offset, 16), int(value)) for offset, value in
                re.findall(r"(?m)^\s*\+0x([0-9a-fA-F]+)\s+" + field + r"\s*:\s*0n(-?\d+)\s*$", layout)}
        if len(rows) != 1:
            raise ValueError(f"dt did not identify a unique physical member for {field}: {rows}")
        offset, value = rows.pop()
        if value != VALUES[field]:
            raise ValueError(f"dt read {field} as {value} at offset {offset}")
        layout_values[field] = offset
        if field == "version":
            fields[field] = value
    if fields != VALUES:
        raise ValueError(f"Incorrect member data {fields}")
    member_this = unique(r"(?:class|struct)\s+shapes::Drawing\s*\*\s*this\s*=\s*0x(" + ADDRESS + ")", section("FRAME", "END"))
    if pointer(member_this[1]) != address:
        raise ValueError("The typed this displayed by dv differs from the object argument")
    for field in ("left_tag", "right_tag"):
        unique(r"^\s*\+0x[0-9a-f]+\s+" + field + r"\s*:.*$", layout)
    left = section("LEFT", "RIGHT")
    right = section("RIGHT", "FRAME")
    unique(r"^\s*\+0x000\s+value\s*:\s*Int4B\s*$", left)
    unique(r"^\s*\+0x000\s+value\s*:\s*Int4B\s*$", right)
    unique(r"^\s*\+0x004\s+generation\s*:\s*Int4B\s*$", right)
    if re.search(r"\bgeneration\s*:", left) or "shapes::Drawing::measure" not in section("FRAME", "END"):
        raise ValueError("The debugger confused the two Tag types or selected the wrong member")
    return {"stopRva": rva, "thisMatchesObject": True, "fields": fields, "memberOffsets": layout_values}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--pdb", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--architecture", choices=("x64", "arm64"), required=True)
    args = parser.parse_args()
    directory = args.reference.resolve()
    report = json.loads((directory / "reference.json").read_text(encoding="utf-8-sig"))
    image = directory / "classes.exe"
    link_map = directory / "classes.map"
    if (report["target"] != args.architecture or digest(image) != report["imageSha256"] or
            digest(link_map) != report["mapSha256"] or digest(directory / "compiler.pdb") != report["pdbSha256"]):
        raise ValueError("The reference inputs differ from the compiler's manifest")
    pe = PeImage(image.read_bytes())
    target = {"x64": 0x8664, "arm64": 0xaa64}[args.architecture]
    debugger = find_cdb(None, args.architecture)
    if not debugger or PeImage(debugger.read_bytes()).machine != target or pe.machine != target:
        raise ValueError("Expected the native debugger and fixture for the selected host")
    match = unique(r"^\s*[0-9a-f]+:[0-9a-f]+\s+record_class_values\s+([0-9a-f]+)\s+f\s+.*$", link_map.read_text())
    rva = int(match[1], 16) - pe.image_base
    pe.file_offset(rva)
    out = args.out.resolve()
    out.mkdir(parents=True)
    root = out / "input"
    root.mkdir()
    shutil.copyfile(image, root / "classes.exe")
    shutil.copyfile(args.pdb, root / "classes.pdb")
    pdb_sha = digest(args.pdb)
    args_path = out / "commands.cdb"
    args_path.write_bytes(("\r\n".join(commands(args.architecture, rva)) + "\r\n").encode())
    env = {k: v for k, v in os.environ.items() if k.upper() not in
           {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_SOURCE_PATH", "_NT_EXECUTABLE_IMAGE_PATH"}}
    with (out / "cdb.log").open("wb") as log:
        subprocess.run([str(debugger), "-G", "-y", str(root), str(root / "classes.exe")], cwd=out, env=env,
                       input=args_path.read_bytes(), stdout=log, stderr=subprocess.STDOUT, timeout=180, check=True)
    raw = (out / "cdb.log").read_text(encoding="utf-8", errors="replace")
    try:
        results = observe(raw, root, rva)
    except ValueError:
        print(raw, file=sys.stderr)
        raise
    if digest(root / "classes.exe") != report["imageSha256"] or digest(root / "classes.pdb") != pdb_sha:
        raise ValueError("A debugger input changed")
    results.update(pdbSha256=pdb_sha, imageSha256=report["imageSha256"], debuggerSha256=digest(debugger))
    (out / "result.json").write_text(json.dumps(results, indent=4) + "\n")


if __name__ == "__main__":
    main()
