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


def commands(target, rva, member):
    first = "@rcx" if target == "x64" else "@x0"
    lines = [".symopt-0x40", ".symopt+0x400", ".reload /f classes.exe", "lm v m classes",
             f"bp classes+0x{member:x}", f"bp classes+0x{rva:x}", "g", "pc",
             ".echo CLASS-ACTIVE", "dv /t /v this",
             f'.printf "CLASS-MEMBER %p %p %p\\n", @$ip, {first}, @@c++(this)',
             "g", f"r @$t0={first}", '.printf "CLASS-STOP %p %p\\n", @$ip, @$t0',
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


def direct_observation_call(pe, instruction, sink, arch):
    if arch == "x64":
        raw = pe.data[pe.file_offset(instruction):pe.file_offset(instruction + 4) + 1]
        if len(raw) == 5 and raw[0] == 0xe8:
            return instruction + 5 + int.from_bytes(raw[1:], "little", signed=True) == sink
    elif arch == "arm64" and instruction % 4 == 0:
        raw = pe.data[pe.file_offset(instruction):pe.file_offset(instruction + 3) + 1]
        if len(raw) == 4:
            word = int.from_bytes(raw, "little")
            if word >> 26 == 0b100101:
                delta = word & 0x03ffffff
                if delta & 0x02000000:
                    delta -= 0x04000000
                return instruction + 4 * delta == sink
    return False


def observe(log, root, rva, pe, arch, member):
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
    active = unique(rf"^CLASS-MEMBER ({ADDRESS}) ({ADDRESS}) ({ADDRESS})\s*$", log)
    instruction = pointer(active[1]) - pointer(module[1])
    if not member <= instruction < pointer(module[2]) - pointer(module[1]) or not direct_observation_call(pe, instruction, rva, arch):
        raise ValueError("The active member did not stop at the original call to record_class_values")
    if pointer(active[2]) != address or pointer(active[3]) != address:
        raise ValueError("The active member's this differs from the actual object passed to the callee")
    active_start = unique(r"^CLASS-ACTIVE\s*$", log)
    active_this = unique(r"(?:class|struct)\s+shapes::Drawing\s*\*\s*this\s*=\s*0x(" + ADDRESS + ")",
                         log[active_start.end():active.start()])
    if pointer(active_this[1]) != address:
        raise ValueError("The typed object in the active method differs from the argument")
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
        row = unique(r"^\s*\+0x([0-9a-f]+)\s+" + field + r"\s*:.*$", layout)
        layout_values[field] = int(row[1], 16)
    left = section("LEFT", "RIGHT")
    right = section("RIGHT", "FRAME")
    unique(r"^\s*\+0x000\s+value\s*:\s*Int4B\s*$", left)
    unique(r"^\s*\+0x000\s+value\s*:\s*Int4B\s*$", right)
    unique(r"^\s*\+0x004\s+generation\s*:\s*Int4B\s*$", right)
    if re.search(r"\bgeneration\s*:", left) or "shapes::Drawing::measure" not in section("FRAME", "END"):
        raise ValueError("The debugger confused the two Tag types or selected the wrong member")
    return {"stopRva": rva, "activeMemberCallRva": instruction, "thisMatchesObject": True, "fields": fields, "memberOffsets": layout_values}


def compare_reference(results, reference, compiler_sha):
    if reference["pdbSha256"] != compiler_sha or results["pdbSha256"] == compiler_sha:
        raise ValueError("Expected independently generated Forge and compiler PDBs for the class comparison")
    for key in ("imageSha256", "debuggerSha256", "stopRva", "activeMemberCallRva", "thisMatchesObject", "memberOffsets", "fields"):
        if results[key] != reference[key]:
            raise ValueError(f"The Forge and compiler class observations differ for {key}")
    return dict(results, compilerPdbSha256=compiler_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", required=True, type=Path)
    parser.add_argument("--pdb", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--export-manifest", type=Path, help="The installed export result for the selected Forge PDB")
    parser.add_argument("--compiler-observations", type=Path,
                        help="The native cdb result for the compiler PDB on the same original image")
    parser.add_argument("--architecture", choices=("x64", "arm64"), required=True)
    args = parser.parse_args()
    directory = args.reference.resolve()
    report = json.loads((directory / "reference.json").read_text(encoding="utf-8-sig"))
    image = directory / "classes.exe"
    link_map = directory / "classes.map"
    if (report["target"] != args.architecture or digest(image) != report["imageSha256"] or
            digest(link_map) != report["mapSha256"] or digest(directory / "compiler.pdb") != report["pdbSha256"]):
        raise ValueError("The reference inputs differ from the compiler's manifest")
    pdb_sha = digest(args.pdb)
    if args.compiler_observations is not None or pdb_sha != report["pdbSha256"] or args.export_manifest is not None:
        if args.compiler_observations is None or args.export_manifest is None:
            raise ValueError("The Forge class check requires both the installed export result and the compiler observations")
        exported = json.loads(args.export_manifest.read_text(encoding="utf-8"))
        expected = {"target": args.architecture, "imageSha256": report["imageSha256"],
                    "compilerPdbSha256": report["pdbSha256"], "pdbSha256": pdb_sha, "deterministicRuns": 2}
        if any(exported.get(key) != value for key, value in expected.items()):
            raise ValueError("The debugger inputs differ from the installed export")
    pe = PeImage(image.read_bytes())
    target = {"x64": 0x8664, "arm64": 0xaa64}[args.architecture]
    debugger = find_cdb(None, args.architecture)
    if not debugger or PeImage(debugger.read_bytes()).machine != target or pe.machine != target:
        raise ValueError("Expected the native debugger and fixture for the selected host")
    match = unique(r"^\s*[0-9a-f]+:[0-9a-f]+\s+record_class_values\s+([0-9a-f]+)\s+f\s+.*$", link_map.read_text())
    rva = int(match[1], 16) - pe.image_base
    method = unique(r"^\s*[0-9a-f]+:[0-9a-f]+\s+\?measure@Drawing@shapes@@\S+\s+([0-9a-f]+)\s+f\s+classes\.obj\s*$", link_map.read_text())
    member = int(method[1], 16) - pe.image_base
    pe.file_offset(member)
    pe.file_offset(rva)
    out = args.out.resolve()
    out.mkdir(parents=True)
    root = out / "input"
    root.mkdir()
    shutil.copyfile(image, root / "classes.exe")
    shutil.copyfile(args.pdb, root / "classes.pdb")
    args_path = out / "commands.cdb"
    args_path.write_bytes(("\r\n".join(commands(args.architecture, rva, member)) + "\r\n").encode())
    env = {k: v for k, v in os.environ.items() if k.upper() not in
           {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_SOURCE_PATH", "_NT_EXECUTABLE_IMAGE_PATH"}}
    with (out / "cdb.log").open("wb") as log:
        subprocess.run([str(debugger), "-G", "-y", str(root), str(root / "classes.exe")], cwd=out, env=env,
                       input=args_path.read_bytes(), stdout=log, stderr=subprocess.STDOUT, timeout=180, check=True)
    raw = (out / "cdb.log").read_text(encoding="utf-8", errors="replace")
    try:
        results = observe(raw, root, rva, pe, args.architecture, member)
    except ValueError:
        print(raw, file=sys.stderr)
        raise
    if digest(root / "classes.exe") != report["imageSha256"] or digest(root / "classes.pdb") != pdb_sha:
        raise ValueError("A debugger input changed")
    results.update(pdbSha256=pdb_sha, imageSha256=report["imageSha256"], debuggerSha256=digest(debugger))
    if args.compiler_observations is not None:
        reference = json.loads(args.compiler_observations.read_text(encoding="utf-8"))
        results = compare_reference(results, reference, report["pdbSha256"])
    (out / "result.json").write_text(json.dumps(results, indent=4) + "\n")


if __name__ == "__main__":
    main()
