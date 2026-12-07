"""Read the named variables in the compiler and production PDBs at the same two instruction offsets."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

ADDRESS = r"[0-9a-fA-F]{8}`?[0-9a-fA-F]{8}"
MARKERS = ("MODULE", "ONE", "TWO", "END")
SCALARS = ("incoming", "increment", "stack_value", "changing")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def address(value):
    return int(value.replace("`", ""), 16)


def marker_groups(text):
    groups = {}
    current = None
    for raw in text.splitlines():
        line = re.sub(r"^(?:[0-9a-fA-F]+:[0-9a-fA-F]+> *)+", "", raw)
        marker = re.fullmatch(r"FORGE-LOCALS-([A-Z]+)", line.strip())
        if marker:
            if marker[1] in groups:
                raise ValueError(f"Repeated debugger marker {marker[1]}")
            current = groups[marker[1]] = []
        elif current is not None:
            current.append(line)
    if tuple(groups) != MARKERS:
        raise ValueError(f"Missing or disordered debugger observations: {tuple(groups)}")
    return groups


def match_one(lines, pattern, purpose):
    matches = [result for line in lines if (result := re.fullmatch(pattern, line.strip(), re.IGNORECASE))]
    if len(matches) != 1:
        raise ValueError(f"Expected exactly one {purpose}, found {len(matches)}")
    return matches[0]


def scalar(lines, name):
    row = match_one(lines, r"(.+?)\s+(?:volatile\s+)?int(?:\s+volatile)?\s+" + name +
        r"\s*=\s*(0n-?\d+|-?0x[0-9a-f]+|-?\d+)", f"typed, located {name}")
    value = row[2].lower()
    return row[1], int(value.removeprefix("0n"), 16 if "0x" in value else 10)


def check_register(location, registers, variable, label):
    observed = location.lower().removeprefix("@")
    for register in registers:
        dword = register.lower()
        full = "r" + dword[1:] if dword.startswith("e") else dword.removesuffix("d")
        if observed in (dword, full):
            return
    raise ValueError(f"Unexpected register for {variable} at {label}: {location}")


def decode(text, image, pdb, facts):
    groups = marker_groups(text)
    module = match_one(groups["MODULE"], rf"({ADDRESS})\s+({ADDRESS})\s+locals\s+(?:[A-Z]\s+)?"
        r"\(((?:private |public )?pdb symbols)\)\s+(.+?\.pdb)", "loaded locals module")
    base, end = address(module[1]), address(module[2])
    actual_image = match_one(groups["MODULE"], r"Loaded symbol image file:\s*(.+)", "loaded PE")[1]
    if PureWindowsPath(module[4]) != pdb or PureWindowsPath(actual_image) != image:
        raise ValueError("Debugger loaded a different executable or PDB")
    stops = []
    for i, (label, stop) in enumerate((("ONE", "forge_locals_stop_one"), ("TWO", "forge_locals_stop_two"))):
        lines = groups[label]
        pc = address(match_one(lines, rf"FORGE-PC\s+({ADDRESS})", "breakpoint instruction pointer")[1])
        if not base <= pc < end or pc - base != facts["rva"][stop]:
            raise ValueError(f"Wrong original instruction at stop {label}: {pc:#x}")
        locations = {}
        values = {}
        for name in SCALARS:
            locations[name], values[name] = scalar(lines, name)
        sp = address(match_one(lines, rf"FORGE-SP\s+({ADDRESS})", "live stack pointer")[1])
        stack = locations["stack_value"]
        if not re.fullmatch(ADDRESS, stack, re.IGNORECASE) or address(stack) != sp + facts["stackDisplacement"]:
            raise ValueError(f"Wrong stack slot for stack_value at {label}: {stack}")
        check_register(locations["incoming"], ("ECX",), "incoming", label)
        # EDX and the saved copy both contain increment until the move between stops.
        copies = ("EDX", facts["incrementCopy"]) if i == 0 else (facts["incrementCopy"],)
        check_register(locations["increment"], copies, "increment", label)
        check_register(locations["changing"], (("EAX", "EDX")[i],), "changing", label)
        aggregate = match_one(lines, r"(.*?)\b(?:struct\s+)?words\s+split_value\s*=\s*(.+)", "typed split_value")
        if "unavailable" in aggregate[2].lower():
            raise ValueError(f"split_value unavailable at {label}")
        for field in ("low", "high"):
            values["split_value." + field] = int(match_one(lines,
                "FORGE-" + field.upper() + r"\s+(-?\d+)", "debugger value of split_value." + field)[1])
        if values != facts["stops"][i]:
            raise ValueError(f"Incorrect local values at {label}: {values}")
        stops.append({"rva":pc - base, "stackPointer":sp, "values":values, "locations":locations, "splitDisplay":aggregate[2]})
    return stops


def commands(facts):
    lines = ["!sym noisy", ".symopt-0x40", ".symopt+0x400", ".reload /f locals.exe",
        ".echo FORGE-LOCALS-MODULE", "lm v m locals"]
    for name in ("forge_locals_stop_one", "forge_locals_stop_two"):
        lines.append(f"bp locals+0x{facts['rva'][name]:x}")
    for label in ("ONE","TWO"):
        lines.extend(["g", ".echo FORGE-LOCALS-" + label, '.printf "FORGE-PC %p\\n", @$ip',
            '.printf "FORGE-SP %p\\n", @rsp', "dv /t /v",
            '.printf "FORGE-LOW %d\\n", @@c++(split_value.low)',
            '.printf "FORGE-HIGH %d\\n", @@c++(split_value.high)'])
    return "\n".join([*lines, ".echo FORGE-LOCALS-END", "q", ""])


def run(cdb, root, out, facts, pdb_hash):
    image, pdb = root/"locals.exe", root/"locals.pdb"
    if {p.name for p in root.iterdir()} != {image.name,pdb.name}:
        raise ValueError("The debugger search directory must contain the selected PE and PDB")
    if digest(image) != facts["imageSha256"] or digest(pdb) != pdb_hash:
        raise ValueError("Debugger input hash differs from the export receipt")
    out.mkdir()
    script = commands(facts)
    (out/"commands.txt").write_text(script, encoding="ascii")
    env = {key:value for key,value in os.environ.items() if key.upper() not in
        {"_NT_SYMBOL_PATH","_NT_ALT_SYMBOL_PATH","_NT_EXECUTABLE_IMAGE_PATH","_NT_SOURCE_PATH"}}
    with (out/"session.log").open("wb") as stream:
        subprocess.run([str(cdb), "-G", "-y", str(root), str(image)], cwd=out, env=env,
            input=script.encode("ascii"), stdout=stream, stderr=subprocess.STDOUT, timeout=180, check=True)
    transcript = (out/"session.log").read_text(encoding="utf-8", errors="replace")
    try:
        return decode(transcript, PureWindowsPath(image), PureWindowsPath(pdb), facts)
    except ValueError:
        print(transcript, file=sys.stderr)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--cdb", type=Path)
    parser.add_argument("--compiler-reference-only", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"prototype"))
    from windbg_checks import find_cdb
    cdb = find_cdb(args.cdb, "x64")
    if not cdb or cdb.parent.name.lower() != "x64":
        raise FileNotFoundError("Expected the x64 Windows SDK debugger")
    root = args.inputs.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True)
    facts = json.loads((root/"manifest.json").read_text(encoding="utf-8"))
    kinds = ("compiler",) if args.compiler_reference_only else ("compiler", "forge")
    if set(facts["pdbSha256"]) != set(kinds) or len(set(facts["pdbSha256"].values())) != len(kinds):
        raise ValueError("Unexpected debugger inputs for the selected run")
    results = {kind: run(cdb, root/kind, out/kind, facts, facts["pdbSha256"][kind]) for kind in kinds}
    (out/"observations.json").write_text(json.dumps(results, indent=4)+"\n", encoding="utf-8")
    print("cdb read both parameters, the stack local, the moving local and both fields of the split value at both stops")


if __name__ == "__main__":
    main()
