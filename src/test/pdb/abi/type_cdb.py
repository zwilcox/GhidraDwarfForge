"""Compare the same x64 image with separately loaded compiler and Forge PDBs in the Windows SDK debugger."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

DEFINITIONS = ("Chain", "Pair", "Triple", "Small", "Flags", "Word", "OddUnion", "FloatBox")
FUNCTIONS = {"entry": 0, "score": 2, "mixed": 5, "transform": 2, "aggregate_arguments": 3, "variadic_probe": 2, "copy_odd": 2, "box_float": 2}
ADDRESS = r"[0-9a-fA-F]{8}`?[0-9a-fA-F]{8}"
SECTIONS = ("LOAD", "MODULE", *DEFINITIONS, "Color", *FUNCTIONS, "END")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def integer(address):
    return int(address.replace("`", ""), 16)


def command_results(text):
    lines = text.splitlines()
    markers = [f"FORGE-TYPES-{label}" for label in SECTIONS]
    if any(lines.count(marker) != 1 for marker in markers):
        raise ValueError("Missing or repeated cdb output marker")
    indices = [lines.index(marker) for marker in markers]
    if indices != sorted(indices):
        raise ValueError("Debugger commands ran out of order")
    return {key: lines[a+1:b] for key, a, b in zip(SECTIONS, indices, indices[1:])}


def one(matches, what):
    if len(matches) != 1:
        raise ValueError(f"Expected one {what}, found {len(matches)}")
    return matches[0]


def layout(lines, name, expected):
    kind = "union" if name in ("Word", "OddUnion") else "struct"
    header = one([m for line in lines if (m := re.match(
        rf"^\s*{kind}\s+(?:types!)?{name},?\s+(\d+) elements?,\s+(0x[0-9a-f]+|\d+) bytes?\b", line, re.I))], name)
    size = int(header[2], 0)
    if size != expected["size"] or int(header[1]) != len(expected["fields"]):
        raise ValueError(f"{name} size or field count differs from clang's record layout")
    fields = {}
    for line in lines:
        match = re.fullmatch(r"\s*\+0x([0-9a-f]+)\s+(\w+)\s*:\s*(\S.*?)\s*", line, re.I)
        if not match:
            continue
        offset, field, label = int(match[1], 16), match[2], " ".join(match[3].split())
        if field not in expected["fields"] or field in fields or re.search(r"unknown|<no.?type", label, re.I):
            raise ValueError(f"Unexpected or untyped field in {name}: {line}")
        spec = expected["fields"][field]
        if "width" in spec:
            bits = re.search(r"\bPos\s+(\d+),?\s+(\d+)\s+Bits?\b", label, re.I)
            if not bits or 8*offset + int(bits[1]) != 8*spec["offset"] + spec["bit"] or int(bits[2]) != spec["width"]:
                raise ValueError(f"Incorrect bit field {name}.{field}")
        elif offset != spec["offset"]:
            raise ValueError(f"Incorrect byte offset for {name}.{field}")
        fields[field] = [offset, label]
    if set(fields) != set(expected["fields"]):
        raise ValueError(f"Missing fields for {name}")
    return {"size": size, "fields": fields}


def enum_values(lines):
    values = {}
    for line in lines:
        m = re.fullmatch(r"\s*(?:Color::)?(\w+)\s*=\s*(0n-?\d+|0x[\da-fA-F]+|-?\d+)\s*", line)
        if m:
            if m[1] in values:
                raise ValueError("Duplicate Color enumerator")
            values[m[1]] = int(m[2][2:]) if m[2].startswith("0n") else int(m[2], 0)
    if values != {"Red": 3, "Blue": 11}:
        raise ValueError(f"Incorrect Color enumerators: {values}")
    return values


def prototype(lines, name, arity, expected_address):
    result = one([m for line in lines if (m := re.fullmatch(
        rf"\s*prv\s+func\s+({ADDRESS})\s+[0-9a-fA-F]+\s+types!{name}\s*\(([^()]*)\)\s*", line, re.I))], name)
    if integer(result[1]) != expected_address:
        raise ValueError(f"Wrong live address for {name}")
    args = [" ".join(x.split()) for x in result[2].split(",")]
    if args == ["void"] or args == [""]:
        args = []
    if name.endswith("variadic_probe"):
        # x /f /v can omit the ellipsis. The paired structural check reads it directly from LF_ARGLIST.
        if args not in (["int"], ["int", "..."]):
            raise ValueError(f"Incorrect fixed or variadic parameters for {name}: {args}")
        return args
    if len(args) != arity or any(re.search(r"unknown|<no.?type|^\?$", arg, re.I) for arg in args):
        raise ValueError(f"Incomplete prototype for {name}: {args}")
    return args


def observe(text, pdb, prefix, facts):
    sections = command_results(text)
    mod = one([m for line in sections["MODULE"] if (m := re.fullmatch(
        rf"\s*({ADDRESS})\s+({ADDRESS})\s+types\s+(?:[A-Z]\s+)?\(([^)]+)\)\s+(.+?\.pdb)\s*", line, re.I))], "loaded module")
    base, end = integer(mod[1]), integer(mod[2])
    if "pdb symbols" not in mod[3].lower() or PureWindowsPath(mod[4]) != PureWindowsPath(pdb):
        raise ValueError(f"Unexpected loaded PDB {mod[4]}")
    image = one([m for line in sections["MODULE"] if (m := re.fullmatch(
        r"\s*Loaded symbol image file:\s*(.+?\.exe)\s*", line, re.I))], "loaded executable")
    if PureWindowsPath(image[1]) != PureWindowsPath(pdb).with_suffix(".exe"):
        raise ValueError(f"Unexpected loaded executable {image[1]}")
    types = {k: layout(sections[k], k, facts["layouts"][k]) for k in DEFINITIONS}
    types["Color"] = enum_values(sections["Color"])
    functions = {}
    for name, arity in FUNCTIONS.items():
        address = base + facts["functions"][name]["rva"]
        if not base <= address < end:
            raise ValueError(f"Function outside the loaded image: {name}")
        functions[name] = prototype(sections[name], prefix + name, arity, address)
    return {"layouts": types, "prototypes": functions}


def run(cdb, directory, out, prefix, facts, expected_hash):
    image = directory / "types.exe"
    pdb = directory / "types.pdb"
    if digest(image) != facts["imageSha256"] or digest(pdb) != expected_hash:
        raise ValueError("Debugger input checksum mismatch")
    out.mkdir()
    commands = {"LOAD": ".symopt-0x40;.symopt+0x400;.reload /f types.exe", "MODULE": "lm v m types"}
    commands.update({k: f"dt -v types!{k}" for k in (*DEFINITIONS, "Color")})
    commands.update({k: f"x /f /v types!{prefix}{k}" for k in FUNCTIONS})
    commands["END"] = "q"
    script = out / "types.cdb"
    script.write_text("".join(f".echo FORGE-TYPES-{section}\n{commands[section]}\n" for section in SECTIONS), encoding="ascii")
    env = {k:v for k,v in os.environ.items() if k.upper() not in (
        "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH")}
    transcript = out / "types.log"
    with transcript.open("wb") as log:
        proc = subprocess.run([cdb, "-G", "-y", directory, "-c", "$<"+str(script), image],
            cwd=out, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=180)
    if proc.returncode:
        raise RuntimeError(f"cdb exited {proc.returncode}; see {transcript}")
    text = transcript.read_text(encoding="utf-8", errors="replace")
    try:
        observation = observe(text, pdb, prefix, facts)
    except ValueError:
        print(text, file=sys.stderr)
        raise
    if digest(image) != facts["imageSha256"] or digest(pdb) != expected_hash:
        raise ValueError("Debugger inputs changed")
    return observation


def declared_arguments(displayed, carriers):
    declared = {name: list(args) for name, args in displayed.items()}
    for name, arguments in carriers.items():
        for index, aggregate in arguments.items():
            position = int(index)
            kind = "union" if aggregate == "OddUnion" else "struct"
            value = declared[name][position]
            if value not in (f"{kind} {aggregate}", f"{kind} {aggregate} *"):
                raise ValueError(f"Unexpected debugger type of the ABI reference for {name} argument {index}: {value}")
            declared[name][position] = f"{kind} {aggregate}"
    return declared


def compare_declared_arguments(observations, carriers, indirect_formals):
    # Older compilers can record an ABI reference in S_LOCAL. Interpret that
    # representation only for the compiler control. Forge must display the
    # source-level declaration directly in WinDbg.
    for label, references in carriers.items():
        for name, arguments in references.items():
            if any(indirect_formals.get(name, {}).get(index) != aggregate for index, aggregate in arguments.items()):
                raise ValueError(f"Unexpected {label} ABI reference evidence for {name}")
    return {label: declared_arguments(result["prototypes"], carriers["compiler"] if label == "compiler" else {})
            for label, result in observations.items()}


def main():
    from check_numeric_types import indirect_formal_positions

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--cdb", type=Path)
    parser.add_argument("--compiler-reference-only", action="store_true")
    args = parser.parse_args()
    inputs = args.inputs.resolve(strict=True)
    facts = json.loads((inputs/"facts.json").read_text(encoding="utf-8"))
    hashes = json.loads((inputs/"pdb-hashes.json").read_text(encoding="utf-8"))
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype"))
    from windbg_checks import find_cdb
    found = find_cdb(args.cdb, "x64")
    if found is None:
        raise FileNotFoundError("Windows SDK x64 cdb.exe is required")
    cdb = found.resolve(strict=True)
    cases = {"compiler": ""} if args.compiler_reference_only else {"compiler": "", "forge": "curated_"}
    if cdb.parent.name.lower() != "x64" or set(hashes) != set(cases) or len(set(hashes.values())) != len(cases):
        raise ValueError("The x64 debugger and the symbol inputs for the selected check are required")
    observations = {}
    for label, prefix in cases.items():
        observations[label] = run(cdb, inputs/label, out/label, prefix, facts, hashes[label])
    carriers = json.loads((inputs/"abi-reference-formals.json").read_text(encoding="utf-8"))
    if set(carriers) != set(cases):
        raise ValueError("Missing ABI reference evidence for a debugger input")
    declared = compare_declared_arguments(observations, carriers, indirect_formal_positions())
    receipt = {"abiReferenceFormals": carriers, "declaredArguments": declared, "pdbHashes": hashes, "imageSha256": facts["imageSha256"], "debugger": str(cdb), "runs": observations}
    (out/"comparison.json").write_text(json.dumps(receipt, indent=4)+"\n", encoding="utf-8")
    if args.compiler_reference_only:
        print("cdb verified the compiler PDB's eight prototypes and nine type definitions")
        return
    if observations["compiler"]["layouts"] != observations["forge"]["layouts"] or declared["compiler"] != declared["forge"]:
        raise ValueError(f"Recovered layouts or prototypes differ from the compiler PDB in {out/'comparison.json'}")
    print("cdb verified compiler and Forge layouts and recovered parameter types")


if __name__ == "__main__":
    main()
