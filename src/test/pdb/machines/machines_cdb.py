"""Exercise each machine's original image with both the compiler and Forge PDB on Windows."""
import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("prototype", "locals")]
from build_prototype import PeImage
from locals_cdb import digest, match_one, scalar
from machine_debugger_input import SOURCE_STOP_COUNT
from machine_symbols import verify
from machine_stack import ADDRESS, number, verify_stack
from windbg_checks import find_cdb


# Values come from the two structures declared in machines.cpp.
LAYOUTS = {
    "x86": ("Accumulator", 4, {"base": [0, "Int4B"]}),
    "arm64": ("FloatPair", 8, {"low": [0, "Float"], "high": [4, "Float"]}),
}


def aggregate_layout(lines, architecture):
    name, expected_size, expected_fields = LAYOUTS[architecture]
    header = match_one(lines, rf"struct (?:machines!)?{name},?\s+\d+ elements?,\s+(0x[0-9a-f]+|\d+) bytes?\b.*",
                       f"{name} layout")
    size = int(header[1], 0)
    fields = {}
    for line in lines:
        member = re.fullmatch(r"\s*\+0x([0-9a-f]+)\s+(\w+)\s*:\s*(\S.*?)\s*", line, re.IGNORECASE)
        if member:
            offset, field, kind = member.groups()
            if field in fields:
                raise ValueError(f"Duplicate {name}.{field} in debugger layout")
            fields[field] = [int(offset, 16), kind]
    if size != expected_size or fields != expected_fields:
        raise ValueError(f"Incorrect {name} layout: {size} bytes, fields {fields}")
    return {"name": name, "size": size, "fields": fields}


def commands(facts, directory):
    code = facts["code"]
    if len(facts["steps"]) != SOURCE_STOP_COUNT:
        raise ValueError("Expected four source stops in the fixture manifest")
    out = [".lines -e","l+t","l+s",f".srcpath {directory}",".symopt-0x40",".symopt+0x400",
           ".reload /f machines.exe",".echo FORGE-MACHINE-MODULE","lm v m machines",
           ".echo FORGE-MACHINE-NAMES","x /f /v machines!*", ".echo FORGE-MACHINE-LAYOUT",
           "dt -v machines!" + LAYOUTS[facts["architecture"]][0]]
    pc = '.printf "MACHINE-PC %p\\n", @$ip'
    if facts["architecture"] == "arm64":
        out.extend([f'bp machines+0x{code["stops"]["forge_arm_arguments_stop"]:x}',"g",
                    ".echo FORGE-MACHINE-ARGUMENTS",pc,"dv /t /v",
                    '.printf "MACHINE-LOW-MATCH %d\\n", @@c++(weight.low == 1)',
                    '.printf "MACHINE-HIGH-MATCH %d\\n", @@c++(weight.high == 2)'])
    leaf = code["stops"]["forge_cdecl_stop"]
    out.extend([f"bp machines+0x{leaf:x}","g",".echo FORGE-MACHINE-LEAF",pc,"dv /t /v"])
    if facts["architecture"] == "x86":
        out.extend([".echo FORGE-MACHINE-STACK","k"])
    first = facts["steps"][0]["rva"]
    if first != leaf:
        out.extend([f"bp machines+0x{first:x}","g"])
    for index in range(SOURCE_STOP_COUNT):
        if index:
            out.append("p")
        out.extend([f".echo FORGE-MACHINE-STEP{index}", pc])
        if index == 1:
            out.append("dv /t /v")
        out.extend(["ln @$ip",".echo MACHINE-LISTING","lsa @$ip",
                    ".echo MACHINE-LISTING-END"])
    return out+[".echo FORGE-MACHINE-END","q"]


def groups(text, arch):
    steps = [f"STEP{index}" for index in range(SOURCE_STOP_COUNT)]
    expected = ["MODULE", "NAMES", "LAYOUT", *(["ARGUMENTS"] if arch == "arm64" else []), "LEAF",
                *(["STACK"] if arch == "x86" else []), *steps, "END"]
    data = {}
    current = None
    for raw in text.splitlines():
        line = re.sub(r"^(?:[0-9a-fA-F]+:[0-9a-fA-F]+> *)+", "", raw)
        marker = re.fullmatch(r"FORGE-MACHINE-([A-Z0-9]+)",line.strip())
        if marker:
            if marker[1] in data:
                raise ValueError(f"Duplicate cdb result {marker[1]}")
            current = data[marker[1]] = []
        elif current is not None:
            current.append(line)
    if list(data) != expected:
        raise ValueError("Incomplete debugger command sequence")
    return data


def decode(text, directory, facts):
    if len(facts["steps"]) != SOURCE_STOP_COUNT:
        raise ValueError("Expected four source stops in the fixture manifest")
    parts = groups(text,facts["architecture"])
    mod = match_one(parts["MODULE"],rf"({ADDRESS})\s+({ADDRESS})\s+machines\s+(?:[A-Z]\s+)?"
                    r"\(private pdb symbols\)\s+(.+?\.pdb)", "loaded private symbols")
    image = match_one(parts["MODULE"],r"Loaded symbol image file:\s*(.+?\.exe)","loaded executable")
    root = PureWindowsPath(directory)
    if PureWindowsPath(mod[3]) != root/"machines.pdb" or PureWindowsPath(image[1]) != root/"machines.exe":
        raise ValueError("Unexpected PDB or executable path")
    layout = aggregate_layout(parts["LAYOUT"], facts["architecture"])
    base, end = number(mod[1]), number(mod[2])
    for link, symbol in facts["symbols"].items():
        spelling = "(?:"+"|".join(re.escape(s) for s in (link,symbol["display"]))+")"
        pattern = re.compile(rf"^\s*prv\s+func\s+({ADDRESS})\s+[0-9a-fA-F]+\s+machines!{spelling}\s*\(([^()]*)\)\s*$",re.I)
        rows = [m for line in parts["NAMES"] if (m := pattern.fullmatch(line))]
        if len(rows) != 1 or number(rows[0][1]) != base+symbol["rva"]:
            raise ValueError(f"Debugger did not resolve the prototype of {link} at its original address")
        args = [re.sub(r"^(?:struct|class)\s+","",arg.strip()).replace("machines!","") for arg in rows[0][2].split(",")]
        if args in (["void"],[""]):
            args = []
        if link.startswith("?bump@") and args and re.fullmatch(r"(?:const )?Accumulator\s*\*",args[0]):
            args = args[1:]
        expected = ["int"]*len(symbol["parameters"])
        if link=="arm_arguments":
            expected[1:3] = ["double","FloatPair"]
        if args != expected:
            raise ValueError(f"Wrong live argument types for {link}: {args}")
    def stopped(lines,rva):
        observed=number(match_one(lines,rf"MACHINE-PC\s+({ADDRESS})","program counter")[1])
        if observed != base+rva or not base<=observed<end:
            raise ValueError(f"Wrong instruction for {rva:#x}")
    def integers(lines,expected):
        for name,value in expected.items():
            where,actual = scalar(lines,name)
            if actual!=value or not re.fullmatch(rf"(?:@\w+|{ADDRESS})",where,re.I):
                raise ValueError(f"Wrong live value or missing physical location for {name}")
    stops=facts["code"]["stops"]
    if facts["architecture"]=="arm64":
        lines=parts["ARGUMENTS"]
        stopped(lines,stops["forge_arm_arguments_stop"])
        integers(lines,dict(first=7,second=11,third=3,fourth=4,fifth=5,sixth=6,seventh=7,eighth=8,ninth=9))
        scale=match_one(lines,rf"(?:@\w+|{ADDRESS})\s+double scale\s*=\s*([0-9.eE+-]+)","live double scale")[1]
        if float(scale)!=4.0:
            raise ValueError("Mixed register argument has the wrong double value")
        pair=match_one(lines,rf"(.+?)\s+(?:struct\s+)?(?:machines!)?FloatPair\s+weight\s*=\s*(.+)","HFA weight")
        if "unavailable" in pair[2].lower() or any(
                match_one(lines, rf"MACHINE-{field}-MATCH ([01])", field)[1] != "1" for field in ("LOW", "HIGH")):
            raise ValueError("Recovered homogeneous floating-point aggregate does not match its two components")
    stopped(parts["LEAF"],stops["forge_cdecl_stop"])
    integers(parts["LEAF"],dict(first=7,second=11))
    stack=verify_stack(parts["STACK"],facts,base) if facts["architecture"]=="x86" else []
    for i,row in enumerate(facts["steps"]):
        lines=parts["STEP"+str(i)]
        stopped(lines,row["rva"])
        if i == 1:
            integers(lines, dict(first=7, second=11))
        before=lines.index("MACHINE-LISTING")
        after=lines.index("MACHINE-LISTING-END",before+1)
        position=match_one(lines[:before],r"([^\s(].*?)\((\d+)\)","source position")
        listing=match_one(lines[before+1:after],r">\s*(\d+):\s?(.*)","current source statement")
        if (PureWindowsPath(position[1]).name!=row["file"] or int(position[2])!=row["line"] or
                int(listing[1])!=row["line"] or listing[2].strip()!=row["text"].strip()):
            raise ValueError("Displayed source differs from the independent line table and original source bytes")
    return {"stack":stack,"sourceSteps":facts["steps"],"breakpoints":stops,"layout":layout}


def verify_linked_input(reference, pdb, facts):
    observed = verify(reference, facts["architecture"], pdb)
    # The manifest represents CodeView range tuples as JSON arrays.
    for key, value in json.loads(json.dumps(observed)).items():
        if value != facts.get(key):
            raise ValueError(f"{key} differs from the original linked instructions or CodeView records")


def check_pair(compiler, forge):
    if compiler["imageSha256"] != forge["imageSha256"] or compiler["code"] != forge["code"]:
        raise ValueError("The two debugger sessions must use the same linked image, instructions and stops")
    if compiler["pdbSha256"] == forge["pdbSha256"]:
        raise ValueError("The Forge and compiler PDBs must be independently generated")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--architecture",choices=("x86","arm64"),required=True)
    parser.add_argument("--cdb",type=Path)
    parser.add_argument("--compiler-reference-only", action="store_true",
        help="Check the independent compiler PDB before a Forge generation is available")
    args=parser.parse_args()
    candidate = find_cdb(args.cdb, args.architecture)
    if candidate is None:
        raise SystemExit(f"Missing Windows SDK cdb for {args.architecture}")
    cdb = candidate.resolve()
    if PeImage(cdb.read_bytes()).machine != {"x86":0x14c,"arm64":0xaa64}[args.architecture]:
        raise ValueError("Unexpected debugger machine")
    kinds = ("compiler",) if args.compiler_reference_only else ("compiler", "forge")
    manifests = {kind: json.loads((args.inputs/kind/"manifest.json").read_text(encoding="utf-8")) for kind in kinds}
    if not args.compiler_reference_only:
        check_pair(manifests["compiler"], manifests["forge"])
    reference = args.inputs / "compiler"
    linker_hashes = manifests["compiler"].get("linkerEvidenceSha256")
    if linker_hashes is not None:
        expected = {name: digest(reference / name) for name in ("machines.map", "instructions.txt")}
        if linker_hashes != expected:
            raise ValueError("The reference linker map or disassembly changed")
    for key, facts in manifests.items():
        root=(args.inputs/key).resolve()
        if facts["architecture"]!=args.architecture or PureWindowsPath(facts["source"]).name!=facts["source"]:
            raise ValueError("Incorrect fixture machine or source file")
        files={"machines.exe":facts["imageSha256"],"machines.pdb":facts["pdbSha256"],facts["source"]:facts["sourceSha256"]}
        if any(digest(root/name)!=expected for name,expected in files.items()):
            raise ValueError("Debugger inputs differ from the producer manifest")
        if linker_hashes is not None:
            verify_linked_input(reference, root / "machines.pdb", facts)
        out=(args.out/key).resolve()
        out.mkdir(parents=True)
        script="\r\n".join(commands(facts,root))+"\r\n"
        (out/"commands.cdb").write_bytes(script.encode("utf-8"))
        env={k:v for k,v in os.environ.items() if k.upper() not in
            {"_NT_SYMBOL_PATH","_NT_ALT_SYMBOL_PATH","_NT_SOURCE_PATH","_NT_EXECUTABLE_IMAGE_PATH"}}
        with (out/"cdb.log").open("wb") as log:
            subprocess.run([str(cdb),"-G","-y",str(root),"-srcpath",str(root),str(root/"machines.exe")],
                cwd=out, env=env, input=script.encode("utf-8"), stdout=log,stderr=subprocess.STDOUT,check=True,timeout=180)
        transcript = (out / "cdb.log").read_text(encoding="utf-8", errors="replace")
        try:
            results = decode(transcript, root, facts)
        except ValueError:
            print(transcript, flush=True)
            raise
        if any(digest(root/name)!=expected for name,expected in files.items()):
            raise ValueError("Debugger changed an input")
        (out/"observations.json").write_text(json.dumps(results,indent=4)+"\n")
    print(f"{args.architecture} live debugger checks passed for {', '.join(kinds)}")


if __name__=="__main__":
    main()
