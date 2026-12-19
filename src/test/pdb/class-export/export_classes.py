"""Check the installed export against real MSVC RTTI and native field measurements."""
import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in ("names", "machines")]
from export_dbi_fixture import Collection, export, run, write_json
from machine_symbols import MsfFile, PeImage, address, indexed_publics
from member_locations import check_member_locations


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


DERIVED = ("shapes::Single", "shapes::LeftArm", "shapes::RightArm", "shapes::Drawing", "shapes::Trunk", "shapes::Crown")
RECORD = re.compile(r"^\s+0x([0-9A-F]+) \| (LF_\w+) \[size = \d+(?:, hash = 0x[0-9A-F]+)?\](?: `(.*)`)?$", re.M)
BASE = re.compile(r"- (LF_BCLASS|LF_VBCLASS|LF_IVBCLASS)\n\s+(?:type|base) = 0x([0-9A-F]+)(?:, vbptr = 0x[0-9A-F]+)?, "
                  r"(?:offset = (\d+)|vbptr offset = (\d+), vtable index = (\d+))")


def base_records(dump, name):
    """A class definition's base records from llvm-pdbutil's type dump: kind, base name, offset, vbtable index."""
    # Item records in the IPI stream number from 0x1000 too, so read only the TPI stream.
    types = dump.split("Types (TPI Stream)", 1)[1].split("Types (IPI Stream)", 1)[0]
    matches = list(RECORD.finditer(types))
    records = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(types)
        records[int(match.group(1), 16)] = (match.group(2), match.group(3), types[match.end():end])
    definitions = [body for kind, title, body in records.values()
                   if kind in ("LF_STRUCTURE", "LF_CLASS") and title == name and "forward ref" not in body]
    if len(definitions) != 1:
        raise ValueError(f"Expected one definition of {name}, found {len(definitions)}")
    fields = int(re.search(r"field list: 0x([0-9A-F]+)", definitions[0]).group(1), 16)
    return [(kind, records[int(target, 16)][1], int(offset or pointer), int(index) if index else None)
            for kind, target, offset, pointer, index in BASE.findall(records[fields][2])]


def verify_decorated_methods(image, link_map, pdb):
    pe = PeImage(image.read_bytes())
    public = indexed_publics(MsfFile(pdb.read_bytes()))
    rows = re.findall(r"^\s*[0-9a-f]+:[0-9a-f]+\s+(\?(measure|label|adjust)@Drawing@shapes@@\S+)\s+"
                      r"([0-9a-f]+)\s+f\s+classes\.obj\s*$", link_map.read_text(), re.MULTILINE | re.IGNORECASE)
    if sorted(method for _, method, _ in rows) != ["adjust", "adjust", "label", "measure"]:
        raise ValueError("The linker did not produce both overrides and both adjustment overloads")
    result = {}
    for name, _, target in rows:
        entries = public.get(name, [])
        if len(entries) != 1 or name in result:
            raise ValueError(f"Missing or ambiguous decorated public {name}")
        section, offset, flags = entries[0]
        rva = address(pe, section, offset, 1)
        if flags & 2 == 0 or rva + pe.image_base != int(target, 16):
            raise ValueError(f"The public method {name} does not identify its original code address")
        pe.file_offset(rva)
        result[name] = rva
    return result


def execute(args, arch, coverage=None):
    reference = args.reference / arch
    root = args.out / arch
    root.mkdir()
    image = root / "classes.exe"
    shutil.copyfile(reference / "classes.exe", image)
    metadata = json.loads((reference / "reference.json").read_text(encoding="utf-8-sig"))
    fields = reference / "curated-fields.txt"
    if digest(image) != metadata["imageSha256"] or digest(fields) != metadata["fieldsSha256"]:
        raise ValueError("The executable or native field measurements differ from the reference")
    project = "MsvcRtti_" + arch
    headless = args.ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    log = run([headless, args.projects, project, "-import", image, "-scriptPath", HERE, "-postScript",
               "ProbeMsvcRtti.java", image, "-postScript", "PrepareMsvcClasses.java", fields], root / "ghidra.log")
    if "ProbeMsvcRtti.java> ORIGINAL_MSVC_HIERARCHY " not in log or "PrepareMsvcClasses.java> CURATED_MSVC_FIELDS classes=12 fields=14" not in log:
        raise ValueError("Missing original class hierarchy or analyst field measurements")
    outputs = root / "generated"
    outputs.mkdir()
    pdb = outputs / "classes.pdb"
    source = outputs / "classes.pdb.c"
    hashes = []
    for label in ("first", "repeat"):
        exported = export(args, args.projects, image, outputs / (label + ".log"), pdb, project_name=project,
            coverage=coverage, coverage_label=f"{arch}-{label}")
        reports = [json.JSONDecoder().raw_decode(line.split("GhidraDwarfForge report: ", 1)[1])[0]
                   for line in exported.splitlines() if "GhidraDwarfForge report: {" in line]
        if len(reports) != 1 or reports[0]["status"] != "SUCCESS" or reports[0]["format"] != "PE_PDB":
            raise ValueError("The installed exporter did not produce a successful PE report")
        if reports[0]["moduleLanguage"] != {"language": "CXX", "basis": "MSVC_CLASS_LAYOUT"}:
            raise ValueError("The PE report does not identify the MSVC class-layout evidence for C++")
        artifacts = reports[0]["artifacts"]
        for role, path in (("input", image), ("output", pdb), ("source", source)):
            if not Path(artifacts[role + "Path"]).samefile(path) or digest(path) != artifacts[role + "Sha256"]:
                raise ValueError(f"Wrong {role} path or checksum")
        if digest(image) != metadata["imageSha256"]:
            raise ValueError("The original PE changed")
        hashes.append((digest(pdb), digest(source)))
    if hashes[0] != hashes[1] or digest(pdb) == metadata["pdbSha256"]:
        raise ValueError("The two independent Forge generations must agree")
    publics = {}
    dumps = {}
    for name, path in (("production", pdb), ("reference", reference / "compiler.pdb")):
        dump = dumps[name] = run([args.pdbutil, "dump", "-types", "-ids", "-symbols", "-publics", path], root / (name + ".txt"))
        publics[name] = verify_decorated_methods(image, reference / "classes.map", path)
        if not re.search(r"language = c\+\+(?:\s|,|$)", dump):
            raise ValueError(f"Missing C++ compilation language in the {name} PDB")
        for marker in ("LF_BCLASS", "LF_VBCLASS", "LF_IVBCLASS", "LF_VFUNCTAB", "LF_MFUNCTION", "LF_METHODLIST",
                       "shapes::Drawing", "right::Tag", "left::Tag", "?measure@Drawing@shapes@@", "?adjust@Drawing@shapes@@"):
            if marker not in dump:
                raise ValueError(f"Missing {marker} in the {name} PDB")
    bases = {name: {owner: base_records(dump, owner) for owner in DERIVED} for name, dump in dumps.items()}
    if [record[:2] for record in bases["reference"]["shapes::Crown"]] != [("LF_VBCLASS", "shapes::Trunk")]:
        raise ValueError("MSVC no longer gives Crown only its virtual base Trunk: " + str(bases["reference"]["shapes::Crown"]))
    if bases["production"] != bases["reference"]:
        raise ValueError(f"The base records differ from MSVC's: {bases}")
    if publics["production"] != publics["reference"]:
        raise ValueError("The two public indexes disagree on the four original decorated methods")
    member, = [rva for name, rva in publics["production"].items() if name.startswith("?measure@Drawing@shapes@@")]
    compiler = reference / "debugger"
    report = json.loads((compiler / "result.json").read_text(encoding="utf-8-sig"))
    if report["pdbSha256"] != metadata["pdbSha256"] or report["imageSha256"] != metadata["imageSha256"]:
        raise ValueError("The reference debugger inspected a different PE or compiler PDB")
    locations = check_member_locations(PeImage(image.read_bytes()), arch, member, report,
        (compiler / "cdb.log").read_text(encoding="utf-8", errors="replace"),
        MsfFile((reference / "compiler.pdb").read_bytes()), MsfFile(pdb.read_bytes()))
    evidence = {"memberLocations": locations, "target": arch, "imageSha256": metadata["imageSha256"], "compilerPdbSha256": metadata["pdbSha256"],
                "pdbSha256": hashes[0][0], "sourceSha256": hashes[0][1], "deterministicRuns": len(hashes),
                "decoratedMethods": publics["production"]}
    write_json(root / "result.json", evidence)
    print(f"{arch} original class hierarchy, virtual tables and two installed exports passed", flush=True)
    return evidence


def run_fixtures(args, coverage):
    failures = []
    results = {}
    for arch in ("x64", "arm64"):
        try:
            results[arch] = execute(args, arch, coverage)
        except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as err:
            failures.append(f"{arch}: {err}")
    if failures:
        raise SystemExit("\n".join(failures))
    if coverage is not None and coverage.enabled:
        receipt = args.out / "coverage-oracle.json"
        write_json(receipt, {"status": "PASS_HOST_PE_CLASSES", "targets": results})
        coverage.finish(receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("reference", "ghidra", "wrapper", "projects", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--pdbutil", default="llvm-pdbutil" if os.name == "nt" else "llvm-pdbutil-18")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    args.projects.mkdir(parents=True, exist_ok=True)
    installed = args.ghidra / "Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
    coverage = Collection("host-pe-classes", installed, "headless") if os.name != "nt" else None
    run_fixtures(args, coverage)


if __name__ == "__main__":
    main()
