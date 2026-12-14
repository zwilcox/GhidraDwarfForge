"""Compare compiler and Forge symbols applied by Ghidra to fresh copies of the same original PE."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from uuid import UUID


LANGUAGES = {"x64": "x86:LE:64:default", "x86": "x86:LE:32:default", "arm64": "AARCH64:LE:64:v8A"}
CXX_PROFILES = ("cxx-x64", "cxx-arm64")
CXX_METHOD = "?adjust@Drawing@shapes@@QEBAHH@Z"


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def fixture(arch, kind, types, machines):
    if arch == "x64":
        facts = read(types / "facts.json")
        layout = facts["layouts"]["Chain"]
        expected = dict(language=LANGUAGES[arch], imageSha256=facts["imageSha256"], functionRva=facts["functions"]["score"]["rva"],
                        aggregate="Chain", size=layout["size"], fields={name: f["offset"] for name, f in layout["fields"].items()})
        directory = types / kind
        expected_name = "score" if kind == "compiler" else "curated_score"
        return expected, [expected_name], directory / "types.exe", directory / "types.pdb", read(types / "pdb-hashes.json")[kind]
    directory = machines / arch / "inputs" / kind
    facts = read(directory / "manifest.json")
    key = "_cdecl_calc" if arch == "x86" else "cdecl_calc"
    if facts["architecture"] != arch or facts["symbols"][key]["parameters"] != [0x74, 0x74]:
        raise ValueError(f"Unexpected compiler evidence for {arch}")
    small = arch == "x86"
    expected = dict(language=LANGUAGES[arch], imageSha256=facts["imageSha256"], functionRva=facts["symbols"][key]["rva"],
                    aggregate="Accumulator" if small else "FloatPair", size=4 if small else 8,
                    fields={"base": 0} if small else {"low": 0, "high": 4})
    return expected, [facts["symbols"][key]["display"], key], directory / "machines.exe", directory / "machines.pdb", facts["pdbSha256"]


def class_fixture(profile, kind, classes, references):
    arch = profile.removeprefix("cxx-")
    reference = references / arch
    export = classes / arch
    compiler = read(reference / "reference.json")
    forge = read(export / "result.json")
    image = reference / "classes.exe"
    if (compiler["target"] != arch or forge["target"] != arch or compiler["imageSha256"] != forge["imageSha256"]
            or compiler["pdbSha256"] != forge["compilerPdbSha256"]):
        raise ValueError(f"The C++ reference and export disagree on their inputs for {arch}")
    link_map = reference / "classes.map"
    layout = reference / "curated-fields.txt"
    if digest(link_map) != compiler["mapSha256"] or digest(layout) != compiler["fieldsSha256"]:
        raise ValueError(f"C++ compiler evidence differs from the fixture manifest for {arch}")
    addresses = link_map.read_text(encoding="utf-8")
    base, = re.findall(r"Preferred load address is ([0-9a-f]+)", addresses, re.I)
    address, = re.findall(r"(?m)^[ \t]*[0-9a-f]+:[0-9a-f]+[ \t]+" + re.escape(CXX_METHOD)
                          + r"[ \t]+([0-9a-f]+)[ \t]+f\b", addresses, re.I)
    rva = int(address, 16) - int(base, 16)
    if rva != forge["decoratedMethods"][CXX_METHOD]:
        raise ValueError(f"The C++ method does not resolve to its linked address for {arch}")
    fields = layout.read_text(encoding="utf-8")
    sizes = {name: int(size) for name, size in re.findall(r"(?m)^type (\S+) (\d+)$", fields)}
    members = {name: (datatype, int(offset)) for name, datatype, offset in
               re.findall(r"(?m)^field shapes::Drawing (\S+) (\S+) (\d+)$", fields)}
    if set(members) != {"left_tag", "right_tag"}:
        raise ValueError(f"The reference compiler did not measure both Drawing members for {arch}")
    expected = dict(language=LANGUAGES[arch], imageSha256=compiler["imageSha256"], functionRva=rva,
                    aggregate="Drawing", size=sizes["shapes::Drawing"],
                    fields={name: offset for name, (_, offset) in members.items()},
                    memberTypes={name: datatype.rsplit("::", 1)[-1] for name, (datatype, _) in members.items()},
                    memberSizes={name: sizes[datatype] for name, (datatype, _) in members.items()})
    if kind == "compiler":
        return expected, [CXX_METHOD], image, reference / "compiler.pdb", compiler["pdbSha256"]
    return expected, [CXX_METHOD], image, export / "generated/classes.pdb", forge["pdbSha256"]


def semantic_key(profile, kind):
    if profile in CXX_PROFILES:
        arch = profile.removeprefix("cxx-")
        return f"pdb-classes/{arch}/{'compiler' if kind == 'compiler' else 'generated'}/classes.pdb"
    return (f"pdb-types/inputs/{kind}/types.pdb" if profile == "x64" else
            f"pdb-machines/{profile}/inputs/{kind}/machines.pdb")


def verify(observation, expected, names, arch):
    for field in ("language", "functionRva", "aggregate", "size"):
        if observation[field] != expected[field]:
            raise ValueError(f"Wrong imported {field} on {arch}: {observation[field]}")
    if observation["imageSha256"].lower() != expected["imageSha256"] or not set(observation["symbols"]).intersection(names):
        raise ValueError(f"Wrong image or function name on {arch}: {observation['symbols']}")
    if observation["result"] != {"name": "int", "size": 4}:
        raise ValueError(f"Unexpected imported return type on {arch}: {observation['result']}")
    params = [(p["name"], p["size"]) for p in observation["parameters"]]
    if arch == "x64":
        valid = len(params) == 2 and params[0][0].replace(" ", "") == "Chain*" and params[0][1] == 8 and params[1] in (
            ("ushort", 2), ("unsigned short", 2))
    elif arch in CXX_PROFILES:
        valid = params == [("int", 4)]
    else:
        valid = params == [("int", 4), ("int", 4)]
    if not valid:
        raise ValueError(f"Unexpected imported parameters on {arch}: {params}")
    fields = observation["fields"]
    if len(fields) != len(expected["fields"]) or {f["name"]: f["offset"] for f in fields} != expected["fields"]:
        raise ValueError(f"Incorrect imported {expected['aggregate']} layout: {fields}")
    if any(f["size"] <= 0 or f["offset"] + f["size"] > observation["size"] for f in fields):
        raise ValueError(f"Imported field outside the structure on {arch}: {fields}")
    member_types = {f["name"]:f["type"].replace(" ", "") for f in fields}
    if arch in CXX_PROFILES:
        if {f["name"]: f["size"] for f in fields} != expected["memberSizes"]:
            raise ValueError(f"Incorrect imported class member sizes on {arch}: {fields}")
        required_types = expected["memberTypes"]
    else:
        required_types = {"x64": {"next": "Chain*"}, "x86": {"base": "int"},
                          "arm64": {"low": "float", "high": "float"}}[arch]
    if any(member_types.get(name) != kind for name, kind in required_types.items()):
        raise ValueError(f"Unexpected imported member types on {arch}: {member_types}")
    # Generated names for an anonymous function pointer can differ between two otherwise matching PDBs.
    # Its signature is checked by the x64 type fixture. Compare its storage and the named members here.
    result = {field:observation[field] for field in ("functionRva","result","parameters","aggregate","size")}
    result["fields"] = [(f["name"], f["offset"], f["size"]) for f in fields]
    result["memberTypes"] = {name: member_types[name] for name in required_types}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("ghidra", "projects", "types", "machines", "out"):
        parser.add_argument("--"+key, required=True, type=Path)
    parser.add_argument("--classes", type=Path)
    parser.add_argument("--class-reference", type=Path)
    parser.add_argument("--compiler-only", action="store_true")
    args = parser.parse_args()
    if bool(args.classes) != bool(args.class_reference):
        parser.error("--classes and --class-reference must be supplied together")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    args.projects.mkdir(parents=True, exist_ok=True)
    headless = args.ghidra.resolve() / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
    reports = {}
    failures = []
    profiles = tuple(LANGUAGES) + (CXX_PROFILES if args.classes else ())
    for arch in profiles:
        results = {}
        for kind in (("compiler",) if args.compiler_only else ("compiler","forge")):
            label = arch + "-" + kind
            folder = out / label
            folder.mkdir()
            try:
                expected, names, image, pdb, pdb_hash = (class_fixture(arch, kind, args.classes, args.class_reference)
                    if arch in CXX_PROFILES else fixture(arch, kind, args.types, args.machines))
                if digest(image) != expected["imageSha256"] or digest(pdb) != pdb_hash:
                    raise ValueError("The input PE or PDB differs from the fixture manifest")
                facts_path = folder / "expected.json"
                result_path = folder / "observed.json"
                facts_path.write_text(json.dumps(expected), encoding="utf-8")
                with tempfile.TemporaryDirectory(dir=args.projects) as tmp:
                    fresh = Path(tmp).resolve()
                    # Only the PE is visible beside the new import. The script supplies the PDB explicitly.
                    isolated = fresh / image.name
                    shutil.copyfile(image, isolated)
                    with (folder/"headless.log").open("wb") as log:
                        subprocess.run([headless, fresh, "Fresh", "-import", isolated, "-noanalysis", "-scriptPath",
                                        Path(__file__).resolve().parent, "-postScript", "ReadReleasePdb.java", pdb.resolve(),
                                        facts_path, result_path, "-deleteProject"], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=240)
                    if digest(isolated) != expected["imageSha256"]:
                        raise ValueError("Ghidra modified the fresh PE")
                observation = read(result_path)
                if digest(image) != expected["imageSha256"] or digest(pdb) != pdb_hash:
                    raise ValueError("The reader modified an input")
                results[kind] = verify(observation, expected, names, arch)
                reports[label] = dict(imageSha256=expected["imageSha256"], pdbSha256=pdb_hash,
                                      guid=str(UUID(observation["guid"])), age=observation["age"], observed=observation)
                print("Applied", label, observation["symbols"], observation["aggregate"], flush=True)
            except (ValueError, OSError, subprocess.SubprocessError) as error:
                failures.append(f"{label}: {error}")
        if set(results) == {"compiler", "forge"}:
            first, second = (reports[arch+"-"+name] for name in ("compiler","forge"))
            if (results["compiler"] != results["forge"] or first["pdbSha256"] == second["pdbSha256"]
                    or any(first[k] != second[k] for k in ("imageSha256","guid","age"))):
                failures.append(f"{arch}: compiler and recovered symbols or identities differ")
    if failures:
        raise SystemExit("\n".join(failures))
    (out/"round-trip.json").write_text(json.dumps(reports, indent=4)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
