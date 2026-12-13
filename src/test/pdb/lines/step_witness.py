"""Bind the four debugger stops to compiled code, Ghidra token rows, and the actual source files."""
from pathlib import Path
import json
import re
import shutil
import struct

from check_lines import disk_sections, field, published_files, read_c13, sha

FUNCTION = "curated_write_steps"


def procedure_extents(dump, sections):
    records = {}
    for piece in re.split(r"(?m)^\s*- Kind:\s+", dump)[1:]:
        if piece.splitlines()[0].strip() not in {"S_GPROC32", "S_LPROC32"}:
            continue
        name = field(piece, "DisplayName")
        index = int(field(piece, "Segment"), 0)
        offset, size = (int(field(piece, k), 0) for k in ("Offset","CodeSize"))
        if not 1 <= index <= len(sections):
            raise ValueError(f"Unexpected procedure section for {name}")
        length, rva = sections[index-1]
        if offset < 0 or size <= 0 or offset+size > length or name in records:
            raise ValueError(f"Invalid or duplicate procedure {name}")
        records[name] = (rva+offset, rva+offset+size)
    return records


def machine_witness(image, entry):
    # These are the four stores and the two instructions forming the second store's value.
    # Check the linked image bytes at the exported RVA, independently of both debug packages.
    instructions = ["c70111000000", "8b4110", "83c01d", "894104", "c7410829000000", "c7410c35000000"]
    code = b"".join(bytes.fromhex(ins) for ins in instructions)
    pe = struct.unpack_from("<I", image, 60)[0]
    section_headers = pe + 24 + struct.unpack_from("<H", image, pe + 20)[0]
    for i, (_, base) in enumerate(disk_sections(image)):
        size, pointer = struct.unpack_from("<II", image, section_headers+40*i+16)
        if base <= entry and entry-base+len(code) <= size:
            first = pointer + entry-base
            if image[first:first+len(code)] != code:
                raise ValueError("The exported leaf does not contain the expected linked instructions")
            starts = []
            offset = entry
            for instruction in instructions:
                starts.append(offset)
                offset += len(bytes.fromhex(instruction))
            return (starts[:1], starts[1:4], starts[4:5], starts[5:])
    raise ValueError("Stepping fixture entry has no section bytes")


def source_stops(listing, logical, positions, groups):
    rows = {row["rva"]:row for row in listing["rows"] if row["function"] == FUNCTION}
    text = logical.decode("utf-8").splitlines()
    stops = []
    for addresses, value in zip(groups, (17,29,41,53), strict=True):
        evidence = [rows[address] for address in addresses if address in rows]
        lines = {row["line"] for row in evidence}
        if len(lines) != 1 or not all(row["fallThroughOnly"] for row in evidence):
            raise ValueError(f"Expected one token-backed, linear assignment to {value}, got {evidence}")
        line, = lines
        file, part_line = positions[line]
        source = text[line-1]
        constants = [int(number, 0) for number in re.findall(r"\b(?:0x[0-9a-fA-F]+|\d+)\b", source)]
        if value not in constants or "=" not in source:
            raise ValueError(f"Expected value {value} at source line {line}: {source}")
        stops.append(dict(rva=evidence[0]["rva"], file=file, line=part_line, text=source))
    if len({(row["file"],row["line"]) for row in stops}) != 4:
        raise ValueError("The fixture lacks four distinct source stops")
    return stops


def package(root, mode, destination):
    case = root / mode
    source_file = "steps.pdb.c"
    image = (root / "case/steps.exe").read_bytes()
    logical = (root / "logical.c").read_bytes()
    listing = json.loads((root / "listing.json").read_text(encoding="utf-8"))
    exports = json.loads((root / "exports.json").read_text(encoding="utf-8"))
    yaml = (case / "rows.yaml").read_text(encoding="utf-8")
    sections = disk_sections(image)
    procedures = procedure_extents(yaml, sections)
    inspected = {f["name"]:f for f in listing["functions"]}
    expected_files, positions = published_files(case, logical, mode == "split", source_file)
    checksums, mapped = read_c13(yaml, sections)
    if checksums != expected_files:
        raise ValueError("Published C source bytes differ from the PDB's checksums")
    wanted = {}
    for row in listing["rows"]:
        for address in range(row["rva"], row["rva"] + row["length"]):
            if address in wanted:
                raise ValueError("Overlapping Ghidra instruction rows")
            wanted[address] = positions[row["line"]]
    if wanted != mapped:
        raise ValueError("Fixture C13 does not match the real token lines, instruction extents and gaps")
    for name in ("write_steps","missing_body","after_gap"):
        symbol = "curated_"+name
        if procedures[symbol][0] != exports[name]:
            raise ValueError(f"Recovered function {symbol} has the wrong linked address")
    missing = inspected["curated_missing_body"]
    if missing["decompiled"] or not missing.get("failureDiagnostic"):
        raise ValueError("Fixture did not produce a genuine per-function decompilation failure")
    start, end = procedures["curated_missing_body"]
    if any(start <= address < end for address in mapped):
        raise ValueError("C13 attributed executable source to the failed decompilation")
    start, end = procedures["curated_after_gap"]
    if not inspected["curated_after_gap"]["decompiled"] or not any(start <= address < end for address in mapped):
        raise ValueError("The later fixture function lost its source lines")
    stops = source_stops(listing, logical, positions, machine_witness(image, exports["write_steps"]))
    destination.mkdir(parents=True)
    files = {"steps.exe": root / "case/steps.exe", "steps.pdb": case / "steps.pdb", source_file:case/source_file}
    files.update({name:case/name for name in expected_files})
    if mode == "split":
        manifest, = case.glob("forge-src-*.json")
        files[manifest.name] = manifest
    for name, file in files.items():
        shutil.copyfile(file, destination / name)
    result = {"files":{name:sha(file.read_bytes()) for name,file in files.items()}, "stops":stops,
        "failedFunction":missing["failureDiagnostic"], "continuedFunction":"curated_after_gap"}
    (destination / "manifest.json").write_text(json.dumps(result, indent=4)+"\n", encoding="utf-8")
    return result
