"""Compare the C13 contributions in LLVM's dump with each actual Ghidra instruction interval."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct


def sha(data):
    return hashlib.sha256(data).hexdigest()


def field(block, key):
    lines = re.findall(r"(?m)^\s*" + key + r":\s+([^\n]+?)\s*$", block)
    if len(lines) != 1:
        raise ValueError(f"Expected exactly one {key} in a C13 contribution")
    return lines[0].strip("'")


def disk_sections(image):
    pe = struct.unpack_from("<I", image, 60)[0]
    if image[pe:pe+4] != b"PE\0\0":
        raise ValueError("Missing PE header")
    count = struct.unpack_from("<H", image, pe + 6)[0]
    opt_size = struct.unpack_from("<H", image, pe + 20)[0]
    start = pe + 24 + opt_size
    return [struct.unpack_from("<II", image, start + index * 40 + 8) for index in range(count)]


def read_c13(text, sections):
    checksums, actual = {}, {}
    pieces = re.split(r"(?m)^\s*- !(\w+)\s*$", text)
    for kind, body in zip(pieces[1::2], pieces[2::2]):
        if kind == "FileChecksums":
            for row in re.split(r"(?m)^\s*- FileName:", body)[1:]:
                name = row.splitlines()[0].strip().strip("'")
                if name in checksums or field(row, "Kind") != "SHA256":
                    raise ValueError(f"Unexpected checksum for {name}")
                checksums[name] = field(row, "Checksum").lower()
        if kind != "Lines":
            continue
        size = int(field(body, "CodeSize"), 0)
        offset = int(field(body, "RelocOffset"), 0)
        segment = int(field(body, "RelocSegment"), 0)
        if not 1 <= segment <= len(sections) or size <= 0:
            raise ValueError("Invalid C13 section contribution")
        extent, base = sections[segment - 1]
        if offset < 0 or offset + size > extent:
            raise ValueError("C13 lines cross the PE section")
        entries = {}
        for file in re.split(r"(?m)^\s*- FileName:", body)[1:]:
            name = file.splitlines()[0].strip().strip("'")
            for line in re.split(r"(?m)^\s*- Offset:", file)[1:]:
                relative = int(line.splitlines()[0], 0)
                number = int(field(line, "LineStart"), 0)
                if relative in entries or not 0 <= relative < size or number < 1:
                    raise ValueError("Invalid or duplicate CodeView line offset")
                entries[relative] = (name, number)
        ordered = sorted(entries)
        if not ordered:
            raise ValueError("Empty C13 line contribution")
        for start, end in zip(ordered, [*ordered[1:], size]):
            for address in range(base + offset + start, base + offset + end):
                if address in actual:
                    raise ValueError("Overlapping C13 line contributions")
                actual[address] = entries[start]
    return checksums, actual


def published_files(case, logical, split, index_name="types.pdb.c"):
    index = case / index_name
    if not split:
        if index.read_bytes() != logical:
            raise ValueError("Single-file source differs from the independently captured decompilation")
        return {index.name: sha(logical)}, {i:(index.name, i) for i in range(1, logical.count(b"\n")+1)}
    index_text = index.read_text(encoding="utf-8")
    name = re.search(r"(?m)^ \* Manifest: (forge-src-[\w.-]+\.json)$", index_text)
    if not name:
        raise ValueError("Missing split-source manifest")
    file = case / name[1]
    contents = file.read_bytes()
    manifest = json.loads(contents)
    if sha(contents) not in name[1] or manifest["logicalSourceSha256"] != sha(logical):
        raise ValueError("Split-source manifest does not describe the captured source")
    logical_lines = logical.splitlines(keepends=True)
    files, positions = {}, {}
    for part in manifest["parts"]:
        name = part["name"]
        data = (case / name).read_bytes()
        lines = data.splitlines(keepends=True)
        if sha(data) != part["sha256"] or lines[2:] != logical_lines[part["first"]-1:part["last"]]:
            raise ValueError(f"Incorrect bytes in part {name}")
        files[name] = sha(data)
        for i in range(part["first"], part["last"] + 1):
            if i in positions:
                raise ValueError("Overlapping source parts")
            positions[i] = (name, i - part["first"] + 3)
    if len(files) < 2 or len(positions) != len(logical_lines):
        raise ValueError("Incomplete split-source fixture")
    return files, positions


def validate(root):
    image = (root / "case/types.exe").read_bytes()
    sections = disk_sections(image)
    logical = (root / "logical.c").read_bytes()
    listing = json.loads((root / "listing.json").read_text())
    results = {}
    for kind in ("single", "split"):
        case = root / kind
        expected_files, positions = published_files(case, logical, kind == "split")
        files, actual = read_c13((case / "rows.yaml").read_text(), sections)
        if files != expected_files:
            raise ValueError(f"{kind}: the PDB's file names and checksums differ from the published files: {files}")
        wanted = {}
        for row in listing["rows"]:
            for address in range(row["rva"], row["rva"] + row["length"]):
                if address in wanted:
                    raise ValueError("Overlapping instruction evidence")
                wanted[address] = positions[row["line"]]
        if actual != wanted:
            bad = [hex(address) for address in sorted(set(actual) | set(wanted)) if actual.get(address) != wanted.get(address)]
            raise ValueError(f"{kind}: C13 differs from Ghidra for {len(bad)} byte addresses, starting at {bad[:8]}")
        results[kind] = {"files": files, "mappedInstructions":len(listing["rows"]), "mappedBytes":len(actual)}
    (root / "checksums-and-lines.json").write_text(json.dumps(results, indent=4)+"\n")
    print("Every covered byte, source row, unmapped gap and SHA-256 matched in both exports")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    validate(parser.parse_args().root)
