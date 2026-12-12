"""Prepare producer-string comparisons on the archived native x64 export."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from build_prototype import DBI_STREAM, MsfFile


PRODUCERS = {
    "forge-control": None,
    "clang-positive-control": "clang version 18",
    "forge-clang-token": "GhidraDwarfForge clang",
    "forge-compatible-with-clang": "GhidraDwarfForge CodeView compatible with clang",
    "forge-clang-compatibility": "GhidraDwarfForge (clang CodeView compatibility)",
    "forge-clang-compatible": "GhidraDwarfForge (clang-compatible CodeView)",
    "forge-clang-version-compatible": "GhidraDwarfForge (clang version 18-compatible CodeView)",
    "clang-compatible-forge": "clang-compatible CodeView produced by GhidraDwarfForge",
    "clang-version-compatible-forge": "clang version-compatible CodeView produced by GhidraDwarfForge",
    "clang-version-18-compatible-forge": "clang version 18-compatible CodeView produced by GhidraDwarfForge",
    "clang-marker-forge": "clang GhidraDwarfForge CodeView compatibility",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def encode(streams, output, classes):
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        paths = []
        for index, data in enumerate(streams):
            path = Path(temp) / str(index)
            path.write_bytes(data)
            paths.append(path)
        subprocess.run(["java", "-cp", classes, "ghidradwarfforge.pdb.ProbeMsfRepack", output, *paths],
            check=True, timeout=30)


def replace_producer(input_file, output, producer, classes):
    pdb = MsfFile(input_file.read_bytes())
    streams = [pdb.read(index) for index in range(len(pdb.streams))]
    dbi = bytearray(streams[DBI_STREAM])
    module_end = dbi.index(0, 128)
    module = dbi[128:module_end]
    object_name = dbi[module_end + 1:dbi.index(0, module_end + 1)]
    if module != b"types.exe" or object_name != b"types.exe.obj":
        raise ValueError(f"Unexpected DBI module: {module}, {object_name}")
    stream, symbols, c11, _ = struct.unpack_from("<HIII", dbi, 64 + 34)
    if c11 != 0:
        raise ValueError("Unexpected C11 information")
    records = bytearray(streams[stream][:symbols])
    if records[:4] != b"\x04\x00\x00\x00":
        raise ValueError("Unexpected module signature")
    first_length, first_kind = struct.unpack_from("<HH", records, 4)
    start = first_length + 6
    length, kind = struct.unpack_from("<HH", records, start)
    end = start + 2 + length
    version_start = start + 26
    if first_kind != 0x1101 or kind != 0x113C or records[version_start:records.index(0, version_start, end)] != b"GhidraDwarfForge":
        raise ValueError("The archived compiler record does not have the expected identity")
    replacement = records[start:version_start] + producer.encode("ascii") + b"\x00"
    replacement.extend(bytes((-len(replacement)) % 4))
    struct.pack_into("<H", replacement, 0, len(replacement) - 2)
    delta = len(replacement) - (end - start)

    cursor = end
    while cursor < len(records):
        size, tag = struct.unpack_from("<HH", records, cursor)
        if size < 2 or cursor + 2 + size > len(records):
            raise ValueError(f"Invalid module symbol at {cursor}")
        if tag in (0x110F, 0x1110):
            for field in (cursor + 4, cursor + 8, cursor + 12):
                pointer, = struct.unpack_from("<I", records, field)
                if pointer:
                    if pointer < end:
                        raise ValueError("Invalid procedure scope pointer")
                    struct.pack_into("<I", records, field, pointer + delta)
        elif tag in (0x1103, 0x1132, 0x1146, 0x1147, 0x114D):
            raise ValueError("This experiment does not remap extra scopes")
        cursor += 2 + size
    records[start:end] = replacement
    streams[stream] = bytes(records) + streams[stream][symbols:]
    struct.pack_into("<I", dbi, 64 + 36, len(records))
    streams[DBI_STREAM] = bytes(dbi)
    global_stream, = struct.unpack_from("<H", dbi, 20)
    globals_ = bytearray(streams[global_stream])
    cursor = 0
    while cursor < len(globals_):
        size, tag = struct.unpack_from("<HH", globals_, cursor)
        if size < 2 or cursor + 2 + size > len(globals_):
            raise ValueError(f"Invalid global symbol at {cursor}")
        if tag in (0x1125, 0x1127):
            offset, module = struct.unpack_from("<IH", globals_, cursor + 8)
            if module != 1 or offset < end:
                raise ValueError("Unexpected global procedure reference")
            struct.pack_into("<I", globals_, cursor + 8, offset + delta)
        cursor += size + 2
    streams[global_stream] = bytes(globals_)
    encode(streams, output, classes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--classes", type=Path, required=True)
    args = parser.parse_args()
    hashes = json.loads((args.inputs / "pdb-hashes.json").read_text(encoding="utf-8"))
    facts = json.loads((args.inputs / "facts.json").read_text(encoding="utf-8"))
    for producer in ("compiler", "forge"):
        if digest(args.inputs / producer / "types.pdb") != hashes[producer]:
            raise ValueError(f"The archived {producer} PDB hash differs")
        if digest(args.inputs / producer / "types.exe") != facts["imageSha256"]:
            raise ValueError(f"The archived {producer} PE hash differs")

    for label, producer in PRODUCERS.items():
        out = args.out / label
        shutil.copytree(args.inputs, out)
        if producer is None:
            continue
        pdb = out / "forge/types.pdb"
        replace_producer(args.inputs / "forge/types.pdb", pdb, producer, args.classes)
        case_hashes = {**hashes, "forge": digest(pdb)}
        (out / "pdb-hashes.json").write_text(json.dumps(case_hashes, indent=4) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
