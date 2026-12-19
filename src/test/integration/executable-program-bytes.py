#!/usr/bin/env python3
"""Create an objcopy debuglink candidate and check it before the automatic-association GDB test.

objcopy must leave the ELF header, program table and program payloads alone and add
exactly the requested .gnu_debuglink. Every check here is independent Python.
"""

import argparse
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import zlib


spec = importlib.util.spec_from_file_location("prefix_test", Path(__file__).with_name("matched-elf-prefix.py"))
common = importlib.util.module_from_spec(spec)
spec.loader.exec_module(common)
require, snapshot = common.require, common.snapshot


def tool_run(command, prefix):
    """Retain backend failure status as well as its exact command and diagnostics."""
    command = list(map(str, command))
    Path(str(prefix) + ".command.json").write_text(json.dumps(command) + "\n")
    evidence = {"environment": {"LC_ALL": "C", **({"LD_LIBRARY_PATH": os.environ["LD_LIBRARY_PATH"]}
                if "LD_LIBRARY_PATH" in os.environ else {})}}
    try:
        result = subprocess.run(command, capture_output=True, timeout=180,
                                env={**os.environ, "LC_ALL": "C"})
    except subprocess.TimeoutExpired as failure:
        Path(str(prefix) + ".stdout").write_bytes(failure.stdout or b"")
        Path(str(prefix) + ".stderr").write_bytes(failure.stderr or b"")
        Path(str(prefix) + ".status.json").write_text(json.dumps({**evidence, "timeout_seconds": 180}) + "\n")
        raise
    Path(str(prefix) + ".stdout").write_bytes(result.stdout)
    Path(str(prefix) + ".stderr").write_bytes(result.stderr)
    Path(str(prefix) + ".status.json").write_text(json.dumps({**evidence, "returncode": result.returncode}) + "\n")
    require(result.returncode == 0 and not result.stderr, f"backend failed or diagnosed input: {prefix}")
    return result.stdout.decode("utf-8", errors="strict")


def read_at(path, offset, count):
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(count)
    require(len(data) == count, "short independent fixture read")
    return data


def image(path):
    """Bounded ordinary fixture metadata; all file-byte comparisons remain streamed."""
    result = common.metadata(path)
    wide, order = result["wide"], result["order"]
    header = bytes.fromhex(result["header_hex"])
    result["ehsize"] = struct.unpack_from(order + "H", header, 52 if wide else 40)[0]
    require(len(header) <= result["ehsize"] <= result["bytes"], "bad declared fixture header")
    count = result["phcount"]
    if count == 0xffff:
        require(result["sections"], "missing extended-count section zero")
        count = result["sections"][0]["info"]
    # This quadratic test projection is intentionally for the small integration
    # fixtures. Genuine PN_XNUM tables have separate Java focused coverage.
    require(0 <= count <= 128, "program table exceeds ordinary-oracle bound of 128")
    canonical = 56 if wide else 32
    require(not count or (result["phsize"] >= canonical and result["phoff"] >= result["ehsize"] and
            result["phoff"] + count * result["phsize"] <= result["bytes"]), "bad fixture program table")
    result["program_count"] = count
    programs = []
    with path.open("rb") as stream:
        for index in range(count):
            location = result["phoff"] + index * result["phsize"]
            stream.seek(location)
            values = struct.unpack(order + ("IIQQQQQQ" if wide else "IIIIIIII"), stream.read(canonical))
            kind, offset, length = (values[0], values[2], values[5]) if wide else (values[0], values[1], values[4])
            require(kind == 0 or offset + length <= result["bytes"], "fixture payload outside file")
            programs.append({"index": index, "header": location, "type": kind,
                             "offset": offset, "size": length})
    result["programs"] = programs
    return result


def first_difference(original, candidate, start, end, excluded=()):
    """Independent physical-byte predicate with an explicit coverage set."""
    with original.open("rb") as left, candidate.open("rb") as right:
        left.seek(start)
        right.seek(start)
        at = start
        while at < end:
            count = min(1024 * 1024, end - at)
            a, b = bytearray(left.read(count)), bytearray(right.read(count))
            require(len(a) == len(b) == count, "short selected program-byte span")
            for lo, hi in excluded:
                lo, hi = max(lo, at), min(hi, at + count)
                if lo < hi:
                    a[lo - at:hi - at] = b[lo - at:hi - at] = bytes(hi - lo)
            if a != b:
                delta = next(i for i, values in enumerate(zip(a, b)) if values[0] != values[1])
                return {"offset": at + delta, "expected": f"0x{a[delta]:02x}", "observed": f"0x{b[delta]:02x}"}
            at += count
    return None


def expected(original, candidate):
    left, right = image(original), image(candidate)
    masks = ((40, 48), (58, 64)) if left["wide"] else ((32, 36), (46, 52))
    difference = first_difference(original, candidate, 0, min(left["ehsize"], right["ehsize"]), masks)
    if difference:
        return {"status": "DIFFERENT_PROGRAM_BYTES", "region": "ELF_HEADER", **difference}
    require(left["ehsize"] == right["ehsize"], "header-size difference must be observed in header bytes")
    if left["program_count"] != right["program_count"]:
        return {"status": "DIFFERENT_PROGRAM_BYTES", "region": "PROGRAM_COUNT", "offset": None,
                "expected": str(left["program_count"]), "observed": str(right["program_count"])}
    table_end = left["phoff"] + left["phsize"] * left["program_count"]
    difference = first_difference(original, candidate, left["phoff"], table_end)
    if difference:
        return {"status": "DIFFERENT_PROGRAM_BYTES", "region": "PROGRAM_TABLE", **difference}
    # Sweep independent boundary partitions instead of deriving byte coverage from sections.
    spans = [(p["offset"], p["offset"] + p["size"]) for p in left["programs"] if p["type"] and p["size"]]
    boundaries = sorted({point for span in spans for point in span})
    for start, end in zip(boundaries, boundaries[1:]):
        if not any(lo <= start and end <= hi for lo, hi in spans):
            continue
        difference = first_difference(original, candidate, start, end,
                                      ((0, left["ehsize"]), (left["phoff"], table_end)))
        if difference:
            return {"status": "DIFFERENT_PROGRAM_BYTES", "region": "PROGRAM_PAYLOAD", **difference}
    evidence = any(p["type"] == 1 and p["size"] for p in left["programs"])
    return {"status": "MATCHING_PROGRAM_BYTES" if evidence else "NO_FILE_BACKED_LOAD_EVIDENCE"}


def allocated(path):
    fields = ("index", "name", "type", "flags", "address", "offset", "size", "link", "info", "alignment", "entry_size")
    return [{key: entry.get(key, "") for key in fields} for entry in image(path)["sections"]
            if entry["type"] and entry["flags"] & 2]


def debuglink(path, debug_file):
    metadata = image(path)
    links = [section for section in metadata["sections"] if section.get("name") == ".gnu_debuglink"]
    name = os.fsencode(debug_file.name)
    require(b"\0" not in name and b"/" not in name, "invalid literal basename")
    crc = 0
    with debug_file.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            crc = zlib.crc32(chunk, crc)
    payload = name + b"\0"
    payload += bytes(-len(payload) % 4)
    payload += struct.pack(metadata["order"] + "I", crc)
    fields = {"type": 1, "flags": 0, "address": 0, "link": 0, "info": 0, "alignment": 4, "entry_size": 0}
    matching = (len(links) == 1 and all(links[0][key] == value for key, value in fields.items()) and
                links[0]["size"] == len(payload) and
                read_at(path, links[0]["offset"], links[0]["size"]) == payload)
    return {"exact_creation_contract": matching, "literal_basename_hex": name.hex(), "crc32": crc,
            "expected_payload_hex": payload.hex(), "section_count": len(links)}


def write_number(path, offset, fmt, value):
    with path.open("r+b") as stream:
        stream.seek(offset)
        stream.write(struct.pack(fmt, value))


def flip(path, offset):
    value = read_at(path, offset, 1)[0]
    write_number(path, offset, "B", value ^ 1)


@contextmanager
def preserve(paths, work):
    before = {str(path): snapshot(path) for path in paths}
    (work / "protected-before.json").write_text(json.dumps(before, indent=4) + "\n")
    try:
        yield before
    finally:
        after = {}
        for path in before:
            try:
                after[path] = snapshot(Path(path))
            except OSError as failure:
                after[path] = {"error": type(failure).__name__, "errno": failure.errno,
                               "diagnostic": str(failure)}
        (work / "protected-after.json").write_text(json.dumps(after, indent=4) + "\n")
        require(after == before, "protected input/tool/installation changed")


def controls(original, candidate, debug_file, work):
    """Each check must notice the change it exists to catch."""
    metadata = image(candidate)
    text = common.named(metadata, ".text")
    link = common.named(metadata, ".gnu_debuglink")
    mutants = []
    for label in ("code", "header", "program-table", "active-address", "crc"):
        path = work / (label + ".candidate")
        shutil.copy2(candidate, path)
        if label == "code":
            flip(path, text["offset"])
        elif label == "header":
            flip(path, 9)
        elif label == "program-table":
            # Physical address is a raw PHDR field not interpreted by the test's metadata projection.
            flip(path, metadata["phoff"] + (24 if metadata["wide"] else 12))
        elif label == "active-address":
            write_number(path, text["header"] + (16 if metadata["wide"] else 12),
                         metadata["order"] + ("Q" if metadata["wide"] else "I"), text["address"] + 256)
        else:
            flip(path, link["offset"] + link["size"] - 1)
        mutants.append((label, path))
    observations = [expected(original, path) for _, path in mutants]
    require([item["status"] for item in observations] == ["DIFFERENT_PROGRAM_BYTES"] * 3 +
            ["MATCHING_PROGRAM_BYTES"] * 2, "limited-property counterexamples changed")
    require([item.get("region") for item in observations[:3]] ==
            ["PROGRAM_PAYLOAD", "ELF_HEADER", "PROGRAM_TABLE"], "wrong first-difference phase")
    require(allocated(original) != allocated(mutants[3][1]), "active-address mutation escaped metadata check")
    require(not debuglink(mutants[4][1], debug_file)["exact_creation_contract"], "CRC mutation escaped link check")
    unchanged = expected(original, original)
    require(unchanged["status"] == "MATCHING_PROGRAM_BYTES" and
            not debuglink(original, debug_file)["exact_creation_contract"], "unchanged file became attachment proof")
    return {"mutations": [{"name": label, "path": str(path), "result": result}
            for (label, path), result in zip(mutants, observations)],
            "unchanged_without_attachment": unchanged}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=common.PROFILES)
    parser.add_argument("original", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("debug_file", type=Path)
    parser.add_argument("result_dir", type=Path)
    parser.add_argument("--objcopy", required=True)
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    original, debug_file = (path.resolve(strict=True) for path in (args.original, args.debug_file))
    candidate = args.candidate.absolute()
    require(not os.path.lexists(candidate), "candidate must be a fresh explicit output")
    work = args.result_dir.absolute()
    work.mkdir(parents=True, exist_ok=False)
    print(f"executable-program-bytes-results={work}", flush=True)
    tool = shutil.which(args.objcopy)
    require(tool is not None, "objcopy tool is unavailable")
    tool = Path(tool).absolute()
    with preserve((original, debug_file, tool), work) as protected:
        result = execute(args, original, candidate, debug_file, work, tool, protected)
    result["status"] = "PASS"
    (work / "result.json").write_text(json.dumps(result, indent=4) + "\n")
    print("executable-program-bytes=PASS")


def execute(args, original, candidate, debug_file, work, tool, protected):
    version = tool_run([tool, "--version"], work / "objcopy-version")
    require(version.strip(), "objcopy produced no version")
    output = tool_run([tool, "--add-gnu-debuglink=" + str(debug_file), original, candidate], work / "objcopy")
    require(not output, "objcopy issued an unexplained stdout diagnostic")
    require(candidate.is_file() and not candidate.is_symlink(), "objcopy did not create an ordinary candidate")
    require(image(original)["profile"] == list(common.PROFILES[args.target]), "wrong fixture target")
    candidate_before = snapshot(candidate)
    program_bytes = expected(original, candidate)
    require(program_bytes["status"] == "MATCHING_PROGRAM_BYTES", "objcopy changed program bytes")
    metadata_equal = allocated(original) == allocated(candidate)
    association = debuglink(candidate, debug_file)
    require(metadata_equal and association["exact_creation_contract"], "independent metadata/debuglink check failed")
    result = {"target": args.target, "original": str(original), "candidate": str(candidate),
              "debug_file": str(debug_file), "candidate_snapshot": candidate_before, "tool": str(tool),
              "tool_version": version,
              "explicit_tool_environment": {"LC_ALL": "C", **({"LD_LIBRARY_PATH": os.environ["LD_LIBRARY_PATH"]}
                  if "LD_LIBRARY_PATH" in os.environ else {})},
              "program_bytes": program_bytes, "indexed_allocated_metadata_equal": metadata_equal,
              "separate_debuglink_check": association,
              "scope": "Owned backend candidate observation before GDB; no attachment transaction or runtime-equivalence claim."}
    if args.controls:
        result["controls"] = controls(original, candidate, debug_file, work)
    require(snapshot(candidate) == candidate_before, "observer changed backend candidate")
    result["protected_before_after"] = protected
    return result


if __name__ == "__main__":
    main()
