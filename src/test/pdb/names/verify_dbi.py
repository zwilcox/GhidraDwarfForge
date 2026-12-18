"""Compare the installed extension's production outputs to the compiler PDB and original PE."""
import hashlib
import json
from pathlib import Path
import re
import struct
import uuid


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def section_address(image, rva):
    pe = struct.unpack_from("<I", image, 60)[0]
    assert image[pe:pe + 4] == b"PE\0\0"
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional_size = struct.unpack_from("<H", image, pe + 20)[0]
    start = pe + 24 + optional_size
    for index in range(count):
        size, first = struct.unpack_from("<II", image, start + 40 * index + 8)
        if first <= rva < first + size:
            return index + 1, rva - first
    raise ValueError(f"compiler symbol outside PE sections at {rva:#x}")


def inspect(case, facts, reference):
    image = case / "fixture.exe"
    pdb = case / "fixture.pdb"
    source = case / "fixture.pdb.c"
    assert digest(image) == facts["inputSha256"]
    llvm = (case / "llvm.txt").read_text()
    for token in ("/GhidraDwarfForge/ownership", "S_PUB32", "S_LPROC32", "S_GPROC32"):
        assert token in llvm, (case, token)
    records = json.loads((case / "records.json").read_text(encoding="utf-8"))
    assert records["guid"].strip("{}").lower() == reference["guid"].strip("{}").lower()
    assert records["age"] == reference["age"]
    coff = struct.unpack_from("<I", image.read_bytes(), 60)[0]
    assert records["signature"] == struct.unpack_from("<I", image.read_bytes(), coff + 8)[0]
    symbols = records["symbols"]
    expected = {"curated_entry":"procedure", "curated_scale":"procedure", "curated_counter":"data"}
    coordinates = {}
    for name, kind in expected.items():
        assert name in llvm, (name, case)
        matches = [symbol for symbol in symbols if symbol["name"] == name and symbol["kind"] == kind]
        assert matches, (name, symbols)
        if kind == "procedure":
            assert len(matches) == 1 and matches[0]["length"] > 0, matches
        actual = {tuple(row[key] for key in ("section", "offset")) for row in matches}
        target = section_address(image.read_bytes(), facts["rvas"][name])
        assert actual == {target}, (name, target, matches)
        coordinates[name] = list(target)
    entry, = [row for row in symbols if row["kind"] == "procedure" and row["name"] == "curated_entry"]
    assert entry["length"] == facts["rvas"]["entryLength"], (entry, facts)
    assert all(name in source.read_text(encoding="utf-8") for name in expected)
    assert any(row["kind"] == "public" and row["name"] == "curated_entry" for row in symbols), symbols
    counts = {kind: len({(row["name"], row["section"], row["offset"]) for row in symbols if row["kind"] == kind})
        for kind in ("procedure", "data", "public")}
    for run in ("first", "repeat"):
        log = (case / f"{run}.log").read_text()
        report, = [json.loads(match[1]) for match in re.finditer(r"GhidraDwarfForge report: (\{[^\n]+\})", log)]
        assert (report["format"], report["status"], report["identitySource"], report["schemaVersion"]) == (
            "PE_PDB", "SUCCESS", "RSDS", 9), report
        assert report["moduleLanguage"] == {"language": "C", "basis": "SYNTHETIC_C"}, report
        assert re.search(r"language = c(?:\s|,|$)", llvm), llvm
        assert report["sourceCoverage"]["decompiled"] > 0 and report["sourceCoverage"]["lineRecords"] > 0, report
        assert (report["functionsExported"], report["globalsExported"], report["publicNamesExported"]) == (
            counts["procedure"], counts["data"], counts["public"]), (counts, report)
        assert isinstance(report["omissions"], list)
        for row in report["omissions"]:
            assert all(row[key] for key in ("name", "field", "reason", "detail"))
            if "ownerAddress" in row:
                assert re.fullmatch(r"0x(?:0|[1-9a-f][0-9a-f]{0,15})", row["ownerAddress"])
        assert report["machine"] == 0x8664 and report["addressBits"] == 64
        assert uuid.UUID(records["guid"].strip("{}")).bytes_le.hex() == report["guidWire"]
        assert (records["age"], records["signature"]) == (report["age"], report["signature"])
        for label, path in (("input", image), ("source", source), ("output", pdb)):
            assert Path(report["artifacts"][label + "Path"]).samefile(path)
            assert report["artifacts"][label + "Sha256"] == digest(path)
        assert digest(case / f"{run}.pdb") == digest(pdb) and digest(case / f"{run}.c") == digest(source)
    return {"coordinates": coordinates, "recordCounts": counts, "debugSha256": digest(pdb), "sourceSha256": digest(source)}
