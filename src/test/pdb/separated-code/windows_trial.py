"""Observe the owning symbol, source line and register value in a live separated PE range."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import sys
import tempfile

from build_fixture import build


here = Path(__file__).resolve().parent
root = here.parent
for path in (root / "names", root / "prototype", root / "lines"):
    sys.path.insert(0, str(path))
from check_lines import disk_sections, read_c13
from export_dbi_fixture import export, run
from line_cdb import ADDRESS, pick
from windbg_checks import find_cdb


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def sections(raw):
    blocks = {}
    block = None
    for line in raw.splitlines():
        stripped = re.sub(r"^(?:[0-9a-fA-F]+:[0-9a-fA-F]+> *)+", "", line)
        marker = re.fullmatch(r"FORGE-SPLIT-(MODULE|HOT|COLD|END)", stripped)
        if marker:
            assert marker[1] not in blocks
            block = blocks[marker[1]] = []
        elif block is not None:
            block.append(stripped)
    assert tuple(blocks) == ("MODULE", "HOT", "COLD", "END")
    return blocks


def live(work, image, pdb, source, anchors, expected_lines):
    relocated = work / "relocated"
    empty = work / "working"
    relocated.mkdir()
    empty.mkdir()
    files = {path.name: digest(path) for path in (image, pdb, source)}
    for path in (image, pdb, source):
        shutil.copyfile(path, relocated / path.name)
    cdb = find_cdb(None, "x64")
    assert cdb is not None and cdb.parent.name.lower() == "x64"
    command = [".lines -e", "l+t", f".srcpath {relocated}", ".symopt-0x40", ".symopt+0x400", ".reload /f split_body.exe",
        ".echo FORGE-SPLIT-MODULE", "lm v m split_body", "bp split_body!curated_split_body", "g",
        ".echo FORGE-SPLIT-HOT", '.printf "FORGE-PC %p\\n", @$ip', "ln @$ip", "lsa @$ip",
        f"bp split_body+0x{anchors['cold_store']:x}", "g", ".echo FORGE-SPLIT-COLD",
        '.printf "FORGE-PC %p VALUE %u\\n", @$ip, @eax', "ln @$ip", "lsa @$ip", "k",
        ".echo FORGE-SPLIT-END", "q"]
    log = work / "debugger.log"
    environment = {k: v for k, v in os.environ.items() if k.upper() not in (
        "_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH", "_NT_EXECUTABLE_IMAGE_PATH")}
    with log.open("wb") as stream:
        subprocess.run([cdb, "-G", "-y", relocated, "-srcpath", empty, relocated / image.name], cwd=empty, env=environment,
            input=("\r\n".join(command) + "\r\n").encode(), stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=180)
    groups = sections(log.read_text(encoding="utf-8", errors="replace"))
    module = pick(groups["MODULE"], rf"\s*({ADDRESS})\s+({ADDRESS})\s+split_body\s+(?:[A-Z]\s+)?"
        r"\((?:private )?pdb symbols\)\s+(.+?\.pdb)\s*", "verified PDB")
    assert PureWindowsPath(module[3]) == PureWindowsPath(relocated / pdb.name)
    base = int(module[1].replace("`", ""), 16)
    results = {}
    for label, key in (("HOT", "split_body"), ("COLD", "cold_store")):
        lines = groups[label]
        ip = pick(lines, rf"FORGE-PC ({ADDRESS})(?: VALUE (\d+))?", "live instruction pointer")
        assert int(ip[1].replace("`", ""), 16) - base == anchors[key]
        row = pick(lines, r"([^\s(].*?)\((\d+)\)(?:\+0x([0-9a-fA-F]+))?\s*", "live source line")
        assert PureWindowsPath(row[1]).name == source.name and int(row[2]) == expected_lines[key]
        assert int(row[3] or "0", 16) == (anchors["cold_store"] - anchors["cold_start"] if label == "COLD" else 0)
        text = pick(lines, rf">\s*{expected_lines[key]}:\s*(.*)", "displayed source")
        assert text[1].strip() == source.read_text(encoding="utf-8").splitlines()[expected_lines[key] - 1].strip()
        nearest = pick(lines, rf"\s*\(({ADDRESS})\)\s+split_body!([\w:]+)(?:\+0x([0-9a-f]+))?(?:\s+.*)?", "nearest executed symbol")
        assert int(nearest[1].replace("`", ""), 16) + int(nearest[3] or "0", 16) == base + anchors[key]
        frames = [line.strip() for line in lines if re.match(rf"\s*{ADDRESS}\s+{ADDRESS}\s", line)]
        if label == "COLD":
            assert len(frames) >= 2 and "split_body!entry" in frames[1]
        results[key] = dict(rva=anchors[key], function=nearest[2], line=int(row[2]), source=text[1],
            value=int(ip[2]) if ip[2] else None, stack=frames)
    assert results["split_body"]["function"] == "curated_split_body" and results["cold_store"]["value"] == 40
    assert {name: digest(relocated / name) for name in files} == files
    return dict(files=files, debuggerLogSha256=digest(log), stops=results,
        coldOwnerMatches=results["cold_store"]["function"] == "curated_split_body")


def measure(args, project):
    work = args.out.resolve()
    build(work, args.clang, args.linker, args.nm, args.readobj, args.objdump)
    anchors_file = work / "anchors.json"
    anchors = json.loads(anchors_file.read_bytes())
    image = work / "split_body.exe"
    before = digest(image)
    analyzer = args.ghidra / "support/analyzeHeadless.bat"
    run([analyzer, project, "SplitBody", "-import", image], work / "import.log")
    saved = [analyzer, project, "SplitBody", "-process", image.name, "-noanalysis"]
    curated = run([*saved, "-scriptPath", here, "-postScript", "PrepareSplitBody.java", anchors_file], work / "curation.log")
    assert "Saved two independently addressed fragments for curated_split_body" in curated
    run([*saved, "-readOnly", "-scriptPath", root / "lines", "-postScript", "CapturePeRows.java", work, image], work / "capture.log")
    pdb = work / "split_body.pdb"
    export(args, project, image, work / "export.log", pdb, project_name="SplitBody")
    assert digest(image) == before
    run([*saved, "-readOnly", "-scriptPath", here, "-postScript", "ReadSplitRecords.java", pdb, work / "decoded.json"], work / "decoded.log")
    fragment, = json.loads((work / "decoded.json").read_bytes())
    pe_sections = disk_sections(image.read_bytes())
    assert pe_sections[fragment["section"] - 1][1] + fragment["start"] == anchors["cold_start"]
    assert fragment["length"] == anchors["cold_end"] - anchors["cold_start"]
    assert pe_sections[fragment["parentSection"] - 1][1] + fragment["parentStart"] == anchors["split_body"]
    assert fragment["parentLength"] == anchors["hot_end"] - anchors["split_body"]
    yaml = subprocess.check_output([args.pdbutil, "pdb2yaml", "--modules", "--module-syms", "--subsections=lines", "--subsections=fc", pdb],
        text=True, timeout=90)
    checksums, lines = read_c13(yaml, pe_sections)
    source = work / "split_body.pdb.c"
    assert checksums == {source.name: digest(source)} and source.read_bytes() == (work / "logical.c").read_bytes()
    listing = json.loads((work / "listing.json").read_bytes())
    expected_lines = {}
    for key in ("split_body", "cold_store"):
        row, = [row for row in listing["rows"] if row["rva"] == anchors[key] and row["function"] == "curated_split_body"]
        assert lines[anchors[key]] == (source.name, row["line"])
        expected_lines[key] = row["line"]
    report = live(work, image, pdb, source, anchors, expected_lines)
    (work / "result.json").write_text(json.dumps(dict(report, anchors=anchors, fragment=fragment), indent=4) + "\n", encoding="utf-8")
    print(json.dumps(report), flush=True)
    if args.require_owner:
        assert fragment["scopeParent"] == 0 and fragment["record"] == fragment["parentEndRecord"] + 4
        assert report["coldOwnerMatches"], "The separated PC did not resolve to its recovered procedure"
        top_frame = report["stops"]["cold_store"]["stack"][0]
        offset = anchors["cold_store"] - anchors["split_body"]
        assert re.search(rf"\bsplit_body!curated_split_body\+0x{offset:x}\b", top_frame), top_frame


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-owner", action="store_true")
    for name in ("ghidra", "wrapper", "out", "project-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    for tool, command in (("clang", "clang"), ("linker", "lld-link"), ("nm", "llvm-nm"), ("readobj", "llvm-readobj"),
            ("objdump", "llvm-objdump"), ("pdbutil", "llvm-pdbutil")):
        parser.add_argument("--" + tool, default=command + ".exe")
    options = parser.parse_args()
    options.project_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="split-pe-", dir=options.project_root) as work:
        measure(options, Path(work))
