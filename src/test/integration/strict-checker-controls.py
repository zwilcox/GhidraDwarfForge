#!/usr/bin/env python3
"""Run the independent checker on known ELF/DWARF fixtures without a producer or target hardware."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checker", type=Path)
    parser.add_argument("--results", type=Path, required=True)
    args = parser.parse_args()
    checker = args.checker.resolve(strict=True)
    args.results.mkdir(parents=True, exist_ok=True)
    evidence = Path(tempfile.mkdtemp(dir=args.results, prefix="run."))
    cases = []
    extended = runpy.run_path(str(HERE / "dwarfdump-extended-programs.py"))
    vector = runpy.run_path(str(HERE / "dwarfdump-gnu-vector.py"))["fixture"]
    locviews = runpy.run_path(str(HERE / "dwarfdump-locviews.py"))["fixture"]
    conventions = runpy.run_path(str(HERE / "dwarfdump-subroutine-conventions.py"))["fixture"]
    bounds = runpy.run_path(str(HERE / "dwarfdump-elf-bounds.py"))["fixture"]
    frames = runpy.run_path(str(HERE / "dwarfdump-eh-terminators.py"))
    print(f"strict-checker-controls={evidence}", flush=True)
    with tempfile.TemporaryDirectory(dir=evidence) as work:
        path = Path(work) / "fixture.elf"

        def check(name, data, diagnostic=None):
            path.write_bytes(data)
            before = hashlib.sha256(data).hexdigest()
            result = subprocess.run([str(checker), "--verify", str(path)], capture_output=True,
                text=True, timeout=30)
            if diagnostic is None:
                assert result.returncode == 0 and not result.stderr, (name, result)
                assert re.search(r"^forge-dwarf-check 1 units=[1-9][0-9]* .* frame_alignment=[0-9]+$",
                    result.stdout, re.MULTILINE), (name, result.stdout)
            else:
                assert result.returncode == 1 and not result.stdout, (name, result)
                assert re.search(diagnostic, result.stderr, re.IGNORECASE), (name, result.stderr, diagnostic)
            assert hashlib.sha256(path.read_bytes()).hexdigest() == before, name
            cases.append({"case": name, "sha256": before, "exit": result.returncode,
                "report": result.stdout.strip(), "diagnostic": result.stderr.strip()})

        for wide in (False, True):
            for order in ("<", ">"):
                prefix = ("elf64" if wide else "elf32") + ("le/" if order == "<" else "be/")
                ordinary = extended["fixture"](wide, order)
                check(prefix + "ordinary", ordinary)
                for count in (65535, 65536):
                    check(prefix + f"extended-{count}", extended["extended"](ordinary, count))
                valid = extended["extended"](ordinary, 65535)
                header = extended["Header"](valid)
                for kind, field, at, value in (
                        ("small-count", "I", header.shoff + header.shinfo_field, 65534),
                        ("missing-table", header.word, header.phoff_field, 0),
                        ("nonzero-null-name", "I", header.shoff, 1),
                        ("zero-entry-size", "H", header.phsize_field, 0)):
                    copy = bytearray(valid)
                    header.put(copy, field, at, value)
                    check(prefix + kind, copy, "ELF|program header|section.*zero")
                for version in (4, 5):
                    for mode in ("flag", "flag-present", "bad-string", "bad-constant",
                            "bad-reference-form", "bad-expression", "bad-tag", "bad-type"):
                        error = None if not mode.startswith("bad-") else (
                            "reference outside|DIE boundary" if mode == "bad-type" else "DW_AT_GNU_vector")
                        check(prefix + f"vector-{version}-{mode}", vector(wide, order, version, mode), error)
                    for mode, options, error in (("valid", {}, None),
                            ("wrong-type", {"bad_type": True}, "DIE boundary"),
                            ("wrong-form", {"bad_view_form": True}, "DW_AT_GNU_locviews")):
                        check(prefix + f"locviews-{version}-{mode}", locviews(wide, order, version, **options), error)
                for mode, options, error in (("default", {"convention": 1}, None), ("nocall", {}, None),
                        ("llvm-win64", {"convention": 0xc1}, None),
                        ("invalid-low-pc", {"attribute": 0x11}, "invalid on DW_TAG_subroutine_type"),
                        ("invalid-return", {"attribute": 0x2a}, "invalid on DW_TAG_subroutine_type"),
                        ("invalid-form", {"form": 8}, "calling convention form"),
                        ("unknown", {"convention": 0x3f}, "calling_convention"),
                        ("invalid-reference", {"bad_reference": True}, "reference outside")):
                    check(prefix + "convention-" + mode, conventions(wide, order, **options), error)
                for base in (0, 0x100, 0x1fc, 0x200, 0x1000):
                    check(prefix + f"bounds-{base}", bounds(wide, order, base, base))
                    check(prefix + f"after-{base}", bounds(wide, order, base, base + 8), "outside a valid")
                    if base:
                        check(prefix + f"before-{base}", bounds(wide, order, base, base - 4), "outside a valid")
                entry = frames["entries"](wide, order)
                for mode, payload in (("empty", bytes(4)), ("padded", bytes(8)),
                        ("entries", entry + bytes(4)), ("unused-tail", bytes(4) + b"unused")):
                    check(prefix + mode, frames["framed"](wide, order, ".eh_frame", payload))
                for mode, payload in (("truncated-length", bytes(3)), ("partial-final", entry + bytes(1)),
                        ("truncated-frame", entry[:-1]), ("truncated-extended", bytes([255]) * 4)):
                    check(prefix + mode, frames["framed"](wide, order, ".eh_frame", payload),
                        "end of|unexpected|offset|EOF")
        cie = bytes([255]) * 8 + bytes([1, 0, 1, 0x7c, 31, 0x0d, 29, 0])
        fde = struct.pack(">QQQ", 0, 0x1000, 4)
        check("irix64be/debug-frame", frames["framed"](True, ">", ".debug_frame",
            struct.pack(">Q", len(cie)) + cie + struct.pack(">Q", len(fde)) + fde))
        check("irix64be/truncated", frames["framed"](True, ">", ".debug_frame", bytes(4)), "IRIX frame")
    (evidence / "results.json").write_text(json.dumps(cases, indent=4) + "\n")
    failures = sum(row["exit"] != 0 for row in cases)
    print(f"strict-checker-controls=PASS accepted={len(cases) - failures} rejected={failures}")


if __name__ == "__main__":
    main()
