#!/usr/bin/env python3
"""Validate the compiler's two four-element GNU vector types and their strict DWARF receipt."""
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

source = Path(__file__).resolve().parent
dies = runpy.run_path(str(source / 'check-stack-first-use.py'))


def main(case):
    reference, original = case / "abi.reference", case / "abi.input"
    log = case / "compiler-strict.log"
    with (case / "compiler-strict-driver.log").open("w") as out, (
        case / "compiler-strict-driver.stderr"
    ).open("w") as err:
        subprocess.run([sys.executable, source / "check-dwarfdump.py", reference, log, "--original", original],
            stdout=out, stderr=err, check=True)
    result = subprocess.run(
        ["readelf", "--wide", "--debug-dump=info", reference],
        capture_output=True,
        text=True,
        check=True,
    )
    assert not result.stderr
    records = dies["parse_dies"](result.stdout)
    nodes = {item["offset"]: item for item in records}
    vectors = [item for item in records if "DW_AT_GNU_vector" in item["attributes"]]
    assert len(vectors) == 2
    encodings = set()
    for item in vectors:
        attrs = item["attributes"]
        assert (
            item["tag"] == "DW_TAG_array_type"
            and attrs["DW_AT_GNU_vector"] == "(flag_present) 1"
        )
        element = nodes[int(re.search(r"<0x([0-9a-f]+)>", attrs["DW_AT_type"])[1], 16)]
        assert (
            element["tag"] == "DW_TAG_base_type"
            and dies["number"](element["attributes"]["DW_AT_byte_size"]) == 4
        )
        encodings.add(dies["number"](element["attributes"]["DW_AT_encoding"]))
        children = []
        for child in records[records.index(item) + 1 :]:
            if child["depth"] <= item["depth"]:
                break
            if child["tag"] == "DW_TAG_subrange_type":
                children.append(child)
        (child,) = children
        assert dies["number"](child["attributes"]["DW_AT_upper_bound"]) == 3
    assert encodings == {4, 5}
    offsets = [item["offset"] for item in vectors]
    metadata = json.loads(log.with_name(log.name + ".check.json").read_text())
    assert metadata["status"] == "PASS" and metadata["uncorroborated_errors"] == 0
    receipt = {"status": "PASS", "vectorDieOffsets": offsets, "rawStrictReport": str(log)}
    (case / "compiler-reference-review.json").write_text(json.dumps(receipt, indent=4) + "\n")
    print("aarch64-vector-reference=PASS")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
