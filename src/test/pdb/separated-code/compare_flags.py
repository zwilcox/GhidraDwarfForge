"""Replay the original Windows fixture with the two CodeView separated-code flag bits varied."""
import argparse
import json
from pathlib import Path
import struct

from windows_trial import digest, live, root

from build_prototype import MsfFile, fixture_module


def flag_variant(raw, fragment, flags):
    image = MsfFile(raw)
    stream, symbol_end, _ = fixture_module(image)
    start = fragment["record"]
    body = image.read(stream)
    size, kind, parent, end, length, old_flags = struct.unpack_from("<HHIIII", body, start)
    assert kind == 0x1132 and size == 30 and start + size + 2 <= symbol_end
    assert (parent, end, length, old_flags) == (fragment["parentRecord"], fragment["endRecord"], fragment["length"], 0)
    field = start + 16
    image.write(stream, field, struct.pack("<I", flags))
    updated = image.read(stream)
    assert updated[:field] == body[:field] and updated[field + 4:] == body[field + 4:]
    assert struct.unpack_from("<I", updated, field)[0] == flags
    assert sum(first != second for first, second in zip(raw, image.data)) == bool(flags)
    return bytes(image.data)


def compare(inputs, output, expected):
    output.mkdir(parents=True)
    image = inputs / "split_body.exe"
    source = inputs / "split_body.pdb.c"
    symbols = inputs / "split_body.pdb"
    assert {path.name: digest(path) for path in (image, source, symbols)} == expected["files"]
    anchors = json.loads((inputs / "anchors.json").read_bytes())
    fragment, = json.loads((inputs / "decoded.json").read_bytes())
    assert fragment == expected["fragment"] and anchors == expected["anchors"]
    raw = symbols.read_bytes()
    expected_lines = {key: row["line"] for key, row in expected["stops"].items()}
    cases = {}
    for flags in (0, 1, 2, 3):
        folder = output / f"flags-{flags}"
        folder.mkdir()
        pdb = folder / symbols.name
        pdb.write_bytes(flag_variant(raw, fragment, flags))
        cases[str(flags)] = live(folder, image, pdb, source, anchors, expected_lines)
        print(flags, json.dumps(cases[str(flags)]["stops"]), flush=True)
    assert cases["0"]["stops"]["cold_store"]["function"] == expected["stops"]["cold_store"]["function"]
    (output / "comparison.json").write_text(json.dumps(cases, indent=4) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    expected = json.loads((root / "separated-code/reference.json").read_bytes())
    compare(args.inputs.resolve(), args.out.resolve(), expected)
