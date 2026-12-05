"""Decode the register-copy fixtures' single typed parameter and its DWARF 5 location list."""
from dwarf_list_entries import read_locations
import re
import struct
import subprocess


def command(*args):
    result = subprocess.run(args, text=True, capture_output=True, check=True, timeout=60)
    assert not result.stderr, result.stderr
    return result.stdout


def name(record):
    return record["attrs"].get("DW_AT_name", "").rsplit(": ", 1)[-1]


def parameter_offsets(artifact, labels):
    records = []
    for line in command("readelf", "--debug-dump=info", artifact).splitlines():
        header = re.match(r"^\s*<(\d+)><[0-9a-f]+>: Abbrev Number: \d+(?: \((DW_TAG_\w+)\))?", line)
        if header:
            records.append({"depth": int(header[1]), "tag": header[2], "attrs": {}})
        elif records:
            attribute = re.match(r"^\s*<[0-9a-f]+>\s+(DW_AT_\w+)\s*:\s*(.*)", line)
            if attribute:
                records[-1]["attrs"][attribute[1]] = attribute[2]

    offsets = {}
    for index, record in enumerate(records):
        if record["tag"] != "DW_TAG_subprogram" or name(record) not in labels:
            continue
        function = name(record)
        assert function not in offsets
        assert int(record["attrs"].get("DW_AT_calling_convention", "-1").split()[0]) == 1, record
        parameters = []
        for child in records[index + 1:]:
            if child["depth"] <= record["depth"]:
                break
            if child["tag"] == "DW_TAG_formal_parameter":
                assert child["depth"] == record["depth"] + 1
                parameters.append(child)
        assert len(parameters) == 1 and name(parameters[0]) == "value", parameters
        attrs = parameters[0]["attrs"]
        assert "DW_AT_type" in attrs
        location = re.fullmatch(r"(0x[0-9a-f]+) \(location list\)", attrs.get("DW_AT_location", ""))
        assert location, attrs
        offsets[function] = int(location[1], 16)
    assert set(offsets) == set(labels), offsets
    return offsets


def location_section(artifact):
    sections = command("readelf", "-SW", artifact)
    section = re.findall(r"^\s*\[\s*\d+\]\s+\.debug_loclists\s+PROGBITS\s+"
        r"[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)\b", sections, re.M)
    assert len(section) == 1
    offset, size = (int(value, 16) for value in section[0])
    assert 12 <= size <= 64 * 1024 * 1024
    with open(artifact, "rb") as stream:
        assert stream.read(6) == b"\x7fELF\x02\x01", "fixture must be ELF64 little-endian"
        stream.seek(offset)
        data = stream.read(size)
    assert len(data) == size
    length, version, width, segment, table = struct.unpack_from("<IHBBI", data)
    assert (length, version, width, segment, table) == (size - 4, 5, 8, 0, 0)
    return data


def register_locations(artifact, labels):
    offsets = parameter_offsets(artifact, labels)
    data = location_section(artifact)
    locations = {}
    for function, start in offsets.items():
        actual = []
        entries, _ = read_locations(data, start, 8, '<')
        for entry in entries:
            expression = data[entry.expression_at:entry.following]
            assert len(expression) == 2 and expression[0] == 0x90, "expected a single DW_OP_regx"
            actual.append((entry.start, entry.end, expression[1]))
        locations[function] = actual
    return locations
