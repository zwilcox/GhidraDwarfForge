"""Extract the target fixture's relative addresses and public type facts from independent compiler outputs."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

FUNCTIONS = ("entry", "score", "mixed", "transform", "aggregate_arguments", "variadic_probe", "copy_odd", "box_float")
MEMBERS = {"Chain": ("value", "wide", "color", "flags", "word", "bytes", "next", "callback"),
    "Flags": ("enabled", "mode", "count"), "Pair": ("first", "second"), "Triple": ("raw",),
    "Small": ("value",), "Word": ("whole", "bytes"), "OddUnion": ("raw",), "FloatBox": ("value",)}


def compiler_layouts(dump):
    records = {}
    for block in dump.split("*** Dumping AST Record Layout")[1:]:
        header = re.search(r"(?m)^\s*0 \| (?:struct|union) (\w+)\s*$", block)
        if not header or header[1] not in MEMBERS:
            continue
        name = header[1]
        split = block.split("| [sizeof=", 1)[0]
        fields = {}
        for match in re.finditer(r"(?m)^\s*(\d+)(?::(\d+)-(\d+))? \|   (\S[^\n]*)$", split):
            field = match[4].rsplit(" ", 1)[-1]
            if field not in MEMBERS[name]:
                continue
            assert field not in fields
            fields[field] = {"offset":int(match[1])}
            if match[2] is not None:
                fields[field].update(bit=int(match[2]), width=int(match[3]) - int(match[2]) + 1)
        extent = re.search(r"\[sizeof=(\d+),.*?align=(\d+)", block, re.S)
        assert extent and set(fields) == set(MEMBERS[name]), (name, fields)
        records[name] = {"size":int(extent[1]), "alignment":int(extent[2]), "fields":fields}
    assert set(records) == set(MEMBERS), records.keys()
    return records


def symbols(r, pe):
    coff = struct.unpack_from("<I", pe, 60)[0]
    nsec = struct.unpack_from("<H", pe, coff + 6)[0]
    opt = coff + 24
    assert struct.unpack_from("<H",pe,opt)[0] == 0x20b
    base = struct.unpack_from("<Q", pe, opt + 24)[0]
    table = opt + struct.unpack_from("<H", pe, coff + 20)[0]
    sections = [struct.unpack_from("<II", pe, table + 40*i + 8) for i in range(nsec)]
    functions = {}
    globals_ = {}
    for block in re.split(r"(?m)^\s*- Kind:\s+", r)[1:]:
        kind = block.splitlines()[0]
        if kind not in ("S_GPROC32", "S_PUB32"):
            continue
        def field(key):
            return re.search(r"(?m)^\s+" + key + r":\s+(\S+)\s*$", block)[1]
        name = field("DisplayName" if kind == "S_GPROC32" else "Name")
        if (kind == "S_GPROC32" and name not in FUNCTIONS) or (kind == "S_PUB32" and name != "chain"):
            continue
        segment, offset = int(field("Segment")), int(field("Offset"))
        assert 1 <= segment <= len(sections)
        size, rva = sections[segment - 1]
        assert 0 <= offset < size
        if kind == "S_PUB32":
            assert name not in globals_
            globals_[name] = rva + offset
        else:
            length, type_index = int(field("CodeSize")), int(field("FunctionType"), 0)
            assert 0 < length <= size - offset and name not in functions and type_index >= 0x1000
            functions[name] = {"rva": rva + offset, "length": length, "typeIndex": type_index}
    assert set(functions) == set(FUNCTIONS), functions
    assert set(globals_) == {"chain"}, globals_
    return base, functions, globals_


def record_facts(root):
    yaml = (root / "reference.yaml").read_text()
    text = (root / "reference.txt").read_text()
    for kind in ("LF_STRUCTURE", "LF_UNION", "LF_ENUM", "LF_BITFIELD", "LF_POINTER", "LF_ARRAY",
            "LF_PROCEDURE", "LF_ARGLIST", "LF_FIELDLIST", "LF_FUNC_ID"):
        assert kind in yaml, kind
    for required in (*FUNCTIONS, *MEMBERS, "Color", "Callback"):
        assert required in text, required
    image = (root / "types.exe").read_bytes()
    records = compiler_layouts((root / "layouts.txt").read_text())
    base, functions, globals_ = symbols(yaml, image)
    facts = {"preferredBase":base, "imageSha256":hashlib.sha256(image).hexdigest(),
        "layouts":records, "functions":functions, "globals":globals_}
    (root/"facts.json").write_text(json.dumps(facts,indent=4)+"\n")
    print(f"Verified {len(functions)} compiler prototypes and {len(records)} complete layouts.")
    return facts

if __name__ == "__main__":
    record_facts(Path(sys.argv[1]))
