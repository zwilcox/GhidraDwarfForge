"""Verify CodeView parameter and result types directly from TPI bytes in the compiler and Forge PDBs."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

# Built-in type indices and aggregate names in the authored Windows x64 fixture.
EXPECTED = {
    "copy_odd": ("OddUnion", ("OddUnion", 0x74)),
    "box_float": ("FloatBox", ("FloatBox", 0x40)),
    "entry": (0x74, ()),
    "score": (0x74, ("*Chain", 0x21)),
    "mixed": (0x13, (0x74, 0x41, "*Chain", 0x40, 0x13)),
    "transform": ("Pair", ("Pair", 0x74)),
    "aggregate_arguments": (0x75, ("Small", "Triple", 0x74)),
    "variadic_probe": (0x74, (0x74, 0)),
}
PARAMETER_NAMES = {
    "copy_odd": ("input", "increment"), "box_float": ("input", "increment"), "entry": (),
    "score": ("node", "extra"), "mixed": ("first", "second", "third", "fourth", "fifth"),
    "transform": ("input", "increment"), "aggregate_arguments": ("word", "bytes", "add"),
    "variadic_probe": ("count",),
}


def records(stream):
    header, first, end, size = struct.unpack_from("<IIII", stream, 4)
    if first != 0x1000 or header + size != len(stream):
        raise ValueError("Unexpected TPI extent")
    offset = header
    result = {}
    for index in range(first, end):
        length, leaf = struct.unpack_from("<HH", stream, offset)
        if length < 2 or offset + length + 2 > len(stream):
            raise ValueError("Invalid type record length")
        result[index] = leaf, stream[offset+4:offset+length+2]
        offset += 2+length
    if offset != len(stream):
        raise ValueError("TPI record count disagrees with its byte extent")
    return result


def canonical(table, index):
    if index < 0x1000:
        return index
    kind, data = table[index]
    if kind == 0x1002:  # LF_POINTER
        pointee, attrs = struct.unpack_from("<II", data)
        if attrs & 31 != 12 or attrs >> 13 & 63 != 8 or (attrs >> 5) & 7:
            raise ValueError(f"Expected a plain x64 pointer, got attributes {attrs:#x}")
        return "*" + str(canonical(table, pointee))
    if kind in (0x1505, 0x1506):  # LF_STRUCTURE and LF_UNION
        offset = 16 if kind == 0x1505 else 8
        if struct.unpack_from("<H", data, offset)[0] >= 0x8000:
            raise ValueError("Unexpected aggregate size leaf")
        return data[offset+2:data.index(0, offset+2)].decode("utf-8")
    raise ValueError(f"Unexpected fixture argument kind {kind:#x}")


# Windows x64 passes these by-value fixture parameters indirectly. Some clang builds
# describe the carrier as a reference in S_LOCAL while retaining the source type in
# LF_PROCEDURE. In that encoding the reference size is the aggregate extent.
INDIRECT_FORMALS = {("copy_odd", "input"): ("OddUnion", 3),
                    ("transform", "input"): ("Pair", 16),
                    ("aggregate_arguments", "bytes"): ("Triple", 3)}


def indirect_formal_positions():
    positions = {}
    for (function, parameter), (aggregate, _) in INDIRECT_FORMALS.items():
        position = PARAMETER_NAMES[function].index(parameter)
        if EXPECTED[function][1][position] != aggregate:
            raise ValueError(f"Inconsistent fixture declaration for {function}.{parameter}")
        positions.setdefault(function, {})[str(position)] = aggregate
    return positions


def formal_type(table, index, owner, name, carriers=None):
    indirect = INDIRECT_FORMALS.get((owner, name))
    if indirect and index >= 0x1000 and table[index][0] == 0x1002:
        target, attrs = struct.unpack_from("<II", table[index][1])
        aggregate, size = indirect
        if attrs == ((size << 13) | 0x2c) and canonical(table, target) == aggregate:
            if carriers is not None:
                position = PARAMETER_NAMES[owner].index(name)
                carriers.setdefault(owner, {})[str(position)] = aggregate
            return aggregate
    return canonical(table, index)


def read(pdb, modules, prefix, msf, carriers=None):
    table = records(msf(pdb.read_bytes()).read(2))
    actual = {}
    parameters = {}
    owner = None
    scope_depth = 0
    for block in re.split(r"(?m)^\s*- Kind:\s+", modules.read_text())[1:]:
        kind = block.splitlines()[0]
        if kind == "S_BLOCK32":
            scope_depth += 1
        elif kind == "S_END":
            if scope_depth:
                scope_depth -= 1
            else:
                owner = None
        elif kind == "S_LOCAL" and owner is not None and "IsParameter" in block:
            if scope_depth:
                raise ValueError(f"Formal parameter of {owner} was attached to a nested block")
            parameter = re.search(r"(?m)^\s+VarName:\s+(\S+)\s*$", block)[1]
            index = int(re.search(r"(?m)^\s+Type:\s+(\d+)\s*$", block)[1])
            parameters[owner].append((parameter, formal_type(table, index, owner, parameter, carriers)))
        if kind not in ("S_GPROC32", "S_LPROC32"):
            continue
        owner = None
        scope_depth = 0
        name = re.search(r"(?m)^\s+DisplayName:\s+(\S+)\s*$", block)[1]
        if not name.startswith(prefix):
            continue
        name = name[len(prefix):]
        if name not in EXPECTED:
            continue
        index = int(re.search(r"(?m)^\s+FunctionType:\s+(\d+)\s*$", block)[1])
        leaf, data = table[index]
        if leaf != 0x1008 or name in actual:
            raise ValueError(f"Missing or duplicate LF_PROCEDURE for {name}")
        result, convention, options, count, args_index = struct.unpack_from("<IBBHI", data)
        leaf, data = table[args_index]
        if leaf != 0x1201 or struct.unpack_from("<I", data)[0] != count or convention or options:
            raise ValueError(f"Incorrect argument list or calling convention for {name}")
        args = struct.unpack_from(f"<{count}I", data, 4)
        actual[name] = canonical(table, result), tuple(canonical(table, x) for x in args)
        owner = name
        parameters[owner] = []
    if actual != EXPECTED:
        raise ValueError(f"{pdb} differs from the fixture prototypes: {actual}")
    for name, (_, types) in EXPECTED.items():
        # CodeView's zero varargs sentinel belongs to LF_ARGLIST alone.
        formal_types = [value for value in types if value != 0]
        expected = list(zip(PARAMETER_NAMES[name], formal_types, strict=True))
        if parameters[name] != expected:
            raise ValueError(f"{pdb} has incorrect S_LOCAL parameters for {name}: {parameters[name]} (expected {expected})")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prototype", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--exported", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.prototype))
    from build_prototype import MsfFile
    before = read(args.reference/"reference.pdb", args.reference/"reference.yaml", "", MsfFile)
    after = read(args.exported/"first.pdb", args.exported/"production.modules", "curated_", MsfFile)
    assert before == after
    (args.exported/"numeric-types.json").write_text(json.dumps(after, indent=4)+"\n", encoding="utf-8")
    print("Eight CodeView function signatures match the source and compiler, including ordered primitive types and variadic sentinel")


if __name__ == "__main__":
    main()
