#!/usr/bin/env python3
"""How cdb shows a by-value aggregate that Windows x64 passes by reference (#291, #269).

An experiment, not a check. indirect.c passes struct pair by value to by_register and
by_spill; Windows x64 passes its address in RCX. At -O0, clang 18 spills that address after
the prologue, and lld's PDB gives `input` the type `pair&`, frame-relative to the spill slot;
by_spill also calls another function before it reads `input`. The Java writer writes the same
image's PDB four ways, changing only the locations of each function's `input`, which stays
`pair` by value in its S_LOCAL and in the procedure type:

- none: no location;
- direct: S_DEFRANGE_REGISTER_REL, the object at RCX+0, from the entry to the spill;
- indirect: S_DEFRANGE_REGISTER_REL_INDIR (0x1177), the object at [RSP+spill]+0, over lld's
  range. The writer has no such record, so it writes S_DEFRANGE_REGISTER_REL with one gap,
  which has the same length, and this script rewrites that record in place;
- both: the direct location, then the indirect one.

lld-value is lld's own PDB with only the type of each `input` changed, from pair& to the complete
pair by value; its location still names the spill slot, which holds the address. cdb shows it
by value, and the writer's PDBs as pointers, so the rest look for the difference. lld sets
noinline and CV_PFLAG_OPTDBGINFO on each procedure and fSafeBuffers on each S_FRAMEPROC, and
the writer sets none of them:

- the -optdbg twin of each writer variant sets CV_PFLAG_OPTDBGINFO on each procedure;
- none-lld-flags and indirect-lld-flags set all three as lld does;
- lld-value-no-flags clears the procedure flags;
- lld-value-writerish also clears fSafeBuffers and hides the line table and the linker module.

None of those changed the display, and the two PDBs' type records are byte-identical. So the
last variants move whole streams from the writer's `none` into lld-value, remapping every
index that lld's symbols and globals use:

- lld-value-no-udt-src: lld's LF_UDT_SRC_LINE names no type;
- lld-value-writer-tpi: the writer's TPI and its hash stream;
- lld-value-writer-ipi: the writer's IPI and its hash stream;
- lld-value-writer-types: both.

lld-value kept its by-value display through all of those, so the switch is in the module's own
records, and the one field of them no variant had touched is S_COMPILE3's version string: the
writer's says GhidraDwarfForge and lld's says Ubuntu clang version 18.1.3. So:

- the -clang twin of each writer variant says "clang version 18", which is as long;
- lld-value-forge-string says GhidraDwarfForge.

lld's own PDB is the control. `build` runs on Linux and writes the probe; `run` runs cdb on
Windows. It breaks at each function's entry, where RCX holds the address, and in its body,
where only the spill slot does (in by_spill, after its call), and records `x /f /v`,
`dv /t /v` and the fields' values.
"""

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_prototype import DBI_STREAM, FRAME_BASES, MODULE_RECORD, MsfFile, PeImage, run  # noqa: E402

HERE = Path(__file__).resolve().parent
TARGET = "x86_64-pc-windows-msvc"
MODULE = "indirect"
OBJECT = "indirect.obj"
S_LPROC32, S_GPROC32, S_LOCAL, S_END = 0x110F, 0x1110, 0x113E, 0x0006
S_FRAMEPROC = 0x1012
CV_PFLAG_NOINLINE, CV_PFLAG_OPTDBGINFO, FRAME_SAFE_BUFFERS = 0x40, 0x80, 0x2000
DEBUG_S_IGNORE = 0x80000000
TPI_STREAM, IPI_STREAM = 2, 4
S_UDT, S_LDATA32, S_GDATA32, S_BUILDINFO, S_COMPILE3 = 0x1108, 0x110C, 0x110D, 0x114C, 0x113C
LF_POINTER, LF_PROCEDURE, LF_ARGLIST, LF_FIELDLIST, LF_STRUCTURE = 0x1002, 0x1008, 0x1201, 0x1203, 0x1505
LF_FUNC_ID, LF_BUILDINFO, LF_UDT_SRC_LINE = 0x1601, 0x1603, 0x1606
LINKER = "* Linker *"
S_DEFRANGE_REGISTER_REL, S_DEFRANGE_REGISTER_REL_INDIR = 0x1145, 0x1177
FUNCTIONS = ("by_register", "by_spill")
# The writer's name and width for each register lld measures a location from.
REGISTERS = {"RCX": ("RCX", 64), "RSP": ("RSP", 64)}
VARIANTS = ("none", "direct", "indirect", "both")
# Where cdb stops, in the order the fixture reaches them.
BREAKS = (("by_register", "entry"), ("by_register", "body"), ("by_spill", "entry"), ("by_spill", "body"))
DEFRANGE = re.compile(r"range = \[(?P<section>\d+):(?P<offset>\d+),\+(?P<length>\d+)\)")
TIMEOUT_SECONDS = 180


def parse_symbols(image, dump):
    """lld's procedures, frames and variables in indirect.obj, with absolute addresses."""
    def absolute(section, offset):
        return image.image_base + image.sections[int(section) - 1]["address"] + int(offset)

    headers = list(re.finditer(r"^\s*Mod \d+ \| `(?P<name>[^`]*)`:", dump, re.MULTILINE))
    found = [index for index, header in enumerate(headers) if re.split(r"[/\\]", header.group("name"))[-1] == OBJECT]
    if len(found) != 1:
        raise ValueError(f"expected one {OBJECT} module, found {[header.group('name') for header in headers]}")
    start = headers[found[0]].end()
    end = headers[found[0] + 1].start() if found[0] + 1 < len(headers) else len(dump)
    procedures, procedure, variable = [], None, None
    for record in MODULE_RECORD.finditer(dump, start, end):
        kind, detail = record.group("kind"), record.group("detail")
        if kind in ("S_GPROC32", "S_LPROC32"):
            where = re.search(r"addr = (\d+):(\d+)", detail)
            size = int(re.search(r"code size = (\d+)", detail).group(1))
            procedure = {"name": record.group("name"), "global": kind == "S_GPROC32",
                "address": absolute(*where.groups()), "size": size, "frame": None, "locals": []}
            procedures.append(procedure)
        elif kind == "S_FRAMEPROC":
            frame = re.search(r"size = (\d+),.*?callee saved registers = (\d+).*?local fp reg = (\w+), "
                r"param fp reg = (\w+)", detail, re.DOTALL)
            procedure["frame"] = [frame.group(1), frame.group(2), FRAME_BASES[frame.group(3)],
                FRAME_BASES[frame.group(4)]]
        elif kind == "S_LOCAL":
            local = re.search(r"type=0x[0-9A-F]+ \(([^)]*)\), flags = (.*)", detail)
            variable = {"name": record.group("name"), "type": local.group(1),
                "parameter": "param" in local.group(2), "location": None}
            procedure["locals"].append(variable)
        elif kind in ("S_DEFRANGE_FRAMEPOINTER_REL", "S_DEFRANGE_REGISTER_REL"):
            if "gaps = []" not in detail:
                raise ValueError(f"unexpected gaps in {detail}")
            span = DEFRANGE.search(detail)
            start = absolute(span.group("section"), span.group("offset"))
            end = start + int(span.group("length"))
            if kind == "S_DEFRANGE_FRAMEPOINTER_REL":
                offset = int(re.search(r"offset = (-?\d+)", detail).group(1))
                variable["location"] = ("framerel", offset, start, end)
            else:
                relative = re.search(r"register = (\w+), offset = (-?\d+), offset in parent = (\d+)", detail)
                if relative.group(3) != "0":
                    raise ValueError(f"unexpected piece in {detail}")
                variable["location"] = ("regrel", relative.group(1), int(relative.group(2)), [(start, end)])
    return procedures


def writer_input(image, guid, age, procedures, data, publics, variant):
    """WriterPrototype's input for one variant; `input` is by value in every variant."""
    lines = [f"identity {guid.hex()} {age} {int.from_bytes(guid[:4], 'little')}", f"machine {image.machine}",
        f"base {image.image_base:x}"]
    lines += [f"section {section['header'].hex()} {section['address']} {section['virtual_size']}"
        for section in image.sections]
    lines.append(f"module C {OBJECT}")
    for procedure in procedures:
        lines.append(f"procedure {int(procedure['global'])} {procedure['address']:x} {procedure['size']} "
            f"{procedure['name']}")
        lines.append("frame " + " ".join(procedure["frame"]))
        for variable in procedure["locals"]:
            tested = procedure["name"] in FUNCTIONS and variable["name"] == "input"
            kind = "pair" if tested else variable["type"]
            lines.append(f"local {int(variable['parameter'])} {kind} {variable['name']}")
            locations = [variable["location"]] if variable["location"] else []
            if tested:
                locations = tested_locations(procedure, variable["location"], variant)
            for location in locations:
                if location[0] == "framerel":
                    lines.append(f"framerel {location[1]} {location[2]:x} {location[3]:x}")
                else:
                    name, bits = REGISTERS[location[1]]
                    ranges = " ".join(f"{start:x} {end:x}" for start, end in location[3])
                    lines.append(f"regrel {name} {bits} {location[2]} {ranges}")
    for name, global_, address in data:
        lines.append(f"data {int(global_)} {address:x} {name}")
    for name, function, address in publics:
        lines.append(f"public {int(function)} {address:x} {name}")
    return "\n".join(lines) + "\n"


def tested_locations(procedure, location, variant):
    """The locations `input` gets in a variant, from lld's spilled reference."""
    name = procedure["name"]
    if location is None or location[0] != "framerel":
        raise ValueError(f"{name}'s input is not a spilled reference: {location}")
    # The parameters' frame base is RSP after the prologue, which no later instruction moves.
    if procedure["frame"][3] != "STACK_POINTER":
        raise ValueError(f"{name}'s parameters are not measured from RSP: {procedure['frame']}")
    _, offset, start, end = location
    if not procedure["address"] < start < end <= procedure["address"] + procedure["size"]:
        raise ValueError(f"{name}'s spilled range is not inside its body")
    direct = ("regrel", "RCX", 0, [(procedure["address"], start)])
    # Two ranges one byte apart, so the writer writes one record with one gap: 24 bytes, as
    # S_DEFRANGE_REGISTER_REL_INDIR is.
    indirect = ("regrel", "RSP", offset, [(start, end - 2), (end - 1, end)])
    return {"none": [], "direct": [direct], "indirect": [indirect], "both": [direct, indirect]}[variant]


def modules(dbi):
    """Each module's DBI offset, name and symbol stream number."""
    module_bytes = struct.unpack_from("<i", dbi, 24)[0]
    cursor, end = 64, 64 + module_bytes
    while cursor < end:
        name_end = dbi.index(b"\0", cursor + 64)
        yield cursor, dbi[cursor + 64:name_end].decode("utf-8"), struct.unpack_from("<H", dbi, cursor + 34)[0]
        cursor = (dbi.index(b"\0", name_end + 1) + 1 + 3) & ~3


def module_entry(dbi, linker=False):
    """The DBI offset of indirect.obj's module, or of the linker's."""
    found = [cursor for cursor, name, _ in modules(dbi)
        if (name == LINKER if linker else re.split(r"[/\\]", name)[-1] == OBJECT)]
    if len(found) != 1:
        raise ValueError(f"expected one {'linker' if linker else OBJECT} module, found {len(found)}")
    return found[0]


def module_stream(pdb):
    """The symbol stream number of indirect.obj's module."""
    dbi = pdb.read(DBI_STREAM)
    return struct.unpack_from("<H", dbi, module_entry(dbi) + 34)[0]


def hide_module_part(data, linker):
    """Mark indirect.obj's line and checksum subsections DEBUG_S_IGNORE, or hide the linker module's symbols."""
    pdb = MsfFile(data)
    dbi = bytearray(pdb.read(DBI_STREAM))
    entry = module_entry(dbi, linker)
    if linker:
        struct.pack_into("<H", dbi, entry + 34, 0xFFFF)
        pdb.write(DBI_STREAM, 0, bytes(dbi))
        return bytes(pdb.data)
    stream, symbol_bytes, c11_bytes, c13_bytes = struct.unpack_from("<HIII", dbi, entry + 34)
    module = bytearray(pdb.read(stream))
    cursor, end, hidden = symbol_bytes + c11_bytes, symbol_bytes + c11_bytes + c13_bytes, 0
    while cursor < end:
        kind, length = struct.unpack_from("<II", module, cursor)
        struct.pack_into("<I", module, cursor, kind | DEBUG_S_IGNORE)
        cursor += 8 + ((length + 3) & ~3)
        hidden += 1
    if hidden == 0:
        raise ValueError("indirect.obj has no line subsections")
    pdb.write(stream, 0, bytes(module))
    return bytes(pdb.data)


def set_flags(data, set_procedure=0, clear_procedure=0, set_frame=0, clear_frame=0):
    """Set and clear bits of every procedure's flags and every S_FRAMEPROC's flags, in place."""
    pdb = MsfFile(data)
    stream = module_stream(pdb)
    symbols = bytearray(pdb.read(stream))
    procedures = 0
    for cursor, _, kind in symbol_records(symbols, 4):
        if kind in (S_LPROC32, S_GPROC32):
            symbols[cursor + 38] = (symbols[cursor + 38] | set_procedure) & ~clear_procedure & 0xFF
            procedures += 1
        elif kind == S_FRAMEPROC:
            flags = struct.unpack_from("<I", symbols, cursor + 26)[0]
            struct.pack_into("<I", symbols, cursor + 26, (flags | set_frame) & ~clear_frame & 0xFFFFFFFF)
    if procedures != len(FUNCTIONS) + 2:
        raise ValueError(f"found {procedures} procedures")
    pdb.write(stream, 0, bytes(symbols))
    return bytes(pdb.data)


def type_records(stream):
    """Each record of a TPI or IPI stream: index, offset, length and kind."""
    cursor, index = struct.unpack_from("<II", stream, 4)
    while cursor + 4 <= len(stream):
        length, kind = struct.unpack_from("<HH", stream, cursor)
        yield index, cursor, length, kind
        cursor += 2 + length
        index += 1


def match_types(source, target):
    """Map each of source's type indices to target's equivalent, by kind, name and referents."""
    def describe(stream):
        found = {}
        for index, cursor, length, kind in type_records(stream):
            record = bytes(stream[cursor:cursor + 2 + length])
            if kind == LF_STRUCTURE:
                name = record[22:record.index(b"\0", 22)]
                found[index] = (kind, (name, struct.unpack_from("<H", record, 6)[0] & 0x80), [])
            elif kind == LF_FIELDLIST:
                found[index] = (kind, record, [])
            elif kind == LF_ARGLIST:
                count = struct.unpack_from("<I", record, 4)[0]
                found[index] = (kind, count, list(struct.unpack_from(f"<{count}I", record, 8)))
            elif kind == LF_PROCEDURE:
                found[index] = (kind, record[8:12], [struct.unpack_from("<I", record, 4)[0],
                    struct.unpack_from("<I", record, 12)[0]])
            elif kind == LF_POINTER:
                found[index] = (kind, record[8:12], [struct.unpack_from("<I", record, 4)[0]])
            else:
                raise ValueError(f"unexpected type record 0x{kind:04x}")
        return found

    ours, theirs = describe(source), describe(target)
    mapping = {}
    changed = True
    while changed:
        changed = False
        for index, (kind, key, refs) in ours.items():
            if index in mapping or not all(ref < 0x1000 or ref in mapping for ref in refs):
                continue
            mapped = [ref if ref < 0x1000 else mapping[ref] for ref in refs]
            candidates = [other for other, value in theirs.items() if value == (kind, key, mapped)]
            if len(candidates) == 1:
                mapping[index] = candidates[0]
                changed = True
    return mapping


def resize(data, stream, size):
    """Shrink a stream in place without changing its block count."""
    block_size, _, _, directory_bytes, _, map_block = struct.unpack_from("<IIIIII", data, 32)
    directory = struct.unpack_from(f"<{-(-directory_bytes // block_size)}I", data, map_block * block_size)
    offset = 4 + 4 * stream
    at = directory[offset // block_size] * block_size + offset % block_size
    old = struct.unpack_from("<I", data, at)[0]
    if -(-size // block_size) != -(-old // block_size):
        raise ValueError(f"stream {stream} would change from {old} to {size} bytes across a block")
    struct.pack_into("<I", data, at, size)


def put_stream(data, stream, value):
    data = bytearray(data)
    resize(data, stream, len(value))
    pdb = MsfFile(bytes(data))
    pdb.write(stream, 0, value)
    return bytes(pdb.data)


def remap_records(symbols, start, kinds, remap):
    for cursor, _, kind in symbol_records(symbols, start):
        at = kinds.get(kind)
        if at is not None:
            struct.pack_into("<I", symbols, cursor + at, remap(struct.unpack_from("<I", symbols, cursor + at)[0]))


def hash_string(value):
    """LLVM's hashStringV1, which the PDB hash streams use for names."""
    result = 0
    for word in range(len(value) // 4):
        result ^= struct.unpack_from("<I", value, 4 * word)[0]
    rest = value[len(value) // 4 * 4:]
    if len(rest) >= 2:
        result ^= struct.unpack_from("<H", rest, 0)[0]
        rest = rest[2:]
    if rest:
        result ^= rest[0]
    result |= 0x20202020
    result ^= result >> 11
    return (result ^ (result >> 16)) & 0xFFFFFFFF


def remap_ids(ipi, remap):
    """Remap the TPI indices in an IPI's LF_FUNC_ID and LF_UDT_SRC_LINE records."""
    for _, cursor, _, kind in type_records(ipi):
        at = {LF_FUNC_ID: 8, LF_UDT_SRC_LINE: 4}.get(kind)
        if at is not None:
            struct.pack_into("<I", ipi, cursor + at, remap(struct.unpack_from("<I", ipi, cursor + at)[0]))


def rehash_ids(ipi, hashes):
    """Recompute an IPI hash stream's values for its records."""
    hashes = bytearray(hashes)
    buckets, values_at = struct.unpack_from("<I", ipi, 28)[0], struct.unpack_from("<i", ipi, 32)[0]
    for number, (_, cursor, length, kind) in enumerate(type_records(ipi)):
        if kind == LF_UDT_SRC_LINE:
            value = hash_string(bytes(ipi[cursor + 4:cursor + 8]))
        else:
            value = ~zlib.crc32(bytes(ipi[cursor:cursor + 2 + length]), 0xFFFFFFFF) & 0xFFFFFFFF
        struct.pack_into("<I", hashes, values_at + 4 * number, value % buckets)
    return bytes(hashes)


def transplant(data, donor, streams):
    """Replace this PDB's TPI, IPI or both, each with its hash stream, by the donor's, and remap
    every index that crosses from what stays to what arrives."""
    ours, theirs = MsfFile(data), MsfFile(donor)
    our_tpi, their_tpi = ours.read(TPI_STREAM), theirs.read(TPI_STREAM)
    forward = match_types(our_tpi, their_tpi)
    pointers = {index for index, _, _, kind in type_records(our_tpi) if kind == LF_POINTER}
    if {index for index, *_ in type_records(our_tpi)} - pointers - set(forward):
        raise ValueError("unmatched types")
    backward = {value: key for key, value in forward.items()}

    def through(mapping):
        def remap(index):
            if index < 0x1000:
                return index
            if index not in mapping:
                raise ValueError(f"no equivalent for 0x{index:x}")
            return mapping[index]
        return remap

    our_ipi, their_ipi = bytearray(ours.read(IPI_STREAM)), bytearray(theirs.read(IPI_STREAM))
    if TPI_STREAM in streams and IPI_STREAM not in streams:
        remap_ids(our_ipi, through(forward))
        replacements = {TPI_STREAM: (their_tpi, theirs.read(struct.unpack_from("<H", their_tpi, 20)[0])),
            IPI_STREAM: (our_ipi, rehash_ids(our_ipi, ours.read(struct.unpack_from("<H", our_ipi, 20)[0])))}
    elif IPI_STREAM in streams and TPI_STREAM not in streams:
        remap_ids(their_ipi, through(backward))
        replacements = {IPI_STREAM: (their_ipi, rehash_ids(their_ipi,
            theirs.read(struct.unpack_from("<H", their_ipi, 20)[0])))}
    else:
        replacements = {stream: (theirs.read(stream), theirs.read(struct.unpack_from("<H", theirs.read(stream), 20)[0]))
            for stream in (TPI_STREAM, IPI_STREAM)}
    for stream, (records, hashes) in replacements.items():
        hash_stream = struct.unpack_from("<H", ours.read(stream), 20)[0]
        records = bytearray(records)
        struct.pack_into("<H", records, 20, hash_stream)
        data = put_stream(data, stream, bytes(records))
        data = put_stream(data, hash_stream, hashes)
    pdb = MsfFile(data)
    kinds = {}
    if TPI_STREAM in streams:
        kinds.update({S_LOCAL: 4, S_UDT: 4, S_LDATA32: 4, S_GDATA32: 4, S_LPROC32: 28, S_GPROC32: 28})
    module = module_stream(pdb)
    symbols = bytearray(pdb.read(module))
    remap_records(symbols, 4, kinds, through(forward))
    if IPI_STREAM in streams:
        build = [index for index, _, _, kind in type_records(our_ipi) if kind == LF_BUILDINFO]
        donor_build = [index for index, _, _, kind in type_records(their_ipi) if kind == LF_BUILDINFO]
        remap_records(symbols, 4, {S_BUILDINFO: 4}, through({build[0]: donor_build[0]}))
    pdb.write(module, 0, bytes(symbols))
    if TPI_STREAM in streams:
        record_stream = struct.unpack_from("<H", pdb.read(DBI_STREAM), 20)[0]
        records = bytearray(pdb.read(record_stream))
        remap_records(records, 0, kinds, through(forward))
        pdb.write(record_stream, 0, bytes(records))
    return bytes(pdb.data)


def no_udt_src(data):
    """Point each LF_UDT_SRC_LINE at no type."""
    pdb = MsfFile(data)
    ipi = bytearray(pdb.read(IPI_STREAM))
    cleared = 0
    for _, cursor, _, kind in type_records(ipi):
        if kind == LF_UDT_SRC_LINE:
            struct.pack_into("<I", ipi, cursor + 4, 0)
            cleared += 1
    if cleared == 0:
        raise ValueError("no LF_UDT_SRC_LINE")
    pdb.write(IPI_STREAM, 0, bytes(ipi))
    return bytes(pdb.data)


def compile_string(data, text):
    """Replace the module's S_COMPILE3 version string, padding the record with zeros."""
    pdb = MsfFile(data)
    stream = module_stream(pdb)
    symbols = bytearray(pdb.read(stream))
    found = [(cursor, length) for cursor, length, kind in symbol_records(symbols, 4) if kind == S_COMPILE3]
    if len(found) != 1:
        raise ValueError(f"found {len(found)} S_COMPILE3 records")
    cursor, length = found[0]
    room = cursor + 2 + length - (cursor + 26)
    value = text.encode("utf-8") + b"\0"
    if len(value) > room:
        raise ValueError(f"{text!r} does not fit in {room} bytes")
    symbols[cursor + 26:cursor + 2 + length] = value + bytes(room - len(value))
    pdb.write(stream, 0, bytes(symbols))
    return bytes(pdb.data)


def symbol_records(symbols, start):
    cursor = start
    while cursor + 4 <= len(symbols):
        length, kind = struct.unpack_from("<HH", symbols, cursor)
        if length == 0:
            return
        yield cursor, length, kind
        cursor += 2 + length


def make_indirect(data, expected):
    """Rewrite each tested input's gapped range record as S_DEFRANGE_REGISTER_REL_INDIR, in place.

    S_DEFRANGE_REGISTER_REL with one gap: register, flags, offset, range (offset, section,
    length), gap (offset, length). S_DEFRANGE_REGISTER_REL_INDIR: register, flags, offset,
    offset in the object, range. The range keeps its start and covering length.
    """
    pdb = MsfFile(data)
    stream = module_stream(pdb)
    symbols = pdb.read(stream)
    cursor, inside, variable, patched = 4, False, None, 0
    while cursor + 4 <= len(symbols):
        length, kind = struct.unpack_from("<HH", symbols, cursor)
        if length == 0:
            break
        after = cursor + 2 + length
        if kind in (S_LPROC32, S_GPROC32):
            name = symbols[cursor + 39:symbols.index(b"\0", cursor + 39)].decode("utf-8")
            inside, variable = name in FUNCTIONS, None
        elif inside and kind == S_LOCAL:
            variable = symbols[cursor + 10:symbols.index(b"\0", cursor + 10)].decode("utf-8")
        elif inside and variable == "input" and kind == S_DEFRANGE_REGISTER_REL and length == 22:
            register, _, offset, start, section, extent = struct.unpack_from("<HHiIHH", symbols, cursor + 4)
            record = struct.pack("<HHHHiiIHH", length, S_DEFRANGE_REGISTER_REL_INDIR, register, 0, offset, 0,
                start, section, extent)
            pdb.write(stream, cursor, record)
            patched += 1
        elif kind == S_END:
            inside = False
        cursor = after
    if patched != expected:
        raise ValueError(f"patched {patched} records, not {expected}")
    return bytes(pdb.data)


def complete_pair(types_dump):
    """The type index of lld's complete, not forward, struct pair."""
    found = re.findall(r"^\s*0x([0-9A-F]+) \| LF_STRUCTURE \[size = \d+\] `pair`\n.*\n\s*options: (?!forward ref)",
        types_dump, re.MULTILINE)
    if len(found) != 1:
        raise ValueError(f"expected one complete pair, found {found}")
    return int(found[0], 16)


def by_value(data, pair):
    """Give each tested `input` S_LOCAL the type `pair`, in place."""
    pdb = MsfFile(data)
    stream = module_stream(pdb)
    symbols = bytearray(pdb.read(stream))
    cursor, inside, found = 4, False, 0
    while cursor + 4 <= len(symbols):
        length, kind = struct.unpack_from("<HH", symbols, cursor)
        if length == 0:
            break
        if kind in (S_LPROC32, S_GPROC32):
            inside = symbols[cursor + 39:symbols.index(b"\0", cursor + 39)].decode("utf-8") in FUNCTIONS
        elif inside and kind == S_LOCAL and symbols[cursor + 10:symbols.index(b"\0", cursor + 10)] == b"input":
            struct.pack_into("<I", symbols, cursor + 4, pair)
            found += 1
        cursor += 2 + length
    if found != len(FUNCTIONS):
        raise ValueError(f"changed {found} inputs")
    pdb.write(stream, 0, bytes(symbols))
    return bytes(pdb.data)


def break_addresses(disassembly, procedures):
    """Each function's entry, where RCX holds the address, and a point in its body where only
    the spill slot does: by_register's first instruction after the spill, and the instruction
    after by_spill's call."""
    found = {}
    for procedure in procedures:
        if procedure["name"] not in FUNCTIONS:
            continue
        found[(procedure["name"], "entry")] = procedure["address"]
        location = next(variable["location"] for variable in procedure["locals"] if variable["name"] == "input")
        if procedure["name"] == "by_register":
            found[("by_register", "body")] = location[2]
            continue
        start, end = procedure["address"], procedure["address"] + procedure["size"]
        instructions = [(int(match.group(1), 16), match.group(2)) for match in
            re.finditer(r"^\s*([0-9a-f]+):\s+(\S+)", disassembly, re.MULTILINE)]
        inside = [(address, mnemonic) for address, mnemonic in instructions if start <= address < end]
        calls = [index for index, (_, mnemonic) in enumerate(inside) if mnemonic.startswith("call")]
        if len(calls) != 1:
            raise ValueError(f"by_spill has {len(calls)} calls")
        found[("by_spill", "body")] = inside[calls[0] + 1][0]
    return found


def build(options):
    out = options.out
    work = out / "build"
    work.mkdir(parents=True)
    shutil.copy2(HERE / "indirect.c", work / "indirect.c")
    run([options.clang, f"--target={TARGET}", "-O0", "-g", "-gcodeview", "-ffreestanding", "-fno-stack-protector",
        "-c", "indirect.c", "-o", OBJECT], cwd=work)
    run([options.lld_link, "/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug", "/Brepro",
        "/pdb:lld.pdb", f"/pdbaltpath:{MODULE}.pdb", f"/out:{MODULE}.exe", OBJECT], cwd=work)
    image = PeImage((work / f"{MODULE}.exe").read_bytes())
    guid, age, _ = image.rsds()
    symbols = run([options.pdbutil, "dump", "-symbols", "lld.pdb"], cwd=work)
    procedures = parse_symbols(image, symbols)
    if {procedure["name"] for procedure in procedures} != {"entry", "touch", *FUNCTIONS}:
        raise ValueError(f"unexpected procedures {[procedure['name'] for procedure in procedures]}")
    globals_dump = run([options.pdbutil, "dump", "-globals", "lld.pdb"], cwd=work)
    publics_dump = run([options.pdbutil, "dump", "-publics", "lld.pdb"], cwd=work)

    def address(detail):
        where = re.search(r"addr = (\d+):(\d+)", detail)
        return image.image_base + image.sections[int(where.group(1)) - 1]["address"] + int(where.group(2))

    record = re.compile(r"^\s*\d+ \| (?P<kind>S_[A-Z0-9_]+) \[size = \d+\] `(?P<name>[^`]*)`\n(?P<detail>[^\n]*)",
        re.MULTILINE)
    data = [(match.group("name"), match.group("kind") == "S_GDATA32", address(match.group("detail")))
        for match in record.finditer(globals_dump) if match.group("kind") in ("S_GDATA32", "S_LDATA32")]
    publics = [(match.group("name"), "function" in match.group("detail").split("addr =")[0],
        address(match.group("detail"))) for match in record.finditer(publics_dump) if match.group("kind") == "S_PUB32"]
    disassembly = run([options.objdump, "-d", "--no-show-raw-insn", f"{MODULE}.exe"], cwd=work)
    breaks = break_addresses(disassembly, procedures)

    pdbs = {"lld": work / "lld.pdb"}
    for variant in VARIANTS:
        (work / f"{variant}.txt").write_text(writer_input(image, guid, age, procedures, data, publics, variant),
            encoding="utf-8")
        run([options.java, "-cp", str(Path(options.writer_classpath).resolve()), "WriterPrototype",
            f"{variant}.txt", f"{variant}.pdb", "indirect"], cwd=work)
        path = work / f"{variant}.pdb"
        if variant in ("indirect", "both"):
            path.write_bytes(make_indirect(path.read_bytes(), len(FUNCTIONS)))
        pdbs[variant] = path
    lld_flags = {"set_procedure": CV_PFLAG_NOINLINE | CV_PFLAG_OPTDBGINFO, "set_frame": FRAME_SAFE_BUFFERS}
    changes = [(f"{variant}-optdbg", variant, {"set_procedure": CV_PFLAG_OPTDBGINFO}) for variant in VARIANTS]
    changes += [("none-lld-flags", "none", lld_flags), ("indirect-lld-flags", "indirect", lld_flags)]
    for name, base, flags in changes:
        (work / f"{name}.pdb").write_bytes(set_flags(pdbs[base].read_bytes(), **flags))
        pdbs[name] = work / f"{name}.pdb"
    for variant in VARIANTS:
        (work / f"{variant}-clang.pdb").write_bytes(compile_string(pdbs[variant].read_bytes(), "clang version 18"))
        pdbs[f"{variant}-clang"] = work / f"{variant}-clang.pdb"
    pair = complete_pair(run([options.pdbutil, "dump", "-types", "lld.pdb"], cwd=work))
    (work / "lld-value.pdb").write_bytes(by_value((work / "lld.pdb").read_bytes(), pair))
    pdbs["lld-value"] = work / "lld-value.pdb"
    value = (work / "lld-value.pdb").read_bytes()
    (work / "lld-value-no-flags.pdb").write_bytes(set_flags(value, clear_procedure=0xFF))
    writerish = set_flags(value, clear_procedure=0xFF, clear_frame=FRAME_SAFE_BUFFERS)
    (work / "lld-value-writerish.pdb").write_bytes(hide_module_part(hide_module_part(writerish, False), True))
    pdbs["lld-value-no-flags"] = work / "lld-value-no-flags.pdb"
    pdbs["lld-value-writerish"] = work / "lld-value-writerish.pdb"
    donor = pdbs["none"].read_bytes()
    for name, made in (("lld-value-no-udt-src", lambda: no_udt_src(value)),
            ("lld-value-writer-tpi", lambda: transplant(value, donor, [TPI_STREAM])),
            ("lld-value-writer-ipi", lambda: transplant(value, donor, [IPI_STREAM])),
            ("lld-value-writer-types", lambda: transplant(value, donor, [TPI_STREAM, IPI_STREAM])),
            ("lld-value-forge-string", lambda: compile_string(value, "GhidraDwarfForge"))):
        (work / f"{name}.pdb").write_bytes(made())
        pdbs[name] = work / f"{name}.pdb"
    for name, path in pdbs.items():
        run([options.pdbutil, "dump", "-symbols", "-types", path.name], cwd=work,
            output=work / f"{name}.dump.txt", check=False)
        directory = out / "variants" / name
        directory.mkdir(parents=True)
        shutil.copy2(work / f"{MODULE}.exe", directory / f"{MODULE}.exe")
        shutil.copy2(path, directory / f"{MODULE}.pdb")
    manifest = {"target": TARGET, "image_base": f"0x{image.image_base:x}", "variants": list(pdbs),
        "breaks": [[function, point, f"0x{breaks[(function, point)] - image.image_base:x}"]
            for function, point in BREAKS],
        "procedures": [{key: value for key, value in procedure.items() if key != "frame"}
            for procedure in procedures if procedure["name"] in FUNCTIONS]}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    print(f"indirect probe: {len(pdbs)} PDBs, breaks {manifest['breaks']}")


def find_cdb():
    for root in (os.environ.get("ProgramFiles(x86)"), os.environ.get("ProgramFiles")):
        if root:
            candidate = Path(root) / "Windows Kits" / "10" / "Debuggers" / "x64" / "cdb.exe"
            if candidate.exists():
                return candidate
    found = shutil.which("cdb")
    return Path(found) if found else None


def marker(function, point):
    return f"PROBE-{function.upper().replace('_', '-')}-{point.upper()}"


def commands(directory, breaks):
    lines = [".echo PROBE-BEGIN", f".sympath {directory}", f".reload /f {MODULE}.exe", f"lm v m {MODULE}"]
    for index, (function, point, rva) in enumerate(breaks):
        name = marker(function, point)
        lines.append(f'bp {MODULE}+{rva} ".echo {name};x /f /v {MODULE}!{function};.echo {name}-DV;dv /t /v;'
            f'.echo {name}-DX;dx input;dx input.first;dx input.second;.echo {name}-END;'
            f'{"q" if index == len(breaks) - 1 else "g"}"')
    lines.append("g")
    return "\n".join(lines) + "\n"


def section(log, start, end):
    """The output between two markers that .echo printed on lines of their own.

    cdb also echoes each command it runs, so a marker inside a breakpoint's command text
    must not count.
    """
    begin = re.search(rf"^{re.escape(start)}[ \t]*$", log, re.MULTILINE)
    if begin is None:
        return None
    finish = re.compile(rf"^{re.escape(end)}[ \t]*$", re.MULTILINE).search(log, begin.end())
    return log[begin.end():finish.start() if finish else len(log)].strip()


def run_probe(options):
    manifest = json.loads((options.probe / "manifest.json").read_text(encoding="utf-8"))
    cdb = find_cdb()
    options.results.mkdir(parents=True, exist_ok=True)
    if cdb is None:
        (options.results / "results.json").write_text('{"error": "cdb.exe for x64 was not found"}\n')
        print("cdb.exe for x64 was not found")
        return 0
    environment = {key: value for key, value in os.environ.items()
        if key.upper() not in ("_NT_SOURCE_PATH", "_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH")}
    results = {}
    for variant in manifest["variants"]:
        directory = (options.probe / "variants" / variant).resolve()
        script = options.results / f"{variant}.cdb.txt"
        script.write_text(commands(directory, manifest["breaks"]), encoding="utf-8")
        command = [str(cdb), "-G", "-y", str(directory), "-c", f"$<{script.resolve()}",
            str(directory / f"{MODULE}.exe")]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, errors="replace",
                timeout=TIMEOUT_SECONDS, cwd=options.results.resolve(), env=environment)
            log, code = completed.stdout + completed.stderr, completed.returncode
        except subprocess.TimeoutExpired as expired:
            log = expired.stdout.decode("utf-8", "replace") if isinstance(expired.stdout, bytes) else (expired.stdout or "")
            code = None
        (options.results / f"{variant}.log").write_text(log, encoding="utf-8")
        observed = {"exit": code}
        for function, point, _ in manifest["breaks"]:
            name = marker(function, point)
            observed[f"{function} {point}"] = {"x": section(log, name, name + "-DV"),
                "dv": section(log, name + "-DV", name + "-DX"), "dx": section(log, name + "-DX", name + "-END")}
        results[variant] = observed
    (options.results / "results.json").write_text(json.dumps(results, indent=4) + "\n", encoding="utf-8")
    report = [f"## Indirect-parameter probe ({cdb})", ""]
    for variant, observed in results.items():
        report.append(f"### {variant} (exit {observed['exit']})")
        for key, value in observed.items():
            if key != "exit":
                report += [f"**{key}**", "```", *(f"{part}: {text}" for part, text in value.items()), "```"]
    text = "\n".join(report) + "\n"
    (options.results / "summary.md").write_text(text, encoding="utf-8")
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(text)
    print(text)
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands_ = parser.add_subparsers(dest="command", required=True)
    making = commands_.add_parser("build")
    making.add_argument("--out", required=True, type=Path)
    for tool in ("clang", "lld-link", "pdbutil", "objdump", "writer-classpath", "java"):
        making.add_argument(f"--{tool}", required=True)
    running = commands_.add_parser("run")
    running.add_argument("--probe", required=True, type=Path)
    running.add_argument("--results", required=True, type=Path)
    options = parser.parse_args()
    if options.command == "build":
        build(options)
        return 0
    return run_probe(options)


if __name__ == "__main__":
    sys.exit(main())
