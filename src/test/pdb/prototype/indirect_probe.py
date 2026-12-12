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
by value, and the writer's PDBs as pointers, so the rest look for the difference:

- the -lines twin of each writer variant adds lld's line table and source checksum;
- none-fwd-first swaps the writer's two `pair` type records, so that the forward reference
  comes first, as lld's does, and remaps every reference to them;
- lld-value-no-lines hides lld's line table and checksums;
- lld-value-no-linker hides the "* Linker *" module's symbols.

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
S_UDT, S_LDATA32, S_GDATA32 = 0x1108, 0x110C, 0x110D
LF_FIELDLIST, LF_STRUCTURE, LF_ARGLIST, LF_PROCEDURE = 0x1203, 0x1505, 0x1201, 0x1008
TPI_STREAM = 2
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
    """Hide indirect.obj's line and checksum subsections, or the linker module's symbols."""
    pdb = MsfFile(data)
    dbi = bytearray(pdb.read(DBI_STREAM))
    entry = module_entry(dbi, linker)
    if linker:
        struct.pack_into("<H", dbi, entry + 34, 0xFFFF)
    else:
        if struct.unpack_from("<I", dbi, entry + 44)[0] == 0:
            raise ValueError("indirect.obj has no line subsections")
        struct.pack_into("<I", dbi, entry + 44, 0)
    pdb.write(DBI_STREAM, 0, bytes(dbi))
    return bytes(pdb.data)


def symbol_records(symbols, start):
    cursor = start
    while cursor + 4 <= len(symbols):
        length, kind = struct.unpack_from("<HH", symbols, cursor)
        if length == 0:
            return
        yield cursor, length, kind
        cursor += 2 + length


def remap_symbols(symbols, start, remap):
    """Remap the type index of each record that has one, among the kinds the writer emits."""
    for cursor, _, kind in symbol_records(symbols, start):
        at = {S_LOCAL: 4, S_UDT: 4, S_LDATA32: 4, S_GDATA32: 4, S_LPROC32: 28, S_GPROC32: 28}.get(kind)
        if at is not None:
            struct.pack_into("<I", symbols, cursor + at, remap(struct.unpack_from("<I", symbols, cursor + at)[0]))


def forward_first(data):
    """Swap the writer's complete `pair` and its forward reference, which follows it, and remap
    every reference to either, so that the forward reference comes first, as lld's does."""
    pdb = MsfFile(data)
    tpi = bytearray(pdb.read(TPI_STREAM))
    header, begin = struct.unpack_from("<II", tpi, 4)
    hash_stream, buckets = struct.unpack_from("<H", tpi, 20)[0], struct.unpack_from("<I", tpi, 28)[0]
    values_at = struct.unpack_from("<i", tpi, 32)[0]
    listing = list(symbol_records(tpi, header))
    if {kind for _, _, kind in listing} - {LF_FIELDLIST, LF_STRUCTURE, LF_ARGLIST, LF_PROCEDURE}:
        raise ValueError("unexpected type records")
    pairs = [index for index, (cursor, _, kind) in enumerate(listing)
        if kind == LF_STRUCTURE and tpi[cursor + 22:tpi.index(b"\0", cursor + 22)] == b"pair"]
    if len(pairs) != 2 or pairs[1] != pairs[0] + 1:
        raise ValueError(f"pair records at {pairs}")
    (complete, length, _), (forward, forward_length, _) = listing[pairs[0]], listing[pairs[1]]
    if length != forward_length or struct.unpack_from("<H", tpi, complete + 6)[0] & 0x80 \
            or not struct.unpack_from("<H", tpi, forward + 6)[0] & 0x80:
        raise ValueError("pair records are not a complete type followed by its forward reference")
    first, second = begin + pairs[0], begin + pairs[1]

    def remap(index):
        return {first: second, second: first}.get(index, index)

    tpi[complete:forward + 2 + length] = tpi[forward:forward + 2 + length] + tpi[complete:complete + 2 + length]
    hashes = bytearray(pdb.read(hash_stream))
    changed = []
    for index, (cursor, length, kind) in enumerate(listing):
        if kind == LF_ARGLIST:
            count = struct.unpack_from("<I", tpi, cursor + 4)[0]
            for slot in range(cursor + 8, cursor + 8 + 4 * count, 4):
                struct.pack_into("<I", tpi, slot, remap(struct.unpack_from("<I", tpi, slot)[0]))
            changed.append(index)
        elif kind == LF_PROCEDURE:
            for slot in (cursor + 4, cursor + 12):
                if remap(struct.unpack_from("<I", tpi, slot)[0]) != struct.unpack_from("<I", tpi, slot)[0]:
                    raise ValueError("a procedure returns pair")
    for index in changed:
        cursor, length, _ = listing[index]
        crc = ~zlib.crc32(bytes(tpi[cursor:cursor + 2 + length]), 0xFFFFFFFF) & 0xFFFFFFFF
        struct.pack_into("<I", hashes, values_at + 4 * index, crc % buckets)
    first_hash, second_hash = struct.unpack_from("<II", hashes, values_at + 4 * pairs[0])
    struct.pack_into("<II", hashes, values_at + 4 * pairs[0], second_hash, first_hash)
    pdb.write(TPI_STREAM, 0, bytes(tpi))
    pdb.write(hash_stream, 0, bytes(hashes))
    stream = module_stream(pdb)
    symbols = bytearray(pdb.read(stream))
    remap_symbols(symbols, 4, remap)
    pdb.write(stream, 0, bytes(symbols))
    dbi = pdb.read(DBI_STREAM)
    record_stream = struct.unpack_from("<H", dbi, 20)[0]
    records = bytearray(pdb.read(record_stream))
    remap_symbols(records, 0, remap)
    pdb.write(record_stream, 0, bytes(records))
    return bytes(pdb.data)


def line_input(lines_dump, image):
    """WriterPrototype's file and line records for lld's line table."""
    source = re.search(r"^(\S*indirect\.c) \(MD5: ([0-9A-F]+)\)$", lines_dump, re.MULTILINE)
    if source is None:
        raise ValueError("lld's line table names no indirect.c")
    output = [f"file MD5 {source.group(2).lower()} indirect.c"]
    for block in re.finditer(r"^\s*(\d+):([0-9A-F]+)-([0-9A-F]+), line/addr entries = \d+\n((?:\s+\d+ [0-9A-F]+ !.*\n)+)",
            lines_dump, re.MULTILINE):
        at = image.image_base + image.sections[int(block.group(1)) - 1]["address"]
        entries = [(int(number), int(offset, 16)) for number, offset in re.findall(r"(\d+) ([0-9A-F]+) !", block.group(4))]
        ends = [offset for _, offset in entries[1:]] + [int(block.group(3), 16)]
        output += [f"line {number} {at + start:x} {at + end:x} indirect.c" for (number, start), end in zip(entries, ends)]
    if len(output) < 2:
        raise ValueError("lld's line table has no lines")
    return output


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
    line_records = line_input(run([options.pdbutil, "dump", "-l", "lld.pdb"], cwd=work), image)
    for variant in VARIANTS:
        for name, extra in ((variant, []), (f"{variant}-lines", line_records)):
            text = writer_input(image, guid, age, procedures, data, publics, variant)
            (work / f"{name}.txt").write_text(text + "".join(f"{line}\n" for line in extra), encoding="utf-8")
            run([options.java, "-cp", str(Path(options.writer_classpath).resolve()), "WriterPrototype",
                f"{name}.txt", f"{name}.pdb", "indirect"], cwd=work)
            if variant in ("indirect", "both"):
                path = work / f"{name}.pdb"
                path.write_bytes(make_indirect(path.read_bytes(), len(FUNCTIONS)))
            pdbs[name] = work / f"{name}.pdb"
    (work / "none-fwd-first.pdb").write_bytes(forward_first((work / "none.pdb").read_bytes()))
    pdbs["none-fwd-first"] = work / "none-fwd-first.pdb"
    pair = complete_pair(run([options.pdbutil, "dump", "-types", "lld.pdb"], cwd=work))
    (work / "lld-value.pdb").write_bytes(by_value((work / "lld.pdb").read_bytes(), pair))
    pdbs["lld-value"] = work / "lld-value.pdb"
    for name, linker in (("lld-value-no-lines", False), ("lld-value-no-linker", True)):
        (work / f"{name}.pdb").write_bytes(hide_module_part((work / "lld-value.pdb").read_bytes(), linker))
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
