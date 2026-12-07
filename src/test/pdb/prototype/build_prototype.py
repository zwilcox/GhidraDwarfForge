#!/usr/bin/env python3
"""Build the #262 PDB prototype on Linux.

For each target this builds a freestanding PE fixture with clang and lld-link
and keeps the compiler's reference PDB. It then authors PDBs whose line records
point at fixture.dbg.c, a synthetic source file copied from synthetic.c,
instead of fixture.c:

- through `llvm-pdbutil pdb2yaml` and `yaml2pdb`, which drop the section
  contributions, section map, section headers, publics and globals;
- by patching the reference PDB in place: line numbers, the file checksum and
  the recorded file name change, and every stream keeps its size. The /names
  hash table is not updated, so lookups of a file by name are not exercised;
- by rewriting scale's variables in lld's and the writer's PDBs as S_REGREL32
  records, in place, to see which arrangements of them cdb shows.

Copies of the PE carry no debug directory or an NB10 record, so a Windows
runner can check how WinDbg matches each kind of image.

The output is a test prototype. Nothing here ships in the extension.
"""

import argparse
import hashlib
import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TARGETS = {"x64": "x86_64-pc-windows-msvc", "arm64": "aarch64-pc-windows-msvc"}
NB10_SIGNATURE = 0x5EEDC0DE
NB10_AGE = 1
BREAK_FUNCTION = "scale"
# A PDB name other than the module's, recorded in the CodeView record of the renamed images.
RENAMED_PDB = "renamed.pdb"
BREAK_FIXTURE_LINE = 7
CODEVIEW = 2
DEBUG_DIRECTORY = 6
MARKER = re.compile(r"/\* fixture\.c:(\d+) \*/")
MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
PDB_STREAM = 1
DBI_STREAM = 3
DEBUG_S_LINES = 0xF2
DEBUG_S_FILECHKSMS = 0xF4
CHECKSUM_MD5 = 1
# A long build directory leaves room to record any shorter source path in place.
BUILD_DIRECTORY = "build-with-room-to-record-a-shorter-source-path-in-place"
# Recorded in place of the source path; the Windows job writes the real path over it.
PLACEHOLDER_PREFIX = "FORGE-RUNTIME-SOURCE-PATH-"


def run(command, cwd=None, output=None, check=True):
    result = subprocess.run([str(part) for part in command], cwd=cwd, check=check,
        capture_output=True, text=True)
    if output is not None:
        Path(output).write_text(result.stdout + result.stderr, encoding="utf-8")
    return result.stdout


class PeImage:
    """The few PE header fields the prototype reads or rewrites."""

    def __init__(self, data):
        self.data = bytearray(data)
        header = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[header:header + 4] != b"PE\0\0":
            raise ValueError("not a PE image")
        self.machine, count = struct.unpack_from("<HH", self.data, header + 4)
        optional_size = struct.unpack_from("<H", self.data, header + 20)[0]
        optional = header + 24
        magic = struct.unpack_from("<H", self.data, optional)[0]
        if magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", self.data, optional + 24)[0]
            directories = optional + 112
        elif magic == 0x10B:
            self.image_base = struct.unpack_from("<I", self.data, optional + 28)[0]
            directories = optional + 96
        else:
            raise ValueError(f"unknown optional header magic 0x{magic:x}")
        self.debug_entry = directories + DEBUG_DIRECTORY * 8
        self.sections = []
        offset = optional + optional_size
        for _ in range(count):
            name = bytes(self.data[offset:offset + 8]).rstrip(b"\0").decode("ascii")
            virtual_size, address, raw_size, raw_pointer = struct.unpack_from("<IIII", self.data, offset + 8)
            self.sections.append({"name": name, "address": address, "virtual_size": virtual_size,
                "raw_size": raw_size, "raw_pointer": raw_pointer, "header": bytes(self.data[offset:offset + 40])})
            offset += 40

    def file_offset(self, rva):
        for section in self.sections:
            if section["address"] <= rva < section["address"] + max(section["virtual_size"], section["raw_size"]):
                return section["raw_pointer"] + rva - section["address"]
        raise ValueError(f"RVA 0x{rva:x} is outside every section")

    def codeview(self):
        """Return (directory entry offset, record file offset, record size)."""
        address, size = struct.unpack_from("<II", self.data, self.debug_entry)
        if address == 0:
            raise ValueError("image has no debug directory")
        start = self.file_offset(address)
        for entry in range(start, start + size, 28):
            kind, data_size, _, pointer = struct.unpack_from("<IIII", self.data, entry + 12)
            if kind == CODEVIEW:
                return entry, pointer, data_size
        raise ValueError("image has no CodeView debug record")

    def rsds(self):
        _, pointer, size = self.codeview()
        record = bytes(self.data[pointer:pointer + size])
        if record[:4] != b"RSDS":
            raise ValueError("CodeView record is not RSDS")
        guid = record[4:20]
        age = struct.unpack_from("<I", record, 20)[0]
        path = record[24:].split(b"\0", 1)[0].decode("utf-8")
        return guid, age, path

    def without_debug_directory(self):
        copy = PeImage(self.data)
        struct.pack_into("<II", copy.data, copy.debug_entry, 0, 0)
        return copy

    def with_nb10(self, signature, age):
        copy = PeImage(self.data)
        entry, pointer, size = copy.codeview()
        _, _, path = copy.rsds()
        record = b"NB10" + struct.pack("<III", 0, signature, age) + path.encode("utf-8") + b"\0"
        if len(record) > size:
            raise ValueError("NB10 record does not fit in the RSDS record's space")
        copy.data[pointer:pointer + size] = record + bytes(size - len(record))
        struct.pack_into("<I", copy.data, entry + 16, len(record))
        return copy

    def with_pdb_path(self, path):
        """Record another PDB path in the existing RSDS or NB10 record."""
        copy = PeImage(self.data)
        entry, pointer, size = copy.codeview()
        fixed = {b"RSDS": 24, b"NB10": 16}[bytes(copy.data[pointer:pointer + 4])]
        record = bytes(copy.data[pointer:pointer + fixed]) + path.encode("utf-8") + b"\0"
        if len(record) > size:
            raise ValueError("the PDB path does not fit in the CodeView record's space")
        copy.data[pointer:pointer + size] = record + bytes(size - len(record))
        struct.pack_into("<I", copy.data, entry + 16, len(record))
        return copy


class MsfFile:
    """An MSF 7.00 file whose streams are patched in place, without resizing."""

    def __init__(self, data):
        self.data = bytearray(data)
        if bytes(self.data[:32]) != MSF_MAGIC:
            raise ValueError("not an MSF 7.00 file")
        self.block_size, _, _, directory_bytes, _, map_block = struct.unpack_from("<IIIIII", self.data, 32)
        directory_blocks = -(-directory_bytes // self.block_size)
        blocks = struct.unpack_from(f"<{directory_blocks}I", self.data, map_block * self.block_size)
        directory = b"".join(self.block(index) for index in blocks)[:directory_bytes]
        count = struct.unpack_from("<I", directory)[0]
        sizes = struct.unpack_from(f"<{count}I", directory, 4)
        cursor = 4 + 4 * count
        self.streams = []
        for size in sizes:
            size = 0 if size == 0xFFFFFFFF else size
            used = -(-size // self.block_size)
            self.streams.append((size, struct.unpack_from(f"<{used}I", directory, cursor)))
            cursor += 4 * used

    def block(self, index):
        return bytes(self.data[index * self.block_size:(index + 1) * self.block_size])

    def read(self, stream):
        size, blocks = self.streams[stream]
        return b"".join(self.block(index) for index in blocks)[:size]

    def write(self, stream, offset, value):
        size, blocks = self.streams[stream]
        if offset + len(value) > size:
            raise ValueError("patch would grow the stream")
        for position, byte in enumerate(value, offset):
            block = blocks[position // self.block_size]
            self.data[block * self.block_size + position % self.block_size] = byte


def fixture_module(pdb):
    """Return (stream, C13 offset, C13 bytes) for the module with line records."""
    dbi = pdb.read(DBI_STREAM)
    module_bytes = struct.unpack_from("<i", dbi, 24)[0]
    cursor, end = 64, 64 + module_bytes
    found = []
    while cursor < end:
        stream, symbols, c11, c13 = struct.unpack_from("<HIII", dbi, cursor + 34)
        if c13:
            found.append((stream, symbols + c11, c13))
        names = dbi.index(b"\0", dbi.index(b"\0", cursor + 64) + 1) + 1
        cursor = (names + 3) & ~3
    if len(found) != 1:
        raise ValueError(f"expected one module with line records, found {len(found)}")
    return found[0]


def rename_source(pdb, old, new):
    """Replace every whole occurrence of one recorded string with a string no longer than it."""
    if len(new.encode("utf-8")) > len(old.encode("utf-8")):
        raise ValueError(f"{new!r} is longer than the recorded {old!r}")
    needle = old.encode("utf-8") + b"\0"
    replacement = new.encode("utf-8") + b"\0"
    replacement += bytes(len(needle) - len(replacement))
    renamed = 0
    for index in range(len(pdb.streams)):
        content = pdb.read(index)
        start = content.find(needle)
        while start >= 0:
            if start == 0 or content[start - 1] == 0:
                pdb.write(index, start, replacement)
                renamed += 1
            start = content.find(needle, start + 1)
    if renamed < 2:
        raise ValueError(f"renamed {old!r} in {renamed} places")
    return renamed


def patch_reference(reference, mapping, md5, original_name, source_name, signature=None, invert_guid=False):
    """Point the reference PDB's line records at the synthetic source, in place."""
    pdb = MsfFile(reference)
    stream, symbols, c13 = fixture_module(pdb)
    module = pdb.read(stream)
    cursor, end = symbols, symbols + c13
    lines = checksums = 0
    while cursor < end:
        kind, length = struct.unpack_from("<II", module, cursor)
        body, after = cursor + 8, cursor + 8 + length
        if kind == DEBUG_S_LINES:
            has_columns = struct.unpack_from("<H", module, body + 6)[0] & 1
            block = body + 12
            while block < after:
                _, count, size = struct.unpack_from("<III", module, block)
                for entry in range(block + 12, block + 12 + 8 * count, 8):
                    flags = struct.unpack_from("<I", module, entry + 4)[0]
                    original = flags & 0xFFFFFF
                    if original not in mapping:
                        raise ValueError(f"no synthetic line stands for fixture.c:{original}")
                    pdb.write(stream, entry + 4, struct.pack("<I", (flags & ~0xFFFFFF) | mapping[original]))
                    lines += 1
                if has_columns:
                    raise ValueError("column records are not expected")
                block += size
        elif kind == DEBUG_S_FILECHKSMS:
            entry = body
            while entry < after:
                size, checksum_kind = struct.unpack_from("<BB", module, entry + 4)
                if checksum_kind != CHECKSUM_MD5 or size != len(md5):
                    raise ValueError("expected an MD5 file checksum")
                pdb.write(stream, entry + 6, md5)
                checksums += 1
                entry = (entry + 6 + size + 3) & ~3
        cursor = (after + 3) & ~3
    if lines == 0 or checksums != 1:
        raise ValueError(f"patched {lines} line entries and {checksums} checksums")
    rename_source(pdb, original_name, source_name)
    if signature is not None:
        pdb.write(PDB_STREAM, 4, struct.pack("<I", signature))
    if invert_guid:
        guid = pdb.read(PDB_STREAM)[12:28]
        pdb.write(PDB_STREAM, 12, bytes(byte ^ 0xFF for byte in guid))
    return bytes(pdb.data)


S_END = 0x0006
S_FRAMEPROC = 0x1012
S_REGREL32 = 0x1111
S_LPROC32 = 0x110F
S_GPROC32 = 0x1110
S_LOCAL = 0x113E
S_DEFRANGE_FRAMEPOINTER_REL = 0x1142
S_DEFRANGE_REGISTER_REL = 0x1145
CV_LOCAL_IS_PARAMETER = 1
# The CodeView register for each frame base S_FRAMEPROC encodes: 1 is the stack pointer and
# 2 the frame pointer. Only x64 locations are measured from a frame base.
FRAME_BASE_REGISTERS = {0x8664: {1: 335, 2: 334}}


def register_relative_variant(data, machine, convert, first=None):
    """Rewrite BREAK_FUNCTION's variables in the fixture module, in place.

    Each variable named in convert that is an S_LOCAL with one range becomes an
    S_REGREL32 at the same offset from the same register, padded with zeros to the
    bytes the two records held. The variable named first then moves ahead of the
    others. No other record moves, so every offset that points into the module holds.
    """
    pdb = MsfFile(data)
    stream, end, _ = fixture_module(pdb)
    module = pdb.read(stream)
    cursor, inside, frame, variables = 4, False, None, []
    while cursor < end:
        length, kind = struct.unpack_from("<HH", module, cursor)
        after = cursor + 2 + length
        if kind in (S_GPROC32, S_LPROC32):
            name = module[cursor + 39:module.index(b"\0", cursor + 39)].decode("utf-8")
            inside = name == BREAK_FUNCTION
        elif inside and kind == S_FRAMEPROC:
            frame = struct.unpack_from("<I", module, cursor + 26)[0]
        elif inside and kind == S_LOCAL:
            following, related = struct.unpack_from("<HH", module, after)
            stop = after + 2 + following
            variable_type, flags = struct.unpack_from("<IH", module, cursor + 4)
            name = module[cursor + 10:module.index(b"\0", cursor + 10)].decode("utf-8")
            if related == S_DEFRANGE_FRAMEPOINTER_REL:
                shift = 16 if flags & CV_LOCAL_IS_PARAMETER else 14
                register = FRAME_BASE_REGISTERS[machine][(frame >> shift) & 3]
                offset = struct.unpack_from("<i", module, after + 4)[0]
            elif related == S_DEFRANGE_REGISTER_REL:
                register, _, offset = struct.unpack_from("<HHi", module, after + 4)
            else:
                raise ValueError(f"{name} has range record 0x{related:04x}")
            variables.append((cursor, stop, name, (offset, variable_type, register)))
            after = stop
        elif inside and kind == S_REGREL32:
            name = module[cursor + 14:module.index(b"\0", cursor + 14)].decode("utf-8")
            variables.append((cursor, after, name, None))
        elif inside and kind == S_END:
            break
        elif inside:
            raise ValueError(f"unexpected record 0x{kind:04x} in {BREAK_FUNCTION}")
        cursor = after
    names = [name for _, _, name, _ in variables]
    if not set(convert) | {first} - {None} <= set(names):
        raise ValueError(f"{BREAK_FUNCTION} has {names}, not {sorted(convert)} and {first}")
    if any(stop != start for (_, stop, _, _), (start, _, _, _) in zip(variables, variables[1:])):
        raise ValueError(f"{BREAK_FUNCTION}'s variables are not consecutive records")
    records = []
    for start, stop, name, location in variables:
        record = module[start:stop]
        if name in convert and location is not None:
            fields = struct.pack("<iIH", *location) + name.encode("utf-8") + b"\0"
            record = struct.pack("<HH", stop - start - 2, S_REGREL32) + fields
            if len(record) > stop - start:
                raise ValueError(f"no room for {name}'s S_REGREL32")
            record += bytes(stop - start - len(record))
        records.append((name, record))
    records.sort(key=lambda item: item[0] != first)
    pdb.write(stream, variables[0][0], b"".join(record for _, record in records))
    return bytes(pdb.data)


SYMBOL_RECORD = re.compile(r"^\s*\d+ \| (?P<kind>S_[A-Z0-9_]+) \[size = \d+\] `(?P<name>[^`]*)`\n(?P<detail>[^\n]*)",
    re.MULTILINE)
RECORD_ADDRESS = re.compile(r"addr = (?P<section>\d+):(?P<offset>\d+)")
# Any record of a module's symbol dump, with all its detail lines.
MODULE_RECORD = re.compile(r"^ *\d+ \| (?P<kind>S_[A-Z0-9_]+) \[size = \d+\](?: `(?P<name>[^`]*)`)?\n"
    r"(?P<detail>(?: {6,}(?!\d+ \| )\S[^\n]*\n?)*)", re.MULTILINE)
DEFRANGE = re.compile(r"range = \[(?P<section>\d+):(?P<offset>\d+),\+(?P<length>\d+)\)")
# S_FRAMEPROC's frame registers, as the writer's frame bases.
FRAME_BASES = {"RSP": "STACK_POINTER", "RBP": "FRAME_POINTER", "R13": "BASE_POINTER", "ARM64_NOREG": "NONE",
    "NONE": "NONE"}
# The writer's register, Ghidra's canonical name and its width in bits, for each register lld
# measures a register-relative location from.
REGISTER_RELATIVE_BASES = {"ARM64_SP": ("sp", 64)}
# The procedure whose variables the prototype gives the writer as offsets from the stack
# pointer over the whole procedure, so that the writer writes them as S_REGREL32, parameters
# first, as MSVC does. On x64, lld measures them from the frame base, which S_FRAMEPROC names
# as RSP after the prologue; on ARM64, from ARM64_SP. The breakpoint is past the prologue, so
# the variables' addresses are the same there.
WHOLE_FUNCTION_PROCEDURE = BREAK_FUNCTION
# The frame bases from which a frame-relative offset in WHOLE_FUNCTION_PROCEDURE becomes
# register-relative: the writer's register, Ghidra's canonical name, and its width in bits.
WHOLE_FUNCTION_BASES = {"RSP": ("RSP", 64)}
MODULE_HEADER = re.compile(r"^\s*Mod \d+ \| `(?P<name>[^`]*)`:", re.MULTILINE)
WRITER_NAMES = ["entry", "scale", "global_counter"]
# What dv shows for scale's variables at the breakpoint: their types, names and the one known value.
WRITER_LOCALS = ["struct point * p = 0x", "int factor = 0n5", "int total = "]
# What cdb shows for the writer's types: x's signatures, which it builds from the parameters'
# records, and dt's layout of struct point.
WRITER_SIGNATURES = {"entry": "(void)", "scale": "(struct point *, int)"}
WRITER_LAYOUT = ["+0x000 x : Int4B", "+0x004 y : Int4B", "+0x008 next : Ptr64 point"]


def writer_input(image, guid, age, symbols, globals_dump, publics, lines, mapping, md5):
    """Describe the fixture for WriterPrototype.java from llvm-pdbutil dumps of lld's PDB.

    The symbol dumps print section numbers and offsets in decimal. WriterPrototype supplies
    the types, from fixture.c. Each procedure's frame and variables follow it; a variable's
    frame-relative and register-relative locations follow the variable, and the locations of
    WHOLE_FUNCTION_PROCEDURE's variables are relative to the stack pointer over the procedure.
    The lines are lld's line ranges, renumbered for the synthetic source and recorded under
    its leaf name with its MD5, as the export contract has it.
    """
    def address(detail):
        match = RECORD_ADDRESS.search(detail)
        section = image.sections[int(match.group("section")) - 1]
        return image.image_base + section["address"] + int(match.group("offset"))

    output = [f"identity {guid.hex()} {age} {int.from_bytes(guid[:4], 'little')}", f"machine {image.machine}",
        f"base {image.image_base:x}"]
    output += [f"section {section['header'].hex()} {section['address']} {section['virtual_size']}"
        for section in image.sections]
    output.append("module C fixture.obj")
    modules = list(MODULE_HEADER.finditer(symbols))
    procedure = base = local_base = parameter_base = None
    for index, module in enumerate(modules):
        if not module.group("name").endswith("fixture.obj"):
            continue
        end = modules[index + 1].start() if index + 1 < len(modules) else len(symbols)
        for record in MODULE_RECORD.finditer(symbols, module.end(), end):
            kind, detail = record.group("kind"), record.group("detail")
            if kind in ("S_GPROC32", "S_LPROC32"):
                size = int(re.search(r"code size = (\d+)", detail).group(1))
                global_ = int(kind == "S_GPROC32")
                procedure = (record.group("name"), address(detail), address(detail) + size)
                output.append(f"procedure {global_} {address(detail):x} {size} {record.group('name')}")
            elif kind == "S_FRAMEPROC":
                frame = re.search(r"size = (\d+),.*?callee saved registers = (\d+).*?local fp reg = (\w+), "
                    r"param fp reg = (\w+)", detail, re.DOTALL)
                local_base, parameter_base = frame.group(3), frame.group(4)
                output.append(f"frame {frame.group(1)} {frame.group(2)} {FRAME_BASES[frame.group(3)]} "
                    f"{FRAME_BASES[frame.group(4)]}")
            elif kind == "S_LOCAL":
                local = re.search(r"type=0x[0-9A-F]+ \(([^)]*)\), flags = (.*)", detail)
                output.append(f"local {int('param' in local.group(2))} {local.group(1)} {record.group('name')}")
                base = parameter_base if "param" in local.group(2) else local_base
            elif kind == "S_DEFRANGE_FRAMEPOINTER_REL":
                if "gaps = []" not in detail:
                    raise ValueError(f"unexpected gaps in {detail}")
                span = DEFRANGE.search(detail)
                start = (image.image_base + image.sections[int(span.group("section")) - 1]["address"]
                    + int(span.group("offset")))
                offset = int(re.search(r"offset = (-?\d+)", detail).group(1))
                if procedure[0] == WHOLE_FUNCTION_PROCEDURE and base in WHOLE_FUNCTION_BASES:
                    name, bits = WHOLE_FUNCTION_BASES[base]
                    output.append(f"regrel {name} {bits} {offset} {procedure[1]:x} {procedure[2]:x}")
                else:
                    output.append(f"framerel {offset} {start:x} {start + int(span.group('length')):x}")
            elif kind == "S_DEFRANGE_REGISTER_REL":
                relative = re.search(r"register = (\w+), offset = (-?\d+), offset in parent = (\d+)", detail)
                if "gaps = []" not in detail or relative.group(3) != "0":
                    raise ValueError(f"unexpected gaps or pieces in {detail}")
                name, bits = REGISTER_RELATIVE_BASES[relative.group(1)]
                span = DEFRANGE.search(detail)
                start = (image.image_base + image.sections[int(span.group("section")) - 1]["address"]
                    + int(span.group("offset")))
                end = start + int(span.group("length"))
                if procedure[0] == WHOLE_FUNCTION_PROCEDURE:
                    start, end = procedure[1], procedure[2]
                output.append(f"regrel {name} {bits} {relative.group(2)} {start:x} {end:x}")
    for record in SYMBOL_RECORD.finditer(globals_dump):
        if record.group("kind") in ("S_GDATA32", "S_LDATA32"):
            global_ = int(record.group("kind") == "S_GDATA32")
            output.append(f"data {global_} {address(record.group('detail')):x} {record.group('name')}")
    for record in SYMBOL_RECORD.finditer(publics):
        if record.group("kind") == "S_PUB32":
            function = int("function" in record.group("detail").split("addr =")[0])
            output.append(f"public {function} {address(record.group('detail')):x} {record.group('name')}")
    output.append(f"file MD5 {md5.hex()} fixture.dbg.c")
    for section, start, end, number in lines:
        at = image.image_base + image.sections[section - 1]["address"]
        output.append(f"line {mapping[number]} {at + start:x} {at + end:x} fixture.dbg.c")
    described = {line.rsplit(" ", 1)[-1] for line in output if line.startswith(("procedure", "data"))}
    if not set(WRITER_NAMES) <= described:
        raise ValueError(f"the writer input lacks {sorted(set(WRITER_NAMES) - described)}")
    return "\n".join(output) + "\n"


def guid_text(raw):
    first, second, third = struct.unpack_from("<IHH", raw)
    rest = raw[8:].hex().upper()
    return f"{{{first:08X}-{second:04X}-{third:04X}-{rest[:4]}-{rest[4:]}}}"


def synthetic_lines(text):
    lines = {}
    for number, line in enumerate(text.splitlines(), 1):
        match = MARKER.search(line)
        if match:
            lines[int(match.group(1))] = number
    return lines


def code_text(line):
    return MARKER.sub("", line).strip()


def line_ranges(dump):
    """Parse `llvm-pdbutil dump -l` into (section, start, end, line): each entry runs to the next or to its block's end."""
    ranges = []
    for block in re.finditer(r"^\s+([0-9A-F]{4}):([0-9A-F]{8})-([0-9A-F]{8}), line/addr entries = \d+\n((?:\s+(?:\d+ [0-9A-F]{8} ! *)+\n)+)",
            dump, re.MULTILINE):
        entries = [(int(offset, 16), int(number)) for number, offset in re.findall(r"(\d+) ([0-9A-F]{8}) !", block.group(4))]
        ends = [offset for offset, _ in entries[1:]] + [int(block.group(3), 16)]
        ranges += [(int(block.group(1), 16), offset, end, number) for (offset, number), end in zip(entries, ends)]
    return ranges


def line_table(dump):
    """Parse `llvm-pdbutil dump -l` into (section, offset, line) triples."""
    entries = []
    section = None
    for line in dump.splitlines():
        block = re.match(r"\s+([0-9A-F]{4}):[0-9A-F]{8}-[0-9A-F]{8}, line/addr entries", line)
        if block:
            section = int(block.group(1), 16)
            continue
        for number, offset in re.findall(r"(\d+) ([0-9A-F]{8}) !", line):
            entries.append((section, int(offset, 16), int(number)))
    return entries


def author_yaml(reference, source_path, synthetic_path, mapping, checksum, signature=None, guid=None):
    if reference.count(source_path) < 3:
        raise ValueError("reference YAML does not name the fixture source where expected")
    text = reference.replace(source_path, synthetic_path)

    def remap(match):
        original = int(match.group(2))
        if original not in mapping:
            raise ValueError(f"no synthetic line stands for fixture.c:{original}")
        return f"{match.group(1)}{mapping[original]}"

    text, lines = re.subn(r"(LineStart:\s+)(\d+)", remap, text)
    text, sums = re.subn(r"(Kind:\s+)MD5(\s+Checksum:\s+)[0-9A-F]+", rf"\g<1>SHA256\g<2>{checksum}", text)
    if lines == 0 or sums != 1:
        raise ValueError(f"unexpected YAML shape: {lines} line entries, {sums} checksums")
    if signature is not None:
        text, count = re.subn(r"(PdbStream:\n(?:  .*\n)*?  Signature:\s+)\d+", rf"\g<1>{signature}", text)
        if count != 1:
            raise ValueError("PDB stream signature not found")
    if guid is not None:
        text, count = re.subn(r"(PdbStream:\n(?:  .*\n)*?  Guid:\s+)'\{[0-9A-F-]+\}'", rf"\g<1>'{guid}'", text)
        if count != 1:
            raise ValueError("PDB stream GUID not found")
    return text


def build(arch, tools, out):
    build_dir = out / BUILD_DIRECTORY
    build_dir.mkdir(parents=True)
    shutil.copy2(HERE / "fixture.c", build_dir / "fixture.c")
    run([tools.clang, f"--target={TARGETS[arch]}", "-O0", "-g", "-gcodeview", "-ffreestanding",
        "-fno-stack-protector", "-c", "fixture.c", "-o", "fixture.obj"], cwd=build_dir)
    run([tools.lld_link, "/entry:entry", "/subsystem:console", "/nodefaultlib", "/debug", "/Brepro",
        "/pdb:reference.pdb", "/pdbaltpath:fixture.pdb", "/out:fixture.exe", "fixture.obj"], cwd=build_dir)

    matched = PeImage((build_dir / "fixture.exe").read_bytes())
    guid, age, recorded = matched.rsds()
    nb10 = matched.with_nb10(NB10_SIGNATURE, NB10_AGE)
    variants = {"matched": matched, "bare": matched.without_debug_directory(), "nb10": nb10,
        "matched-renamed": matched.with_pdb_path(RENAMED_PDB), "nb10-renamed": nb10.with_pdb_path(RENAMED_PDB)}

    sources = out / "sources"
    for name in ("reference", "synthetic", "synthetic-modified"):
        (sources / name).mkdir(parents=True)
    shutil.copy2(HERE / "fixture.c", sources / "reference" / "fixture.c")
    # The repository copy is synthetic.c because .gitignore excludes *.dbg.c outputs.
    synthetic = (HERE / "synthetic.c").read_text(encoding="utf-8")
    (sources / "synthetic" / "fixture.dbg.c").write_text(synthetic, encoding="utf-8", newline="\n")
    modified = synthetic.replace("Synthetic source for the PDB prototype", "Edited synthetic source for the PDB prototype", 1)
    if modified == synthetic or modified.count("\n") != synthetic.count("\n"):
        raise ValueError("the modified source must differ without moving any line")
    (sources / "synthetic-modified" / "fixture.dbg.c").write_text(modified, encoding="utf-8", newline="\n")
    mapping = synthetic_lines(synthetic)
    sha256 = hashlib.sha256(synthetic.encode("utf-8")).hexdigest().upper()
    md5 = hashlib.md5(synthetic.encode("utf-8")).digest()

    reference_yaml = run([tools.pdbutil, "pdb2yaml", "-all", "reference.pdb"], cwd=build_dir,
        output=build_dir / "reference.yaml")
    table = re.search(r"StringTable:\n((?:  - .*\n)+)", reference_yaml)
    names = re.findall(r"  - '(.*)'", table.group(1)) if table else []
    fixture_paths = [name for name in names if name.endswith(f"/{BUILD_DIRECTORY}/fixture.c")]
    if len(fixture_paths) != 1:
        raise ValueError(f"expected one fixture.c path in the string table, found {names}")
    source_path = fixture_paths[0]
    synthetic_path = str((sources / "synthetic" / "fixture.dbg.c").resolve())
    yaml_text = author_yaml(reference_yaml, source_path, synthetic_path, mapping, sha256)
    (build_dir / "yaml.yaml").write_text(yaml_text, encoding="utf-8")
    run([tools.pdbutil, "yaml2pdb", "-pdb=yaml.pdb", "yaml.yaml"], cwd=build_dir)

    reference = (build_dir / "reference.pdb").read_bytes()
    placeholder = PLACEHOLDER_PREFIX.ljust(len(source_path.encode("utf-8")), "_")
    authored = {
        "patched": patch_reference(reference, mapping, md5, source_path, synthetic_path),
        "patched-placeholder": patch_reference(reference, mapping, md5, source_path, placeholder),
        "patched-relative": patch_reference(reference, mapping, md5, source_path, "fixture.dbg.c"),
        "patched-nb10": patch_reference(reference, mapping, md5, source_path, synthetic_path,
            signature=NB10_SIGNATURE),
        "patched-wrong-guid": patch_reference(reference, mapping, md5, source_path, synthetic_path,
            invert_guid=True),
    }
    for name, data in authored.items():
        (build_dir / f"{name}.pdb").write_bytes(data)
    pdbs = {name: build_dir / f"{name}.pdb" for name in ("reference", "yaml", *authored)}
    reference_dump = run([tools.pdbutil, "dump", "-l", "reference.pdb"], cwd=build_dir)
    if tools.writer_classpath:
        dumps = [run([tools.pdbutil, "dump", option, "reference.pdb"], cwd=build_dir)
            for option in ("-symbols", "-globals", "-publics")]
        (build_dir / "forge.txt").write_text(writer_input(matched, guid, age, *dumps, line_ranges(reference_dump),
            mapping, md5), encoding="utf-8")
        run([tools.java, "-cp", str(Path(tools.writer_classpath).resolve()), "WriterPrototype", "forge.txt",
            "forge.pdb"], cwd=build_dir)
        pdbs["forge"] = build_dir / "forge.pdb"
    # How cdb reads S_REGREL32 records beside S_LOCAL ones: lld's PDB with variables rewritten.
    register_relative = {"regrel-lld-total": ("total",), "regrel-lld-all": ("p", "factor", "total"),
        "regrel-lld-total-first": ("total",)}
    for name, convert in register_relative.items():
        first = "total" if name.endswith("-first") else None
        (build_dir / f"{name}.pdb").write_bytes(register_relative_variant(pdbs["patched"].read_bytes(),
            matched.machine, convert, first))
        pdbs[name] = build_dir / f"{name}.pdb"
    for name in pdbs:
        run([tools.pdbutil, "dump", "-summary", "-streams", "-modules", "-files", "-symbols", "-l",
            "-section-contribs", "-publics", "-globals", f"{name}.pdb"], cwd=build_dir,
            output=build_dir / f"{name}.dump.txt", check=False)

    reference_lines = line_table(reference_dump)
    if [(section, start, number) for section, start, _, number in line_ranges(reference_dump)] != reference_lines:
        raise ValueError("the line ranges do not cover the reference's line entries")
    expected = [(section, offset, mapping[line]) for section, offset, line in reference_lines]
    recorded_names = {name: "fixture.dbg.c" for name in ("yaml", *authored, *(["forge"] if "forge" in pdbs else []))}
    recorded_names["patched-placeholder"] = placeholder
    for name, recorded_name in recorded_names.items():
        dump = run([tools.pdbutil, "dump", "-l", f"{name}.pdb"], cwd=build_dir)
        if line_table(dump) != expected or recorded_name not in dump:
            raise ValueError(f"{name}.pdb line records do not name {recorded_name} at the remapped lines")
    breaks = [(section, offset) for section, offset, line in reference_lines if line == BREAK_FIXTURE_LINE]
    if len(breaks) != 1:
        raise ValueError(f"fixture.c:{BREAK_FIXTURE_LINE} maps to {breaks}")
    section, offset = breaks[0]
    break_rva = matched.sections[section - 1]["address"] + offset
    synthetic_line = mapping[BREAK_FIXTURE_LINE]
    synthetic_text = code_text(synthetic.splitlines()[synthetic_line - 1])
    reference_text = (HERE / "fixture.c").read_text(encoding="utf-8").splitlines()[BREAK_FIXTURE_LINE - 1].strip()

    scenarios = []

    def scenario(name, image, pdb, source, reload, expect, question, symopt=None, required=False,
            record_runtime_path=False, pdb_name="fixture.pdb", module="fixture"):
        """A source of None places fixture.dbg.c beside the image and sets no source path.

        The debugger names a module after the PDB recorded in its CodeView record, so the
        renamed images load as module "renamed".
        """
        directory = out / "scenarios" / name
        directory.mkdir(parents=True)
        (directory / "fixture.exe").write_bytes(variants[image].data)
        shutil.copy2(pdbs[pdb], directory / pdb_name)
        if source is None:
            shutil.copy2(sources / "synthetic" / "fixture.dbg.c", directory / "fixture.dbg.c")
        scenarios.append({"name": name, "image": image, "pdb": pdb, "directory": f"scenarios/{name}",
            "sources": None if source is None else f"sources/{source}", "reload": reload, "symopt": symopt,
            "expect": expect, "required": required, "question": question,
            "record_runtime_path": record_runtime_path, "pdb_name": pdb_name, "module": module})

    reference_expect = {"file": "fixture.c", "line": BREAK_FIXTURE_LINE, "text": reference_text}
    synthetic_expect = {"file": "fixture.dbg.c", "line": synthetic_line, "text": synthetic_text}
    scenario("reference-control", "matched", "reference", "reference", "/f", reference_expect,
        "Control: the compiler's own PDB loads and shows fixture.c", required=True)
    scenario("patched-rsds", "matched", "patched", "synthetic", "/f", synthetic_expect,
        "A PDB matched by RSDS GUID and age shows the synthetic source line", required=True)
    scenario("yaml-rsds", "matched", "yaml", "synthetic", "/f", synthetic_expect,
        "A yaml2pdb PDB, which has no section contributions, publics or globals")
    scenario("patched-wrong-guid", "matched", "patched-wrong-guid", "synthetic", "/f", None,
        "Negative control: a PDB with a different GUID is not loaded as matched")
    scenario("checksum-mismatch", "matched", "patched", "synthetic-modified", "/f", synthetic_expect,
        "The synthetic source on disk differs from the recorded MD5")
    scenario("no-debug-directory", "bare", "patched", "synthetic", "/f", None,
        "An image with no debug directory, ordinary reload")
    scenario("no-debug-directory-forced", "bare", "patched", "synthetic", "/i", synthetic_expect,
        "An image with no debug directory, forced with .reload /i")
    scenario("no-debug-directory-load-anything", "bare", "patched", "synthetic", "/f", synthetic_expect,
        "An image with no debug directory, with SYMOPT_LOAD_ANYTHING (.symopt+0x40)", symopt="0x40")
    scenario("nb10-matched", "nb10", "patched-nb10", "synthetic", "/f", synthetic_expect,
        "An NB10 image with a PDB 7.0 carrying the same signature and age")
    scenario("nb10-wrong-signature", "nb10", "patched", "synthetic", "/f", None,
        "Negative control: an NB10 image with a PDB whose signature differs")
    scenario("rsds-recorded-name", "matched-renamed", "patched", "synthetic", "/f", synthetic_expect,
        f"The RSDS record names {RENAMED_PDB}, and only {RENAMED_PDB} is on the symbol path",
        pdb_name=RENAMED_PDB, module="renamed")
    scenario("rsds-module-name", "matched-renamed", "patched", "synthetic", "/f", None,
        f"The RSDS record names {RENAMED_PDB}, and only fixture.pdb is on the symbol path", module="renamed")
    scenario("nb10-recorded-name", "nb10-renamed", "patched-nb10", "synthetic", "/f", synthetic_expect,
        f"The NB10 record names {RENAMED_PDB}, and only {RENAMED_PDB} is on the symbol path",
        pdb_name=RENAMED_PDB, module="renamed")
    scenario("nb10-module-name", "nb10-renamed", "patched-nb10", "synthetic", "/f", None,
        f"The NB10 record names {RENAMED_PDB}, and only fixture.pdb is on the symbol path", module="renamed")
    scenario("source-beside-linux-path", "matched", "patched", None, "/f", synthetic_expect,
        "No source path: the PDB records the Linux build path, the source is beside the PDB")
    scenario("source-beside-relative-name", "matched", "patched-relative", None, "/f", synthetic_expect,
        "No source path: the PDB records only fixture.dbg.c, the source is beside the PDB")
    scenario("source-path-relative-name", "matched", "patched-relative", "synthetic", "/f", synthetic_expect,
        "The PDB records only fixture.dbg.c, and the source path names its directory")
    scenario("source-beside-recorded-windows-path", "matched", "patched-placeholder", None, "/f", synthetic_expect,
        "No source path: the PDB records the source's real Windows path", record_runtime_path=True)
    if "forge" in pdbs:
        scenario("forge-writer-names", "matched", "forge", "synthetic", "/f",
            {"names": WRITER_NAMES, "function": BREAK_FUNCTION, "signatures": WRITER_SIGNATURES,
                "layout": WRITER_LAYOUT},
            "The Java writer's PDB (#266, #268, #272): x lists the names with their signatures, ln, bp and k name "
            "scale, and dt shows struct point's layout",
            required=True)
        scenario("forge-writer-lines", "matched", "forge", "synthetic", "/f", dict(synthetic_expect, locals=WRITER_LOCALS),
            "The Java writer's PDB (#270, #272, #274): its line records place the breakpoint at the synthetic source "
            "line, and dv shows scale's parameters and local", required=True)

    register_relative_questions = {
        "regrel-lld-total": "lld's PDB with total as S_REGREL32 after its S_LOCAL parameters: dv shows "
            "scale's parameters and local",
        "regrel-lld-all": "lld's PDB with every variable of scale as S_REGREL32: dv shows scale's parameters "
            "and local",
        "regrel-lld-total-first": "lld's PDB with total as S_REGREL32 ahead of its S_LOCAL parameters: dv "
            "shows scale's parameters and local; x shows the signature cdb then builds",
    }
    for name in register_relative:
        scenario(name, "matched", name, "synthetic", "/f", dict(synthetic_expect, locals=WRITER_LOCALS),
            register_relative_questions[name])

    manifest = {
        "arch": arch, "target": TARGETS[arch], "machine": f"0x{matched.machine:04x}",
        "image_base": f"0x{matched.image_base:x}",
        "rsds": {"guid": guid_text(guid), "age": age, "path": recorded},
        "nb10": {"signature": f"0x{NB10_SIGNATURE:08x}", "age": NB10_AGE},
        "break": {"function": BREAK_FUNCTION, "rva": f"0x{break_rva:x}", "fixture_line": BREAK_FIXTURE_LINE,
            "synthetic_line": synthetic_line},
        "line_mapping": {str(key): value for key, value in sorted(mapping.items())},
        "recorded_source": synthetic_path,
        "runtime_path_placeholder": placeholder,
        "scenarios": scenarios,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--lld-link", dest="lld_link", default="lld-link")
    parser.add_argument("--pdbutil", default="llvm-pdbutil")
    parser.add_argument("--arch", action="append", choices=sorted(TARGETS))
    parser.add_argument("--writer-classpath", help="compiled ghidradwarfforge.pdb and WriterPrototype classes")
    parser.add_argument("--java", default="java")
    tools = parser.parse_args()
    if tools.out.exists():
        raise SystemExit(f"{tools.out} already exists")
    for arch in tools.arch or sorted(TARGETS):
        manifest = build(arch, tools, tools.out / arch)
        print(f"pdb-prototype {arch}: {len(manifest['scenarios'])} scenarios, break at "
            f"{manifest['break']['rva']} -> fixture.dbg.c:{manifest['break']['synthetic_line']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
