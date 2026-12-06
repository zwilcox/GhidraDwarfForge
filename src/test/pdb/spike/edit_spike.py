#!/usr/bin/env python3
"""Make the record-edited PDB copies for the #261 risk spike.

Each copy changes one thing in lld-link's PDB, as stops.json describes, and keeps the
GUID and age, so the image still matches it. Edits that change a record's size are
followed by every offset other streams hold into the edited stream: procedure parent,
end and next pointers, S_PROCREF offsets in the global symbol records, the module's
symbol size in the DBI stream, and the TPI offset index and hashes.
"""

import json
import pathlib
import shutil
import struct
import zlib

BLOCK_SIZE = 4096
MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"
TPI_STREAM = 2
DBI_STREAM = 3
DBI_HEADER = 64
MODULE_FIXED = 64
NEW_FPO_SLOT = 9
FPO_SLOT = 0
NIL_STREAM = 0xFFFF
DEBUG_S_FRAMEDATA = 0xF5
DEBUG_S_IGNORE = 0x80000000

S_END = 0x0006
S_FRAMEPROC = 0x1012
S_LOCAL = 0x113E
S_DEFRANGE_FIRST, S_DEFRANGE_LAST = 0x113F, 0x1145
S_DEFRANGE_REGISTER = 0x1141
S_PROCREF, S_LPROCREF = 0x1125, 0x1127
# Records whose parent, end and next fields are offsets into the module stream.
PROCEDURES = {0x1102, 0x110F, 0x1110, 0x1146, 0x1147, 0x1155, 0x1156}
SCOPES = {0x1103, 0x1104, 0x1132, 0x114D}
PROCEDURE_NAMES = {0x110F, 0x1110, 0x1146, 0x1147}

LF_STRUCTURE_KINDS = {0x1504, 0x1505}
# Class, structure, union, enum and interface records are hashed by name, so editing them keeps their hash.
NAME_HASHED = LF_STRUCTURE_KINDS | {0x1506, 0x1507, 0x1519}
LF_MFUNCTION = 0x1009
LF_FIELDLIST = 0x1203
LF_VBCLASS, LF_IVBCLASS = 0x1401, 0x1402


def read_msf(data):
    if not data.startswith(MSF_MAGIC):
        raise ValueError("not an MSF 7.00 file")
    block_size, _, _, directory_bytes, _, map_block = struct.unpack_from("<6I", data, 32)

    def block(index):
        return data[index * block_size:(index + 1) * block_size]

    directory_blocks = (directory_bytes + block_size - 1) // block_size
    pointers = struct.unpack_from(f"<{directory_blocks}I", block(map_block))
    directory = b"".join(block(index) for index in pointers)[:directory_bytes]
    count = struct.unpack_from("<I", directory)[0]
    sizes = struct.unpack_from(f"<{count}I", directory, 4)
    position, streams = 4 + 4 * count, []
    for size in sizes:
        size = 0 if size == 0xFFFFFFFF else size
        blocks = (size + block_size - 1) // block_size
        indices = struct.unpack_from(f"<{blocks}I", directory, position)
        position += 4 * blocks
        streams.append(bytearray(b"".join(block(index) for index in indices)[:size]))
    return streams


def write_msf(streams):
    """Lay the streams out after the superblock and the two free block maps."""
    blocks = [b""] * 3
    directory = struct.pack("<I", len(streams)) + b"".join(struct.pack("<I", len(stream)) for stream in streams)
    for stream in streams:
        for start in range(0, len(stream), BLOCK_SIZE):
            directory += struct.pack("<I", len(blocks))
            blocks.append(bytes(stream[start:start + BLOCK_SIZE]))
    directory_blocks = []
    for start in range(0, len(directory), BLOCK_SIZE):
        directory_blocks.append(len(blocks))
        blocks.append(directory[start:start + BLOCK_SIZE])
    map_block = len(blocks)
    blocks.append(b"".join(struct.pack("<I", index) for index in directory_blocks))
    if len(blocks) > BLOCK_SIZE * 8:
        raise ValueError("the spike writer keeps every block inside the first free block map interval")
    free = bytearray(b"\xff" * BLOCK_SIZE)
    for index in range(len(blocks)):
        free[index // 8] &= ~(1 << (index % 8)) & 0xFF
    blocks[1] = bytes(free)
    blocks[2] = b"\xff" * BLOCK_SIZE
    blocks[0] = MSF_MAGIC + struct.pack("<6I", BLOCK_SIZE, 1, len(blocks), len(directory), 0, map_block)
    return b"".join(block.ljust(BLOCK_SIZE, b"\0") for block in blocks)


def records(data, start, end):
    """Yield (offset, kind, record) for the length-prefixed records in data[start:end]."""
    position = start
    while position < end:
        length, kind = struct.unpack_from("<HH", data, position)
        yield position, kind, bytes(data[position:position + 2 + length])
        position += 2 + length


def name_of(record, offset):
    return record[offset:record.index(b"\0", offset)].decode()


class Pdb:
    def __init__(self, data):
        self.streams = read_msf(data)
        dbi = self.streams[DBI_STREAM]
        self.symbol_stream = struct.unpack_from("<H", dbi, 20)[0]
        self.module_bytes = struct.unpack_from("<i", dbi, 24)[0]

    def modules(self):
        """Yield (number, entry offset in the DBI stream, symbol stream, symbol bytes)."""
        dbi, position, number = self.streams[DBI_STREAM], DBI_HEADER, 1
        while position < DBI_HEADER + self.module_bytes:
            stream, symbol_bytes = struct.unpack_from("<HI", dbi, position + 34)
            yield number, position, stream, symbol_bytes
            names = dbi.index(b"\0", dbi.index(b"\0", position + MODULE_FIXED) + 1) + 1
            position = (names + 3) & ~3
            number += 1

    def module_with(self, function):
        for number, entry, stream, symbol_bytes in self.modules():
            if stream == NIL_STREAM:
                continue
            for _, kind, record in records(self.streams[stream], 4, symbol_bytes):
                if kind in PROCEDURE_NAMES and name_of(record, 39) == function:
                    return number, entry, stream, symbol_bytes
        raise KeyError(function)

    def procedure_records(self, stream, symbol_bytes, function):
        """Return the module's records, and the index range of the named procedure's own records."""
        listed = list(records(self.streams[stream], 4, symbol_bytes))
        for first, (_, kind, record) in enumerate(listed):
            if kind in PROCEDURE_NAMES and name_of(record, 39) == function:
                end = struct.unpack_from("<I", record, 8)[0]
                last = next(index for index, (offset, _, _) in enumerate(listed) if offset == end)
                return listed, first, last
        raise KeyError(function)

    def replace_module_records(self, number, entry, stream, symbol_bytes, listed):
        """Write new module records, then follow every offset that pointed into the old ones."""
        old = self.streams[stream]
        moved, body, position = {}, bytearray(), 4
        for offset, _, record in listed:
            if offset is not None:
                moved[offset] = position
            body += record
            position += len(record)
        moved[symbol_bytes] = position

        def follow(value):
            return moved[value] if value else 0

        fixed = bytearray()
        for _, kind, record in records(body, 0, len(body)):
            record = bytearray(record)
            if kind in PROCEDURES or kind in SCOPES:
                fields = 3 if kind in PROCEDURES else 2
                values = struct.unpack_from(f"<{fields}I", record, 4)
                struct.pack_into(f"<{fields}I", record, 4, *(follow(value) for value in values))
            fixed += record
        self.streams[stream] = bytearray(old[:4]) + fixed + old[symbol_bytes:]
        struct.pack_into("<I", self.streams[DBI_STREAM], entry + 36, 4 + len(fixed))
        symbols = self.streams[self.symbol_stream]
        for offset, kind, record in list(records(symbols, 0, len(symbols))):
            if kind in (S_PROCREF, S_LPROCREF) and struct.unpack_from("<H", record, 12)[0] == number:
                struct.pack_into("<I", symbols, offset + 8, moved[struct.unpack_from("<I", record, 8)[0]])

    def edit_procedure(self, function, change):
        """Let change(records, first, last) return the procedure's new record list."""
        number, entry, stream, symbol_bytes = self.module_with(function)
        listed, first, last = self.procedure_records(stream, symbol_bytes, function)
        replaced = change(listed, first, last)
        self.replace_module_records(number, entry, stream, symbol_bytes, replaced)

    def encode(self):
        return write_msf(self.streams)


def local_ranges(listed, first, last, variable):
    """Return the index of the variable's S_LOCAL and of each of its S_DEFRANGE records."""
    for index in range(first, last):
        _, kind, record = listed[index]
        if kind == S_LOCAL and name_of(record, 10) == variable:
            ranges = []
            for following in range(index + 1, last):
                if not S_DEFRANGE_FIRST <= listed[following][1] <= S_DEFRANGE_LAST:
                    break
                ranges.append(following)
            return index, ranges
    raise KeyError(variable)


def without_locations(function, variable):
    def change(listed, first, last):
        _, ranges = local_ranges(listed, first, last, variable)
        if not ranges:
            raise ValueError(f"{variable} has no location records")
        return [record for index, record in enumerate(listed) if index not in ranges]
    return lambda pdb: pdb.edit_procedure(function, change)


def with_gap(function, variable, gap_start, gap_end):
    """Add one gap, given as section offsets, to the variable's single S_DEFRANGE_REGISTER range."""
    def change(listed, first, last):
        _, ranges = local_ranges(listed, first, last, variable)
        if len(ranges) != 1 or listed[ranges[0]][1] != S_DEFRANGE_REGISTER:
            raise ValueError(f"{variable} needs exactly one S_DEFRANGE_REGISTER record")
        offset, kind, record = listed[ranges[0]]
        start, _, length = struct.unpack_from("<IHH", record, 8)
        if len(record) != 16 or not start < gap_start < gap_end <= start + length:
            raise ValueError(f"the gap must fall inside {variable}'s gapless range")
        grown = bytearray(record) + struct.pack("<HH", gap_start - start, gap_end - gap_start)
        struct.pack_into("<H", grown, 0, len(grown) - 2)
        return listed[:ranges[0]] + [(offset, kind, bytes(grown))] + listed[ranges[0] + 1:]
    return lambda pdb: pdb.edit_procedure(function, change)


def without_frameproc(function):
    def change(listed, first, last):
        frames = [index for index in range(first, last) if listed[index][1] == S_FRAMEPROC]
        if len(frames) != 1:
            raise ValueError(f"{function} has {len(frames)} S_FRAMEPROC records")
        return listed[:frames[0]] + listed[frames[0] + 1:]
    return lambda pdb: pdb.edit_procedure(function, change)


def without_frame_data(pdb):
    """Drop the DBI frame data streams, and mark any module frame data subsection ignored.

    lld moves each object's frame data into the DBI's New FPO stream, so that stream is required.
    """
    dbi = pdb.streams[DBI_STREAM]
    sizes = struct.unpack_from("<6i", dbi, 24)
    header = DBI_HEADER + sum(sizes[:4]) + sizes[4] + struct.unpack_from("<i", dbi, 52)[0]
    if struct.unpack_from("<H", dbi, header + 2 * NEW_FPO_SLOT)[0] == NIL_STREAM:
        raise ValueError("the PDB has no New FPO stream")
    for slot in (FPO_SLOT, NEW_FPO_SLOT):
        struct.pack_into("<H", dbi, header + 2 * slot, NIL_STREAM)
    for _, entry, stream, symbol_bytes in pdb.modules():
        if stream == NIL_STREAM:
            continue
        c11, c13 = struct.unpack_from("<II", dbi, entry + 40)
        data, position = pdb.streams[stream], symbol_bytes + c11
        while position < symbol_bytes + c11 + c13:
            kind, length = struct.unpack_from("<II", data, position)
            if kind == DEBUG_S_FRAMEDATA:
                struct.pack_into("<I", data, position, DEBUG_S_FRAMEDATA | DEBUG_S_IGNORE)
            position += 8 + ((length + 3) & ~3)


def numeric_size(data, position):
    leaf = struct.unpack_from("<H", data, position)[0]
    if leaf < 0x8000:
        return 2
    return 2 + {0x8000: 1, 0x8001: 2, 0x8002: 2, 0x8003: 4, 0x8004: 4, 0x8009: 8, 0x800A: 8}[leaf]


def member_end(data, position):
    """Return where the field list member at position ends, including its padding."""
    kind = struct.unpack_from("<H", data, position)[0]
    if kind == 0x1400:
        end = position + 8 + numeric_size(data, position + 8)
    elif kind in (LF_VBCLASS, LF_IVBCLASS):
        end = position + 12
        end += numeric_size(data, end)
        end += numeric_size(data, end)
    elif kind in (0x1409, 0x1404):
        end = position + 8
    elif kind == 0x150D:
        end = position + 8 + numeric_size(data, position + 8)
        end = data.index(b"\0", end) + 1
    elif kind == 0x150E:
        end = data.index(b"\0", position + 8) + 1
    elif kind == 0x1511:
        attributes = struct.unpack_from("<H", data, position + 2)[0]
        end = position + 8 + (4 if (attributes >> 2) & 7 in (4, 6) else 0)
        end = data.index(b"\0", end) + 1
    elif kind in (0x150F, 0x1510):
        end = data.index(b"\0", position + 8) + 1
    else:
        raise ValueError(f"unknown field list member {kind:#x}")
    while end < len(data) and data[end] >= 0xF0:
        end += 1
    return end


def jam_crc(data):
    """LLVM's hashBufferV8: a CRC-32 that starts from 0 and skips the final inversion."""
    return zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF


class Types:
    """The TPI stream: its records, and the hash stream's per-type hashes and offset index."""

    def __init__(self, pdb):
        self.pdb = pdb
        data = pdb.streams[TPI_STREAM]
        (self.begin, self.end, self.record_bytes, self.hash_stream, _, self.key_size, self.buckets,
            self.hash_offset, self.hash_length, self.index_offset, self.index_length) = struct.unpack_from(
                "<III HH IIiIiI", data, 8)
        self.header = data[:56]
        self.records = [bytearray(record) for _, _, record in records(data, 56, 56 + self.record_bytes)]
        self.changed = set()

    def kind(self, index):
        return struct.unpack_from("<H", self.records[index], 2)[0]

    def encode(self):
        hashes = self.pdb.streams[self.hash_stream]
        values = list(struct.unpack_from(f"<{len(self.records)}I", hashes, self.hash_offset))
        for index in range(len(self.records)):
            if self.kind(index) not in NAME_HASHED:
                original = values[index]
                values[index] = jam_crc(bytes(self.records[index])) % self.buckets
                if index not in self.changed and values[index] != original:
                    raise ValueError(f"type {self.begin + index:#x}: the hash rule does not match lld's")
        struct.pack_into(f"<{len(values)}I", hashes, self.hash_offset, *values)
        offsets, position = [], 0
        for record in self.records:
            offsets.append(position)
            position += len(record)
        pairs = self.index_length // 8
        for pair in range(pairs):
            type_index = struct.unpack_from("<I", hashes, self.index_offset + 8 * pair)[0]
            struct.pack_into("<I", hashes, self.index_offset + 8 * pair + 4, offsets[type_index - self.begin])
        header = bytearray(self.header)
        struct.pack_into("<I", header, 16, position)
        self.pdb.streams[TPI_STREAM] = header + b"".join(self.records)


def without_vtable_shapes(pdb):
    types, cleared = Types(pdb), 0
    for index, record in enumerate(types.records):
        if types.kind(index) in LF_STRUCTURE_KINDS and struct.unpack_from("<I", record, 16)[0]:
            struct.pack_into("<I", record, 16, 0)
            types.changed.add(index)
            cleared += 1
    if not cleared:
        raise ValueError("no class had a vtable shape")
    types.encode()


def without_this_adjustment(pdb):
    types, cleared = Types(pdb), 0
    for index, record in enumerate(types.records):
        if types.kind(index) == LF_MFUNCTION and struct.unpack_from("<i", record, 24)[0]:
            struct.pack_into("<i", record, 24, 0)
            types.changed.add(index)
            cleared += 1
    if not cleared:
        raise ValueError("no method had a this-adjustment")
    types.encode()


def without_virtual_bases(pdb):
    types, removed_from = Types(pdb), {}
    for index, record in enumerate(types.records):
        if types.kind(index) != LF_FIELDLIST:
            continue
        kept, position, removed = bytearray(record[:4]), 4, 0
        while position < len(record):
            end = member_end(record, position)
            if struct.unpack_from("<H", record, position)[0] in (LF_VBCLASS, LF_IVBCLASS):
                removed += 1
            else:
                kept += record[position:end]
            position = end
        if removed:
            struct.pack_into("<H", kept, 0, len(kept) - 2)
            types.records[index] = kept
            types.changed.add(index)
            removed_from[types.begin + index] = removed
    if not removed_from:
        raise ValueError("no field list had a virtual base")
    for index, record in enumerate(types.records):
        if types.kind(index) in LF_STRUCTURE_KINDS and struct.unpack_from("<I", record, 8)[0] in removed_from:
            count = struct.unpack_from("<H", record, 4)[0]
            struct.pack_into("<H", record, 4, count - removed_from[struct.unpack_from("<I", record, 8)[0]])
    types.encode()


def section_offset(build_directory, rva):
    """Convert an RVA in section 1 to a section offset, using the image's section table."""
    image = next(build_directory.glob("*.exe")).read_bytes()
    header = struct.unpack_from("<I", image, 0x3C)[0]
    table = header + 24 + struct.unpack_from("<H", image, header + 20)[0]
    return rva - struct.unpack_from("<I", image, table + 12)[0]


def copies(spec, fixture, build, directory):
    """Return {copy name: edit} for one build; the original is an empty edit."""
    result = {"original": None}
    if fixture == "r1":
        result["no-location"] = without_locations("locations", "sum")
        result["no-frameproc"] = without_frameproc("locations")
        if build in spec["r1"]["gaps"]:
            start, end = (section_offset(directory, int(rva, 16)) for rva in spec["r1"]["gaps"][build])
            result["gap"] = with_gap("locations", "sum", start, end)
    elif fixture == "r2":
        result["no-frame-data"] = without_frame_data
    elif fixture == "r3":
        result["no-vtshape"] = without_vtable_shapes
        result["no-this-adjust"] = without_this_adjustment
        result["no-virtual-base"] = without_virtual_bases
    return result


def make_copies(spec, fixture, build, directory):
    """Write directory/copies/<copy>/ with the image and its PDB, original or edited."""
    image = next(directory.glob("*.exe"))
    pdb_file = image.with_suffix(".pdb")
    made = []
    for name, edit in copies(spec, fixture, build, directory).items():
        target = directory / "copies" / name
        target.mkdir(parents=True, exist_ok=True)
        shutil.copy2(image, target / image.name)
        if edit is None:
            shutil.copy2(pdb_file, target / pdb_file.name)
        else:
            pdb = Pdb(pdb_file.read_bytes())
            edit(pdb)
            (target / pdb_file.name).write_bytes(pdb.encode())
        made.append(name)
    return made


def main():
    import argparse
    import subprocess
    import sys
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", type=pathlib.Path, help="the build_spike.py output directory")
    parser.add_argument("--pdbutil", help="check that llvm-pdbutil reads every stream of every copy")
    arguments = parser.parse_args()
    spec = json.loads((pathlib.Path(__file__).resolve().parent / "stops.json").read_text())
    failures = []
    for fixture in ("r1", "r2", "r3"):
        for build in spec[fixture]["stops"]:
            made = make_copies(spec, fixture, build, arguments.builds / build)
            print(build, " ".join(made))
            for name in made if arguments.pdbutil else []:
                pdb = next((arguments.builds / build / "copies" / name).glob("*.pdb"))
                checked = subprocess.run([arguments.pdbutil, "dump", "-all", str(pdb)], capture_output=True, text=True)
                if checked.returncode or checked.stderr.strip():
                    failures.append(f"{build}/{name}: {checked.stderr.strip()[:500]}")
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
