"""CodeView symbol helpers shared by the class export and debugger checks.

These match the helpers in the machine fixture's machine_symbols.py (#275), so the
class checks don't depend on that fixture.
"""
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in ("prototype", "locals")]
from build_prototype import MsfFile, PeImage  # export_classes imports both from here


def cv_records(data, start=0):
    result = {}
    pos = start
    while pos < len(data):
        length, kind = struct.unpack_from("<HH", data, pos)
        end = pos + length + 2
        if length < 2 or end > len(data):
            raise ValueError("Truncated CodeView symbol")
        result[pos] = (kind, data[pos+4:end])
        pos = end
    return result


def address(pe, segment, offset, size):
    if not 1 <= segment <= len(pe.sections):
        raise ValueError("Symbol uses an unknown original COFF section")
    section = pe.sections[segment-1]
    if not 0 <= offset < section["virtual_size"] or size > section["virtual_size"] - offset:
        raise ValueError("Symbol falls outside its section")
    return section["address"] + offset


def indexed_publics(pdb):
    dbi = pdb.read(3)
    stream = pdb.read(struct.unpack_from("<H", dbi, 16)[0])
    symbols = cv_records(pdb.read(struct.unpack_from("<H", dbi, 20)[0]))
    hash_size, addresses_size = struct.unpack_from("<II", stream)
    begin = 28 + hash_size
    if addresses_size % 4 or begin + addresses_size > len(stream):
        raise ValueError("Invalid public address map")
    public = {}
    for (pos,) in struct.iter_unpack("<I", stream[begin:begin+addresses_size]):
        kind, row = symbols[pos]
        if kind != 0x110e:
            raise ValueError("The public index points outside an S_PUB32 record")
        flags, offset, segment = struct.unpack_from("<IIH", row)
        name = row[10:row.index(0, 10)].decode()
        public.setdefault(name, []).append((segment, offset, flags))
    return public


S_REGREL32 = 0x1111


def root_symbols(symbols, begin, end):
    skip_until = begin
    for position, (kind, data) in symbols.items():
        if not skip_until < position < end:
            continue
        if kind in (0x1103, 0x114d, 0x115d):  # block or inline site
            stop, = struct.unpack_from("<I", data, 4)
            if not position < stop < end or stop not in symbols:
                raise ValueError("Invalid nested symbol extent")
            skip_until = stop
            continue
        yield kind, data
