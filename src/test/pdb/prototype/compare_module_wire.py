"""Exchange symbol records between two known PDBs for the same prototype PE."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_prototype import DBI_STREAM, MsfFile


CHECKSUMS = {
    "indirect.exe": "c61610c5c02c19e10a2f8d578463ec404bcd74198f8daba61237f5e161584bf7",
    "none.pdb": "939b6cd1ab6e950dfc0c6ace3fce3960acaa39025127f09d70c9810dbc4d9688",
    "lld-value.pdb": "0d369d00185fc7803ae163f80585b53dd050ebc22c31af9d5dd5ec56e7ab3867",
}
FORGE_TO_LLD = (0x1003, 0x1004, 0x1002, 0x1005, 0x1006, 0x1008, 0x1009, 0x1000, 0x1001)
TYPE_FIELDS = {
    0x1108: 4,  # S_UDT
    0x110C: 4,  # S_LDATA32
    0x110D: 4,  # S_GDATA32
    0x110F: 28,  # S_LPROC32
    0x1110: 28,  # S_GPROC32
    0x113E: 4,  # S_LOCAL
}
UNTYPED_RECORDS = {
    0x0006,  # S_END
    0x1012,  # S_FRAMEPROC
    0x1101,  # S_OBJNAME
    0x110E,  # S_PUB32
    0x1125,  # S_PROCREF
    0x1127,  # S_LPROCREF
    0x113C,  # S_COMPILE3
    0x1142,  # S_DEFRANGE_FRAMEPOINTER_REL
}


def read_inputs(path):
    inputs = {name: (path / name).read_bytes() for name in CHECKSUMS}
    for name, data in inputs.items():
        if hashlib.sha256(data).hexdigest() != CHECKSUMS[name]:
            raise ValueError(f"Unexpected artifact bytes in {name}")
    return inputs


def remap(records, start, indices, build_id=None):
    result = bytearray(records)
    cursor = start
    while cursor < len(result):
        length, kind = struct.unpack_from("<HH", result, cursor)
        end = cursor + 2 + length
        if length < 2 or end > len(result):
            raise ValueError(f"Invalid record at {cursor}")
        if kind in TYPE_FIELDS:
            field = cursor + TYPE_FIELDS[kind]
            index, = struct.unpack_from("<I", result, field)
            if index >= 0x1000:
                struct.pack_into("<I", result, field, indices[index])
        elif kind == 0x114C and build_id:
            previous, replacement = build_id
            index, = struct.unpack_from("<I", result, cursor + 4)
            if index != previous:
                raise ValueError("Unexpected S_BUILDINFO index")
            struct.pack_into("<I", result, cursor + 4, replacement)
        elif kind not in UNTYPED_RECORDS:
            raise ValueError(f"Unexpected record kind {kind:#x}")
        cursor = end
    return bytes(result)


def first_module(dbi):
    name_end = dbi.index(b"\0", 128)
    name = dbi[128:name_end].replace(b"\\", b"/").split(b"/")[-1]
    if name != b"indirect.obj":
        raise ValueError("The first DBI module must be indirect.obj")
    stream, symbols, c11, _ = struct.unpack_from("<HIII", dbi, 64 + 34)
    if c11 != 0 or symbols < 4:
        raise ValueError("Unexpected DBI module layout")
    return stream, symbols


def transplant(dest, donor, indices, build_id, output, classes):
    streams = [dest.read(index) for index in range(len(dest.streams))]
    dbi = bytearray(streams[DBI_STREAM])
    donor_dbi = donor.read(DBI_STREAM)
    stream, symbols = first_module(dbi)
    donor_stream, donor_symbols = first_module(donor_dbi)
    incoming = donor.read(donor_stream)[:donor_symbols]
    if incoming[:4] != streams[stream][:4] or incoming[:4] != b"\x04\x00\x00\x00":
        raise ValueError("Unexpected module signature")
    streams[stream] = remap(incoming, 4, indices, build_id) + streams[stream][symbols:]
    struct.pack_into("<I", dbi, 64 + 36, donor_symbols)
    streams[DBI_STREAM] = bytes(dbi)
    for offset in (12, 16):
        dest_hash, = struct.unpack_from("<H", dbi, offset)
        donor_hash, = struct.unpack_from("<H", donor_dbi, offset)
        if streams[dest_hash] != donor.read(donor_hash):
            raise ValueError("The global and public hash streams must have identical lookup tables")
    dest_records, = struct.unpack_from("<H", dbi, 20)
    donor_records, = struct.unpack_from("<H", donor_dbi, 20)
    records = remap(donor.read(donor_records), 0, indices)
    if len(records) != len(streams[dest_records]):
        raise ValueError("The global symbol offsets would change")
    streams[dest_records] = records
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        paths = []
        for index, data in enumerate(streams):
            path = Path(temp) / str(index)
            path.write_bytes(data)
            paths.append(path)
        subprocess.run(["java", "-cp", classes, "ghidradwarfforge.pdb.ProbeMsfRepack", output, *paths],
            check=True, timeout=30)


def prepare(args):
    inputs = read_inputs(args.inputs)
    forge, lld = (MsfFile(inputs[name]) for name in ("none.pdb", "lld-value.pdb"))
    mapping = dict(enumerate(FORGE_TO_LLD, 0x1000))
    cases = {
        "forge-control": inputs["none.pdb"],
        "lld-control": inputs["lld-value.pdb"],
        "forge-with-lld-symbols": (forge, lld, {v: k for k, v in mapping.items()}, (0x100B, 0x1003)),
        "lld-with-forge-symbols": (lld, forge, mapping, (0x1003, 0x100B)),
    }
    for name, value in cases.items():
        out = args.out / name
        out.mkdir(parents=True)
        (out / "indirect.exe").write_bytes(inputs["indirect.exe"])
        pdb = out / "indirect.pdb"
        if isinstance(value, bytes):
            pdb.write_bytes(value)
        else:
            transplant(*value, pdb, args.classes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--classes", type=Path, required=True)
    args = parser.parse_args()
    prepare(args)


if __name__ == "__main__":
    main()
