"""Check experimental PDB records against the linked leaf function and the two-field global."""
import hashlib
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "machines"))
from machine_symbols import MsfFile, PeImage, address, cv_records, function_type, indexed_publics, procedures, records


def structure_layout(table, index, name, compiler):
    kind, data = table[index]
    if compiler:
        # arm32.c declares the global volatile, and Clang can reference a forward declaration.
        if kind != 0x1001 or struct.unpack_from("<H", data, 4)[0] != 2:
            raise ValueError("Missing volatile qualifier on the ARM compiler fixture")
        kind, data = table[struct.unpack_from("<I", data)[0]]
    if kind != 0x1505 or data[18:].split(b"\0", 1)[0].decode() != name:
        raise ValueError("The global does not reference the expected structure")
    if struct.unpack_from("<H", data, 2)[0] & 0x80:
        definitions = [body for leaf, body in table.values() if leaf == 0x1505 and
                       not struct.unpack_from("<H", body, 2)[0] & 0x80 and
                       body[18:].split(b"\0", 1)[0].decode() == name]
        if len(definitions) != 1:
            raise ValueError("The global's forward declaration has no unique definition")
        data = definitions[0]
    count, _, fields = struct.unpack_from("<HHI", data)
    size, = struct.unpack_from("<H", data, 16)
    leaf, body = table[fields]
    if (count, size, leaf) != (2, 8, 0x1203):
        raise ValueError("Expected two members in an eight-byte structure")
    members = []
    pos = 0
    for _ in range(count):
        record, _, typ, offset = struct.unpack_from("<HHIH", body, pos)
        if record != 0x150d or offset >= 0x8000:
            raise ValueError("Expected an LF_MEMBER with a short byte offset")
        end = body.index(0, pos + 10)
        members.append((body[pos + 10:end].decode(), typ, offset))
        pos = (end + 4) & ~3
    if pos != len(body) or members != [("first", 0x74, 0), ("second", 0x74, 4)]:
        raise ValueError("Recovered field names, signed integer types or offsets differ from the fixture")
    return members


def inspect(image, symbols, facts, *, compiler=False):
    pe, pdb = PeImage(image), MsfFile(symbols)
    dbi = pdb.read(3)
    if pe.machine != facts["machine"] or struct.unpack_from("<H", dbi, 58)[0] != pe.machine:
        raise ValueError("The CodeView machine differs from the original PE")
    if facts["profile"] == "arm32":
        guid, age, _ = pe.rsds()
    else:
        guid, age = hashlib.sha256(image).digest()[:16], 1
    info = pdb.read(1)
    if info[12:28] != guid or struct.unpack_from("<I", info, 8)[0] != age or struct.unpack_from("<I", dbi, 8)[0] != age:
        raise ValueError("The PDB identity differs from the original PE")
    function, variable, structure = (("forge_seven", "forge_pair", "ForgePair") if compiler else
                                     ("curated_forge_seven", "curated_pair", "RecoveredPair"))
    public = indexed_publics(pdb)
    for label, rva, is_function in ((function, facts["functionRva"], True), (variable, facts["globalRva"], False)):
        entries = public.get(label, [])
        if len(entries) != 1:
            raise ValueError(f"Missing a unique indexed public for {label}")
        section, offset, flags = entries[0]
        if address(pe, section, offset, 1) != rva or bool(flags & 2) != is_function:
            raise ValueError(f"Incorrect address or public kind for {label}")
    table = records(pdb.read(2))
    rows = [row for row in procedures(pdb, pe, table).get(facts["functionRva"], []) if row[0] == function]
    if len(rows) != 1:
        raise ValueError("Missing a unique procedure at the original leaf entry")
    _, index, length, parameters = rows[0]
    result, convention, arguments = function_type(table, index)
    if result != 0x74 or parameters or arguments:
        raise ValueError("Expected a leaf returning signed int with no parameters")
    symbol_stream, = struct.unpack_from("<H", dbi, 20)
    data = [d for k, d in cv_records(pdb.read(symbol_stream)).values()
            if k == 0x110d and d[10:].split(b"\0", 1)[0].decode() == variable]
    if len(data) != 1:
        raise ValueError("Missing a unique typed global")
    type_id, displacement, section = struct.unpack_from("<IIH", data[0])
    rva = address(pe, section, displacement, 8)
    if rva != facts["globalRva"] or struct.unpack_from("<ii", image, pe.file_offset(rva)) != (7, 17):
        raise ValueError("Typed global does not refer to the fixture's two original integers")
    return {"functionRva": facts["functionRva"], "globalRva": rva, "procedureSize": length, "returnType": result,
            "callingConvention": convention, "members": structure_layout(table, type_id, structure, compiler)}
