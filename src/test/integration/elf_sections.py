"""Locate the named sections of an ordinary ELF test fixture without production code."""
import struct


def sections(data):
    """Return the byte order, whether the file is ELF64, and each named section's header, type, offset and size."""
    if not (data[:4] == b"\x7fELF" and data[4] in (1, 2) and data[5] in (1, 2)):
        raise AssertionError("invalid ELF")
    wide = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    offset = struct.unpack_from(order + ("Q" if wide else "I"), data, 40 if wide else 32)[0]
    stride, count, names = struct.unpack_from(order + "HHH", data, 58 if wide else 46)
    if not (offset and 0 < count < 0xff00 and 0 < names < count):
        raise AssertionError("oracle requires ordinary named fixture section tables")
    fmt = order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII")
    if not (stride >= struct.calcsize(fmt) and offset + stride * count <= len(data)):
        raise AssertionError("bad table")
    entries = [struct.unpack_from(fmt, data, offset + index * stride) for index in range(count)]
    strings = entries[names]
    table = data[strings[4]:strings[4] + strings[5]]
    result = {}
    for index, entry in enumerate(entries[1:], 1):
        end = table.find(b"\0", entry[0])
        if end < entry[0]:
            raise AssertionError("bad fixture section name")
        name = table[entry[0]:end].decode("ascii")
        if name in result:
            raise AssertionError("duplicate fixture section name")
        result[name] = {"header": offset + index * stride, "type": entry[1],
                        "offset": entry[4], "size": entry[5]}
    return order, wide, result
