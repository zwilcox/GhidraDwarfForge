"""Small units with nested scopes and version-specific source tables for the Java verifier."""
import struct


def sections(order, width, version, *, child=0, tag=0x0b, file=None, directory=None, discontiguous=False,
        define_file=False, sibling=None, separate_namespaces=False, function_ranges=None, sibling_tag=0x2e, cu_ranges=None):
    pack = lambda fmt, *args: struct.pack(order + fmt, *args)
    word = "Q" if width == 8 else "I"
    address = lambda offset: pack(word, 0x1000 + offset)
    valid_file = int(version < 5)
    file = valid_file if file is None else file
    directory = valid_file if directory is None else directory
    header = bytes([1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1])
    if version == 4:
        header += b"src\0\0example.c\0" + bytes([directory, 0, 0, 0])
        line = pack("HI", version, len(header))
        cu = pack("HIB", version, 0, width)
    else:
        # One string directory; one file with path (string) and directory index (data1).
        header += b"\x01\x01\x08\x01src\0\x02\x01\x08\x02\x0b\x01example.c\0" + bytes([directory])
        line = pack("HBBI", version, width, 0, len(header))
        cu = pack("HBBI", version, 1, width, 0)
    line += header
    if define_file:
        assert version == 4
        line += bytes([0, 6, 3, ord("y"), 0, 1, 0, 0])
    line += bytes([0, width + 1, 2]) + address(0) + bytes([4, valid_file, 1, 2, 4, 0, 1, 1])
    result = {".debug_line": pack("I", len(line)) + line}

    def range_attribute(pairs):
        if version == 4:
            result[".debug_ranges"] = b"".join(address(low) + address(high) for low, high in pairs) + bytes(width * 2)
            offset = 0
        else:
            ranges = pack("HBBI", 5, width, 0, 0) + b"".join(
                b"\x07" + address(low) + bytes([high - low]) for low, high in pairs) + b"\0"
            result[".debug_rnglists"] = pack("I", len(ranges)) + ranges
            offset = 12
        return bytes([0x55, 0x17]), pack("I", offset)

    pc_attrs = bytes([0x11, 1, 0x12, 0x0b])
    parent_attrs = pc_attrs
    parent = address(0) + bytes([2])
    if discontiguous or function_ranges is not None:
        pairs = [(0, 1), (3, 4)] if function_ranges is None else function_ranges
        parent_attrs, parent = range_attribute(pairs)
    cu_attr, cu_value = b"", b""
    if cu_ranges is not None:
        assert function_ranges is None and not discontiguous
        cu_attr, cu_value = range_attribute(cu_ranges)
    # CU, subprogram, nested block/inline, then a sibling function after its closing null DIE.
    file_attr = 0x58 if tag == 0x1d else 0x3a
    result[".debug_abbrev"] = (bytes([1, 0x11, 1, 0x10, 0x17, 3, 8]) + cu_attr + bytes([0, 0, 2, 0x2e, 1]) +
        parent_attrs + bytes([0, 0, 3, tag, 0]) + pc_attrs + bytes([file_attr, 0x0b, 0, 0, 4, sibling_tag, 0]) +
        pc_attrs + bytes([0, 0, 5, 0x39, 1, 3, 8, 0, 0, 0]))
    cu += b"\x01" + pack("I", 0) + b"example.c\0" + cu_value
    if separate_namespaces:
        cu += b"\x05first\0"
    cu += b"\x02" + parent + b"\x03" + address(child) + bytes([1, file, 0])
    if separate_namespaces:
        cu += b"\0\x05second\0"
    if sibling is not None or (not discontiguous and function_ranges is None):
        start, length = (2, 2) if sibling is None else sibling
        cu += b"\x04" + address(start) + bytes([length])
    if separate_namespaces:
        cu += b"\0"
    cu += b"\0"
    result[".debug_info"] = pack("I", len(cu)) + cu
    return result
