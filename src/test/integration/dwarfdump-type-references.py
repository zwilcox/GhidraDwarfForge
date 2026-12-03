"""Decode local and cross-unit type references in DWARF32 and DWARF64."""
import struct


def fixture(with_sections, wide, order, version, offset_width, form, *, indirect=False, interior=False):
    address_width = 8 if wide else 4
    byte_order = "little" if order == "<" else "big"
    prefix_size = 4 if offset_width == 4 else 12
    zero_offset = bytes(offset_width)
    if version == 5:
        header = struct.pack(order + "HBB", version, 1, address_width) + zero_offset
    else:
        header = struct.pack(order + "H", version) + zero_offset + bytes([address_width])

    def contribution(body):
        length = len(body).to_bytes(offset_width, byte_order)
        return (bytes([255]) * 4 if offset_width == 8 else b"") + length + body

    # The variable's type is the only reference. Place a second operand (42)
    # immediately after it so a wrong reference width also misaligns the DIE.
    ref_addr, ref_udata = 0x10, 0x15
    abbrev = bytes([1, 0x11, 1, 3, 8, 0, 0, 2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
        3, 0x34, 0, 3, 8, 0x3f, 0x0c, 0x49, 0x16 if indirect else form, 0x1c, 0x0b, 0, 0, 0])
    type_root = header + b"\x01types.c\0"
    base_type = b"\x02int\0\x04\x05"
    unit_root = header + b"\x01values.c\0"
    variable = b"\x03answer\0\x01" + (bytes([form]) if indirect else b"")
    value_and_end = bytes([42, 0])
    if form == ref_addr:
        # DWARF 2 uses target address size. DWARF 3 onward uses the CU's offset size.
        width = address_width if version == 2 else offset_width
        target = len(contribution(unit_root + variable + bytes(width) + value_and_end)) + prefix_size + len(type_root)
        reference = (target + interior).to_bytes(width, byte_order)
        info = contribution(unit_root + variable + reference + value_and_end) + contribution(type_root + base_type + bytes(1))
    else:
        # Place the declaring CU second so an erroneous section-relative lookup
        # cannot accidentally resolve the same DIE as a unit-relative lookup.
        target = prefix_size + len(unit_root)
        width = {0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8, ref_udata: 1}[form]
        assert target + interior < 128  # The ULEB128 reference fits in one byte.
        reference = (target + interior).to_bytes(width, byte_order)
        info = contribution(type_root + base_type + bytes(1)) + contribution(unit_root + base_type + variable + reference + value_and_end)
    return with_sections(wide, order, {".debug_abbrev": abbrev, ".debug_info": info})


def checks(with_sections, check):
    for wide in (False, True):
        for order in ("<", ">"):
            for offset_width in (4, 8):
                elf = f"elf{64 if wide else 32}{'le' if order == '<' else 'be'}"
                for version in (2, 3, 5):
                    label = f"type-reference/{elf}/dwarf{offset_width * 8}/v{version}"
                    for form in ((0x10, 0x11, 0x12, 0x13, 0x14, 0x15) if version == 5 else (0x10,)):
                        for indirect in (False, True):
                            name = f"{label}/form-{form:x}/{'indirect' if indirect else 'direct'}"
                            args = with_sections, wide, order, version, offset_width, form
                            check(name, fixture(*args, indirect=indirect), units=2, references=1,
                                debugger_value=42 if form == 0x10 and not indirect else None)
                            check(name + "/interior", fixture(*args, indirect=indirect, interior=True), "DIE boundary")
