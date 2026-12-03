"""Check contribution and address-field boundaries through complete ELF objects."""
import struct


def checks(with_sections, check, *, strict_headers):
    for wide, order in ((False, ">"), (True, "<")):
        width = 8 if wide else 4
        pack = lambda fmt, *fields: struct.pack(order + fmt, *fields)
        word = lambda value: pack("Q" if wide else "I", value)
        wrap = lambda data: pack("I", len(data)) + data
        label = f"unit-bounds/elf{width * 8}/"
        header = pack("HBBI", 5, 1, width, 0)
        basic = bytes([1, 0x11, 0, 0, 0, 0])
        cu = wrap(header + bytes([1]))

        def elf(abbrev=basic, info=cu, **sections):
            return with_sections(wide, order, {".debug_abbrev": abbrev, ".debug_info": info, **sections})

        if strict_headers:
            for name, info, diagnostic in (
                    ("version-one", wrap(pack("HIBB", 1, 0, width, 1)), "unit version"),
                    ("version-six", wrap(pack("HIBB", 6, 0, width, 1)), "unit version"),
                    ("zero-unit-type", wrap(pack("HBBIB", 5, 0, width, 0, 1)), "unit type"),
                    ("unknown-unit-type", wrap(pack("HBBIB", 5, 7, width, 0, 1)), "unit type"),
                    ("unsupported-address-size", wrap(pack("HBBIB", 5, 1, 3, 0, 1)), "unit address width"),
                    ("reserved-length", pack("I", 0xfffffff0), "reserved initial length"),
                    ("unsigned-dwarf64-length", pack("IQ", 0xffffffff, 1 << 63), "exceeds available bytes")):
                check(label + name, elf(info=info), diagnostic)
            check(label + "wrong-types-version", elf(**{".debug_types": cu}), "unit version")
            check(label + "type-die-in-header", elf(info=wrap(pack("HBBIQIB", 5, 2, width, 0, 123, 1, 1))),
                "DIE offset outside its unit")
            for name, abbrev, diagnostic in (
                    ("zero-tag", bytes([1, 0, 0, 0, 0, 0]), "abbreviation tag"),
                    ("attr-without-form", bytes([1, 0x11, 0, 3, 0, 0, 0, 0]), "incomplete abbreviation"),
                    ("tag-above-int", bytes([1, 128, 128, 128, 128, 8, 0, 0, 0, 0]), "code exceeds"),
                    ("tag-above-long", bytes([1]) + bytes([128]) * 9 + bytes([1, 0, 0, 0, 0]), "code exceeds"),
                    ("unterminated-tag", bytes([1]) + bytes([128]) * 10, "LEB128 overflow")):
                check(label + name, elf(abbrev=abbrev), diagnostic)

        for version in (3, 4, 5):
            prefix = header if version == 5 else pack("HIB", version, 0, width)
            for form, operand, implicit in ((1, word(0x1004), b""), (0x06, pack("I", 4), b""),
                    (0x07, pack("Q", 4), b""), (0x0d, bytes([4]), b""), (0x0f, bytes([4]), b""),
                    (0x21, b"", bytes([4]))):
                if (version == 3 and form != 1) or (version < 5 and form == 0x21):
                    continue
                abbrev = bytes([1, 0x11, 0, 0x11, 1, 0x12, form]) + implicit + bytes(3)
                check(label + f"high-pc/v{version}-form-{form:x}", elf(abbrev, wrap(prefix + bytes([1]) + word(0x1000) + operand)),
                    ranges=1)
        if strict_headers:
            for label_end, form, operand, definition, low, reason in (
                    ("negative-signed", 0x0d, bytes([0x7f]), b"", 0x1000, "negative DW_AT_high_pc"),
                    ("negative-implicit", 0x21, b"", bytes([0x7f]), 0x1000, "negative DW_AT_high_pc"),
                    ("past-address-space", 0x0f, bytes([2]), b"", (1 << (width * 8)) - 1, "DW_AT_high_pc overflow"),
                    ("missing-low", 0x0b, bytes([1]), b"", None, "without DW_AT_low_pc"),
                    ("wrong-form", 8, b"x\0", b"", 0x1000, "invalid address form")):
                attrs = (b"" if low is None else bytes([0x11, 1])) + bytes([0x12, form]) + definition
                values = (b"" if low is None else word(low)) + operand
                check(label + "high-pc/" + label_end, elf(bytes([1, 0x11, 0]) + attrs + bytes(3),
                    wrap(header + bytes([1]) + values)), reason)
