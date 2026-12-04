"""DWARF locations for a typed, named variable, including debugger-readable values."""
import struct


def checks(with_sections, check):
    for wide in (False, True):
        for order in ("<", ">"):
            width = 8 if wide else 4
            pack = lambda fmt, *values: struct.pack(order + fmt, *values)
            label = f"expression/elf{8 * width}{'le' if order == '<' else 'be'}/"
            # All operands refer to a real base type, or to a valid register/field.
            def elf(form, expr, version=5):
                cu = pack("HBBI", 5, 1, width, 0) if version == 5 else pack("HIB", version, 0, width)
                cu += b"\x01values.c\0"
                type_offset = 4 + len(cu)
                cu += b"\x02int\0\x04\x05"
                decl = bytes([3, 0x34, 0, 3, 8, 0x49, 0x13, 0x3f, 0x0c, 2, form, 0, 0, 0])
                abbrev = b"\x01\x11\x01\x03\x08\0\0\x02\x24\0\x03\x08\x0b\x0b\x3e\x0b\0\0" + decl
                body = expr(type_offset) if callable(expr) else expr
                # All examples fit a one-byte ULEB length for exprloc / block, and a u8 for block1.
                assert len(body) < 128
                size = pack("H" if form == 3 else "I", len(body)) if form in (3, 4) else bytes([len(body)])
                cu += b"\x03answer\0" + pack("I", type_offset) + b"\x01" + size + body + b"\0"
                return with_sections(wide, order, {".debug_abbrev": abbrev, ".debug_info": pack("I", len(cu)) + cu})

            with_value = b"\x9f"  # DW_OP_stack_value
            scalar = {
                "byte-sum": bytes([8, 40, 8, 2, 0x22]) + with_value,
                "signed-short": b"\x0b" + pack("h", -6) + bytes([0x23, 48]) + with_value,
                "word": b"\x0c" + pack("I", 42) + with_value,
                "long": b"\x0f" + pack("q", 42) + with_value,
                "sleb": bytes([0x11, 0x7f, 0x23, 43]) + with_value,
                "implicit": bytes([0x9e, 4]) + pack("i", 42),
            }
            for name, expression in scalar.items():
                check(label + "value-" + name, elf(0x18, expression), expressions=1, debugger_value=42)
            for form in (3, 4, 9, 10):
                check(label + f"legacy-block-{form}", elf(form, bytes([0x91, 0x78]), 3), expressions=1)
            expressions = [
                ("piecewise", bytes([0x90, 32, 0x93, 2, 0x51, 0x9d, 16, 0]), 1),
                ("base-register-relative", bytes([0x92, 32, 0x7c]), 1),
                ("type-constant", lambda t: bytes([0xa4, t, 4]) + pack("i", 42) + with_value, 1),
                ("register-type", lambda t: bytes([0xa5, 5, t, 0xa8, t, 0x9f]), 1),
                ("typed-dereference", lambda t: bytes([0x70, 0, 0xa6, 4, t, 0x9f]), 1),
                ("entry-value", bytes([0xa3, 2, 0x90, 32, 0x9f]), 2),
                ("entry-of-entry", bytes([0xa3, 4, 0xf3, 1, 0x50, 0x9f, 0x9f]), 3),
            ]
            for name, expression, count in expressions:
                check(label + name, elf(0x18, expression), expressions=count)
            for name, op in (("short-constant", bytes([0x0b, 0])),
                    ("missing-bit-offset", bytes([0x50, 0x9d, 3])),
                    ("short-implicit", bytes([0x9e, 4, 1, 2])),
                    ("short-entry", bytes([0xa3, 2, 0x90])),
                    ("short-typed", bytes([0xa4, 1, 4, 1])),
                    ("register-overflow", bytes([0x90, 0x80, 0x80, 4]))):
                check(label + name, elf(0x18, op), "truncated|end of|record|register|overflow|too large")
