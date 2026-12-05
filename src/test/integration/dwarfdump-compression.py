"""Compression framing controls using a CU larger than the reader's output buffer."""
import struct
import zlib


def raw_zstd(data):
    # Zstandard single-segment frame with one final raw block.
    assert len(data) < 65536
    size = bytes([0x20, len(data)]) if len(data) < 256 else b"\x60" + struct.pack("<H", len(data) - 256)
    return (b"\x28\xb5\x2f\xfd" + size +
        (len(data) * 8 + 1).to_bytes(3, "little") + data)


def checks(with_sections, check, *, strict_headers):
    abbrev = bytes([1, 0x11, 0, 3, 8, 0x11, 1, 0x12, 0x0b, 0, 0, 0])
    for wide in (False, True):
        for order in ("<", ">"):
            width = 8 if wide else 4
            prefix = f"compression/elf{8 * width}{'le' if order == '<' else 'be'}/"
            unit = struct.pack(order + "HBBI", 5, 1, width, 0) + b"\x01" + b"sample/" * 1400 + b"unit.c\0"
            unit += struct.pack(order + ("Q" if wide else "I"), 0x1000) + b"\x04"
            plain = struct.pack(order + "I", len(unit)) + unit

            def gabi(typ, length, alignment=1, reserved=0):
                if wide:
                    return struct.pack(order + "IIQQ", typ, reserved, length, alignment)
                return struct.pack(order + "III", typ, length, alignment)

            def image(blob, *, gnu=False, compressed=False, duplicate=False):
                sections = {".debug_abbrev": abbrev, ".debug_info": blob}
                if duplicate:
                    sections[".zdebug_info"] = b"ZLIB" + struct.pack(">Q", len(plain)) + zlib.compress(plain)
                return with_sections(wide, order, sections,
                    rename={".debug_info": ".zdebug_info"} if gnu else {},
                    flags={".debug_info": 0x800} if compressed else {})

            zipped = zlib.compress(plain)
            zstd = raw_zstd(plain)
            gnu_header = b"ZLIB" + struct.pack(">Q", len(plain))
            for name, stored in (("plain", image(plain)), ("gnu-zlib", image(gnu_header + zipped, gnu=True)),
                    ("gabi-zlib", image(gabi(1, len(plain)) + zipped, compressed=True)),
                    ("gabi-zstd", image(gabi(2, len(plain)) + zstd, compressed=True))):
                check(prefix + name, stored, ranges=1)
            check(prefix + "duplicate", image(plain, duplicate=True), "duplicate DWARF section")
            check(prefix + "invalid-zlib", image(gabi(1, len(plain)) + b"not a zlib stream", compressed=True),
                "zlib|decompress")
            check(prefix + "unknown-method", image(gabi(19, len(plain)) + zipped, compressed=True),
                "compression|compress")
            if strict_headers:
                # The Java checker validates the container as well as its decoded DWARF.
                frames = raw_zstd(plain[:400]) + raw_zstd(plain[400:]) + raw_zstd(b"")
                check(prefix + "zstd-concatenated", image(gabi(2, len(plain)) + frames, compressed=True), ranges=1)
                for typ, empty in ((1, zlib.compress(b"")), (2, raw_zstd(b""))):
                    # An empty optional string section is valid beside this inline-string unit.
                    sections = {".debug_abbrev": abbrev, ".debug_info": plain, ".debug_str": gabi(typ, 0) + empty}
                    check(prefix + f"empty-{typ}", with_sections(wide, order, sections, flags={".debug_str": 0x800}),
                        ranges=1)
                for name, blob, error in (
                        ("short-header", bytes(11), "truncated compressed"),
                        ("trailing-zlib", gabi(1, len(plain)) + zipped + b"!", "trailing zlib"),
                        ("truncated-zlib", gabi(1, len(plain)) + zipped[:-1], "incomplete zlib"),
                        ("small-zlib", gabi(1, len(plain) - 1) + zipped, "exceeds its declared size"),
                        ("large-zlib", gabi(1, len(plain) + 1) + zipped, "size mismatch"),
                        ("small-zstd", gabi(2, len(plain) - 1) + zstd, "invalid zstd.*Output buffer too small"),
                        ("large-zstd", gabi(2, len(plain) + 1) + zstd, "size mismatch"),
                        ("zstd-frame-suffix", gabi(2, len(plain)) + zstd + b"!", "invalid zstd"),
                        ("zstd-missing-frame", gabi(2, 0), "missing zstd"),
                        ("alignment", gabi(1, len(plain), 3) + zipped, "invalid compressed section alignment"),
                        ("size-over-limit", gabi(1, 0xffff_ffff) + zipped, "exceeds checker section limit")):
                    check(prefix + name, image(blob, compressed=True), error)
                check(prefix + "short-gnu", image(b"ZLIB", gnu=True), "truncated compressed")
                check(prefix + "gnu-magic", image(b"FAIL" + gnu_header[4:] + zipped, gnu=True), "missing GNU ZLIB")
                check(prefix + "gnu-and-gabi", image(gnu_header + zipped, compressed=True, gnu=True), "ambiguous ELF")
                if wide:
                    check(prefix + "reserved", image(gabi(1, len(plain), reserved=1) + zipped, compressed=True),
                        "nonzero ELF compression reserved")
