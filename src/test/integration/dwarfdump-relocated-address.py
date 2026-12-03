"""Relocate a CU's only address into a four-byte text section, using ELF ABI records."""
import struct
import re
import subprocess


def fixture(machine, wide, order, width, kind, *, rela=True, inplace=False, symbol_value=0x5b, noop=None):
    pack = lambda fmt, *values: struct.pack(order + fmt, *values)
    word = "Q" if wide else "I"
    byteorder = "little" if order == "<" else "big"
    # DW_AT_low_pc is the only relocation. The full range fits only at 0x60.
    abbrev = bytes([1, 0x11, 0, 0x11, 1, 0x12, 0x0b, 0, 0, 0])
    raw = 5 if not rela else (2 if inplace else 0x44)
    unit = pack("HBBI", 5, 1, width, 0) + bytes([1]) + raw.to_bytes(width, byteorder) + bytes([4])
    info = pack("I", len(unit)) + unit
    field = 13
    sym = pack("IBBHQQ", 1, 0x10, 0, 0xfff1, symbol_value, 0) if wide else pack(
        "IIIBBH", 1, symbol_value, 0, 0x10, 0, 0xfff1)
    # MIPS64 r_info puts r_sym first in target order and r_type last.
    def record(reltype, symbol, addend):
        if wide and machine == 8:
            identity = pack("I", symbol) + bytes([0, 0, 0, reltype])
        else:
            identity = pack(word, (symbol << (32 if wide else 8)) | reltype)
        return pack(word, field) + identity + (pack("q" if wide else "i", addend) if rela else b"")

    relocs = record(kind, 1, 3 if inplace else 5)
    stride = len(relocs)
    if noop is not None:
        relocs += record(noop, 0, 0)
    hsize, ssize = (64, 64) if wide else (52, 40)
    data = bytearray(hsize)
    rows = [(0,) * 10]
    names = bytearray(b"\0")

    def section(name, typ, flags, addr, payload, link=0, target=0, align=1, entsize=0):
        name_at = len(names)
        names.extend(name.encode("ascii") + b"\0")
        data.extend(bytes(-len(data) % align))
        rows.append((name_at, typ, flags, addr, len(data), len(payload), link, target, align, entsize))
        data.extend(payload)

    section(".text", 1, 6, 0x60, bytes(4))
    section(".debug_abbrev", 1, 0, 0, abbrev)
    section(".debug_info", 1, 0, 0, info)
    section(".symtab", 2, 0, 0, bytes(len(sym)) + sym, 5, 1, 8 if wide else 4, len(sym))
    section(".strtab", 3, 0, 0, b"\0absolute_base\0")
    section(".rela.debug_info" if rela else ".rel.debug_info", 4 if rela else 9, 0, 0, relocs,
        4, 3, 8 if wide else 4, stride)
    section(".shstrtab", 3, 0, 0, bytes(names) + b".shstrtab\0")
    data.extend(bytes(-len(data) % (8 if wide else 4)))
    table = len(data)
    for row in rows:
        data.extend(pack("II4QII2Q" if wide else "10I", *row))
    data[:16] = bytes([0x7f, 69, 76, 70, 2 if wide else 1, 1 if order == "<" else 2, 1]) + bytes(9)
    struct.pack_into(order + "HHI" + word * 3 + "I6H", data, 16,
        1, machine, 1, 0, 0, table, 0, hsize, 0, 0, ssize, len(rows), 7)
    return data


def checks(check):
    # ABI relocation numbers paired with the byte width of the relocated DWARF operand.
    # The shared corpus is consumed by both Java and the separately implemented object/gimli reader.
    profiles = [
        ("i386", 3, False, "<", [(1, 4), (20, 2), (22, 1)], 2),
        ("x86_64", 62, True, "<", [(1, 8), (10, 4), (12, 2), (14, 1)], 2),
        ("arm", 40, False, "<", [(2, 4)], 3),
        ("aarch64", 183, True, "<", [(257, 8), (258, 4), (259, 2)], 260),
        ("aarch64-ilp32", 183, False, "<", [(1, 4)], 2),
        ("mips", 8, False, ">", [(1, 2), (2, 4)], 3),
        ("mips64", 8, True, ">", [(2, 4), (18, 8)], 3),
        ("mips64el", 8, True, "<", [(2, 4), (18, 8)], 3),
        ("m68k", 4, False, ">", [(1, 4), (2, 2), (3, 1)], 4),
        ("sparc", 2, False, ">", [(3, 4), (23, 4)], 6),
        ("sparc32plus", 18, False, ">", [(3, 4)], 6),
        ("sparcv9", 43, True, ">", [(3, 4), (23, 4), (32, 8), (54, 8)], 6),
        ("parisc", 15, False, ">", [(1, 4)], 9),
        ("ppc", 20, False, ">", [(1, 4)], 26),
        ("ppc64", 21, True, ">", [(1, 4), (38, 8)], 26),
        ("sh", 42, False, "<", [(1, 4)], 2),
        ("csky", 252, False, "<", [(1, 4)], 5),
        ("s390x", 22, True, ">", [(1, 1), (3, 2), (4, 4), (22, 8)], 5),
        ("ia64le", 50, True, "<", [(0x25, 4), (0x27, 8)], 0x24),
        ("ia64be", 50, True, ">", [(0x24, 4), (0x26, 8)], 0x25),
        ("avr", 83, False, "<", [(1, 4), (4, 2)], 2),
        ("xtensa", 94, False, "<", [(1, 4), (64, 4)], 14),
        ("msp430", 105, False, "<", [(1, 4), (5, 2)], 2),
        ("sharc", 133, False, "<", [(0x0d, 4), (0x19, 2)], 0x0c),
        ("hexagon", 164, False, "<", [(6, 4)], 1),
        ("elbrus", 175, True, "<", [(0, 4), (50, 8)], 51),
        ("riscv64", 243, True, "<", [(1, 4), (2, 8)], 3),
        ("loongarch64", 258, True, "<", [(1, 4), (2, 8)], 3),
        ("alpha", 0x9026, True, "<", [(1, 4), (2, 8)], 3),
        ("bpf", 247, True, "<", [(1, 8), (10, 4)], 2),
        ("sbf", 263, True, "<", [(1, 8), (10, 4)], 2),
    ]
    unsupported = "unsupported.*relocation"
    for name, machine, wide, order, types, invalid in profiles:
        for kind, width in types:
            label = f"relocation/{name}/{kind}"
            for rela in (False, True):
                if name == "mips64el" and not rela:
                    continue  # Checked separately with GNU readelf; object 0.41 misreads this symbol index.
                check(label + ("/rela" if rela else "/rel"), fixture(machine, wide, order, width, kind,
                    rela=rela, inplace=machine == 94 and kind == 1))
            check(label + "/outside-text", fixture(machine, wide, order, width, kind, symbol_value=0x5c,
                inplace=machine == 94 and kind == 1), "outside|executable")
        check(f"relocation/{name}/unsupported-{invalid}", fixture(machine, wide, order, 4, invalid), unsupported)
        kind, width = types[0]
        if machine != 133:
            check(f"relocation/{name}/noop", fixture(machine, wide, order, width, kind,
                inplace=machine == 94, noop=112 if machine == 175 else 0))
    for noop in (17, 18, 19, 57, 58, 59, 60, 61, 62, 63):
        check(f"relocation/xtensa/relaxation-{noop}", fixture(94, False, "<", 4, 64, noop=noop))
    for machine, wide, kind in ((62, True, 11), (133, False, 0x10), (133, False, 0), (0x7fff, False, 0)):
        check(f"relocation/{machine}/unimplemented-{kind}", fixture(machine, wide, "<", 4, kind), unsupported)


def mips64el_rel(corpus_check, gnu_object):
    for kind, width in ((2, 4), (18, 8)):
        for value in (0x5b, 0x5c):
            name = f"relocation/mips64el/{kind}/rel-symbol-{value}"
            data = fixture(8, True, "<", width, kind, rela=False, symbol_value=value)
            if corpus_check is not None:
                corpus_check(name, data, None if value == 0x5b else "outside|executable")
            if gnu_object is not None:
                gnu_object.write_bytes(data)
                for flag, expected in (("-Wr", rf"R_MIPS_{8 * width}\s+0*{value:x} absolute_base"),
                        ("--debug-dump=info", rf"DW_AT_low_pc\s*:\s*0x{value + 5:x}\s*$")):
                    run = subprocess.run(["readelf", flag, gnu_object], capture_output=True, text=True, check=True)
                    assert not run.stderr and re.search(expected, run.stdout, re.MULTILINE), (name, run)
