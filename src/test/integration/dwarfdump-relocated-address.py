"""Relocate a CU's only address into a four-byte text section, using ELF ABI records."""
import struct
import re
import subprocess


def fixture(machine, wide, order, width, kind, *, rela=True, inplace=False, symbol_value=0x5b, noop=None,
        field_delta=0, stored=None, addend=None, text_address=0x60):
    pack = lambda fmt, *values: struct.pack(order + fmt, *values)
    word = "Q" if wide else "I"
    byteorder = "little" if order == "<" else "big"
    # DW_AT_low_pc is the only relocation. Keep a complete storage word around
    # a MIPS halfword, including two observable adjacent attribute bytes.
    halfword = machine == 8 and kind == 1
    language = bytes([0x13, 0x0b]) if halfword else b""
    abbrev = bytes([1, 0x11, 0, 0x11, 1, 0x12, 0x0b]) + language + bytes(3)
    raw = 5 if not rela else (2 if inplace else 0x44)
    if stored is not None:
        raw = stored
    unit = pack("HBBI", 5, 1, width, 0) + bytes([1]) + raw.to_bytes(width, byteorder) + bytes([4])
    if halfword:
        unit += bytes([2])  # DW_LANG_C
    info = pack("I", len(unit)) + unit
    field = 13 + field_delta - (2 if halfword and order == ">" else 0)
    sym = pack("IBBHQQ", 1, 0x10, 0, 0xfff1, symbol_value, 0) if wide else pack(
        "IIIBBH", 1, symbol_value, 0, 0x10, 0, 0xfff1)
    # MIPS64 r_info puts r_sym first in target order and r_type last.
    def record(reltype, symbol, addend):
        if wide and machine == 8:
            identity = pack("I", symbol) + bytes([0, 0, 0, reltype])
        else:
            identity = pack(word, (symbol << (32 if wide else 8)) | reltype)
        return pack(word, field) + identity + (pack("q" if wide else "i", addend) if rela else b"")

    relocs = record(kind, 1, (3 if inplace else 5) if addend is None else addend)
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

    section(".text", 1, 6, text_address, bytes(4))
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


def checks(check, strict_headers):
    # ABI relocation numbers paired with the byte width of the relocated DWARF operand.
    # The shared corpus is consumed by both Java and the separately implemented object/gimli reader.
    profiles = [
        ("i386", 3, False, "<", [(1, 4), (20, 2), (22, 1)], 2),
        ("x86_64", 62, True, "<", [(1, 8), (10, 4), (12, 2), (14, 1)], 2),
        ("arm", 40, False, "<", [(2, 4)], 3),
        ("aarch64", 183, True, "<", [(257, 8), (258, 4), (259, 2)], 260),
        ("aarch64-ilp32", 183, False, "<", [(1, 4)], 2),
        ("mips", 8, False, ">", [(2, 4)], 3),  # R_MIPS_16 is checked against linked bytes below.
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
                if strict_headers and machine == 62 and not rela:
                    check(label + "/implicit-amd64", fixture(machine, wide, order, width, kind, rela=False), "require SHT_RELA")
                    continue
                check(label + ("/rela" if rela else "/rel"), fixture(machine, wide, order, width, kind,
                    rela=rela, inplace=machine == 94 and kind == 1))
            check(label + "/outside-text", fixture(machine, wide, order, width, kind, symbol_value=0x5c,
                inplace=machine == 94 and kind == 1), "outside|executable")
        check(f"relocation/{name}/unsupported-{invalid}", fixture(machine, wide, order, 4, invalid), unsupported)
        kind, width = types[0]
        if machine != 133:
            check(f"relocation/{name}/noop", fixture(machine, wide, order, width, kind,
                inplace=machine == 94, noop=112 if machine == 175 else 0))
    # A RISC-V ULEB128 field is measured from the section bytes, so its offset must lie inside the section.
    check("relocation/riscv64/uleb128-offset-outside", fixture(243, True, "<", 8, 60, field_delta=(1 << 64) - 14),
        "ULEB128 relocation field is unterminated")
    for noop in (17, 18, 19, 57, 58, 59, 60, 61, 62, 63):
        check(f"relocation/xtensa/relaxation-{noop}", fixture(94, False, "<", 4, 64, noop=noop))
    for machine, wide, kind in ((62, True, 11), (133, False, 0x10), (133, False, 0), (0x7fff, False, 0)):
        check(f"relocation/{machine}/unimplemented-{kind}", fixture(machine, wide, "<", 4, kind), unsupported)


def operand_width_checks(check, gnu_object):
    # A partial absolute relocation leaves other address bytes intact at link time.
    # The strict reader requires the relocation to cover the entire address it validates.
    signed_rel = fixture(3, False, "<", 4, 1, rela=False, stored=0xfffffffc, symbol_value=0x64)
    if gnu_object is not None:
        linked = gnu_object.with_suffix(".linked")
        for emulation, data, expected in (
                ("elf_i386", signed_rel, 0x60),
                ("elf_x86_64", fixture(62, True, "<", 8, 1, stored=0x100000005), 0x60),
                ("elf_x86_64", fixture(62, True, "<", 8, 14, stored=0x100000005), 0x100000060)):
            gnu_object.write_bytes(data)
            subprocess.run(["ld", "-m", emulation, "-Ttext=0x60", "--entry=0x60", "-o", linked, gnu_object],
                capture_output=True, check=True)
            info = subprocess.check_output(["readelf", "--debug-dump=info", linked], text=True)
            value = re.search(r"DW_AT_low_pc\s*:\s*(0x[0-9a-f]+)", info)
            assert value and int(value.group(1), 16) == expected, (emulation, expected, info)
        linked.unlink()
    if check is None:
        return
    check("relocation/i386/width/in-place-negative-addend", signed_rel)
    for label, machine, order, narrow, word in (("x86_64", 62, "<", 14, 10), ("mips64", 8, ">", 1, 2)):
        for rela in (True, False):
            if machine == 62 and not rela:
                continue  # SHT_REL is rejected before its operands are read on AMD64.
            case = f"relocation/{label}/width/{'rela' if rela else 'rel'}"
            for delta in (0, 1, 4):
                data = fixture(machine, True, order, 8, narrow, rela=rela, field_delta=delta,
                    stored=0x100000005)
                check(f"{case}/partial-at-{delta}", data, "does not cover exactly")
            check(case + "/crosses-start", fixture(machine, True, order, 8, word, rela=rela,
                field_delta=-1), "does not cover exactly")
            check(case + "/crosses-section-end", fixture(machine, True, order, 2, word, rela=rela),
                "relocation offset or symbol outside section")
        check(f"relocation/{label}/width/wide-symbol", fixture(machine, True, order, 4, word,
            symbol_value=0x10000005b), "exceeds operand width" if machine == 62 else None)


def overflow_checks(check, gnu_object):
    # Compare final .debug_info bytes; readelf versions differ when displaying one-byte addresses.
    cases = [
        ("i386-word-wrap", 3, 1, 4, False, 0xfffffffe, 0x62, 0, 0x60, 0x60),
        ("i386-narrow-signed-addend", 3, 22, 1, False, 0x64, 0xfc, 0, 0x60, 0x60),
        ("i386-narrow-negative-result", 3, 22, 1, False, 0, 0xfc, 0, 0xfc, 0xfc),
        ("i386-halfword-negative-result", 3, 20, 2, False, 0, 0xfff8, 0, 0xfff8, 0xfff8),
        ("i386-narrow-overflow", 3, 22, 1, False, 0x15b, 5, 0, 0x60, None),
        ("amd64-explicit-subtraction", 62, 10, 4, True, 0x64, 0, -4, 0x60, 0x60),
        ("amd64-halfword-negative-result", 62, 12, 2, True, 0, 0, -8, 0xfff8, 0xfff8),
        ("amd64-byte-negative-result", 62, 14, 1, True, 0, 0, -8, 0xf8, 0xf8),
        ("amd64-explicit-overflow", 62, 10, 4, True, 0x10000005b, 0, 5, 0x60, None),
        ("amd64-narrow-underflow", 62, 10, 4, True, 0, 0, -1, 0x60, None),
        ("amd64-implicit-overflow", 62, 10, 4, False, 0x10000005b, 5, 0, 0x60, None),
    ]
    for name, machine, kind, width, rela, symbol, stored, addend, text, value in cases:
        data = fixture(machine, machine == 62, "<", width, kind, rela=rela, symbol_value=symbol,
            stored=stored, addend=addend, text_address=text)
        if check is not None:
            diagnostic = "require SHT_RELA" if machine == 62 and not rela else "exceeds operand width"
            check("relocation/overflow/" + name, data, None if value is not None else diagnostic)
        if gnu_object is None:
            continue
        linked = gnu_object.with_suffix(".linked")
        gnu_object.write_bytes(data)
        emulation = "elf_x86_64" if machine == 62 else "elf_i386"
        result = subprocess.run(["ld", "-m", emulation, f"-Ttext={text:#x}", f"--entry={text:#x}",
            "-o", linked, gnu_object], capture_output=True, text=True)
        if value is None:
            assert result.returncode != 0 and "relocation truncated to fit" in result.stderr, (name, result)
        else:
            assert result.returncode == 0, (name, result.stderr)
            plain = gnu_object.with_suffix(".info")
            subprocess.run(["objcopy", "--dump-section", ".debug_info=" + str(plain), linked], check=True)
            assert int.from_bytes(plain.read_bytes()[13:13 + width], "little") == value, name
            plain.unlink()
        linked.unlink(missing_ok=True)
    if check is not None:
        # Disallow a wide sum wrapping around before the narrower field is checked.
        check("relocation/overflow/unsigned-symbol-plus-addend", fixture(62, True, "<", 4, 10,
            symbol_value=0xfffffffffffffffe, addend=0x62), "exceeds operand width")
        # AAELF64 permits a signed or unsigned result for ABS16 and ABS32.
        for kind, width in ((259, 2), (258, 4)):
            bits = width * 8
            for addend in (-8, -(1 << (bits - 1)), -(1 << (bits - 1)) - 1):
                fits = addend >= -(1 << (bits - 1))
                address = addend % (1 << bits)
                check(f"relocation/aarch64/abs{bits}/addend-{addend}",
                    fixture(183, True, "<", width, kind, symbol_value=0, addend=addend, text_address=address),
                    None if fits else "exceeds operand width")
        for rela in (False, True):
            for label, machine, wide, order in (("arm", 40, False, "<"), ("mips", 8, False, ">"),
                    ("mips64", 8, True, ">")):
                check(f"relocation/overflow/{label}/word-wrap-{'rela' if rela else 'rel'}",
                    fixture(machine, wide, order, 4, 2, rela=rela, symbol_value=0xfffffffe, stored=0x62, addend=0x62))
            check(f"relocation/overflow/mips64-word-{'rela' if rela else 'rel'}", fixture(8, True, ">", 4, 2,
                symbol_value=0x10000005b, rela=rela))


def mips_halfwords(corpus_check, gnu_object):
    # Check the ELF field layout and the signed overflow rule against GNU ld.
    # The Rust test reader's object crate models R_MIPS_16 as a plain halfword.
    for wide in (False, True):
        bits = 64 if wide else 32
        for order, endian in ((">", "bt"), ("<", "lt")):
            emulation = f"elf{bits}{endian}smip"
            if corpus_check is not None:
                # This still leaves room for a halfword, but the ABI storage word crosses the section end.
                displacement = 3 if order == ">" else 1
                corpus_check(f"relocation/{emulation}/halfword/incomplete-word",
                    fixture(8, wide, order, 2, 1, field_delta=displacement, rela=wide),
                    "debug relocation offset or symbol outside section")
            sign_bit = 1 << (bits - 1)
            for label, symbol, addend, expected, rela in (
                    ("positive", 0x108, -8, 0x100, wide), ("negative", 0, -8, 0xfff8, wide),
                    ("signed-symbol", -8, 16, 8, wide), ("minimum", 0, -32768, 0x8000, wide),
                    ("maximum", 32767, 0, 32767, wide), ("below-minimum", -1, -32768, None, wide),
                    ("above-maximum", 32768, 0, None, wide),
                    ("sign-bit-cancellation", sign_bit, -sign_bit + 0x60, 0x60 if wide else None, True),
                    ("full-word-sum", sign_bit - 1, sign_bit - 0x5f, 0xffa0 if wide else None, True)):
                text = 0x60 if expected is None else expected
                data = fixture(8, wide, order, 2, 1, rela=rela, symbol_value=symbol % (1 << bits),
                    stored=0 if rela else addend & 0xffff, addend=addend, text_address=text)
                name = f"relocation/{emulation}/halfword/{label}"
                if corpus_check is not None:
                    corpus_check(name, data, "exceeds operand width" if expected is None else None)
                if gnu_object is None:
                    continue
                gnu_object.write_bytes(data)
                linked = gnu_object.with_suffix(".linked")
                result = subprocess.run(["mips-linux-gnu-ld", "-m", emulation, f"-Ttext={text:#x}",
                    f"--entry={text:#x}", "-o", linked, gnu_object], capture_output=True, text=True)
                if expected is None:
                    assert result.returncode != 0 and "relocation truncated to fit" in result.stderr, (name, result)
                else:
                    assert result.returncode == 0, (name, result.stderr)
                    section = gnu_object.with_suffix(".info")
                    subprocess.run(["mips-linux-gnu-objcopy", "--dump-section", ".debug_info=" + str(section), linked], check=True)
                    order_name = "big" if order == ">" else "little"
                    assert section.read_bytes()[12:] == bytes([1]) + expected.to_bytes(2, order_name) + bytes([4, 2]), name
                    section.unlink()
                linked.unlink(missing_ok=True)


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


def symbol_table_checks(check, *, strict_headers, gnu_object):
    # A defined text symbol uses SHN_XINDEX. Its index is resolved through
    # SHT_SYMTAB_SHNDX, and the four-byte CU must fit exactly in that section.
    for machine, wide, order in ((20, False, ">"), (62, True, "<")):
        word = "Q" if wide else "I"
        row = struct.Struct(order + ("II4QII2Q" if wide else "10I"))
        base = fixture(machine, wide, order, 8 if wide else 4, 1, symbol_value=0)
        shoff_field, shnum_field = (40, 60) if wide else (32, 48)
        shoff = struct.unpack_from(order + word, base, shoff_field)[0]
        headers = [list(fields) for fields in row.iter_unpack(base[shoff:])]
        headers[1][3] = 0  # A relocatable .text section starts at section-relative offset zero.
        symtab, rela, names = headers[4], headers[6], headers[7]
        data = base[:shoff]
        struct.pack_into(order + "H", data, symtab[4] + symtab[9] + (6 if wide else 14), 0xffff)
        struct.pack_into(order + word, data, rela[4] + (16 if wide else 8), 0)
        name_offset = names[5]
        string_table = data[names[4]:names[4] + name_offset] + b".symtab_shndx\0"
        names[4:6] = len(data), len(string_table)
        data.extend(string_table)
        data.extend(bytes(-len(data) % 4))
        index_offset = len(data)
        data.extend(struct.pack(order + "II", 0, 1))
        headers.append([name_offset, 18, 0, 0, index_offset, 8, 4, 0, 4, 4])
        data.extend(bytes(-len(data) % (8 if wide else 4)))
        struct.pack_into(order + word, data, shoff_field, len(data))
        struct.pack_into(order + "H", data, shnum_field, len(headers))
        table = len(data)
        data.extend(b"".join(row.pack(*entry) for entry in headers))
        label = f"relocation/elf{64 if wide else 32}/extended-symbol-index/"
        check(label + "defined-text", data)
        if gnu_object is not None:
            gnu_object.write_bytes(data)
            symbols = subprocess.run(["readelf", "-Ws", gnu_object], capture_output=True, text=True, check=True)
            assert not symbols.stderr and re.search(r"\s1\s+absolute_base$", symbols.stdout, re.MULTILINE), symbols
            info = subprocess.run(["readelf", "--debug-dump=info", gnu_object], capture_output=True, text=True, check=True)
            assert not info.stderr and re.search(r"DW_AT_low_pc\s*:\s*0\s*$", info.stdout, re.MULTILINE), info
        if not strict_headers:
            continue

        def changed_header(section, field, value):
            copy = data.copy()
            fields = headers[section].copy()
            fields[field] = value
            row.pack_into(copy, table + section * row.size, *fields)
            return copy

        for name, section, field, value, diagnostic in (
                ("missing-index-table", 8, 1, 1, "missing extended"),
                ("short-index-table", 8, 5, 4, "invalid extended"),
                ("wrong-index-stride", 8, 9, 1, "invalid extended"),
                ("relocation-link-outside", 6, 6, len(headers), "symbol table index"),
                ("relocation-link-to-text", 6, 6, 1, "symbol table"),
                ("wrong-symbol-stride", 4, 9, symtab[9] - 1, "symbol table"),
                ("partial-symbol", 4, 5, symtab[5] - 1, "symbol table"),
                ("wrong-rela-stride", 6, 9, rela[9] - 1, "relocation entry size"),
                ("partial-rela", 6, 5, rela[5] - 1, "relocation entry size")):
            check(label + name, changed_header(section, field, value), diagnostic)
        for index, diagnostic in ((0, "invalid extended"), (len(headers), "section index outside table")):
            copy = data.copy()
            struct.pack_into(order + "I", copy, index_offset + 4, index)
            check(label + f"resolved-index-{index}", copy, diagnostic)
        copy = data.copy()
        struct.pack_into(order + "I", copy, index_offset + 4, 5)  # .strtab at the same offset as .text
        check(label + "non-code-symbol-section", copy, "outside.*(text|executable)")
        duplicate = data + row.pack(*headers[8])
        struct.pack_into(order + "H", duplicate, shnum_field, len(headers) + 1)
        check(label + "duplicate-index-tables", duplicate, "duplicate extended")
