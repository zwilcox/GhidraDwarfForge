"""DWARF 5 name and code-address indices that select the second contribution."""
import struct


def checks(with_sections, check, *, strict_headers):
    for wide in (False, True):
        for order in ("<", ">"):
            address_size = 8 if wide else 4
            pack = lambda fmt, *values: struct.pack(order + fmt, *values)
            address = lambda n: pack("Q" if wide else "I", n)
            unit = lambda data: pack("I", len(data)) + data
            label = f"indexed-table/elf{address_size * 8}{'le' if order == '<' else 'be'}/"
            strings = b"unused.c\0unused\0indexed.c\0answer\0"
            string_header = pack("HH", 5, 0)
            address_header = pack("HBB", 5, address_size, 0)
            unused_strings = unit(string_header + pack("II", 0, strings.index(b"unused\0")))
            unused_addresses = unit(address_header + address(0x2000))
            string_entries = pack("II", strings.index(b"indexed.c"), strings.index(b"answer"))

            def fixture(index_width=1, *, string_index=1, address_index=0, string_base=None, address_base=None,
                    str_header=string_header, addr_header=address_header, str_values=string_entries,
                    addr_values=None):
                strx, addrx = (0x25 + index_width - 1, 0x29 + index_width - 1) if index_width else (0x1a, 0x1b)
                index = lambda n: n.to_bytes(index_width or 1, "little" if order == "<" else "big")
                # CU names and variable names use .debug_str_offsets. low_pc uses .debug_addr.
                abbrev = bytes([1, 0x11, 1, 0x72, 0x17, 0x73, 0x17, 3, strx, 0x11, addrx, 0x12, 0x0b, 0, 0,
                    2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
                    3, 0x34, 0, 3, strx, 0x49, 0x13, 0x3f, 0x0c, 0x1c, 0x0b, 0, 0, 0])
                cu = pack("HBBI", 5, 1, address_size, 0) + bytes([1]) + pack("II",
                    len(unused_strings) + 8 if string_base is None else string_base,
                    len(unused_addresses) + 8 if address_base is None else address_base)
                cu += index(0) + index(address_index) + bytes([4])
                type_offset = len(cu) + 4
                cu += b"\x02int\0\x04\x05\x03" + index(string_index) + pack("I", type_offset) + bytes([1, 42, 0])
                return with_sections(wide, order, {".debug_abbrev": abbrev, ".debug_info": unit(cu), ".debug_str": strings,
                    ".debug_str_offsets": unused_strings + unit(str_header + str_values),
                    ".debug_addr": unused_addresses + unit(addr_header + (address(0x1000) if addr_values is None else addr_values))})

            for width in (1, 2, 3, 4):
                check(label + f"indices-{width}", fixture(width), units=1, ranges=1, references=1, llvm_unit="indexed.c")
            check(label + "uleb-indices", fixture(0), units=1, ranges=1, references=1, debugger_value=42)
            check(label + "wrong-address-contribution", fixture(address_base=8), "outside a valid")
            if strict_headers:
                for name, kwargs, reason in (
                        ("address-index-past-end", {"address_index": 1}, "index outside .debug_addr"),
                        ("string-index-past-end", {"string_index": 2}, "index outside .debug_str_offsets"),
                        ("address-base-in-header", {"address_base": 4}, "does not match a contribution"),
                        ("string-base-in-header", {"string_base": 4}, "does not match a contribution"),
                        ("address-v4", {"addr_header": pack("HBB", 4, address_size, 0)}, "indexed table version"),
                        ("string-v4", {"str_header": pack("HH", 4, 0)}, "indexed table version"),
                        ("invalid-address-size", {"addr_header": pack("HBB", 5, 3, 0)}, "invalid address size"),
                        ("segmented-address", {"addr_header": pack("HBB", 5, address_size, 2)}, "segmented"),
                        ("string-reserved", {"str_header": pack("HH", 5, 1)}, "padding"),
                        ("partial-offset", {"str_values": string_entries[:-1]}, "truncated indexed table entry"),
                        ("partial-address", {"addr_values": address(0x1000)[:-1]}, "truncated indexed table entry"),
                        ("strp-after-end", {"str_values": pack("II", 0, len(strings))}, "unexpected end")):
                    check(label + name, fixture(**kwargs), reason)
