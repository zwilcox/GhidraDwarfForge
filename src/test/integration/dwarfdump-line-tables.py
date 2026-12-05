"""Line-table prologues, source paths and address-state changes across DWARF versions."""
import struct


def checks(with_sections, check, *, strict_headers):
    for wide in (False, True):
        for order in ("<", ">"):
            width = 8 if wide else 4
            pack = lambda fmt, *values: struct.pack(order + fmt, *values)
            word = "Q" if wide else "I"
            base = f"line/elf{8 * width}{'le' if order == '<' else 'be'}/"

            def address(pc):
                return bytes([0, width + 1, 2]) + pack(word, pc)

            def sample(version, program, *, prologue=None, names=None, has_cu_file=True,
                    header_width=width, segment=0, string_bytes=b"unit.c\0", line_string_bytes=b"src\0"):
                # opcode_base=14. Standard opcode 13 is unknown and has two ULEB operands.
                header = bytes([1]) + (bytes([1]) if version >= 4 else b"")
                header += bytes([1, 0xfb, 128, 14, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 2])
                if prologue is not None:
                    header = prologue
                if names is None:
                    if version < 5:
                        names = b"src\0\0unit.c\0\x01\0\0\0"
                    else:
                        # directory path (line_strp), file path (strp), directory (data2).
                        names = bytes([1, 1, 0x1f, 1]) + pack("I", 0)
                        names += bytes([2, 1, 0x0e, 2, 5, 1]) + pack("IH", 0, 0)
                header += names
                body = pack("H", version)
                if version == 5:
                    body += bytes([header_width, segment])
                body += pack("I", len(header)) + header + program
                cu_version = 5 if version == 5 else 4
                cu = pack("HBBI", 5, 1, width, 0) if cu_version == 5 else pack("HIB", 4, 0, width)
                abbrev = bytes([1, 0x11, 0, 0x10, 0x17])  # DW_AT_stmt_list
                cu += b"\x01" + pack("I", 0)
                if has_cu_file:
                    abbrev += bytes([3, 8])
                    cu += b"unit.c\0"
                sections = {".debug_abbrev": abbrev + bytes(3), ".debug_info": pack("I", len(cu)) + cu,
                    ".debug_line": pack("I", len(body)) + body, ".debug_line_str": line_string_bytes,
                    ".debug_str": string_bytes}
                return with_sections(wide, order, sections)

            end = bytes([0, 1, 1])
            if strict_headers:
                copy = bytes([4, 0, 1])
                live = address(0x1000) + copy + bytes([2, 1]) + end
                for label, pc in (("max", (1 << (width * 8)) - 1), ("max-minus-one", (1 << (width * 8)) - 2)):
                    sequence = address(pc) + copy + end
                    elf = sample(5, sequence + live)
                    check(base + label + "/generic", elf, line_rows=2)
                    check(base + label + "/original", elf, mode="--verify-original", line_rows=2)
                    check(base + label + "/export", elf, "discarded line address", mode="--verify-export")
                reversed_sequence = address(0x1002) + copy + address(0x800) + copy + end
                check(base + "backward-unmapped/export", sample(5, reversed_sequence + live),
                    "discarded line address", mode="--verify-export")
                check(base + "repeated-live/export", sample(5, live + live), mode="--verify-export", line_rows=4)
            for version in (2, 3, 4, 5):
                select = bytes([4, 0 if version == 5 else 1])
                start = address(0x1000) + select
                # Advance to +1 with const_add_pc; the special opcode emits a row at +2.
                # fixed_advance_pc then terminates the four-byte text section.
                flags = bytes([3, 10, 5, 4, 6, 7])  # advance_line to 11, then special opcode selects line 6
                if version >= 3:
                    flags += bytes([10, 11, 12, 2])
                if version >= 4:
                    flags += bytes([0, 2, 4, 3])
                sequence = start + bytes([1]) + flags + bytes([13, 0x80, 1, 3, 8, 142, 9]) + pack("H", 2) + end
                label = base + f"v{version}/"
                check(label + "opcodes", sample(version, sequence), line_rows=3)
                # set_address may jump back between separately terminated sequences.
                check(label + "sequence-reset", sample(version, sequence + sequence), line_rows=6)
                check(label + "backward-live", sample(version, start + bytes([2, 2, 1]) + address(0x1000) + end),
                    "decreases within a sequence")
                dead = address((1 << (width * 8)) - 1) + bytes([1, 8, 9]) + pack("H", 2) + end
                check(label + "discarded-then-live", sample(version, dead + sequence), line_rows=3)
                check(label + "invalid-file", sample(version, start + bytes([4, 8, 1]) + end), "absent file")
                if version < 5:
                    implicit_file = address(0x1000) + bytes([4, 0, 1, 2, 4]) + end
                    check(label + "cu-file", sample(version, implicit_file), line_rows=2)
                    check(label + "missing-cu-file", sample(version, implicit_file, has_cu_file=False), "absent file")

            row = address(0x1000) + bytes([4, 0, 1, 2, 4]) + end
            # DW_LNCT_directory_index permits data1, data2 and udata. Include optional timestamp,
            # size and MD5 metadata so the following row also proves their operands were consumed.
            directories = bytes([1, 1, 8, 1]) + b"src\0"
            for form, index in ((0x0b, bytes(1)), (5, pack("H", 0)), (0x0f, bytes(1))):
                files = bytes([5, 1, 8, 2, form, 3, 6, 4, 0x0f, 5, 0x1e, 1]) + b"unit.c\0" + index
                files += pack("I", 1200) + bytes([25]) + bytes(range(16))
                check(base + f"v5/directory-form-{form}", sample(5, row, names=directories + files), line_rows=2)
            bad = [
                ("segment", {"segment": 1}, "segment"),
                ("empty-length", {"prologue": bytes([0, 1, 1, 0, 1, 1])}, "instruction length"),
                ("empty-ops", {"prologue": bytes([1, 0, 1, 0, 1, 1])}, "maximum operations"),
                ("empty-range", {"prologue": bytes([1, 1, 1, 0, 0, 1])}, "line range"),
                ("empty-base", {"prologue": bytes([1, 1, 1, 0, 1, 0])}, "opcode base"),
                ("missing-dir-path", {"names": bytes([1, 4, 0x0f, 1, 0])}, "path format|format path"),
                ("duplicate-path", {"names": bytes([2, 1, 8, 1, 8, 1, 0, 0])}, "path format|format path"),
                ("count", {"names": bytes([1, 1, 8, 4, 0])}, "count exceeds|end of input"),
            ]
            if strict_headers:
                file_table = bytes([1, 1, 8, 1]) + b"unit.c\0"
                bad += [
                    ("width", {"header_width": 4 if wide else 8}, "address size"),
                    ("unterminated-path", {"string_bytes": b"unit.c"}, "end of|unterminated"),
                    ("path-form", {"names": bytes([1, 1, 0x0b, 1, 1]) + file_table}, "invalid line table path form"),
                    ("dir-index-form", {"names": directories + bytes([2, 1, 8, 2, 6, 1, 0]) + pack("I", 0)},
                        "invalid directory index form"),
                ]
            for label, kwargs, error in bad:
                check(base + "v5/" + label, sample(5, row, **kwargs), error)
