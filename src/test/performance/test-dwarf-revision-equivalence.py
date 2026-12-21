#!/usr/bin/env python3
"""Check the permitted DWARF encoding differences and reject changes in meaning."""
import importlib.util
from contextlib import nullcontext
from pathlib import Path
import struct
import subprocess
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('comparison', Path(__file__).with_name('dwarf-revision-equivalence.py'))
COMPARE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)

OLD = '''0x00000000: Compile Unit: length = 0x40, format = DWARF32, version = 0x0005, unit_type = DW_UT_compile, abbr_offset = 0x0000, addr_size = 0x08
0x0000000c: DW_TAG_compile_unit
              DW_AT_name [DW_FORM_strp] ("test.dbg.c")
0x00000010:   DW_TAG_base_type
                DW_AT_name [DW_FORM_strp] ("signed  integer")
                DW_AT_byte_size [DW_FORM_data1] (0x04)
0x00000018:   DW_TAG_subprogram
                DW_AT_name [DW_FORM_strp] ("probe")
                DW_AT_type [DW_FORM_ref4] (0x00000010 "signed  integer")
                DW_AT_low_pc [DW_FORM_addr] (0x0000000000401000)
                DW_AT_decl_file [DW_FORM_data1] ("D:/work/test.dbg.c")
                DW_AT_decl_line [DW_FORM_data1] (7)
                DW_AT_location [DW_FORM_exprloc] (DW_OP_fbreg -8)
0x00000030:   NULL
'''
NEW = OLD.replace('0x00000010', '0x00000014').replace('0x00000018:', '0x0000001c:').replace(
    '0x00000030:', '0x00000034:').replace('0x00000014:   DW_TAG_base_type',
    '              DW_AT_comp_dir [DW_FORM_strp] ("D:/work")\n0x00000014:   DW_TAG_base_type')


def elf(payload=b'line bytes', address=0x401000, identity=62, strings=b'strings', abbrev=b'\x01\x11\x01\x03\x0e\0\0\0'):
    names = b'\0.shstrtab\0.debug_info\0.debug_abbrev\0.debug_str\0.debug_line\0'
    contents = [b'', names, b'info', abbrev, strings, payload]
    labels = ['', '.shstrtab', '.debug_info', '.debug_abbrev', '.debug_str', '.debug_line']
    headers, data = [], bytearray(b'\0' * 64)
    for i, (name, content) in enumerate(zip(labels, contents)):
        headers.append(struct.pack('<IIQQQQIIQQ', names.index(name.encode() + b'\0'),
            0 if i == 0 else 3 if i == 1 else 1, 0, address if i == 5 else 0,
            len(data), len(content), 0, 0, 1, 0))
        data.extend(content)
    table = len(data)
    data.extend(b''.join(headers))
    data[:64] = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01' + b'\0' * 10,
        2, identity, 1, 0, 0, table, 0, 64, 0, 0, 64, len(headers), 1)
    return bytes(data)


class RevisionComparisonTest(unittest.TestCase):
    def test_split_entry_requires_matching_source_and_exact_bytes(self):
        source = ['', 'int helper', '    (int n) {', '    return helper(n - 1);', '}']
        entries = {'helper': 0x401000}
        changes = COMPARE.split_declarations(source, entries)
        self.assertEqual(changes, {'helper': (0x401000, 2)})
        self.assertEqual(COMPARE.split_declarations(['    helper', '    (n);'], entries), {})
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            COMPARE.split_declarations(source * 2, entries)

        def program(rows):
            prefix = b'\x00\x09\x02' + struct.pack('<Q', 0x401000) + b'\x04\x00'
            body = prefix + rows + b'\x00\x01\x01'
            return struct.pack('<I', len(body)) + body

        # One instruction on line 4 at entry+4. The corrected first row is
        # line 2 at entry, followed by the unchanged line 4 at entry+4.
        table = '0x401004 4 0 0 0 0 0 is_stmt\n'
        expected = {'.debug_line': program(b'\x13\x4c'), '.debug_info': b'X\x02\0Y', '.debug_str': b'helper'}
        for moved in (False, True):
            prior = 4 if moved else 1
            attributes = [' <1><0>: Abbrev Number: 1 (DW_TAG_subprogram)',
                '    <0> DW_AT_name : (strp) (offset: 0x10): helper',
                f'    <1> DW_AT_decl_line : (data2) {prior}']
            original = {**expected, '.debug_line': program(b'\x15\x4a' if moved else b'\x4d'),
                '.debug_info': bytes([88, prior, 0, 89])}
            rows = ('0x401000 4 0 0 0 0 0 is_stmt\n' if moved else '') + table

            def compare(candidate):
                with patch.object(COMPARE, 'paired_sections', return_value=(original.copy(), candidate)), \
                        patch.object(COMPARE, 'decoded_lines', return_value=(b'', rows)), \
                        patch.object(COMPARE, 'read_attributes', return_value=nullcontext(attributes)):
                    return COMPARE.compare_split(None, None, None, source, changes)

            self.assertEqual(compare(expected), {'splitDeclarations': 1, 'bodyCalls': int(moved)})
            for key in expected:
                changed = {**expected, key: expected[key][:-1] + b'!'}
                with self.subTest(section=key), self.assertRaisesRegex(ValueError, 'unexpected section'):
                    compare(changed)
            with self.assertRaisesRegex(ValueError, 'unexpected section'):
                compare({**expected, '.debug_line': program(b'\x13\x4d')})
            if moved:
                source[3] = '    return 0;'
                with self.assertRaisesRegex(ValueError, 'not a body call'):
                    compare(expected)

    def test_split_line_operands(self):
        self.assertEqual(COMPARE.row_bytes(0, -65), b'\x03\xbf\x7f\x12')
        self.assertEqual(COMPARE.row_bytes(128, 64), b'\x03\xc0\x00\x02\x80\x01\x12')
        self.assertEqual(COMPARE.row_bytes(17, -5), b'\xfb')

    def test_compact_lists_preserve_order_and_expressions(self):
        def section(entries):
            return struct.pack('<IHBBI', 8 + len(entries), 5, 8, 0, 0) + entries

        for locations in (False, True):
            name = '.debug_loclists' if locations else '.debug_rnglists'
            absolute, base = (7, 6) if locations else (6, 5)
            expression = b'\x01\x50' if locations else b''
            first = bytes([absolute]) + struct.pack('<QQ', 0x1234, 0x1237) + expression + b'\0'
            compact = bytes([base]) + struct.pack('<Q', 0x1234) + b'\x04\x00\x03' + expression + b'\0'
            second = bytes([absolute]) + struct.pack('<QQ', 0x5678, 0x567b) + expression + b'\0'
            with self.subTest(name=name):
                expected = {12: 12, 12 + len(first): 12 + len(compact)}
                self.assertEqual(COMPARE.compact_list_offsets(name, section(first + second),
                    section(compact + second)), expected)
                for invalid in (second + compact, compact, compact.replace(b'\x04\x00\x03', b'\x04\x01\x03')):
                    with self.assertRaises(ValueError):
                        COMPARE.compact_list_offsets(name, section(first + second), section(invalid))
                if locations:
                    with self.assertRaisesRegex(ValueError, 'expressions changed'):
                        COMPARE.compact_list_offsets(name, section(first), section(compact.replace(b'\x50', b'\x51')))

    def test_only_bound_die_offsets_move(self):
        info = struct.pack('<III', 0x18, 0x28, 0x28)
        offsets = {'.debug_rnglists': {0x18: 0x12}, '.debug_loclists': {0x28: 0x20}}
        lines = ['    <0>  DW_AT_ranges : (sec_offset) 0x18',
            '    <4> DW_AT_location : (sec_offset) 0x28 (location list)',
            '    <8> DW_AT_type : (ref4) <0x28>']
        self.assertEqual(COMPARE.remap_die_offsets(info, lines, offsets), (struct.pack('<III', 0x12, 0x20, 0x28), 2))
        for invalid in (lines[0].replace('0x18', '0x19'), lines[0].replace('<0>', '<1>')):
            with self.assertRaises(ValueError):
                COMPARE.remap_die_offsets(info, [invalid], offsets)

    def test_decoded_line_comparison_retains_all_row_fields(self):
        def unit(program):
            return struct.pack('<IHBBI', 8 + len(program), 5, 8, 0, 0) + program

        def decoded(total, row):
            text = ('path: file format elf64-x86-64\n.debug_line contents:\n'
                f'debug_line[0x00000000]\n    total_length: {total}\n{row}\n')
            return subprocess.CompletedProcess([], 0, text, '')

        row = '0x401200 15 0 0 0 0 0 is_stmt end_sequence'
        with patch.object(COMPARE.subprocess, 'run', side_effect=[decoded('0x10', row),
                decoded('0x0f', row), decoded('0x0f', row.replace(' 15 ', ' 16 '))]):
            original = COMPARE.decoded_lines('old.dbg', unit(b'abc'))
            self.assertEqual(original, COMPARE.decoded_lines('new.dbg', unit(b'ab')))
            self.assertNotEqual(original, COMPARE.decoded_lines('new.dbg', unit(b'ab')))

    def test_documented_directory_only(self):
        self.assertEqual(COMPARE.compare_decoded(OLD, NEW, 'D:/work'), 4)

    def test_reject_metadata_and_value_changes(self):
        for before, after in [('"D:/work"', '"D:/elsewhere"'),
                ('DW_AT_comp_dir', 'DW_AT_description'),
                ('0x00000014 "signed', '0x0000001c "signed')]:
            changed = NEW.replace(before, after)
            self.assertNotEqual(changed, NEW)
            with self.subTest(before=before), self.assertRaises(ValueError):
                COMPARE.compare_decoded(OLD, changed, 'D:/work')
        for before, after in [('0x04', '0x08'), ('(7)', '(8)'), ('0x0000000000401000', '0x0000000000401001'),
                ('DW_OP_fbreg -8', 'DW_OP_fbreg -16'), ('signed  integer', 'signed integer'),
                ('DW_FORM_data1', 'DW_FORM_udata'), ('D:/work/test.dbg.c', 'D:/wrong/test.dbg.c'),
                ('DW_TAG_base_type', 'DW_TAG_pointer_type'), ('addr_size = 0x08', 'addr_size = 0x04')]:
            with self.subTest(before=before), self.assertRaises(ValueError):
                COMPARE.compare_decoded(OLD, NEW.replace(before, after), 'D:/work')

    def test_reject_wrong_baseline_and_unparsed_data(self):
        for old, new in [(NEW, NEW), (OLD, OLD), (OLD, NEW + 'unparsed garbage\n'),
                (OLD, NEW.replace('0x00000014 "signed', '0x00000099 "signed'))]:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                COMPARE.compare_decoded(old, new, 'D:/work')

    def test_section_bytes_metadata_and_identity(self):
        original = elf()
        self.assertIn('.debug_line', COMPARE.compare_sections(original, original))
        for changed in (elf(b'line bytex'), elf(address=0x401001), elf(identity=183), original[:-1]):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                COMPARE.compare_sections(original, changed)

    def test_string_table_addition_is_exact(self):
        original = elf()
        abbreviation = b'\x01\x11\x01\x03\x0e\x1b\x0e\0\0\0'
        COMPARE.compare_sections(original, elf(strings=b'stringsD:/work\0', abbrev=abbreviation), 'D:/work')
        for strings in (b'strings', b'stringsD:/work\0extra', b'stringsD:/work\0D:/work\0',
                b'stringxD:/work\0'):
            with self.subTest(strings=strings), self.assertRaises(ValueError):
                COMPARE.compare_sections(original, elf(strings=strings, abbrev=abbreviation), 'D:/work')

        for changed in (abbreviation + b'\0', abbreviation.replace(b'\x03\x0e', b'\x03\x08'),
                abbreviation.replace(b'\x1b\x0e', b'')):
            with self.subTest(abbreviation=changed), self.assertRaises(ValueError):
                COMPARE.compare_sections(original, elf(strings=b'stringsD:/work\0', abbrev=changed), 'D:/work')


if __name__ == '__main__':
    unittest.main()
