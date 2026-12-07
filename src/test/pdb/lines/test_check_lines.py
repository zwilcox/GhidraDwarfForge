import unittest
from check_lines import read_c13


def contribution(offset, size, rows):
    result = ["- !Lines", f"  CodeSize: {size}", f"  RelocOffset: {offset}", "  RelocSegment: 1", "  Blocks:",
        "    - FileName: recovered.pdb.c", "      Lines:"]
    for relative, line in rows:
        result.extend([f"        - Offset: {relative}", f"          LineStart: {line}"])
    return "\n".join(result) + "\n"


class LineContributionsTest(unittest.TestCase):
    def test_half_open_instruction_ends_and_discontiguous_rows_on_same_line(self):
        sections = [(64, 0x1000)]
        first = contribution(4, 4, [(0, 10), (2, 20)])
        second = contribution(17, 2, [(0, 10)])
        _, actual = read_c13(first + second, sections)
        self.assertEqual(actual, {0x1004:("recovered.pdb.c", 10), 0x1005:("recovered.pdb.c", 10),
            0x1006:("recovered.pdb.c", 20), 0x1007:("recovered.pdb.c", 20),
            0x1011:("recovered.pdb.c", 10), 0x1012:("recovered.pdb.c", 10)})
        for invalid in (first + contribution(7, 2, [(0, 14)]), contribution(62, 3, [(0, 1)]),
                contribution(4, 4, [(4, 10)]), contribution(4, 4, [(0, 10), (0, 20)])):
            with self.assertRaises(ValueError):
                read_c13(invalid, sections)

    def test_no_row_applies_before_first_offset(self):
        _, actual = read_c13(contribution(2, 5, [(3, 8)]), [(10, 0x4000)])
        self.assertEqual(set(actual), {0x4005, 0x4006})


if __name__ == "__main__":
    unittest.main()
