"""Check that an equal-size unsigned field or an unrelated structure cannot pass the static fixture."""
import struct
import unittest

from check_fixture_symbols import structure_layout


def member(name, typ, offset):
    value = struct.pack("<HHIH", 0x150d, 3, typ, offset) + name.encode() + b"\0"
    padding = -len(value) % 4
    return value + bytes(0xf0 + n for n in range(padding, 0, -1))


def structure(name, count, flags, fields, size):
    return struct.pack("<HHIIIH", count, flags, fields, 0, 0, size) + name.encode() + b"\0"


class FixtureSymbolsTest(unittest.TestCase):
    def setUp(self):
        self.table = {
            0x1000: (0x1001, struct.pack("<IH", 0x1001, 2)),
            0x1001: (0x1505, structure("ForgePair", 0, 0x80, 0, 0)),
            0x1002: (0x1505, structure("ForgePair", 2, 0, 0x1003, 8)),
            0x1003: (0x1203, member("first", 0x74, 0) + member("second", 0x74, 4)),
        }

    def test_compiler_forward_and_analyst_definition(self):
        result = [("first", 0x74, 0), ("second", 0x74, 4)]
        self.assertEqual(structure_layout(self.table, 0x1000, "ForgePair", True), result)
        self.assertEqual(structure_layout(self.table, 0x1002, "ForgePair", False), result)

    def test_preserves_signedness_and_offset(self):
        for typ, offset in ((0x75, 4), (0x74, 0)):
            self.table[0x1003] = (0x1203, member("first", 0x74, 0) + member("second", typ, offset))
            with self.subTest(typ=typ, offset=offset), self.assertRaisesRegex(ValueError, "signed integer types or offsets"):
                structure_layout(self.table, 0x1000, "ForgePair", True)

    def test_follows_the_global_type_to_its_definition(self):
        self.table[0x1002] = (0x1505, structure("OtherPair", 2, 0, 0x1003, 8))
        with self.assertRaisesRegex(ValueError, "no unique definition"):
            structure_layout(self.table, 0x1000, "ForgePair", True)


if __name__ == "__main__":
    unittest.main()
