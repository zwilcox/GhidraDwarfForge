import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / folder) for folder in ("machines", "locals")]
from member_locations import receiver


def record(kind, body):
    return struct.pack("<HH", len(body) + 2, kind) + body


def member(body):
    start = bytearray(35) + b"shapes::Drawing::measure\0"
    struct.pack_into("<I", start, 12, 16)
    struct.pack_into("<IH", start, 28, 0, 1)
    struct.pack_into("<I", start, 4, 4 + len(record(0x1110, start)) + len(body))
    return struct.pack("<I", 4) + record(0x1110, start) + body + record(6, b"")


class ReceiverLocationsTest(unittest.TestCase):
    def read(self, flags=1, gaps=b"", extra=b""):
        declaration = record(0x113e, struct.pack("<IH", 0x1001, flags) + b"this\0")
        active = record(0x1141, struct.pack("<HHIHH", 330, 0, 0, 1, 5))
        saved = record(0x1145, struct.pack("<HHiIHH", 335, 0, 64, 5, 1, 11) + gaps)
        pe = SimpleNamespace(sections=[{"address": 0x1000, "virtual_size": 16}])
        with patch("member_locations.module_symbols", return_value=[member(declaration + active + saved + extra)]):
            return receiver(None, pe, 0x1000, [0x1000, 0x1005])

    def test_reads_the_numeric_home_and_offset(self):
        self.assertEqual([("register", 330, 0), ("memory", 335, 64)], self.read())

    def test_rejects_a_gap_or_two_competing_homes_at_the_saved_pc(self):
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous receiver"):
            self.read(gaps=struct.pack("<HH", 0, 1))
        extra = record(0x1141, struct.pack("<HHIHH", 330, 0, 5, 1, 11))
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous receiver"):
            self.read(extra=extra)

    def test_requires_a_live_formal_parameter(self):
        for flags in (0, 0x101):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "Missing or ambiguous receiver"):
                self.read(flags=flags)
