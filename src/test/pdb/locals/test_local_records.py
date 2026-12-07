import struct
import unittest
from types import SimpleNamespace

from local_records import active_spans, verify_values


class VariableEvidenceTest(unittest.TestCase):
    def test_excludes_serialized_gaps_and_rejects_ranges_that_exceed_the_procedure(self):
        pe = SimpleNamespace(sections=[{"address": 0x1000}])
        machine = {"rva": {"track_values": 0x1010}, "end": 0x1030}
        range_record = struct.pack("<IHH", 0x10, 1, 32)
        self.assertEqual(list(active_spans(range_record + struct.pack("<4H", 2, 3, 11, 7), 0, pe, machine)),
                         [(0x1010, 0x1012), (0x1015, 0x101b), (0x1022, 0x1030)])
        for data in (range_record + struct.pack("<4H", 5, 3, 7, 4), range_record + struct.pack("<2H", 31, 2),
                     range_record + struct.pack("<2H", 4, 0), struct.pack("<IHH", 0x11, 1, 32),
                     struct.pack("<IHH", 0xf, 1, 1), struct.pack("<IHH", 0x10, 0, 1)):
            with self.subTest(data=data), self.assertRaises(ValueError):
                list(active_spans(data, 0, pe, machine))

    def test_requires_complete_distinct_pieces_and_a_surviving_copy_at_the_second_stop(self):
        first = {"incoming": [("register", 18)], "increment": [("register", 19)], "changing": [("register", 17)],
                 "stack_value": [("stack", 4)], "split_value": [("piece", 0, 361), ("piece", 4, 362)]}
        second = dict(first, increment=[("register", 360)], changing=[("register", 19)])
        facts = {"incrementCopy": "R8D", "lowRegister": "R9D", "highRegister": "R10D", "frameSize": 8, "stackOffset": -4}
        verify_values([first, second], facts, [first, second])
        for incorrect in (dict(second, increment=[("register", 19)]), dict(second, changing=[("register", 17)]),
                          dict(second, split_value=[("piece", 0, 361)]), dict(second, split_value=[("piece", 0, 362), ("piece", 4, 361)]),
                          dict(second, stack_value=[("stack", -4)])):
            with self.subTest(incorrect=incorrect), self.assertRaises(ValueError):
                verify_values([first, incorrect], facts, [first, second])


if __name__ == "__main__":
    unittest.main()
