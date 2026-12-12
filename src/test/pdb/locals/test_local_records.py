import struct
import unittest
from types import SimpleNamespace

from local_records import active_spans, verify_location_report, verify_values


class VariableEvidenceTest(unittest.TestCase):
    def test_report_and_codeview_account_for_the_entire_curated_scope(self):
        entry, end, base = 0x1000, 0x1005, 0x140000000
        machine = {"rva": {"track_values": entry}, "end": end, "stackDefinition": entry,
            "changingDefinition": entry+1, "lowDefinition": entry+1, "highDefinition": entry+3,
            "instructions": [{"rva": entry, "bytes": "50"}, {"rva": entry+1, "bytes": "89d0"},
                             {"rva": entry+3, "bytes": "90"}]}
        ranges = [
            ("incoming", entry, end, ("register", 18)), ("increment", entry, end, ("register", 19)),
            ("stack_value", entry+1, end, ("stack", 4)), ("changing", entry+3, end, ("register", 17)),
            ("split_value", entry+4, end, ("piece", 0, 361)), ("split_value", entry+4, end, ("piece", 4, 362)),
        ]
        def omission(name, stop):
            return {"function": "track_values", "ownerAddress": hex(base+entry), "block": "",
                    "variable": name, "kind": "local", "start": hex(base+entry), "end": hex(base+stop),
                    "reason": "UNKNOWN_LIFETIME", "detail": "Before definition", "evidence": "Saved first use"}
        rows = [omission(name, stop) for name, stop in (
            ("stack_value", entry+1), ("changing", entry+3), ("split_value", entry+4))]
        verify_location_report(ranges, rows, base, machine)
        for changed, reported in (
            (ranges, rows[1:]), (ranges, rows+[rows[0]]),
            (ranges, [omission("stack_value", entry+2), *rows[1:]]),
            (ranges, [dict(rows[0], reason=" "), *rows[1:]]),
            (ranges, [dict(rows[0], ownerAddress=hex(base+entry+1)), *rows[1:]]),
            (ranges, [dict(rows[0], variable="parameter[0] stack_value"), *rows[1:]]),
            (ranges[:-1], rows), (ranges+[ranges[-1]], rows),
            # Even a consistent report and PDB cannot place this local before the store completes.
            (ranges+[("stack_value", entry, entry+1, ("stack", 4))], rows[1:]),
        ):
            with self.subTest(ranges=changed, omissions=reported), self.assertRaises(ValueError):
                verify_location_report(changed, reported, base, machine)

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
