import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from machine_symbols import (FRAME, REGISTER, SUBFIELD, S_BPREL32, S_REGREL32,
                             parameter_locations, parameters_from_records)


def cv(kind, payload):
    return struct.pack("<HH", len(payload)+2, kind) + payload


def local(flags, name):
    return cv(0x113e,struct.pack("<IH", 0x74, flags) + name.encode() + b"\0")


def definition(kind, relative=0, length=8, member=0, gaps=b""):
    prefix = struct.pack("<HH", 1, 0)
    if kind == SUBFIELD:
        prefix += struct.pack("<I", member)
    return cv(kind, prefix + struct.pack("<IHH", relative, 1, length) + gaps)


def procedure(body):
    head = bytearray(36)
    struct.pack_into("<I", head, 12, 8)
    struct.pack_into("<IH", head, 28, 0, 1)
    struct.pack_into("<I", head, 4, 4 + len(cv(0x1110, head)) + len(body))
    return b"\x04\0\0\0" + cv(0x1110, head) + body + cv(6, b"")


class ParameterLocationTest(unittest.TestCase):
    def read(self, body, stop=0x1004):
        pe = SimpleNamespace(sections=[{"address":0x1000, "virtual_size":64}])
        symbol = {"display":"arm_arguments","rva":0x1000,"size":8,"formalNames":["weight","count"]}
        with patch("machine_symbols.module_symbols", return_value=[procedure(body)]):
            return parameter_locations(None,pe,symbol,stop)

    def test_whole_procedure_parameters_require_msvc_order_and_valid_frame_base(self):
        relative = lambda name, register: struct.pack("<iIH", 4, 0x74, register) + name.encode() + b"\0"
        based = struct.pack("<iI", 8, 0x74) + b"count\0"
        frame = bytes(22) + struct.pack("<I", 2 << 16)
        weight = relative("weight", 21)
        count = relative("count", 21)
        passing = cv(S_REGREL32, weight) + cv(S_REGREL32, count)
        self.assertEqual(self.read(passing)["count"], [(S_REGREL32, None)])
        self.assertEqual(self.read(cv(0x1012, frame) + cv(S_REGREL32, weight) + cv(S_BPREL32, based))["count"],
                         [(S_BPREL32, None)])
        for broken in (cv(S_REGREL32, count) + cv(S_REGREL32, weight),
                       local(1, "weight") + definition(REGISTER) + cv(S_REGREL32, count),
                       cv(S_REGREL32, weight) + cv(S_BPREL32, based),
                       cv(S_REGREL32, relative("weight", 0)) + cv(S_REGREL32, count)):
            with self.subTest(body=broken.hex()), self.assertRaises(ValueError):
                self.read(broken)
        with self.assertRaises(ValueError):
            self.read(passing, stop=0x1008)
        table = {0x1000:(0x1008, struct.pack("<IBBHI", 0x74, 0, 0, 2, 0x1001)),
                 0x1001:(0x1201, struct.pack("<III", 2, 0x74, 0x74))}
        rows = [(S_REGREL32, weight), (S_REGREL32, count), (S_REGREL32, relative("scratch", 21))]
        self.assertEqual(parameters_from_records(rows, table, 0x1000), [("weight", 0x74), ("count", 0x74)])
        with self.assertRaises(ValueError):
            parameters_from_records(rows[:1], table, 0x1000)

    def test_requires_both_members_or_a_whole_location_and_honors_gaps(self):
        parts = local(1, "weight") + definition(SUBFIELD, member=0) + definition(SUBFIELD, member=4)
        count = local(1, "count") + definition(REGISTER)
        self.assertEqual(self.read(parts+count)["weight"], [(SUBFIELD,0),(SUBFIELD,4)])
        whole = local(1, "weight") + definition(FRAME)
        self.assertEqual(self.read(whole+count)["weight"], [(FRAME,None)])
        for incorrect in (
            local(0x101, "weight") + definition(FRAME) + count,
            local(1, "weight") + definition(SUBFIELD,member=0) + count,
            whole + local(1, "count") + definition(REGISTER,gaps=struct.pack("<HH",4,1)),
            whole + local(1, "count") + definition(REGISTER,relative=5,length=3),
            whole + local(0, "count") + definition(REGISTER),
        ):
            with self.subTest(incorrect=incorrect.hex()),self.assertRaises(ValueError):
                self.read(incorrect)


if __name__ == "__main__":
    unittest.main()
