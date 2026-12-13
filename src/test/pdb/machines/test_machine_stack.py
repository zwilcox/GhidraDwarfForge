import unittest
from machine_stack import verify_stack


class FramePointerOmissionTest(unittest.TestCase):
    base = 0x04000000
    facts = {"symbols":{"_entry":{"display":"entry"}, "_stdcall_calc@8":{"display":"stdcall_calc"},
                        "_cdecl_calc":{"display":"cdecl_calc"}},
             "code":{"chain":["_entry","_stdcall_calc@8","_cdecl_calc"],"calls":{
                 "_entry":[{"target":"_stdcall_calc@8","return":0x1031}],
                 "_stdcall_calc@8":[{"target":"_cdecl_calc","return":0x1045}]}}}
    rows = [" # ChildEBP RetAddr", "00 0019fe10 04001045 machines!cdecl_calc+0x4",
            "01 0019fe20 04001031 machines!stdcall_calc+0x15 [file @ 8]",
            "02 0019fe34 77f00000 machines!entry+0x11",
            "03 0019fe40 00000000 KERNEL32!BaseThreadInitThunk+0x14"]

    def test_checks_the_runtime_return_address_of_every_original_call(self):
        result = verify_stack(self.rows,self.facts,self.base)
        self.assertEqual([row["function"] for row in result],["cdecl_calc","stdcall_calc","entry"])
        for old,new in (("04001045","04001043"),("04001031","04001035"),("stdcall_calc+","cdecl_calc+"),
                        ("0019fe34","0019fe20"),("machines!entry","other!entry")):
            with self.subTest(old=old), self.assertRaises(ValueError):
                verify_stack([row.replace(old,new) for row in self.rows],self.facts,self.base)
        with self.assertRaises(ValueError):
            verify_stack(self.rows[:3],self.facts,self.base)

    def test_handles_64_bit_debugger_addresses_without_truncation(self):
        base = 0x7ff600000000
        rows = ["000000ed`bbfef000 00007ff6`00001045 machines!cdecl_calc+0x4",
                "000000ed`bbfef010 00007ff6`00001031 machines!stdcall_calc+0x15",
                "000000ed`bbfef020 00007ffc`00001000 machines!entry"]
        self.assertEqual(verify_stack(rows,self.facts,base)[0]["return"],base+0x1045)
        with self.assertRaises(ValueError):
            verify_stack(rows,self.facts,base+2**32)


if __name__ == "__main__":
    unittest.main()
