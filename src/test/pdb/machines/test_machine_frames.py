import unittest

from machine_frames import check_frames


class FrameDataTest(unittest.TestCase):
    symbols = {"_entry":{"rva":0x1020,"size":16}, "_cdecl_calc":{"rva":0x1000,"size":24}}
    code = {"chain":["_entry","_cdecl_calc"],"stops":{"forge_cdecl_stop":0x1004},
            "calls":{"_entry":[{"target":"_cdecl_calc","return":0x102c}]}}
    program = "$T0 $esp 4 + = $eip $T0 ^ = $esp $T0 4 + ="
    rows = [
        "New FPO Data",
        "00001000 | 24 | 0 | 8 | 0 | 1 | 0 | false | false | true | " + program,
        "00001001 | 23 | 4 | 8 | 0 | 0 | 0 | false | false | false | " + program,
        "00001020 | 16 | 0 | 0 | 0 | 0 | 0 | false | false | true | " + program,
    ]

    def test_requires_a_real_frame_at_each_live_pc(self):
        dump = "\n".join(self.rows)
        observations = check_frames(dump,self.symbols,self.code)
        self.assertEqual(observations["_cdecl_calc"][0]["rowRva"],0x1001)
        for original, wrong in (("00001020 | 16","00001020 | 12"),("24 | 0 | 8","24 | 0 | 4"),
                                ("00001000 | 24","00001000 | 25"),("00001001 |","00001000 |"),
                                ("$esp $T0 4 +", "$esp $T0 8 +"),("false | true |", "false | false |")):
            with self.subTest(original=original),self.assertRaises(ValueError):
                check_frames(dump.replace(original,wrong),self.symbols,self.code)


if __name__ == "__main__":
    unittest.main()
