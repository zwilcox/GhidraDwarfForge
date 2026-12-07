from pathlib import PureWindowsPath
import unittest

from locals_cdb import commands, decode


class TwoStopOracleTest(unittest.TestCase):
    image = PureWindowsPath(r"D:\fixture\locals.exe")
    pdb = image.with_suffix(".pdb")
    facts = {"rva":{"forge_locals_stop_one":4121, "forge_locals_stop_two":4131},
        "incrementCopy":"R8D", "stackDisplacement":4,
        "stops":[{"incoming":7,"increment":11,"stack_value":stack,"changing":46,
            "split_value.low":10,"split_value.high":9} for stack in (18,31)]}

    def transcript(self):
        rows = [".echo FORGE-LOCALS-MODULE", "FORGE-LOCALS-MODULE",
            f"00007ff6`00000000 00007ff6`00006000 locals C (private pdb symbols) {self.pdb}",
            "    Loaded symbol image file: " + str(self.image)]
        for label, offset, reg, stack in (("ONE","1019","eax",18), ("TWO","1023","edx",31)):
            rows.extend(["FORGE-LOCALS-" + label, "FORGE-PC 00007ff60000" + offset,
                "FORGE-SP 000000ed95bffc7c", "@ecx int incoming = 0n7",
                ("@edx" if label == "ONE" else "@r8d") + " int increment = 0n11",
                f"000000ed`95bffc80 int stack_value = 0n{stack}", f"@{reg} int changing = 0n46",
                "@r9d struct words split_value = struct words", "FORGE-LOW 10", "FORGE-HIGH 9"])
        return "\n".join([*rows, "FORGE-LOCALS-END", ""])

    def test_accepts_only_the_two_original_stops_and_values(self):
        text = self.transcript()
        actual = decode(text, self.image, self.pdb, self.facts)
        prompted = "\n".join("0:000> 0:000> " + line for line in text.splitlines())
        self.assertEqual(actual, decode(prompted, self.image, self.pdb, self.facts))
        self.assertEqual([4121,4131], [stop["rva"] for stop in actual])
        self.assertEqual(["@eax","@edx"], [stop["locations"]["changing"] for stop in actual])
        self.assertEqual(actual[0]["stackPointer"], 0xed95bffc7c)
        self.assertEqual(len(decode(text.replace("@edx int increment", "@r8d int increment"), self.image, self.pdb, self.facts)), 2)
        for old, new in (("0n31", "0n18"), ("FORGE-HIGH 9", "FORGE-HIGH 10"),
                ("00007ff600001023", "00007ff600001019"), ("@edx int changing", "@eax int changing"),
                ("@ecx int incoming", "@ebx int incoming"), ("@r8d int increment", "@edx int increment"),
                ("@edx int changing", "@edx or @eax int changing"),
                ("95bffc80", "95bffc84"), ("FORGE-SP 000000ed95bffc7c", "FORGE-SP 000000ed95bffc78"),
                ("= struct words", "= <value unavailable>"), (str(self.pdb), r"D:\other\locals.pdb"),
                (str(self.image), r"D:\other\locals.exe"), ("FORGE-LOCALS-END", ".echo FORGE-LOCALS-END"),
                ("FORGE-LOCALS-TWO", "FORGE-LOCALS-TWO\nFORGE-LOCALS-TWO"), ("0n11", "<unavailable>")):
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                decode(text.replace(old,new), self.image, self.pdb, self.facts)

    def test_commands_request_debugger_variables_and_member_expressions_at_each_stop(self):
        script = commands(self.facts).splitlines()
        self.assertIn("bp locals+0x1019", script)
        self.assertIn("bp locals+0x1023", script)
        self.assertEqual(2, script.count("dv /t /v"))
        self.assertEqual(2, script.count('.printf "FORGE-SP %p\\n", @rsp'))
        self.assertEqual(2, script.count("g"))
        for member in ("low","high"):
            self.assertEqual(2, sum(f"@@c++(split_value.{member})" in line for line in script))
