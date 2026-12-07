from pathlib import PureWindowsPath
import unittest

from line_cdb import commands, observation
from step_witness import source_stops


class LineDebuggerTest(unittest.TestCase):
    def setUp(self):
        self.pdb = PureWindowsPath("D:/moved/steps.pdb")
        self.expected = [dict(rva=0x1030+i*8, line=7+i, text=f"    slots[{i}] = {value};", file="steps.pdb.c")
            for i,value in enumerate((17,29,41,53))]
        chunks = ["FORGE-LINES-MODULE", "00000001`40000000 00000001`40010000 steps C (private pdb symbols)  "+str(self.pdb),
            "    Loaded symbol image file: "+str(self.pdb.with_name("steps.exe"))]
        for index,label in enumerate(("MISSING","STOP0","STOP1","STOP2","STOP3")):
            row = self.expected[max(0,index-1)]
            displacement = row["rva"] - self.expected[0]["rva"]
            suffix = f"+0x{displacement:x}" if displacement else ""
            chunks += [f"FORGE-LINES-{label}", f"FORGE-PC 00000001`{0x40000000+row['rva']:08x}",
                f"steps.pdb.c({row['line']})", f"(00000001`40001030) steps!curated_write_steps{suffix}",
                "FORGE-LISTING"]
            if index:
                chunks.append(f">   {row['line']}: {row['text']}")
            chunks += ["FORGE-LISTING-END", "0:000> p", ">  19: prompt from the next step"]
        self.text = "\n".join([*chunks,"FORGE-LINES-END"])

    def test_symbol_file_each_stop_and_source_recovery(self):
        observed = observation(self.text, self.expected, self.pdb)
        prompted = "\n".join("0:000> 0:000> " + line for line in self.text.splitlines())
        self.assertEqual(observed, observation(prompted, self.expected, self.pdb))
        public_label = self.text.replace("(private pdb symbols)", "(pdb symbols)")
        self.assertEqual(observed, observation(public_label, self.expected, self.pdb))
        with self.assertRaises(ValueError):
            observation(public_label.replace(str(self.pdb), "D:/wrong/steps.pdb"), self.expected, self.pdb)
        self.assertEqual([r["rva"] for r in observed], [r["rva"] for r in self.expected])
        for previous, changed in [
            ("00000001`40001040", "00000001`40001042"),
            ("(00000001`40001030) steps!curated_write_steps+0x8",
                "(00000001`40001034) steps!curated_write_steps+0x4"),
            ("steps!curated_write_steps+0x10", "steps!curated_write_steps+0x11"),
            ("steps!curated_write_steps+0x18", "steps!curated_write_steps"),
            ("steps.pdb.c(9)", "steps.pdb.c(8)"),
            ("slots[3] = 53;", "slots[3] = 41;"),
            ("FORGE-LISTING\nFORGE-LISTING-END", "FORGE-LISTING\n>   7:     slots[0] = 17;\nFORGE-LISTING-END"),
            ("FORGE-LISTING\nFORGE-LISTING-END", "FORGE-LISTING\n    7:     slots[0] = 17;\nFORGE-LISTING-END"),
            (str(self.pdb.with_name("steps.exe")), "D:/wrong/steps.exe"),
            ("private pdb symbols", "export symbols"), (str(self.pdb), "D:/wrong/steps.pdb"),
            ("FORGE-LINES-STOP2", "FORGE-LINES-STOP1"), ("FORGE-LINES-END", ""),
        ]:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                observation(self.text.replace(previous,changed), self.expected, self.pdb)

    def test_source_step_commands_and_independent_multistep_witness(self):
        cmds = commands(PureWindowsPath("D:/moved"), PureWindowsPath("D:/empty"))
        self.assertEqual(cmds.count("p"), 3)
        self.assertLess(cmds.index(".lines -e"),cmds.index("g"))
        self.assertLess(cmds.index("l+t"),cmds.index("g"))
        self.assertLess(cmds.index("bp steps!curated_write_steps"), cmds.index("g"))
        self.assertLess(cmds.index(".echo FORGE-LINES-MISSING"), cmds.index(".srcpath D:\\moved"))
        groups = ([0], [6,9,12], [15], [22])
        listing = {"rows":[{"rva":addr,"line":i,"function":"curated_write_steps","fallThroughOnly":True}
            for i,group in enumerate(groups,1) for addr in group]}
        source = b"*a = 0x11;\na[1] = a[4] + 0x1d;\na[2] = 0x29;\na[3] = 0x35;\n"
        positions = {i:("part.c",i+2) for i in range(1,5)}
        self.assertEqual([row["rva"] for row in source_stops(listing,source,positions,groups)], [0,6,15,22])
        listing["rows"][2]["line"] = 3
        with self.assertRaises(ValueError):
            source_stops(listing,source,positions,groups)


if __name__ == "__main__":
    unittest.main()
