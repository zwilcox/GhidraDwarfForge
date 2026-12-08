import unittest
from pathlib import PureWindowsPath
from dbi_cdb import NAMES, observe

PDB = PureWindowsPath("D:/symbols/fixture.pdb")
RVAS = dict(zip(NAMES, (0x1050, 0x1000, 0x3000))) | {"entryLength": 0x45}
LOG = r"""
CommandLine: D:\symbols\fixture.exe
ModLoad: 00007ff6Qf6910000 00007ff6Qf6914000   fixture.exe
0:000> .echo FORGE-LOAD
FORGE-LOAD
FORGE-LM
00007ff6Qf6910000 00007ff6Qf6914000   fixture C (private pdb symbols) D:\symbols\fixture.pdb
FORGE-X
0:000> x fixture!curated_*
00007ff6Qf6913000 fixture!curated_counter = 0n7
00007ff6Qf6911050 fixture!curated_scale
00007ff6Qf6911000 fixture!curated_entry
FORGE-LN
(00007ff6Qf6911050)   fixture!curated_scale+0x1   | (00007ff6Qf6913000) fixture!curated_counter
FORGE-SET-BP
0:000> bp fixture!curated_scale ".echo FORGE-HIT;r rip;.echo FORGE-STACK;k;.echo FORGE-END;q"
0:000> g
FORGE-HIT
rip=00007ff6f6911050
FORGE-STACK
Child-SP          RetAddr               Call Site
00000003Q68d2f740 00007ff6Qf6911020 fixture!curated_scale
00000003Q68d2f788 00007ffbQfaf7dd37 fixture!curated_entry+0x20
00000003Q68d2f7a0 00000000Q00000000 KERNEL32!BaseThreadInitThunk+0x17
FORGE-END
""".replace("Q", chr(96))


class PdbNames(unittest.TestCase):
    def test_derives_module_base_names_and_addresses(self):
        observed = observe(LOG, PDB, RVAS)
        self.assertEqual("0x7ff6f6911050", observed["hit"])
        self.assertEqual(["fixture!curated_scale", "fixture!curated_entry"], observed["topFrames"])

    def test_rejects_each_missing_or_misleading_observation(self):
        for before, after in (
                ("CommandLine: D:\\symbols", "CommandLine: D:\\other"),
                ("ModLoad: 00007ff6", "ModLoad: 00000001"),
                ("FORGE-END\n", ""), ("\nFORGE-HIT\n", "\nFORGE-HIT\nFORGE-HIT\n"),
                ("private pdb symbols", "export symbols"), ("symbols\\fixture.pdb", "vendor\\fixture.pdb"),
                ("f6911050 fixture!curated_scale", "f6911051 fixture!curated_scale"),
                ("curated_scale+0x1", "curated_scale+0x2"),
                ("bp fixture!curated_scale", "bp fixture+0x1050"),
                ("rip=00007ff6f6911050", "rip=00007ff6f6911051"),
                ("fixture!curated_entry+0x20", "fixture!wrong_caller+0x20"),
                ("f6911020 fixture!curated_scale", "f6911045 fixture!curated_scale")):
            with self.subTest(change=before):
                self.assertIn(before, LOG)
                with self.assertRaises(ValueError):
                    observe(LOG.replace(before, after), PDB, RVAS)

    def test_command_echoes_cannot_pass_for_an_executed_breakpoint(self):
        with self.assertRaises(ValueError):
            observe(LOG[:LOG.index("0:000> g")], PDB, RVAS)
