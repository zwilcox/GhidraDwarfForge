"""Check the empty-PDB oracle against the captured Windows SDK debugger module listing."""
from pathlib import Path, PureWindowsPath
import re
import unittest

from empty_pdb_cdb import observe


class EmptyPdbDebuggerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        replay = Path(__file__).resolve().parents[1] / "prototype/replay/patched-rsds-x64.log"
        text = replay.read_text(encoding="utf-8")
        cls.image = PureWindowsPath(re.search(r"(?m)^CommandLine: (.+)$", text)[1])
        cls.pdb = cls.image.with_suffix(".pdb")
        # Retain the original lm output between the executed markers in the hosted transcript.
        listing = text.split("\nFORGE-LM\n", 1)[1].split("\nFORGE-LN\n", 1)[0]
        prefix = text.split("\nFORGE-LM\n", 1)[0].split("\n0:000>")[0]
        cls.transcript = prefix + "\nFORGE-RELOAD\nFORGE-LM\n" + listing + "\nFORGE-LMI\nFORGE-END\n"

    def test_matches_only_the_loaded_image_and_pdb(self):
        for label in ("matched-rsds", "matched-nb10", "matched-build-id", "forced-build-id", "forced-no-directory"):
            with self.subTest(label=label):
                self.assertTrue(observe(self.transcript, self.image, self.pdb, label)["passed"])
        self.assertFalse(observe(self.transcript, self.image, self.pdb.parent / "other.pdb", "matched-rsds")["passed"])
        other = self.image.parent / "other" / self.image.name
        with self.assertRaisesRegex(ValueError, "debugger command line"):
            observe(self.transcript, other, self.pdb, "matched-rsds")

    def test_checks_the_runtime_range_even_when_debugger_renames_the_module(self):
        alias = self.transcript.replace("   fixture  C (", "   legacy  C (")
        self.assertTrue(observe(alias, self.image, self.pdb, "matched-nb10")["passed"])
        forged = re.sub(r"(?m)^[a-f0-9`]+ [a-f0-9`]+(   legacy)", r"00000001`40000000 00000001`40004000\1", alias)
        with self.assertRaisesRegex(ValueError, "actual range"):
            observe(forged, self.image, self.pdb, "matched-nb10")

    def test_strict_and_forced_loads_have_separate_evidence(self):
        note = "DBGHELP: " + str(self.pdb) + " - mismatched pdb\n"
        attempted = self.transcript.replace("\nFORGE-LM\n", "\n" + note + "FORGE-LM\n")
        self.assertFalse(observe(attempted, self.image, self.pdb, "matched-rsds")["passed"])
        self.assertTrue(observe(attempted, self.image, self.pdb, "forced-no-directory")["passed"])
        self.assertFalse(observe(attempted, self.image, self.pdb, "wrong-identity")["passed"])
        rejected = re.sub(r"\(private pdb symbols\)[^\n]*", "(no symbols)", attempted)
        self.assertTrue(observe(rejected, self.image, self.pdb, "wrong-identity")["passed"])
        self.assertFalse(observe(rejected.replace(note, ""), self.image, self.pdb, "wrong-identity")["passed"])
        other_note = note.replace(str(self.pdb), str(self.pdb.parent / "other.pdb"))
        self.assertFalse(observe(rejected.replace(note, other_note), self.image, self.pdb, "wrong-identity")["passed"])

    def test_requires_one_complete_sequence_of_executed_markers(self):
        for marker in ("FORGE-RELOAD", "FORGE-LM", "FORGE-LMI", "FORGE-END"):
            for replacement in (f"0:000> .echo {marker}", f"{marker}\n{marker}"):
                with self.subTest(marker=marker, replacement=replacement), self.assertRaises(ValueError):
                    transcript = self.transcript.replace(marker + "\n", replacement + "\n", 1)
                    observe(transcript, self.image, self.pdb, "matched-nb10")
