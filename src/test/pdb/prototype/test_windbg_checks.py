#!/usr/bin/env python3
"""Grade recorded cdb transcripts the way windbg_checks.py grades a hosted run.

replay/patched-rsds-x64.log is the x64 patched-rsds transcript from hosted run
47687924008. A required scenario must pass only when the transcript shows the
expected source line, reaches the breakpoint's end marker and cdb exits with 0.
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import windbg_checks  # noqa: E402

SCENARIO = {
    "name": "patched-rsds",
    "question": "A PDB matched by RSDS GUID and age shows the synthetic source line",
    "required": True,
    "module": "fixture",
    "expect": {"file": "fixture.dbg.c", "line": 22, "text": "total = p->x * factor;"},
}
TRANSCRIPT = (HERE / "replay" / "patched-rsds-x64.log").read_text(encoding="utf-8")


def truncated_before(text):
    """The transcript cut just before the line that prints text, then the driver's timeout diagnostic."""
    lines = TRANSCRIPT.splitlines(keepends=True)
    cut = next(index for index, line in enumerate(lines) if line.rstrip() == text)
    return "".join(lines[:cut]) + windbg_checks.timeout_log(
        windbg_checks.subprocess.TimeoutExpired("cdb", 180, output=b""), 180)


class RequiredScenarioTests(unittest.TestCase):
    def test_complete_transcript_with_clean_exit_passes(self):
        result = windbg_checks.observe(TRANSCRIPT, SCENARIO, 0)
        self.assertEqual(("fixture.dbg.c", 22), (result["shown_file"], result["shown_line"]))
        self.assertTrue(result["ended"])
        self.assertEqual("PASS", result["outcome"])

    def test_transcript_cut_before_the_stack_fails_after_a_timeout(self):
        log = truncated_before("FORGE-STACK")
        result = windbg_checks.observe(log, SCENARIO, None)
        # The source line was already printed, so only completion separates this from a pass.
        self.assertEqual(22, result["shown_line"])
        self.assertTrue(result["source_text"].startswith("total = p->x * factor;"))
        self.assertTrue(result["hit"])
        self.assertFalse(result["ended"])
        self.assertEqual("FAIL", result["outcome"])

    def test_transcript_cut_before_the_end_marker_fails_even_with_a_zero_exit(self):
        result = windbg_checks.observe(truncated_before("FORGE-END"), SCENARIO, 0)
        self.assertFalse(result["ended"])
        self.assertEqual("FAIL", result["outcome"])

    def test_echoed_breakpoint_command_is_not_the_end_marker(self):
        # The bp command line contains ".echo FORGE-END" before the breakpoint ever runs.
        log = truncated_before("FORGE-HIT")
        self.assertIn(".echo FORGE-END", log)
        result = windbg_checks.observe(log, SCENARIO, 0)
        self.assertFalse(result["hit"])
        self.assertFalse(result["ended"])
        self.assertEqual("FAIL", result["outcome"])

    def test_complete_transcript_with_nonzero_exit_fails(self):
        for code in (1, 0x80000003, None):
            with self.subTest(code=code):
                result = windbg_checks.observe(TRANSCRIPT, SCENARIO, code)
                self.assertTrue(result["ended"])
                self.assertEqual("FAIL", result["outcome"])


class OptionalScenarioTests(unittest.TestCase):
    def test_incomplete_optional_scenario_keeps_its_observation(self):
        optional = dict(SCENARIO, required=False)
        result = windbg_checks.observe(truncated_before("FORGE-STACK"), optional, None)
        self.assertFalse(result["ended"])
        self.assertIsNone(result["exit_code"])
        self.assertEqual("PASS", result["outcome"])


if __name__ == "__main__":
    unittest.main()
