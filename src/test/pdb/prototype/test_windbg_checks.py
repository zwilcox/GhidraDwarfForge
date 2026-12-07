#!/usr/bin/env python3
"""Grade recorded cdb transcripts the way windbg_checks.py grades a hosted run.

replay/patched-rsds-x64.log is the x64 patched-rsds transcript from hosted run
47687924008. A required scenario must pass only when the transcript shows the
expected source line, reaches the breakpoint's end marker and cdb exits with 0.
The same transcript grades a names scenario, which the Java writer's PDB faces.
"""

import re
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


NAMES = dict(SCENARIO, name="forge-writer-names", question="The writer's names resolve",
    expect={"names": ["entry", "scale", "global_counter"], "function": "scale"})


class NamesScenarioTests(unittest.TestCase):
    def test_names_listed_and_resolved_pass(self):
        result = windbg_checks.observe(TRANSCRIPT, NAMES, 0)
        self.assertEqual(["entry", "global_counter", "scale"], result["names_listed"])
        self.assertEqual(("scale", "scale"), (result["ln_name"], result["hit_name"]))
        self.assertEqual(["scale"], result["stack_functions"])
        self.assertEqual("PASS", result["outcome"])

    def test_a_name_x_does_not_list_fails(self):
        missing = dict(NAMES, expect=dict(NAMES["expect"], names=["entry", "scale", "missing_counter"]))
        self.assertEqual("FAIL", windbg_checks.observe(TRANSCRIPT, missing, 0)["outcome"])

    def test_another_function_at_the_breakpoint_fails(self):
        other = dict(NAMES, expect=dict(NAMES["expect"], function="entry"))
        self.assertEqual("FAIL", windbg_checks.observe(TRANSCRIPT, other, 0)["outcome"])

    def test_names_without_pdb_symbols_fail(self):
        log = TRANSCRIPT.replace("C (private pdb symbols)", "C (export symbols)")
        self.assertNotEqual(log, TRANSCRIPT)
        result = windbg_checks.observe(log, NAMES, 0)
        self.assertEqual("export symbols", result["symbols"])
        self.assertEqual("FAIL", result["outcome"])

    def test_names_need_a_complete_session(self):
        self.assertEqual("FAIL", windbg_checks.observe(truncated_before("FORGE-END"), NAMES, 0)["outcome"])
        self.assertEqual("FAIL", windbg_checks.observe(TRANSCRIPT, NAMES, 1)["outcome"])

    def test_breakpoint_is_set_by_name(self):
        self.assertEqual("fixture!scale", windbg_checks.breakpoint(NAMES, "fixture", "0x105d"))
        self.assertEqual("fixture+0x105d", windbg_checks.breakpoint(SCENARIO, "fixture", "0x105d"))


TYPED = dict(NAMES, expect=dict(NAMES["expect"], signatures={"entry": "(void)", "scale": "(struct point *, int)"},
    layout=["+0x000 x : Int4B", "+0x004 y : Int4B", "+0x008 next : Ptr64 point"]))


class TypedNamesScenarioTests(unittest.TestCase):
    def test_signatures_and_layout_from_type_records_pass(self):
        result = windbg_checks.observe(TRANSCRIPT, TYPED, 0)
        self.assertEqual({"global_counter": None, "entry": "(void)", "scale": "(struct point *, int)"},
            {name: result["signatures"].get(name) for name in ("global_counter", "entry", "scale")})
        self.assertEqual(TYPED["expect"]["layout"], result["layout"])
        self.assertEqual("PASS", result["outcome"])

    def test_names_without_types_fail(self):
        # What cdb printed for the M2 writer's PDB, which has no type records.
        log = TRANSCRIPT.replace("fixture!scale (struct point *, int)", "fixture!scale (void)")
        self.assertNotEqual(log, TRANSCRIPT)
        names = windbg_checks.observe(log, NAMES, 0)
        self.assertEqual("(void)", names["signatures"]["scale"])
        self.assertEqual("PASS", names["outcome"])
        self.assertEqual("FAIL", windbg_checks.observe(log, TYPED, 0)["outcome"])
        layout_only = dict(TYPED, expect={key: value for key, value in TYPED["expect"].items() if key != "signatures"})
        self.assertEqual("PASS", windbg_checks.observe(log, layout_only, 0)["outcome"])
        start = TRANSCRIPT.index("FORGE-TYPE\n") + len("FORGE-TYPE\n")
        end = TRANSCRIPT.index("FORGE-END\n")
        missing = TRANSCRIPT[:start] + "Symbol fixture!point not found.\n" + TRANSCRIPT[end:]
        result = windbg_checks.observe(missing, TYPED, 0)
        self.assertEqual(["Symbol fixture!point not found."], result["layout"])
        self.assertEqual("FAIL", result["outcome"])

    def test_function_listing_does_not_hide_data_names(self):
        # x /f /v lists only functions, as hosted run 47720008243 showed; the names come from x.
        listing = ("FORGE-XF\n0:000> x /f /v fixture!*\n"
            "prv func   00007ff7`89f91000   49 fixture!entry (void)\n"
            "prv func   00007ff7`89f91050   36 fixture!scale (struct point *, int)\nFORGE-BP\n")
        log, count = re.subn(r"^FORGE-BP\n", listing, TRANSCRIPT, flags=re.MULTILINE)
        self.assertEqual(1, count)
        result = windbg_checks.observe(log, TYPED, 0)
        self.assertIn("global_counter", result["names_listed"])
        self.assertEqual(["prv func 00007ff7`89f91000 49 fixture!entry (void)",
            "prv func 00007ff7`89f91050 36 fixture!scale (struct point *, int)"], result["listing"])
        self.assertEqual("PASS", result["outcome"])
        self.assertEqual("FAIL", windbg_checks.observe(log.replace("fixture!global_counter", "fixture!other"),
            TYPED, 0)["outcome"])

    def test_a_wrong_member_fails(self):
        log = TRANSCRIPT.replace("+0x004 y                : Int4B", "+0x004 y                : Uint4B")
        self.assertNotEqual(log, TRANSCRIPT)
        self.assertEqual("FAIL", windbg_checks.observe(log, TYPED, 0)["outcome"])


class LocalsTests(unittest.TestCase):
    LOCALS = ["struct point * p = 0x", "int factor = 0n5", "int total = "]

    def test_variables_dv_shows_pass(self):
        result = windbg_checks.observe(TRANSCRIPT, dict(SCENARIO, expect=dict(SCENARIO["expect"], locals=self.LOCALS)), 0)
        self.assertEqual("PASS", result["outcome"])

    def test_a_missing_or_different_variable_fails(self):
        for locals_ in (self.LOCALS + ["int missing = "], ["struct point * p = 0x", "int factor = 0n6"]):
            with self.subTest(locals_=locals_):
                scenario = dict(SCENARIO, expect=dict(SCENARIO["expect"], locals=locals_))
                self.assertEqual("FAIL", windbg_checks.observe(TRANSCRIPT, scenario, 0)["outcome"])

    def test_no_variables_fail(self):
        start = TRANSCRIPT.index("FORGE-LOCALS\n") + len("FORGE-LOCALS\n")
        empty = TRANSCRIPT[:start] + TRANSCRIPT[TRANSCRIPT.index("FORGE-TYPE\n"):]
        scenario = dict(SCENARIO, expect=dict(SCENARIO["expect"], locals=self.LOCALS))
        self.assertEqual([], windbg_checks.observe(empty, scenario, 0)["locals"])
        self.assertEqual("FAIL", windbg_checks.observe(empty, scenario, 0)["outcome"])
        self.assertEqual("PASS", windbg_checks.observe(empty, SCENARIO, 0)["outcome"])


class OptionalScenarioTests(unittest.TestCase):
    def test_incomplete_optional_scenario_keeps_its_observation(self):
        optional = dict(SCENARIO, required=False)
        result = windbg_checks.observe(truncated_before("FORGE-STACK"), optional, None)
        self.assertFalse(result["ended"])
        self.assertIsNone(result["exit_code"])
        self.assertEqual("PASS", result["outcome"])


if __name__ == "__main__":
    unittest.main()
