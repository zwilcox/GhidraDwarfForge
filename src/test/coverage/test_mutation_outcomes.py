"""Check mutation evidence classification; synthetic outcomes are not mutation evidence."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest


spec = importlib.util.spec_from_file_location('mutation_check', Path(__file__).with_name('mutation-check.py'))
mutation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mutation)


def result(code, text):
    return subprocess.CompletedProcess(['fixture'], code, text)


def junit(successful=1, failed=0, aborted=0, skipped=0, failures=()):
    """Console launcher output in the format JUnit Platform 1.14 prints with --details=tree."""
    lines = ['Failures ({}):'.format(len(failures))] if failures else []
    for exception in failures:
        lines += ['  JUnit Jupiter:FixtureTest:check()', '    => ' + exception, '       fixture.FixtureTest.check(FixtureTest.java:1)']
    for count, kind in ((successful, 'successful'), (failed, 'failed'), (aborted, 'aborted'), (skipped, 'skipped')):
        lines.append('[{:>10} tests {:<11}]'.format(count, kind))
    return '\n'.join(lines) + '\n'


class MutationOutcomes(unittest.TestCase):
    def test_baseline_must_leave_timeout_margin(self):
        mutation.check_baseline_time('baseline-0', 'fixture.Test', mutation.BASELINE_SECONDS)
        with self.assertRaisesRegex(AssertionError, 'baseline-0: fixture.Test took 30.001 s'):
            mutation.check_baseline_time('baseline-0', 'fixture.Test', mutation.BASELINE_SECONDS + 0.001)
        self.assertLess(mutation.BASELINE_SECONDS, mutation.RUN_TIMEOUT_SECONDS)

    def test_slow_baseline_keeps_its_output_and_failure(self):
        slow = mutation.BASELINE_SECONDS + 1
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'baseline-0.log'
            with self.assertRaisesRegex(AssertionError, 'baseline failed\njava.lang.AssertionError: wrong bytes'):
                mutation.record_outcome(log, 'baseline-0', 'fixture.Test', result(1, 'java.lang.AssertionError: wrong bytes'),
                                        slow, False)
            self.assertEqual(log.read_text(), 'java.lang.AssertionError: wrong bytes')
            log.unlink()
            with self.assertRaisesRegex(AssertionError, 'took 31 s without a mutation'):
                mutation.record_outcome(log, 'baseline-0', 'fixture.Test', result(0, 'fixture=PASS'), slow, False)
            self.assertEqual(log.read_text(), 'fixture=PASS')
            self.assertEqual(mutation.record_outcome(log, 'fixture', 'fixture.Test',
                result(1, 'java.lang.AssertionError: wrong bytes'), slow, True), 'java-assertion')

    def test_java_assertion_is_detection(self):
        self.assertEqual(mutation.verify_outcome('fixture', result(1, 'java.lang.AssertionError: wrong bytes'), True), 'java-assertion')

    def test_java_setup_failure_is_not_detection(self):
        for text in ('java.lang.IllegalArgumentException: fixture setup', 'ClassNotFoundException',
                     'java.lang.AssertionError: NoClassDefFoundError', 'LinkageError', 'java.lang.OutOfMemoryError'):
            with self.subTest(text=text), self.assertRaises(AssertionError):
                mutation.verify_outcome('fixture', result(1, text), True)

    def test_zero_exit_assertion_text_is_not_detection(self):
        with self.assertRaises(AssertionError):
            mutation.verify_outcome('fixture', result(0, 'java.lang.AssertionError: ignored'), True)

    def test_independent_numeric_assertion_is_detection(self):
        oracle = result(1, "Traceback (most recent call last):\nAssertionError: ({'expected': 'ff'}, '0')\n")
        self.assertEqual(mutation.verify_outcome('fixture', result(0, 'generation=PASS'), True, oracle),
                         'independent-dwarf-oracle-assertion')

    def test_oracle_setup_or_incomplete_data_is_not_detection(self):
        for text in ('FileNotFoundError: vectors.json', 'KeyError: expected', 'ValueError: malformed JSON',
                     'prefix AssertionError: misleading text', 'AssertionError: missing boundary/random profiles'):
            with self.subTest(text=text), self.assertRaises(AssertionError):
                mutation.verify_outcome('fixture', result(0, 'generation=PASS'), True, result(1, text))

    def test_oracle_must_follow_successful_generation(self):
        with self.assertRaises(AssertionError):
            mutation.verify_outcome('fixture', result(1, 'failed generation'), True, result(1, 'AssertionError: wrong bytes'))
        with self.assertRaises(AssertionError):
            mutation.verify_outcome('fixture', result(0, 'generation=PASS'), True, result(0, 'AssertionError: ignored'))

    def test_unchanged_baseline_requires_oracle_success(self):
        self.assertEqual(mutation.verify_outcome('fixture', result(0, 'generation=PASS'), False,
            result(0, 'call-value-dwarf-vm=PASS vectors=8000')), 'baseline-pass')
        for code, text in ((1, 'AssertionError: wrong bytes'), (0, 'no verification'), (1, 'call-value-dwarf-vm=PASS')):
            with self.subTest(code=code, text=text), self.assertRaises(AssertionError):
                mutation.verify_outcome('fixture', result(0, 'generation=PASS'), False, result(code, text))

    def test_passing_mutant_is_not_detection(self):
        with self.assertRaises(AssertionError):
            mutation.verify_outcome('fixture', result(0, 'generation=PASS'), True,
                result(0, 'call-value-dwarf-vm=PASS'))


    def test_junit_assertion_is_detection(self):
        for exception in ('java.lang.AssertionError: wrong bytes', 'org.opentest4j.AssertionFailedError: expected 1'):
            with self.subTest(exception=exception):
                self.assertEqual(mutation.verify_outcome('fixture', result(1, junit(0, 1, failures=[exception])),
                    True, junit=True), 'junit-assertion')

    def test_junit_crash_or_setup_failure_is_not_detection(self):
        for text in (junit(0, 1, failures=['java.lang.IllegalStateException: crash']),
                     junit(0, 1, failures=['java.lang.NoClassDefFoundError: fixture']), 'no summary'):
            with self.subTest(text=text), self.assertRaises(AssertionError):
                mutation.verify_outcome('fixture', result(1, text), True, junit=True)

    def test_junit_passing_mutant_is_not_detection(self):
        with self.assertRaises(AssertionError):
            mutation.verify_outcome('fixture', result(0, junit(3)), True, junit=True)

    def test_junit_baseline_requires_every_test_to_pass(self):
        self.assertEqual(mutation.verify_outcome('fixture', result(0, junit(3)), False, junit=True), 'baseline-pass')
        for code, text in ((0, junit(0)), (0, junit(2, skipped=1)), (0, junit(2, aborted=1)),
                           (1, junit(2, 1, failures=['java.lang.AssertionError: wrong'])), (0, 'no summary')):
            with self.subTest(code=code, text=text), self.assertRaises(AssertionError):
                mutation.verify_outcome('fixture', result(code, text), False, junit=True)


if __name__ == '__main__':
    unittest.main()
