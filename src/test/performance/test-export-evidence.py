#!/usr/bin/env python3
"""Exercise the evidence retained by paired exports and debugger controls."""
import gzip
import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PAIRED = load('paired-saved-exports')
WINDOWS = load('windows-workloads')


class EvidenceTests(unittest.TestCase):
    def test_split_corrections_preserve_anchors_and_other_counts(self):
        def function(name, address, anchors):
            return {'name': name, 'entry': address,
                'source': {'disposition': 'DECOMPILED', 'anchoredStarts': anchors}}
        report = {'coverage': {'functions': [function('split', '0x10', ['0x12']),
            function('anchored', '0x20', ['0x20']), function('unknown', '0x30', None),
            function('dup', '0x40', []), function('dup', '0x50', [])]}}
        self.assertEqual(WINDOWS.unanchored_entries(report), {'split': 16})
        baseline = {'status': 'PARTIAL', 'counts': {'mappedSourceLines': 42, 'functionsExported': 5}}
        fixed = {'status': 'PARTIAL', 'counts': {'mappedSourceLines': 43, 'functionsExported': 5}}
        WINDOWS.check_semantics(baseline, fixed, 1)
        for actual, delta in [(fixed, 0), (fixed, 2), ({**fixed, 'status': 'SUCCESS'}, 1),
                ({**fixed, 'counts': {**fixed['counts'], 'functionsExported': 4}}, 1)]:
            with self.assertRaisesRegex(ValueError, 'semantics changed'):
                WINDOWS.check_semantics(baseline, actual, delta)

    def test_source_identity(self):
        source = b'int recovered(void) { return 7; }\n'
        self.assertEqual(WINDOWS.compare_sources(source, source), {
            'relation': 'IDENTICAL', 'baselineSourceSha256': hashlib.sha256(source).hexdigest(),
            'catalogBytes': 0, 'catalogRecords': 0})
        for candidate in (source.replace(b'7', b'8'), source + b'/* Ghidra listing comment encoding */\n',
                source[:-1], source + b'\x00'):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, 'source changed'):
                WINDOWS.compare_sources(source, candidate)

    def test_archive_verification_precedes_removal(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'export.log'
            log.write_bytes(b'original')
            receipt = PAIRED.archive_log(log)
            self.assertTrue(receipt['verified'])
            self.assertFalse(log.exists())
            self.assertEqual(gzip.decompress(Path(receipt['archive']).read_bytes()), b'original')
            log.write_bytes(b'new')
            with self.assertRaises(FileExistsError):
                PAIRED.archive_log(log)
            self.assertEqual(log.read_bytes(), b'new')
            self.assertEqual(gzip.decompress(Path(receipt['archive']).read_bytes()), b'original')

    def test_either_digest_mismatch_keeps_original(self):
        for mismatch in ('archive', 'original'):
            with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as directory:
                log = Path(directory) / 'export.log'
                log.write_bytes(b'original')
                first = PAIRED.support.digest(log) if mismatch == 'original' else '0' * 64
                with patch.object(PAIRED.support, 'digest', side_effect=[first, '1' * 64]):
                    with self.assertRaisesRegex(ValueError, 'failed verification|changed during archival'):
                        PAIRED.archive_log(log)
                self.assertEqual(log.read_bytes(), b'original')

    def test_optimized_debugger_checks(self):
        warning = 'warning: BFD: warning: system-supplied DSO at 0x123 has a corrupt string table index\n'
        script = HERE.parent / 'integration/check-lexical-gdb-log.py'
        with tempfile.TemporaryDirectory() as directory:
            for target, reference, actual, success in (
                    ('x86_64', '', '', True), ('x86_64', '', 'error: debugger failed', False),
                    ('aarch64', warning, warning.replace('123', 'abc'), True),
                    ('aarch64', warning, warning * 2, False), ('aarch64', '', 'warning: unexpected', False),
                    ('unknown', '', '', False)):
                with self.subTest(target=target, log=actual):
                    (Path(directory) / 'compiler-gdb.log').write_text(reference)
                    (Path(directory) / 'export-gdb.log').write_text(actual)
                    result = subprocess.run([sys.executable, '-OB', script, directory, 'export', target],
                        capture_output=True, text=True, timeout=30)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual('PASS' in result.stdout, success)


if __name__ == '__main__':
    unittest.main()
