"""Admission checks shared by the GDB and LLDB formatter entry points."""
import copy
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from forge_test import load_module


SOURCE = Path(__file__).resolve().parents[2] / 'main/resources/ghidradwarfforge/formatters/runtime.py'


class FormatterRuntime(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.runtime = load_module('forge_formatter_fixture', SOURCE)
        self.manifest = {'schema': 1, 'rules': [{
            'key': 'flags', 'alias': 'formatter_witness', 'name': 'Flags', 'mode': 'flags', 'size': 1,
            'signed': False, 'flags': [{'name': 'set', 'bits': '80'}], 'peers': []}]}
        for role, name in [('original', 'input'), ('sidecar', 'input.dbg')]:
            path = self.root / name
            data = role.encode()
            path.write_bytes(data)
            self.manifest[role] = {'name': name, 'path': str(path), 'sha256': hashlib.sha256(data).hexdigest()}
        self.runtime.MANIFEST = self.manifest

    def test_fixture_load_isolates_formatter_state(self):
        self.runtime._states['previous'] = True
        second = load_module('forge_formatter_fixture', SOURCE)
        self.assertIsNone(second.MANIFEST)
        self.assertEqual(second._states, {})
        self.assertIs(self.runtime.MANIFEST, self.manifest)

    def test_file_identity_and_stale_display(self):
        self.runtime._states = self.runtime._verify_files()
        self.assertTrue(self.runtime._unchanged())
        (self.root / 'input').write_bytes(b'changed bytes')
        self.assertFalse(self.runtime._unchanged())
        with self.assertRaisesRegex(ValueError, 'stale or mismatched'):
            self.runtime._verify_files()

    def test_opened_file_must_match_the_named_file(self):
        real = os.fstat

        def changed_identity(fd):
            info = real(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino + 1,
                st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns)

        with patch.object(os, 'fstat', side_effect=changed_identity):
            with self.assertRaisesRegex(ValueError, 'stale or mismatched'):
                self.runtime._verify_files()

    def test_change_times_are_compared_within_each_observation_method(self):
        real = os.fstat
        calls = 0
        change_after_first_read = False

        def handle_state(fd):
            nonlocal calls
            calls += 1
            info = real(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                st_size=info.st_size, st_mtime_ns=info.st_mtime_ns,
                st_ctime_ns=10 if change_after_first_read and calls > 1 else 5)

        with patch.object(os, 'fstat', side_effect=handle_state):
            self.assertEqual(len(self.runtime._verify_files()), 2)
            calls = 0
            change_after_first_read = True
            with self.assertRaisesRegex(ValueError, 'stale or mismatched'):
                self.runtime._verify_files()

    def test_directory_rejected_before_open(self):
        (self.root / 'input').unlink()
        (self.root / 'input').mkdir()
        with patch.object(os, 'open', side_effect=AssertionError('directory opened')):
            with self.assertRaisesRegex(ValueError, 'regular file'):
                self.runtime._verify_files()

    def test_moved_bundle_accepts_foreign_paths_and_uses_local_files(self):
        for role in ('original', 'sidecar'):
            self.manifest[role]['path'] = 'X:\\exported\\' + self.manifest[role]['name']
        self.runtime.bind_files(self.root / 'companion.py')
        directory = self.root.resolve(strict=True)
        self.assertEqual(set(self.runtime._verify_files()),
            {str(directory / 'input'), str(directory / 'input.dbg')})

    def test_manifest_rejects_inconsistent_bindings_and_rule_widths(self):
        for fields, value in [
                (('schema',), True), (('extra',), 1), (('original', 'name'), 'other-file'),
                (('original', 'path'), 'relative/input'), (('sidecar', 'sha256'), 'f' * 63),
                (('rules',), []), (('rules', 0, 'size'), True), (('rules', 0, 'size'), 9),
                (('rules', 0, 'signed'), 1), (('rules', 0, 'peers'), [42]),
                (('rules', 0, 'flags', 0, 'bits'), '100'), (('rules', 0, 'flags', 0, 'bits'), 'xyz'),
                (('rules', 0, 'mode'), 'structure')]:
            with self.subTest(fields=fields, value=value):
                self.runtime.MANIFEST = copy.deepcopy(self.manifest)
                parent = self.runtime.MANIFEST
                for key in fields[:-1]:
                    parent = parent[key]
                parent[fields[-1]] = value
                with self.assertRaisesRegex(ValueError, 'Forge formatter'):
                    self.runtime._verify_files()


if __name__ == '__main__':
    unittest.main()
