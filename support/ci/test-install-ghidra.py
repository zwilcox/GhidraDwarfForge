"""Exercise CI SDK download, checksum enforcement and cache reuse without a real download."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile


INSTALLER = Path(__file__).with_name('install-ghidra.py')


class InstallGhidra(unittest.TestCase):
    def test_download_verify_and_reuse(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            archive = root / 'source.zip'
            entry = zipfile.ZipInfo('ghidra_12.2_PUBLIC/support/analyzeHeadless')
            entry.create_system = 3
            entry.external_attr = 0o100755 << 16
            with zipfile.ZipFile(archive, 'w') as sdk:
                sdk.writestr(entry, '#!/bin/sh\nexit 0\n')
            expected = hashlib.sha256(archive.read_bytes()).hexdigest()

            def install(case, digest, *args):
                runner = root / case
                envfile = runner / 'environment'
                env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_ENV=str(envfile),
                    GHIDRA_ARCHIVE='sdk.zip', GHIDRA_DOWNLOAD_URL=archive.as_uri(), GHIDRA_ARCHIVE_SHA256=digest)
                result = subprocess.run([sys.executable, '-B', str(INSTALLER), *args], env=env, capture_output=True, text=True)
                return runner, envfile, result

            runner, envfile, result = install('bad download', '0' * 64)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('SHA-256 mismatch', result.stderr)
            self.assertFalse((runner / 'ghidra-download/sdk.zip').exists())
            self.assertFalse(envfile.exists())

            runner, envfile, result = install('archive only', expected, '--archive-only')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(Path(result.stdout.strip()).read_bytes(), archive.read_bytes())
            self.assertFalse(envfile.exists())
            self.assertFalse((runner / 'ghidra').exists())

            runner, envfile, result = install('first', expected)
            self.assertEqual(result.returncode, 0, result.stderr)
            sdk = runner / 'ghidra/ghidra_12.2_PUBLIC'
            self.assertEqual(envfile.read_text().strip(), f'GHIDRA_INSTALL_DIR={sdk}')
            self.assertTrue((sdk / 'support/analyzeHeadless').is_file())
            if os.name != 'nt':
                self.assertTrue(os.access(sdk / 'support/analyzeHeadless', os.X_OK))

            archive.unlink()
            _, _, result = install('first', expected)
            self.assertEqual(result.returncode, 0, result.stderr)
            before = envfile.read_bytes()
            (runner / 'ghidra-download/sdk.zip').write_bytes(b'changed cache')
            _, _, result = install('first', expected)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('SHA-256 mismatch', result.stderr)
            self.assertEqual(envfile.read_bytes(), before)

    def test_install_folder_comes_from_the_archive(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            for case, members in (('next', ['ghidra_12.3_PUBLIC/support/analyzeHeadless']),
                                  ('two', ['ghidra_12.3_PUBLIC/support/analyzeHeadless', 'other/file'])):
                archive = root / (case + '.zip')
                with zipfile.ZipFile(archive, 'w') as sdk:
                    for member in members:
                        sdk.writestr(member, '#!/bin/sh\nexit 0\n')
                runner = root / case
                envfile = runner / 'environment'
                env = dict(os.environ, RUNNER_TEMP=str(runner), GITHUB_ENV=str(envfile), GHIDRA_ARCHIVE='sdk.zip',
                    GHIDRA_DOWNLOAD_URL=archive.as_uri(),
                    GHIDRA_ARCHIVE_SHA256=hashlib.sha256(archive.read_bytes()).hexdigest())
                result = subprocess.run([sys.executable, '-B', str(INSTALLER)], env=env, capture_output=True, text=True)
                if case == 'next':
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(envfile.read_text().strip(),
                        f"GHIDRA_INSTALL_DIR={runner / 'ghidra/ghidra_12.3_PUBLIC'}")
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('one top-level folder', result.stderr)
                    self.assertFalse(envfile.exists())


if __name__ == '__main__':
    unittest.main()
