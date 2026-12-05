"""Check build input pins under optimized Python without a QEMU checkout or network."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


BUILDER = Path(__file__).with_name('build-arm-qemu.py')


class QemuPinsTest(unittest.TestCase):
    def test_archive_mismatch_stops_before_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            archive = directory / 'sample'
            archive.write_bytes(b'ordinary local fixture')
            work = directory / 'build'
            result = subprocess.run([sys.executable, '-O', BUILDER, work, '--archive', archive],
                capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('source archive does not match pinned SHA-256', result.stderr)
            self.assertEqual(list(work.iterdir()), [])

    def test_patch_inputs_match_their_recorded_digests(self):
        builder = runpy.run_path(str(BUILDER))
        for filename, key in (('qemu-8.2.2-arm-d-register-byte-order.patch', 'PATCH_SHA256'),
                ('qemu-8.2.2-arm-q-register-aliases.patch', 'Q_ALIAS_PATCH_SHA256')):
            with self.subTest(filename=filename):
                patch = BUILDER.with_name(filename)
                self.assertEqual(builder['verify_digest'](patch, builder[key], filename), builder[key])
                with self.assertRaisesRegex(ValueError, 'does not match pinned SHA-256'):
                    builder['verify_digest'](patch, '0' * 64, filename)


if __name__ == '__main__':
    unittest.main()
