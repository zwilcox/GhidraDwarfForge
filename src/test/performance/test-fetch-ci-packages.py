#!/usr/bin/env python3
"""Check codec downloads and pinned content before starting a benchmark."""
import base64
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError


spec = importlib.util.spec_from_file_location('packages', Path(__file__).with_name('fetch-ci-packages.py'))
packages = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packages)


class CodecDownloadTest(unittest.TestCase):
    codec = b'fixture codec'
    checksum = hashlib.sha256(codec).hexdigest()
    location = 'io/airlift/aircompressor/2.0.3/aircompressor-2.0.3.jar'

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.file = self.root / ('codec-' + self.checksum + '.jar')
        pin = base64.b64encode(f'{self.checksum}  {self.location}\n'.encode()).decode()
        api = patch.object(packages, 'api', side_effect=[
            [{'name': 'checker-codec.sha256'}], {'content': pin}])
        api.start()
        self.addCleanup(api.stop)

    def download(self):
        return packages.checker_codec('owner/repo', 'revision', self.root)

    def test_preferred_mirror(self):
        with patch.object(packages.urllib.request, 'urlopen', return_value=io.BytesIO(self.codec)) as get:
            self.assertEqual(self.download(), self.checksum)
        get.assert_called_once_with('https://maven-central.storage-download.googleapis.com/maven2/' +
            self.location, timeout=60)
        self.assertEqual(self.file.read_bytes(), self.codec)

    def test_rate_limited_mirror(self):
        limited = HTTPError('fixture', 429, 'Too Many Requests', None, None)
        with patch.object(packages.urllib.request, 'urlopen', side_effect=[limited, io.BytesIO(self.codec)]) as get:
            self.assertEqual(self.download(), self.checksum)
        self.assertEqual([call.args[0] for call in get.call_args_list], [
            'https://maven-central.storage-download.googleapis.com/maven2/' + self.location,
            'https://repo.maven.apache.org/maven2/' + self.location])
        self.assertEqual(self.file.read_bytes(), self.codec)

    def test_fallback_rejects_wrong_digest(self):
        with patch.object(packages.urllib.request, 'urlopen', side_effect=[TimeoutError(), io.BytesIO(b'wrong')]):
            with self.assertRaisesRegex(ValueError, 'differs from the pin'):
                self.download()
        self.assertFalse(self.file.exists())

    def test_both_endpoints_unavailable(self):
        with patch.object(packages.urllib.request, 'urlopen', side_effect=TimeoutError()):
            with self.assertRaisesRegex(RuntimeError, 'both Maven Central endpoints'):
                self.download()
        self.assertFalse(self.file.exists())


if __name__ == '__main__':
    unittest.main()
