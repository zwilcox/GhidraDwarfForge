#!/usr/bin/env python3
"""Reject unexplained bytecode drift, wrong Java levels and corrupt package manifests."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

spec = importlib.util.spec_from_file_location('package',
    Path(__file__).with_name('coverage-measurement-package.py'))
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PackageControls(unittest.TestCase):
    def test_changed_source_roots(self):
        old = {'p/A.class': b'a', 'p/A$1.class': b'b', 'p/B.class': b'c'}
        new = {'p/A.class': b'd', 'p/A$Nested.class': b'e', 'p/B.class': b'c', 'p/C.class': b'f'}
        sources = {'p/A.java': b'old', 'p/B.java': b'same'}
        current = {'p/A.java': b'new', 'p/B.java': b'same', 'p/C.java': b'added'}
        result = package.audit_classes(old, new, sources, current)
        self.assertEqual(result['changed'], ['p/A.class'])
        self.assertEqual(result['added'], ['p/A$Nested.class', 'p/C.class'])
        self.assertEqual(result['removed'], ['p/A$1.class'])
        self.assertEqual(result['unchangedShared'], 1)
        for kind in ('change', 'add', 'remove'):
            altered = copy.deepcopy(new)
            if kind == 'change':
                altered['p/B.class'] = b'drift'
            elif kind == 'add':
                altered['p/B$Invented.class'] = b'drift'
            else:
                del altered['p/B.class']
            with self.subTest(kind=kind), self.assertRaisesRegex(AssertionError, 'unexplained bytecode drift'):
                package.audit_classes(old, altered, sources, current)

    def test_class_inventory(self):
        with tempfile.TemporaryDirectory() as temporary:
            module = Path(temporary)
            (module / 'lib').mkdir()
            source_zip = module / 'lib/GhidraDwarfForge-src.zip'
            with zipfile.ZipFile(source_zip, 'w') as archive:
                archive.writestr('src/main/java/p/A.java', 'class A {}')
            jar = module / 'lib/GhidraDwarfForge.jar'
            java21 = b'\xca\xfe\xba\xbe\x00\x00\x00\x41'
            for name, value, accepted in [('p/A.class', java21, True),
                    ('p/A.class', java21[:-1] + b'\x42', False),
                    ('p/Unknown.class', java21, False), ('p/A.class', b'garbage', False)]:
                with zipfile.ZipFile(jar, 'w') as archive:
                    archive.writestr(name, value)
                with self.subTest(name=name, value=value):
                    if accepted:
                        self.assertEqual(set(package.inventory(module)[0]), {name})
                    else:
                        with self.assertRaises(AssertionError):
                            package.inventory(module)
            with zipfile.ZipFile(jar, 'w') as archive:
                archive.writestr('p/A.class', java21[:-1] + b'\x45')
            self.assertIn('p/A.class', package.inventory(module, 69)[0])
            with self.assertRaises(AssertionError):
                package.inventory(module, 65)

    def test_codec_inventory_matches_authenticated_upstream_subset(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            lib = root / 'lib'
            lib.mkdir()
            codec = 'io/airlift/compress/zstd/Decoder.class'
            hadoop = 'io/airlift/compress/zstd/HadoopStream.class'
            other = 'io/airlift/compress/lzo/Lzo.class'
            upstream = root / 'upstream.jar'
            with zipfile.ZipFile(upstream, 'w') as jar:
                for name in (codec, hadoop, other):
                    jar.writestr(name, b'upstream-' + name.encode())
            checksum = package.digest(upstream.read_bytes())
            pinned = upstream.rename(root / ('codec-' + checksum + '.jar'))
            classes = package.codec_classes(root, checksum)
            self.assertEqual(classes, {codec: b'upstream-' + codec.encode()})
            with zipfile.ZipFile(lib / 'GhidraDwarfForge-src.zip', 'w') as archive:
                archive.writestr('src/main/java/p/A.java', 'class A {}')
            first_party = {'p/A.class': bytes.fromhex('cafebabe00000045')}
            for additions in (classes, {}, {codec: b'different'}, {**classes, hadoop: b'added'},
                    {**classes, other: b'added'}):
                with zipfile.ZipFile(lib / 'GhidraDwarfForge.jar', 'w') as jar:
                    for name, value in (first_party | additions).items():
                        jar.writestr(name, value)
                with self.subTest(additions=sorted(additions)):
                    if additions == classes:
                        self.assertEqual(package.inventory(root, 69, classes)[0], first_party)
                    else:
                        with self.assertRaisesRegex(AssertionError, 'pinned class set'):
                            package.inventory(root, 69, classes)
                    if not additions:
                        self.assertEqual(package.inventory(root, 69, package.codec_classes(root, None))[0],
                            first_party)
            pinned.write_bytes(b'wrong artifact')
            with self.assertRaisesRegex(AssertionError, 'digest mismatch'):
                package.codec_classes(root, checksum)

    def test_production_pair(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            expected = {'baseline': 'a' * 40, 'candidate': 'b' * 40}
            receipts, installations = {}, {}
            for index, (role, commit) in enumerate(expected.items()):
                ghidra = root / (role + '-sdk')
                installations[role] = ghidra
                module = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
                module.mkdir(parents=True)
                properties = b'version=12.2\n'
                (module / 'extension.properties').write_bytes(properties)
                jar = module / 'lib/GhidraDwarfForge.jar'
                jar.parent.mkdir()
                with zipfile.ZipFile(jar, 'w') as writer:
                    writer.writestr('ghidradwarfforge/dwarf/DwarfCompilationUnit.class', b'test writer')
                manifest = (package.digest(properties) + '  extension.properties\n'
                    + package.digest(jar.read_bytes()) + '  lib/GhidraDwarfForge.jar\n').encode()
                (module / 'RELEASE-SHA256SUMS').write_bytes(manifest)
                directory = root / role
                directory.mkdir()
                release = directory / 'release.zip'
                with zipfile.ZipFile(release, 'w') as archive:
                    archive.write(module / 'RELEASE-SHA256SUMS', 'GhidraDwarfForge/RELEASE-SHA256SUMS')
                    archive.write(jar, 'GhidraDwarfForge/lib/GhidraDwarfForge.jar')
                    archive.write(module / 'extension.properties', 'GhidraDwarfForge/extension.properties')
                download = root / (role + '.zip')
                with zipfile.ZipFile(download, 'w') as archive:
                    archive.write(release, release.name)
                digest = package.digest(download.read_bytes())
                receipts[role] = {'requestedSha': commit, 'run': {'head_sha': commit, 'id': index},
                    'verifiedArchiveSha256': digest, 'artifact': {'digest': 'sha256:' + digest}}
            (root / 'receipts.json').write_text(json.dumps(receipts))
            result = package.installed_production(root, installations, expected)
            self.assertEqual({role: row['commit'] for role, row in result.items()}, expected)
            with self.assertRaises(AssertionError):
                package.installed_production(root, installations, dict(expected, candidate='c' * 40))
            (installations['baseline'] / 'Ghidra/Extensions/GhidraDwarfForge/extension.properties').write_text('version=12.0.3\n')
            with self.assertRaises(AssertionError):
                package.installed_production(root, installations, expected)

    def test_java_only_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            module = Path(temporary)
            (module / 'lib').mkdir()
            jar = module / 'lib/GhidraDwarfForge.jar'
            writer = 'ghidradwarfforge/dwarf/DwarfCompilationUnit.class'
            for classes, files, error in (([writer], ['os/win_x86_64/libdwarfp-2.dll'], 'native DWARF library'),
                    ([writer], ['os/linux_x86_64/libdwarf.so.2'], 'native DWARF library'),
                    ([writer, 'ghidradwarfforge/nativeapi/LibDwarfConsumer.class'], [], 'native DWARF binding'),
                    (['ghidradwarfforge/ExporterPreflight.class'], [], 'Java DWARF writer missing')):
                with zipfile.ZipFile(jar, 'w') as archive:
                    for name in classes:
                        archive.writestr(name, b'fixture')
                with self.subTest(error=error), self.assertRaisesRegex(AssertionError, error):
                    package.require_java_producer(module, files)

    def test_manifest_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            module = Path(temporary)
            payload = module / 'payload'
            payload.write_bytes(b'actual')
            expected = package.digest(b'actual')
            manifest = module / 'RELEASE-SHA256SUMS'
            manifest.write_text(expected + '  payload\n', encoding='utf-8')
            self.assertEqual(package.manifest(module), {'payload': expected})
            payload.write_bytes(b'changed')
            with self.assertRaisesRegex(AssertionError, 'manifest mismatch'):
                package.manifest(module)
            payload.write_bytes(b'actual')
            (module / 'untracked').write_bytes(b'new')
            with self.assertRaisesRegex(AssertionError, 'unmanifested'):
                package.manifest(module)
            manifest.write_text((expected + '  payload\n') * 2, encoding='utf-8')
            with self.assertRaises(AssertionError):
                package.manifest(module)


if __name__ == '__main__':
    unittest.main()
