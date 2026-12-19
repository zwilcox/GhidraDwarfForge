"""Independent file-offset/address fixtures for the companion loader."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from forge_test import load_module


ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True
loader = load_module("forge_loader", ROOT / "src/main/resources/ghidradwarfforge/gdb/loader.py")
Load = loader.LoadSegment
Map = loader.Mapping


class MappingTests(unittest.TestCase):
    def test_both_gdb_formats_and_space_paths(self):
        text = """process 123
Start Addr End Addr Size Offset Perms objfile
0x1000 0x2000 0x1000 0x0 r--p /tmp/my module.so
0x2000 0x3000 0x1000 0x1000 /tmp/my module.so
0x3000 0x4000 0x1000 0x0 rw-p
"""
        self.assertEqual(loader.parse_mappings(text), (
            Map(0x1000, 0x2000, 0, "/tmp/my module.so"),
            Map(0x2000, 0x3000, 0x1000, "/tmp/my module.so"),
            Map(0x3000, 0x4000, 0, "")))

    def test_invalid_or_unavailable_mapping_output(self):
        for text in ("Not supported on this target.",
                "0x1000 0x2000 0x500 0x0 /a",
                "0x2000 0x1000 0x1000 0x0 /a",
                "0x1000 0x2000 0x1000 ??? /a",
                "0x1000 0x2000 0x1000 0xffffffffffffffff /a"):
            with self.subTest(text=text), self.assertRaises(loader.LoaderError):
                loader.parse_mappings(text)

    def test_exec_offset_is_not_image_base(self):
        segments = [Load(0x1000, 0x401000, 0x180, 0x200)]
        maps = [Map(0x401000, 0x402000, 0x1000, "/a")]
        self.assertEqual(loader.select_bias(segments, maps, 64), 0)

    def test_nonzero_segment_offsets_and_multiple_aslr_biases(self):
        segments = [Load(0x2000, 0x6000, 0x300, 0x300),
            Load(0x3800, 0xb800, 0x1100, 0x2800)]
        for bias in (0x100000, 0x700000000000):
            maps = [Map(bias + 0x6000, bias + 0x7000, 0x2000, "/a"),
                Map(bias + 0xb000, bias + 0xc000, 0x3000, "/a"),
                Map(bias + 0xc000, bias + 0xd000, 0x4000, "/a")]
            self.assertEqual(loader.select_bias(segments, maps, 64), bias)

    def test_no_page_size_assumption(self):
        segment = Load(0x12345, 0x92345, 0x100, 0x100)
        maps = [Map(0x190000, 0x1a0000, 0x10000, "/a")]
        self.assertEqual(loader.select_bias([segment], maps, 32), 0x100000)

    def test_overlapping_file_pages_and_relro_splits(self):
        segments = [Load(0x2000, 0x2000, 0x820, 0x820),
            Load(0x2820, 0x3820, 0x1000, 0x2000)]
        maps = [Map(0x502000, 0x503000, 0x2000, "/a"),
            Map(0x503000, 0x504000, 0x2000, "/a"),
            Map(0x504000, 0x505000, 0x3000, "/a")]
        self.assertEqual(loader.select_bias(segments, maps, 32), 0x500000)
        with self.assertRaises(loader.LoaderError):
            loader.select_bias(segments, maps[:-1], 32)

    def test_duplicate_instances_require_selection(self):
        segments = [Load(0, 0, 0x1000, 0x1000)]
        maps = [Map(0x10000, 0x11000, 0, "/a"),
            Map(0x20000, 0x21000, 0, "/a")]
        self.assertEqual(loader.mapping_biases(segments, maps, 32), (0x10000, 0x20000))
        with self.assertRaisesRegex(loader.LoaderError, "ambiguous"):
            loader.select_bias(segments, maps, 32)
        self.assertEqual(loader.select_bias(segments, maps, 32, 0x20000), 0x20000)
        with self.assertRaisesRegex(loader.LoaderError, "contradicts"):
            loader.select_bias(segments, maps, 32, 0x30000)

    def test_coverage_gap_and_wrong_file_offset(self):
        segments = [Load(0, 0, 0x1000, 0x1000)]
        for maps in ([Map(0x10000, 0x10800, 0, "/a")],
                [Map(0x10000, 0x10800, 0, "/a"),
                    Map(0x10800, 0x11000, 0x900, "/a")], []):
            with self.subTest(maps=maps), self.assertRaises(loader.LoaderError):
                loader.select_bias(segments, maps, 32)

    def test_negative_bias_and_address_width(self):
        segments = [Load(0, 0x400000, 0x1000, 0x2000)]
        self.assertEqual(loader.select_bias(segments,
            [Map(0x200000, 0x201000, 0, "/a")], 32), -0x200000)
        # The mapped file bytes fit, but the relocated BSS would overflow ELF32.
        self.assertEqual(loader.mapping_biases(segments,
            [Map(0xfffff000, 0x100000000, 0, "/a")], 32), ())
        with self.assertRaises(loader.LoaderError):
            loader.select_bias(segments,
                [Map(0x100000000, 0x100001000, 0, "/a")], 32)

    def test_invalid_elf_ranges(self):
        for segments in ([], [Load(0, 0, 2, 1)], [Load(-1, 0, 1, 1)],
                [Load(0, 0, 0, 1)], [Load(0, 0xffffffff, 1, 2)]):
            with self.subTest(segments=segments), self.assertRaises(loader.LoaderError):
                loader.mapping_biases(segments, [], 32)


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.code = bytes(range(256)) * 257
        self.manifest = {"schema": 1, "address_bits": 32,
            "segments": [[0, 0x1000, len(self.code), len(self.code) + 16]],
            "checks": [{"address": 0x1000, "size": len(self.code),
                "sha256": hashlib.sha256(self.code).hexdigest()}]}
        for role in ("target", "sidecar", "source"):
            path = self.root / (role + (' with spaces' if os.name == 'nt' else ' "with spaces"'))
            path.write_bytes(role.encode() + b"\r\n\x1a" + self.code)
            self.manifest[role] = {"path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}

    def test_stable_handle_and_path_can_report_different_change_times(self):
        real_fstat = os.fstat

        def handle_stat(fd):
            info = real_fstat(fd)
            return SimpleNamespace(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_ctime_ns=123456789)

        with patch.object(os, 'fstat', side_effect=handle_stat):
            loader.verify_files(self.manifest)

    def test_bound_files_and_detached_manifest(self):
        detached = loader.validate_manifest(self.manifest)
        self.assertEqual(detached, self.manifest)
        loader.verify_files(detached)
        self.manifest["segments"][0][1] = 5
        self.assertEqual(detached["segments"][0][1], 0x1000)

    def test_changed_artifacts_are_rejected(self):
        for role in ("target", "sidecar", "source"):
            path = Path(self.manifest[role]["path"])
            old = path.read_bytes()
            path.write_bytes(old + b"changed")
            with self.assertRaisesRegex(loader.LoaderError, role + " SHA-256 mismatch"):
                loader.verify_files(self.manifest)
            path.write_bytes(old)

    def test_change_time_must_be_stable_for_both_path_and_handle(self):
        target = Path(self.manifest['target']['path'])
        with target.open('rb') as stream:
            for method, before in (('stat', os.stat(target)), ('fstat', os.fstat(stream.fileno()))):
                after = SimpleNamespace(st_dev=before.st_dev, st_ino=before.st_ino, st_size=before.st_size,
                    st_mtime_ns=before.st_mtime_ns, st_ctime_ns=before.st_ctime_ns + 1)
                with self.subTest(method=method), patch.object(os, method, side_effect=(before, after)):
                    with self.assertRaisesRegex(loader.LoaderError, 'changed during identity verification'):
                        loader.verify_files(self.manifest)

    def test_missing_nonregular_and_aliased_files(self):
        target = Path(self.manifest["target"]["path"])
        sidecar = Path(self.manifest["sidecar"]["path"])
        sidecar.unlink()
        with self.assertRaisesRegex(loader.LoaderError, "cannot verify sidecar"):
            loader.verify_files(self.manifest)
        sidecar.mkdir()
        with self.assertRaisesRegex(loader.LoaderError, "not a regular file"):
            loader.verify_files(self.manifest)
        sidecar.rmdir()
        os.link(target, sidecar)
        self.manifest["sidecar"]["sha256"] = self.manifest["target"]["sha256"]
        with self.assertRaisesRegex(loader.LoaderError, "alias"):
            loader.verify_files(self.manifest)

    def test_chunked_runtime_checks(self):
        reads = []
        def read(address, size):
            reads.append((address, size))
            return memoryview(self.code)[address - 0x201000:address - 0x201000 + size]
        loader.verify_memory(self.manifest, 0x200000, read)
        self.assertEqual(reads, [(0x201000, 65536), (0x211000, 256)])
        self.assertEqual(loader.verification_work(self.manifest), (sum(n for _, n in reads), len(reads)))

    def test_companions_share_only_current_stop_observations(self):
        gdb = Mock()
        gdb.error = RuntimeError
        inferior = gdb.selected_inferior.return_value
        gdb.inferiors.return_value = [inferior]
        thread = Mock()
        thread.is_running.return_value = False
        inferior.threads.return_value = [thread]
        inferior.read_memory.side_effect = lambda address, size: self.code[address - 0x1000:address - 0x1000 + size]
        gdb.execute.return_value = "0x1000 0x12000 0x11000 0x0 r-xp /image"
        registry = object.__new__(loader._Registry)
        registry.gdb, registry.busy = gdb, False
        registry.verification = SimpleNamespace(value="stop")
        state = dict(pending=False, inferior=inferior, discovered=True, module="/image", bias=0)
        registry.loaded = {key: state.copy() for key in ("one", "two", "wrong")}
        registry.manifests = {key: json.loads(json.dumps(self.manifest)) for key in registry.loaded}
        registry.manifests["wrong"]["checks"][0]["sha256"] = "0" * 64
        registry.retire = lambda identifier, state: registry.loaded.pop(identifier)
        registry.stopped(None)
        self.assertEqual(set(registry.loaded), {"one", "two"})
        self.assertEqual(inferior.read_memory.call_count, 2)
        self.assertEqual(gdb.execute.call_count, 1)
        # A normal target change between stops has no Python-side invalidation notification.
        self.code = bytes(len(self.code))
        registry.stopped(None)
        self.assertFalse(registry.loaded)
        self.assertEqual(inferior.read_memory.call_count, 4)
        self.assertEqual(gdb.execute.call_count, 2)
        registry.loaded["one"] = state
        thread.is_running.return_value = True
        registry.stopped(None)
        self.assertFalse(registry.loaded)
        self.assertEqual(inferior.read_memory.call_count, 4)

    def test_verification_setting_defaults_to_every_stop(self):
        class Parameter:
            def __init__(self, *arguments):
                self.arguments = arguments

        class Command:
            def __init__(self, name, command_class):
                self.name = name

        gdb = Mock(Parameter=Parameter, Command=Command)
        setting = loader._Registry(gdb).verification
        self.assertEqual(setting.arguments,
            ("forge-verify", gdb.COMMAND_FILES, gdb.PARAM_ENUM, ["stop", "load"]))
        self.assertEqual(setting.value, "stop")
        self.assertIn("slow remote targets", setting.__doc__)
        setting.value = "load"
        self.assertEqual(setting.get_set_string(),
            "Forge checks executable bytes only at forge-load; set forge-verify stop to recheck them at each stop.")
        self.assertEqual(setting.get_show_string("stop"),
            "Forge rechecks executable bytes at each stop; set forge-verify load to check them only at forge-load.")

    def test_load_only_verification_skips_stop_checks(self):
        gdb = Mock()
        gdb.error = RuntimeError
        inferior = gdb.selected_inferior.return_value
        gdb.inferiors.return_value = [inferior]
        inferior.threads.return_value = []
        inferior.read_memory.side_effect = lambda address, size: self.code[address - 0x1000:address - 0x1000 + size]
        gdb.execute.return_value = "0x1000 0x12000 0x11000 0x0 r-xp /image"
        registry = object.__new__(loader._Registry)
        registry.gdb, registry.busy = gdb, False
        registry.verification = SimpleNamespace(value="load")
        state = dict(pending=False, inferior=inferior, discovered=True, module="/image", bias=0)
        registry.loaded = {"changed": state.copy(), "pending": dict(state, pending=True)}
        registry.manifests = {key: json.loads(json.dumps(self.manifest)) for key in registry.loaded}
        registry.manifests["changed"]["checks"][0]["sha256"] = "0" * 64
        retired = []
        registry.retire = lambda identifier, state: retired.append(registry.loaded.pop(identifier) and identifier)
        registry.stopped(None)
        # A stop still finishes a pending unload, but reads nothing from the target.
        self.assertEqual(retired, ["pending"])
        self.assertEqual(set(registry.loaded), {"changed"})
        inferior.read_memory.assert_not_called()
        gdb.execute.assert_not_called()
        gdb.inferiors.assert_not_called()
        registry.verification.value = "stop"
        registry.stopped(None)
        self.assertEqual(retired, ["pending", "changed"])
        self.assertEqual(inferior.read_memory.call_count, 2)

    def test_runtime_mismatch_short_unreadable_and_overflow(self):
        def unreadable(address, size):
            raise RuntimeError("unmapped")
        for reader in (lambda address, size: b"\0" * size,
                lambda address, size: b"", unreadable):
            with self.assertRaises(loader.LoaderError):
                loader.verify_memory(self.manifest, 0, reader)
        with self.assertRaisesRegex(loader.LoaderError, "address width"):
            loader.verify_memory(self.manifest, 0xfffff000, lambda address, size: b"")

    def test_unsupported_or_unbound_manifest(self):
        mutations = [lambda m: m.update(schema=3), lambda m: m.update(extra=True),
            lambda m: m.update(checks=[]), lambda m: m.update(address_bits=64.0),
            lambda m: m.update(address_bits=32.0),
            lambda m: m["target"].update(path="relative"),
            lambda m: m["source"].update(path="/tmp/a\nquit"),
            lambda m: m["sidecar"].update(sha256="0"),
            lambda m: m["checks"][0].update(address=0),
            lambda m: m["checks"][0].update(size=-1),
            lambda m: m["segments"][0].append(5)]
        for mutate in mutations:
            changed = json.loads(json.dumps(self.manifest))
            mutate(changed)
            with self.assertRaises(loader.LoaderError):
                loader.validate_manifest(changed)

    def test_identifier_is_deterministic_and_binding_specific(self):
        first = loader.manifest_id(self.manifest)
        self.assertEqual(first, loader.manifest_id(dict(reversed(list(self.manifest.items())))))
        self.manifest["target"]["sha256"] = "0" * 64
        self.assertNotEqual(first, loader.manifest_id(self.manifest))


class SourceBundleTests(IdentityTests):
    def setUp(self):
        super().setUp()
        self.manifest['schema'] = 2
        self.manifest['source_directory'] = str(self.root)
        for role in ('target', 'sidecar', 'source'):
            self.manifest[role]['name'] = Path(self.manifest[role]['path']).name
        self.manifest['source_files'] = []
        for index, content in enumerate((b'canonical manifest', b'synthetic source one', b'synthetic source two')):
            digest = hashlib.sha256(content).hexdigest()
            name = ('forge-src-' + digest + '.json' if index == 0 else 'forge-src-%06d-%s.c' % (index, digest))
            (self.root / name).write_bytes(content)
            self.manifest['source_files'].append({'name': name, 'sha256': digest, 'bytes': len(content)})

    def test_each_dependency_must_be_present_regular_and_unchanged(self):
        for item in self.manifest['source_files']:
            selected = self.root / item['name']
            content = selected.read_bytes()
            selected.unlink()
            with self.assertRaises(loader.LoaderError):
                loader.verify_files(self.manifest)
            selected.write_bytes(b'x' * len(content))
            with self.assertRaisesRegex(loader.LoaderError, 'SHA-256 mismatch'):
                loader.verify_files(self.manifest)
            selected.unlink()
            hidden = selected.with_name(selected.name + '.hidden')
            hidden.write_bytes(content)
            selected.symlink_to(hidden)
            with self.assertRaisesRegex(loader.LoaderError, 'regular file'):
                loader.verify_files(self.manifest)
            selected.unlink()
            hidden.rename(selected)
        loader.verify_files(self.manifest)

    def test_bundle_bounds_and_generated_names(self):
        changes = [lambda m: m.update(source_directory='relative'),
            lambda m: m.update(source_files=[]),
            lambda m: m['source_files'][0].update(name='../escape.json'),
            lambda m: m['source_files'][1].update(bytes=True),
            lambda m: m['source_files'][1].update(bytes=0),
            lambda m: m['source_files'][1].update(bytes=2147483648),
            lambda m: m['source_files'].reverse(),
            lambda m: m['source'].update(name='../escape.c')]
        for change in changes:
            value = json.loads(json.dumps(self.manifest))
            change(value)
            with self.assertRaises(loader.LoaderError):
                loader.validate_manifest(value)

    def test_moved_bundle_requires_colocated_files_without_fallback(self):
        import shutil
        moved = self.root / 'moved'
        moved.mkdir()
        for role in ('sidecar', 'source', 'target'):
            shutil.copyfile(self.manifest[role]['path'], moved / self.manifest[role]['name'])
        for item in self.manifest['source_files']:
            shutil.copyfile(self.root / item['name'], moved / item['name'])
        bound = loader.bind_files(self.manifest, str(moved / 'companion.py'))
        loader.verify_files(bound)
        for role in ('sidecar', 'source', 'target'):
            self.assertEqual(Path(bound[role]['path']).parent, moved)
        dependency = moved / self.manifest['source_files'][1]['name']
        dependency.unlink()
        self.assertTrue((self.root / dependency.name).is_file())
        with self.assertRaises(loader.LoaderError):
            loader.verify_files(bound)
        self.assertNotEqual(loader.manifest_id(bound), loader.manifest_id(self.manifest))

    def test_original_input_location_kept_until_bundle_moves(self):
        selected = self.root / 'input'
        selected.mkdir()
        original = Path(self.manifest['target']['path'])
        original.rename(selected / original.name)
        self.manifest['target']['path'] = str(selected / original.name)
        bound = loader.bind_files(self.manifest, str(self.root / 'companion.py'))
        self.assertEqual(bound['target']['path'], self.manifest['target']['path'])
        loader.verify_files(bound)

    def test_foreign_windows_paths_use_explicit_portable_names(self):
        for role in ('target', 'sidecar', 'source'):
            artifact = self.manifest[role]
            name = role + '.artifact'
            Path(artifact['path']).rename(self.root / name)
            artifact.update(name=name, path='C:\\exports\\' + name)
        self.manifest['source_directory'] = 'C:/exports'
        bound = loader.bind_files(self.manifest, str(self.root / 'companion.py'))
        loader.verify_files(bound)
        self.assertEqual(bound['source_directory'], 'C:/exports')
        self.assertEqual(bound['source']['path'], str(self.root / 'source.artifact'))

    def test_moved_posix_bundle_uses_only_colocated_files(self):
        # On Windows the saved sidecar looks like the actual path with its
        # drive removed. Resolving it on the current drive hides the move.
        saved = self.root.as_posix()[len(self.root.drive):] if os.name == 'nt' else '/export'
        for role in ('target', 'sidecar', 'source'):
            artifact = self.manifest[role]
            directory = '/original-input' if role == 'target' else saved
            artifact['path'] = directory + '/' + artifact['name']
        self.manifest['source_directory'] = saved
        bound = loader.bind_files(self.manifest, str(self.root / 'companion.py'))
        self.assertEqual(bound['source_directory'], saved)
        for role in ('target', 'sidecar', 'source'):
            self.assertEqual(bound[role]['path'], str(self.root / bound[role]['name']))
        loader.verify_files(bound)
        (self.root / bound['target']['name']).unlink()
        with self.assertRaisesRegex(loader.LoaderError, 'cannot verify target'):
            loader.verify_files(bound)

    def test_bundle_requires_fully_qualified_export_paths(self):
        for invalid in ('relative', 'C:file.dbg', r'\exports\file.dbg'):
            for field in ('source_directory', 'sidecar'):
                with self.subTest(path=invalid, field=field):
                    changed = json.loads(json.dumps(self.manifest))
                    if field == 'sidecar':
                        changed[field]['path'] = invalid
                    else:
                        changed[field] = invalid
                    with self.assertRaisesRegex(loader.LoaderError, 'must be absolute'):
                        loader.validate_manifest(changed)


if __name__ == "__main__":
    unittest.main()
