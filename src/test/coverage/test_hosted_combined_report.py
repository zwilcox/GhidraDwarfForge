"""Synthetic receipt controls; these fixtures are not evidence of host execution."""
import importlib.util
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from types import SimpleNamespace
import subprocess
from zipfile import ZipFile


SPEC = importlib.util.spec_from_file_location('hosted_combined', Path(__file__).with_name('hosted-combined-report.py'))
hosted = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hosted)


class WindowsPublicationAdmission(unittest.TestCase):
    def test_require_actual_windows_recovery_session_and_complete_checks(self):
        record = {'host': 'nt', 'layer': 'windows', 'sessions': [{'label': 'publication-and-recovery'}]}
        checks = ['windows-locked-publication', 'generation-overlap-and-process-interruption',
            'companion-artifact-publisher-smoke']
        oracle = {'status': 'PASS_WINDOWS_PUBLICATION', 'observationChecks': 174, 'checks': checks}
        hosted.windows_publication_oracle(record, oracle)
        for change in ({'host': 'posix'}, {'layer': 'headless'}, {'sessions': []}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                hosted.windows_publication_oracle({**record, **change}, oracle)
        for change in ({'checks': checks[:-1]}, {'status': 'PASS'}, {'observationChecks': 0}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                hosted.windows_publication_oracle(record, {**oracle, **change})


class MultifileBundleAdmission(unittest.TestCase):
    def test_both_probe_sessions_are_required(self):
        probes = ['GdbBundleCompanionSmoke', 'SourceBundleRelocationSmoke']
        record = {'sessions': [{'label': label} for label in probes]}
        oracle = {'status': 'PASS_MULTIFILE_BUNDLE', 'probes': probes, 'originalSha256': '1' * 64,
            'sidecarSha256': '2' * 64, 'relocatedSha256': '3' * 64, 'gdbTransportReceiptSha256': '4' * 64}
        hosted.multifile_bundle_oracle(record, oracle)
        for missing in probes:
            sessions = [row for row in record['sessions'] if row['label'] != missing]
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'both measured probes'):
                hosted.multifile_bundle_oracle({'sessions': sessions}, oracle)


class CohortAdmission(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='forge-hosted-receipts-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.jar = self.root / 'production.jar'
        with ZipFile(self.jar, 'w') as archive:
            archive.writestr('ghidradwarfforge/Fixture.class', b'receipt fixture, not bytecode')
        agent = self.root / 'agent.jar'
        agent.write_bytes(b'receipt fixture, not an agent')
        self.job = self.root / 'job'
        self.records = {}
        coverage = hosted.combined.integration
        suite = 'host-elf-export'
        collection = coverage.Collection(suite, self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        collection.record['host'] = 'posix'
        with collection.jvm_option('export'):
            (collection.root / collection.record['sessions'][0]['file']).write_bytes(b'not real probes')
        oracle = self.root / 'oracle.json'
        coverage.save(oracle, {'status': 'PASS_HOST_ELF_EXPORT', 'inputSha256': '1' * 64,
            'afterSha256': '1' * 64, 'inputBuildId': '2' * 40, 'sidecarBuildId': '2' * 40,
            'sidecarSha256': '3' * 64, 'sourceSha256': '4' * 64})
        collection.finish(oracle)
        self.records[suite] = collection
        pe = coverage.Collection('host-pe-export', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        pe.record['host'] = 'posix'
        self.pe_oracle = {'status': 'PASS_HOST_PE_EXPORT', 'exports': {}}
        variants = (('RSDS', 'matched-rsds', 'analysis-symbols.pdb'), ('NB10', 'matched-nb10', 'legacy.pdb'),
            ('RSDS-build-id', 'build-id-match', 'fixture.pdb'), ('IMAGE_SHA256', 'forced-no-directory', 'fixture.pdb'))
        for arch in ('x64', 'arm64'):
            self.pe_oracle['exports'][arch] = {}
            for identity, scenario, name in variants:
                for attempt in ('first', 'repeat'):
                    with pe.jvm_option(f'{arch}-{identity}-{attempt}'):
                        (pe.root / pe.record['sessions'][-1]['file']).write_bytes(b'not real probes')
                self.pe_oracle['exports'][arch][scenario] = {'pdb': name, 'imageSha256': '5' * 64,
                    'pdbSha256': '6' * 64, 'sourceSha256': '7' * 64}
        coverage.save(oracle, self.pe_oracle)
        pe.finish(oracle)
        self.records['host-pe-export'] = pe
        names = coverage.Collection('host-pe-names', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        names.record['host'] = 'posix'
        labels = ('case-0-first', 'case-0-repeat', 'publication-logs-foreign', 'publication-logs-lone-pdb',
            'publication-logs-edited-source', 'publication-logs-orphan-source',
            'cancelled-staged-source', 'unsupported-pe-option', 'case-0x2000000-first', 'case-0x2000000-repeat',
            'owned-replacement-before', 'owned-replacement-after')
        labels += ('shared-pdb-name-first', 'shared-pdb-name-different', 'shared-pdb-name-same-name',
            'shared-pdb-name-rebuilt')
        for label in labels:
            with names.jvm_option(label):
                (names.root / names.record['sessions'][-1]['file']).write_bytes(b'not real probes')
        names_run = {'coordinates': {'curated_entry': [1, 0], 'curated_scale': [1, 80], 'curated_counter': [3, 0]},
            'recordCounts': {'procedure': 2, 'data': 1, 'public': 1}, 'debugSha256': '8' * 64, 'sourceSha256': '9' * 64}
        self.names_oracle = {'status': 'PASS_HOST_PE_NAMES', 'fixture': {'inputSha256': 'a' * 64},
            'runs': {'0': names_run, '0x2000000': copy.deepcopy(names_run)},
            'publication': {'foreign': 'FATAL', 'lone-pdb': 'FATAL', 'edited-source': 'FATAL',
                'orphan-source': 'FATAL', 'cancelled': 'CANCELLED', 'unsupported-pe-option': 'FATAL'},
            'ownedReplacement': {'oldName': 'curated_scale', 'newName': 'revised_scale', 'beforePdbSha256': '8' * 64,
                'afterPdbSha256': 'b' * 64, 'beforeSourceSha256': '9' * 64, 'afterSourceSha256': 'c' * 64}}
        coverage.save(oracle, self.names_oracle)
        names.finish(oracle)
        self.records['host-pe-names'] = names
        lines = coverage.Collection('host-pe-lines', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        lines.record['host'] = 'posix'
        layouts = {}
        for mode, source in (('single', 'steps.pdb.c'), ('split', 'forge-src-part.c')):
            for attempt in ('first', 'repeat'):
                with lines.jvm_option(f'{mode}-{attempt}'):
                    (lines.root / lines.record['sessions'][-1]['file']).write_bytes(b'not real probes')
            layouts[mode] = {'files': {'steps.exe': 'a' * 64, 'steps.pdb': 'b' * 64,
                'steps.pdb.c': 'c' * 64, source: 'c' * 64},
                'stops': [{'rva': 4096 + index, 'file': source, 'line': index + 1,
                    'text': f'  slot = {index};'} for index in range(4)],
                'failedFunction': 'decompiler could not recover a body', 'continuedFunction': 'curated_after_gap'}
        self.lines_oracle = {'status': 'PASS_HOST_PE_LINES', 'inputSha256': 'a' * 64, 'layouts': layouts}
        coverage.save(oracle, self.lines_oracle)
        lines.finish(oracle)
        self.records['host-pe-lines'] = lines
        locals_coverage = coverage.Collection('host-pe-locals', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        locals_coverage.record['host'] = 'posix'
        for label in ('exports-first', 'exports-repeat'):
            with locals_coverage.jvm_option(label):
                (locals_coverage.root / locals_coverage.record['sessions'][-1]['file']).write_bytes(b'not real probes')
        locations = {name: [['register', 18]] for name in ('incoming', 'increment', 'changing', 'split_value')}
        locations['stack_value'] = [['stack', 4]]
        self.locals_oracle = {'status': 'PASS_HOST_PE_LOCALS',
            'artifacts': {'input': 'a'*64, 'output': 'b'*64, 'source': 'c'*64},
            'manifest': {'imageSha256': 'a'*64, 'pdbSha256': {'compiler': 'd'*64, 'forge': 'b'*64},
                'rva': {'forge_locals_stop_one': 4121, 'forge_locals_stop_two': 4131},
                'stops': [{'stack_value': 18}, {'stack_value': 31}]},
            'locations': [locations, copy.deepcopy(locations)],
            'inventory': {'unavailable': 1, 'omissions': [{'reason': 'REGISTER_MODIFIED'}]}}
        coverage.save(oracle, self.locals_oracle)
        locals_coverage.finish(oracle)
        self.records['host-pe-locals'] = locals_coverage
        machines = coverage.Collection('host-pe-machines', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        machines.record['host'] = 'posix'
        self.machine_oracle = {'status': 'PASS_HOST_PE_MACHINES', 'targets': {}}
        for arch in ('x86', 'arm64'):
            for attempt in ('first', 'repeat'):
                with machines.jvm_option(f'{arch}-{attempt}'):
                    (machines.root / machines.record['sessions'][-1]['file']).write_bytes(b'not real probes')
            chain = ['entry', 'outer', 'worker', 'member', 'leaf'] if arch == 'x86' else ['entry', 'worker', 'leaf']
            example = {'architecture': arch, 'imageSha256': 'a' * 64, 'pdbSha256': 'b' * 64,
                'sourceSha256': 'c' * 64, 'code': {'chain': chain}, 'steps': [dict(rva=n) for n in range(4100, 4104)],
                'locationsAtStops': {'leaf': {'x': ['register', 17]}}, 'stepLocations': {'x': ['register', 17]}}
            if arch == 'x86':
                example['unwindAtStops'] = dict.fromkeys(chain, [{'start': 4096}])
            compiler = {**copy.deepcopy(example), 'pdbSha256': 'd' * 64, 'sourceSha256': 'e' * 64}
            self.machine_oracle['targets'][arch] = {'artifacts': {'input': 'a' * 64, 'output': 'b' * 64,
                'source': 'c' * 64}, 'manifests': {'compiler': compiler, 'forge': example}}
        coverage.save(oracle, self.machine_oracle)
        machines.finish(oracle)
        self.records['host-pe-machines'] = machines
        classes = coverage.Collection('host-pe-classes', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        classes.record['host'] = 'posix'
        self.classes_oracle = {'status': 'PASS_HOST_PE_CLASSES', 'targets': {}}
        for arch in ('x64', 'arm64'):
            for attempt in ('first', 'repeat'):
                with classes.jvm_option(f'{arch}-{attempt}'):
                    (classes.root / classes.record['sessions'][-1]['file']).write_bytes(b'not real probes')
            self.classes_oracle['targets'][arch] = {'target': arch, 'deterministicRuns': 2,
                'imageSha256': 'a' * 64, 'pdbSha256': 'b' * 64, 'compilerPdbSha256': 'c' * 64, 'sourceSha256': 'd' * 64,
                'decoratedMethods': {'label': 4100, 'measure': 4150, 'adjust_one': 4200, 'adjust_two': 4210},
                'memberLocations': {'callRva': 4190, 'returnRva': 4194, 'argumentRegister': 50,
                    'stackRegister': 81, 'stackOffset': 24}}
        coverage.save(oracle, self.classes_oracle)
        classes.finish(oracle)
        self.records['host-pe-classes'] = classes
        experimental = coverage.Collection('host-pe-experimental', self.jar, 'headless', environment={
            'FORGE_INTEGRATION_COVERAGE_OUTPUT': str(self.job / 'collections'),
            'FORGE_INTEGRATION_COVERAGE_AGENT': str(agent)})
        experimental.record['host'] = 'posix'
        self.experimental_oracle = {'status': 'PASS_HOST_PE_EXPERIMENTAL', 'targets': {}}
        for name, machine in (('arm32', 0x1c4), ('mips', 0x166), ('powerpc', 0x1f0), ('sh4', 0x1a6)):
            for attempt in ('first', 'repeat'):
                with experimental.jvm_option(f'{name}-{attempt}'):
                    (experimental.root / experimental.record['sessions'][-1]['file']).write_bytes(b'not real probes')
            self.experimental_oracle['targets'][name] = {'profile': name, 'machine': machine,
                'targetScope': 'Experimental target. Static validation only. This target has not been live-tested.',
                'hashes': {'input': 'a' * 64, 'output': 'b' * 64, 'source': 'c' * 64},
                'compilerPdbSha256': 'd' * 64 if name == 'arm32' else None,
                'pdbutil': 'e' * 64, 'ghidra': 'f' * 64, 'functionRva': 4096, 'globalRva': 8192,
                'staticSymbols': {'functionRva': 4096, 'globalRva': 8192, 'members': [['first', 116, 0], ['second', 116, 4]]}}
        coverage.save(oracle, self.experimental_oracle)
        experimental.finish(oracle)
        self.records['host-pe-experimental'] = experimental
        report = self.job / 'report'
        report.mkdir()
        xml = report / 'headless.xml'
        xml.write_text('<report/>')  # The Java verifier, not this metadata loader, checks actual probes.
        self.summary = {'schema': 1, 'status': 'PASS', 'commit': 'a' * 40,
            'productionJarSha256': coverage.digest(self.jar),
            'cohort': {'commit': 'a' * 40, 'run': '7', 'job': 'linux-x86-export-reference'},
            'layers': {'headless': {'xmlSha256': coverage.digest(xml), 'productionClasses': 1,
                'sessions': sum(len(record.record['sessions']) for record in self.records.values()),
                'suites': sorted(self.records), 'unmeasuredForcedHalts': [],
                'receipts': {record.root.name: coverage.digest(record.root / 'receipt.json')
                    for record in self.records.values()}}}}

    def load(self):
        hosted.files.save(self.job / 'report/summary.json', self.summary)
        return hosted.load_job(self.job, self.jar, 'linux_host', 'a' * 40, '7')

    def rebind(self, record):
        record._save()
        self.summary['layers']['headless']['receipts'][record.root.name] = hosted.files.digest(record.root / 'receipt.json')

    def test_complete_same_cohort_inventory(self):
        rows, origin = self.load()
        self.assertEqual(len(rows), self.summary['layers']['headless']['sessions'])
        self.assertEqual(origin['run'], '7')
        self.assertEqual(origin['job'], 'linux-x86-export-reference')

    def test_mixed_runs_commits_jobs_and_synthetic_reports_rejected(self):
        for key, value in (('run', '8'), ('commit', 'b' * 40), ('job', 'windows-host')):
            with self.subTest(key=key):
                original = self.summary['cohort'][key]
                self.summary['cohort'][key] = value
                with self.assertRaisesRegex(ValueError, 'cohort'):
                    self.load()
                self.summary['cohort'][key] = original
        self.summary['fixtureOnly'] = True
        with self.assertRaisesRegex(ValueError, 'cohort'):
            self.load()

    def test_changed_input_build_id_and_missing_artifacts_are_rejected(self):
        record = self.records['host-elf-export']
        oracle = hosted.files.read(record.root / 'oracle.json')
        for key in ('afterSha256', 'sourceSha256', 'sidecarSha256', 'inputBuildId', 'sidecarBuildId'):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'preserved input identity'):
                hosted.host_export_oracle(record.record, {**oracle, key: ''})

    def test_wrong_execution_host_rejected(self):
        record = self.records['host-elf-export']
        record.record['host'] = 'nt'
        self.rebind(record)
        with self.assertRaisesRegex(ValueError, 'execution host'):
            self.load()

    def test_pe_coverage_requires_repeat_sessions_and_both_debugger_architectures(self):
        record = self.records['host-pe-export'].record
        hosted.host_pe_export_oracle(record, self.pe_oracle)
        with self.assertRaisesRegex(ValueError, 'every repeated identity export'):
            hosted.host_pe_export_oracle({**record, 'sessions': record['sessions'][:-1]}, self.pe_oracle)
        with self.assertRaisesRegex(ValueError, 'both architectures'):
            hosted.host_pe_export_oracle(record, {**self.pe_oracle, 'exports': {'x64': self.pe_oracle['exports']['x64']}})
        row = self.pe_oracle['exports']['x64']['matched-rsds']
        row.pop('sourceSha256')
        with self.assertRaisesRegex(ValueError, 'source evidence'):
            hosted.host_pe_export_oracle(record, self.pe_oracle)

    def test_names_coverage_requires_rebase_cancellation_and_replacement(self):
        record = self.records['host-pe-names'].record
        hosted.host_pe_names_oracle(record, self.names_oracle)
        with self.assertRaisesRegex(ValueError, 'repeat, rebased, cancellation and ownership'):
            hosted.host_pe_names_oracle({**record, 'sessions': record['sessions'][:-1]}, self.names_oracle)
        with self.assertRaisesRegex(ValueError, 'rebased export'):
            hosted.host_pe_names_oracle(record, {**self.names_oracle, 'runs': {'0': self.names_oracle['runs']['0']}})
        changed = copy.deepcopy(self.names_oracle)
        changed['runs']['0x2000000']['coordinates']['curated_scale'][1] = 88
        with self.assertRaisesRegex(ValueError, 'symbol coordinates'):
            hosted.host_pe_names_oracle(record, changed)
        changed = copy.deepcopy(self.names_oracle)
        changed['ownedReplacement']['afterPdbSha256'] = changed['ownedReplacement']['beforePdbSha256']
        with self.assertRaisesRegex(ValueError, 'distinct replacement'):
            hosted.host_pe_names_oracle(record, changed)

    def test_names_coverage_requires_each_shared_pdb_probe(self):
        record = self.records['host-pe-names'].record
        sessions = record['sessions']
        start = next(i for i, row in enumerate(sessions) if row['label'] == 'shared-pdb-name-first')
        alternate = {'label': 'shared-pdb-name-alternate-spelling'}
        hosted.host_pe_names_oracle(
            {**record, 'sessions': [*sessions[:start + 1], alternate, *sessions[start + 1:]]}, self.names_oracle)
        for removed in sessions[start:]:
            with self.subTest(label=removed['label']), self.assertRaisesRegex(ValueError, 'ownership checks'):
                hosted.host_pe_names_oracle(
                    {**record, 'sessions': [row for row in sessions if row != removed]}, self.names_oracle)
        with self.assertRaisesRegex(ValueError, 'ownership checks'):
            hosted.host_pe_names_oracle({**record, 'sessions': [*sessions, alternate]}, self.names_oracle)

    def test_names_coverage_requires_lone_pdb_refusal(self):
        record = self.records['host-pe-names'].record
        sessions = [row for row in record['sessions'] if row['label'] != 'publication-logs-lone-pdb']
        with self.assertRaisesRegex(ValueError, 'ownership checks'):
            hosted.host_pe_names_oracle({**record, 'sessions': sessions}, self.names_oracle)
        publication = {**self.names_oracle['publication'], 'lone-pdb': 'SUCCESS'}
        with self.assertRaisesRegex(ValueError, 'ownership checks'):
            hosted.host_pe_names_oracle(record, {**self.names_oracle, 'publication': publication})

    def test_names_coverage_requires_the_unsupported_option_refusal(self):
        record = self.records['host-pe-names'].record
        sessions = [row for row in record['sessions'] if row['label'] != 'unsupported-pe-option']
        with self.assertRaisesRegex(ValueError, 'ownership checks'):
            hosted.host_pe_names_oracle({**record, 'sessions': sessions}, self.names_oracle)
        publication = {**self.names_oracle['publication'], 'unsupported-pe-option': 'SUCCESS'}
        with self.assertRaisesRegex(ValueError, 'ownership checks'):
            hosted.host_pe_names_oracle(record, {**self.names_oracle, 'publication': publication})

    def test_missing_collection_rejected(self):
        record = self.records['host-elf-export']
        del self.summary['layers']['headless']['receipts'][record.root.name]
        with self.assertRaises(ValueError):
            self.load()

    def test_line_coverage_requires_repeat_sessions_and_equivalent_source_positions(self):
        record = self.records['host-pe-lines'].record
        hosted.host_pe_lines_oracle(record, self.lines_oracle)
        with self.assertRaisesRegex(ValueError, 'both repeated source layouts'):
            hosted.host_pe_lines_oracle({**record, 'sessions': record['sessions'][:-1]}, self.lines_oracle)
        changed = copy.deepcopy(self.lines_oracle)
        changed['layouts']['split']['stops'][0]['file'] = 'steps.pdb.c'
        with self.assertRaisesRegex(ValueError, 'published source'):
            hosted.host_pe_lines_oracle(record, changed)
        changed = copy.deepcopy(self.lines_oracle)
        changed['layouts']['split']['stops'][0]['rva'] += 1
        with self.assertRaisesRegex(ValueError, 'different instructions'):
            hosted.host_pe_lines_oracle(record, changed)

    def test_required_suite_cannot_be_replaced(self):
        record = self.records['host-elf-export']
        record.record['suite'] = 'unrelated'
        self.rebind(record)
        self.summary['layers']['headless']['suites'] = [
            'host-pe-classes', 'host-pe-experimental', 'host-pe-export', 'host-pe-lines', 'host-pe-locals',
            'host-pe-machines', 'host-pe-names', 'unrelated']
        with self.assertRaisesRegex(ValueError, 'required CI integration suite'):
            self.load()

    def test_locals_coverage_requires_repeat_exports_known_values_and_omission_reasons(self):
        record = self.records['host-pe-locals'].record
        hosted.host_pe_locals_oracle(record, self.locals_oracle)
        with self.assertRaisesRegex(ValueError, 'both measured exports'):
            hosted.host_pe_locals_oracle({**record, 'sessions': record['sessions'][:-1]}, self.locals_oracle)
        damaged = copy.deepcopy(self.locals_oracle)
        damaged['manifest']['pdbSha256']['compiler'] = damaged['manifest']['pdbSha256']['forge']
        with self.assertRaisesRegex(ValueError, 'distinct compiler and Forge PDBs'):
            hosted.host_pe_locals_oracle(record, damaged)
        damaged = copy.deepcopy(self.locals_oracle)
        damaged['manifest']['stops'][1]['stack_value'] = 18
        with self.assertRaisesRegex(ValueError, 'both instructions'):
            hosted.host_pe_locals_oracle(record, damaged)
        damaged = copy.deepcopy(self.locals_oracle)
        damaged['inventory']['omissions'][0].clear()
        with self.assertRaisesRegex(ValueError, 'omissions and their reasons'):
            hosted.host_pe_locals_oracle(record, damaged)

    def test_counts_and_halt_disclosures_must_match_raw_receipts(self):
        layer = self.summary['layers']['headless']
        for key, value in (('sessions', 5), ('productionClasses', 99),
                ('unmeasuredForcedHalts', [{'exitCode': 73}])):
            with self.subTest(key=key):
                original = layer[key]
                layer[key] = value
                with self.assertRaises(ValueError):
                    self.load()
                layer[key] = original

    def test_machine_coverage_requires_both_architectures_linked_instructions_and_x86_frames(self):
        record = self.records['host-pe-machines'].record
        hosted.host_pe_machines_oracle(record, self.machine_oracle)
        with self.assertRaisesRegex(ValueError, 'repeat exports for both architectures'):
            hosted.host_pe_machines_oracle({**record, 'sessions': record['sessions'][1:]}, self.machine_oracle)
        damaged = copy.deepcopy(self.machine_oracle)
        damaged['targets']['arm64']['manifests']['compiler']['code']['chain'].pop()
        with self.assertRaisesRegex(ValueError, 'same linked instructions'):
            hosted.host_pe_machines_oracle(record, damaged)
        damaged = copy.deepcopy(self.machine_oracle)
        damaged['targets']['x86']['manifests']['forge']['unwindAtStops'].pop('entry')
        with self.assertRaisesRegex(ValueError, 'five frame records'):
            hosted.host_pe_machines_oracle(record, damaged)

    def test_class_coverage_requires_repeat_exports_original_methods_and_this(self):
        record = self.records['host-pe-classes'].record
        hosted.host_pe_classes_oracle(record, self.classes_oracle)
        with self.assertRaisesRegex(ValueError, 'repeat exports for both architectures'):
            hosted.host_pe_classes_oracle({**record, 'sessions': record['sessions'][:-1]}, self.classes_oracle)
        damaged = copy.deepcopy(self.classes_oracle)
        damaged['targets']['x64']['decoratedMethods'].pop('adjust_two')
        with self.assertRaisesRegex(ValueError, 'four linked methods'):
            hosted.host_pe_classes_oracle(record, damaged)
        damaged = copy.deepcopy(self.classes_oracle)
        damaged['targets']['arm64']['memberLocations'].pop('argumentRegister')
        with self.assertRaisesRegex(ValueError, 'recovered this locations'):
            hosted.host_pe_classes_oracle(record, damaged)

    def test_experimental_coverage_requires_all_profiles_scope_and_fresh_import_evidence(self):
        record = self.records['host-pe-experimental'].record
        hosted.host_pe_experimental_oracle(record, self.experimental_oracle)
        with self.assertRaisesRegex(ValueError, 'repeat exports of all four machines'):
            hosted.host_pe_experimental_oracle({**record, 'sessions': record['sessions'][:-1]}, self.experimental_oracle)
        damaged = copy.deepcopy(self.experimental_oracle)
        damaged['targets']['mips']['targetScope'] = 'Live debugger supported'
        with self.assertRaisesRegex(ValueError, 'recorded machine and static scope'):
            hosted.host_pe_experimental_oracle(record, damaged)
        damaged = copy.deepcopy(self.experimental_oracle)
        damaged['targets']['sh4'].pop('ghidra')
        with self.assertRaisesRegex(ValueError, 'LLVM or Ghidra evidence'):
            hosted.host_pe_experimental_oracle(record, damaged)
        damaged = copy.deepcopy(self.experimental_oracle)
        damaged['targets']['arm32']['staticSymbols']['members'][1][2] = 8
        with self.assertRaisesRegex(ValueError, 'verified addresses and member offsets'):
            hosted.host_pe_experimental_oracle(record, damaged)

    def test_changed_job_report_rejected(self):
        (self.job / 'report/headless.xml').write_text('<changed/>')
        with self.assertRaisesRegex(ValueError, 'layer report changed'):
            self.load()


class GuiOracleAdmission(unittest.TestCase):
    def test_headless_or_incomplete_gui_claims_rejected(self):
        record = {'suite': 'gui-script-manager', 'sessions': [{}]}
        oracle = {'status': 'PASS_INTERACTIVE_GUI_MEASUREMENT', 'mode': 'default', 'mainJvmSessions': 1,
            'desktop': 'owned Xvfb and Openbox; actual Swing interactions',
            'outcome': {'requiredChecks': ['script-manager-export-selection=PASS', 'script-manager-export-cancellation=PASS',
                'script-manager-structural-validation=PASS', 'script-manager-gdb=PASS']},
            'unmeasuredNestedJvmKinds': ['geometry calibration', 'report CLI']}
        hosted.gui_oracle(record, oracle)
        for key, value in (('status', 'PASS_HEADLESS'), ('mode', 'unwind'), ('mainJvmSessions', 2),
                ('desktop', 'headless JVM'), ('outcome', {'requiredChecks': ['script-manager-export-selection=PASS']}),
                ('unmeasuredNestedJvmKinds', [])):
            with self.subTest(field=key), self.assertRaisesRegex(ValueError, 'actual interactive completion'):
                hosted.gui_oracle(record, {**oracle, key: value})
        with self.assertRaisesRegex(ValueError, 'actual interactive completion'):
            hosted.gui_oracle({**record, 'sessions': []}, oracle)


class TargetGate(unittest.TestCase):
    def test_all_overall_and_critical_targets_required(self):
        def metrics():
            return {'LINE': {'targetMet': True}, 'BRANCH': {'targetMet': True}}
        summary = {'overall': metrics(), 'groups': {name: {'metrics': metrics()} for name in
            ('binaryAndLocationCorrectness', 'fileTransactionsAndValidation')}}
        self.assertTrue(hosted.targets_met(summary))
        for scope in [summary['overall'], *[value['metrics'] for value in summary['groups'].values()]]:
            for metric in scope.values():
                for failure in (False, None):
                    metric['targetMet'] = failure
                    self.assertFalse(hosted.targets_met(summary))
                metric['targetMet'] = True


class ReportFinalization(unittest.TestCase):
    """Real policy/Git/XML wiring; synthetic counters are not JVM execution evidence."""
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='forge-hosted-policy-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'src/main/java/ghidradwarfforge/Fixture.java'
        self.source.parent.mkdir(parents=True)
        self.source.write_text('package ghidradwarfforge;\nclass Fixture {\n    int value = 1;\n}\n')
        self.git('init', '-q', '--initial-branch=fixture')
        self.git('add', 'src')
        self.git('commit', '-qm', 'fixture baseline')
        base = self.git('rev-parse', 'HEAD')
        self.source.write_text(self.source.read_text().replace('value = 1', 'value = flag ? 2 : 3'))
        self.git('add', 'src')
        self.git('commit', '-qm', 'fixture changed decision')
        self.args = SimpleNamespace(sources=self.root / 'src/main/java', base_commit=base,
            commit=self.git('rev-parse', 'HEAD'), run_id='7', repository='fixture/fixture',
            inventory=Path(__file__).with_name('critical-sources.json'), output=self.root / 'report')
        (self.args.output / 'xml').mkdir(parents=True)
        self.write_xml(0, 2)

    def git(self, *args):
        return subprocess.check_output(['git', '-c', 'user.name=Coverage fixture',
            '-c', 'user.email=coverage@example.invalid', '-c', 'commit.gpgsign=false',
            '-c', 'core.hooksPath=' + str(self.root / 'absent-hooks'), *args], cwd=self.root, text=True).strip()

    def write_xml(self, missed, covered):
        (self.args.output / 'xml/combined.xml').write_text(
            '<report><package name="ghidradwarfforge"><sourcefile name="Fixture.java">'
            f'<line nr="3" mi="0" ci="1" mb="{missed}" cb="{covered}"/>'
            '</sourcefile></package></report>')

    def finish(self, overall=True, critical=True):
        def metrics(value):
            return {'LINE': {'targetMet': value}, 'BRANCH': {'targetMet': value}}
        result = {'overall': metrics(overall), 'groups': {name: {'metrics': metrics(critical)} for name in
            ('binaryAndLocationCorrectness', 'fileTransactionsAndValidation')}}
        renderer = Mock()
        with patch.object(hosted.combined, 'module', return_value=renderer):
            status = hosted.finish_report(self.args, result)
        renderer.generate.assert_called_once_with(self.args.output, self.args.output / 'public',
            self.args.inventory, self.args.sources, self.args.repository, self.args.commit, 7)
        saved = json.loads((self.args.output / 'summary.json').read_text())
        self.assertEqual(saved, result)
        return status, saved

    def test_checked_in_inventory_drives_real_changed_code_gate(self):
        status, saved = self.finish()
        self.assertEqual(status, 0)
        self.assertTrue(saved['targetsMet'])
        self.assertEqual(saved['changedCode']['LINE']['target'], 90)
        self.assertEqual(saved['changedCode']['BRANCH']['target'], 85)
        self.assertEqual(saved['changedCode']['preferredBranchTarget'], 90)
        self.assertEqual(saved['changedCode']['files']['ghidradwarfforge/Fixture.java']['changedLines'], [3])

    def test_unmet_overall_or_critical_targets_keep_reports_but_fail(self):
        for overall, critical in ((False, True), (True, False)):
            with self.subTest(overall=overall, critical=critical):
                status, saved = self.finish(overall, critical)
                self.assertEqual(status, 1)
                self.assertFalse(saved['targetsMet'])
                self.assertTrue(saved['changedCode']['targetsMet'])

    def test_changed_branch_gap_fails_even_when_aggregate_targets_pass(self):
        self.write_xml(1, 1)
        status, saved = self.finish()
        self.assertEqual(status, 1)
        self.assertFalse(saved['targetsMet'])
        self.assertEqual(saved['changedCode']['BRANCH']['percent'], '50.0')

    def test_weakened_checked_in_policy_is_rejected(self):
        policy = json.loads(self.args.inventory.read_text())
        policy['targets']['substantialChangedLogic']['branchMinimum'] = 80
        self.args.inventory = self.root / 'weakened.json'
        self.args.inventory.write_text(json.dumps(policy))
        with self.assertRaisesRegex(ValueError, 'accepted milestone'):
            self.finish()


class LexicalOracleAdmission(unittest.TestCase):
    def fixture(self, role='exec', gap=False, calls=False, lines=None):
        labels = ['import', *(['export-baseline'] if lines is not None else []), 'export-first', 'export-repeat']
        record = {'sessions': [{'label': label} for label in labels]}
        oracle = {'status': 'PASS_LEXICAL_SHADOW_MEASUREMENT', 'oracleStatus': 'LEXICAL_SHADOW_PASS',
            'target': 'x86_64', 'javaRuntime': 25, 'role': role, 'discontiguous': gap, 'calls': calls,
            'sourceLines': lines, 'observations': 8, 'outputPair': ['a' * 64, 'b' * 64],
            'protected': {'fixture': 'c' * 64}, 'sourceInventory': {'part.c': 'd' * 64} if lines else None,
            'measurement': {'directAnalyzerSessions': len(labels), 'unmeasuredNestedDrivers': []}}
        if lines is None and gap:
            oracle['controls'] = ['stale', 'coalesced', 'native-decompiler-failure', 'copy-cancellation']
            oracle['measurement']['unmeasuredNestedDrivers'] = ['negative', 'failure']
        elif lines is None and role == 'pie-rebased':
            oracle.update(coverageCuration='PASS', coverageStaging='PASS')
            oracle['measurement']['unmeasuredNestedDrivers'] = [
                'coverage-staging', 'coverage-limit', 'coverage-byte-limit', 'coverage-curation']
        return record, oracle

    def test_all_existing_profiles_required(self):
        cases = []
        for role in ('exec', 'pie', 'pie-rebased'):
            for gap, calls, lines in ((False, False, None), (True, False, None), (True, True, None), (True, True, 8)):
                record, oracle = self.fixture(role, gap, calls, lines)
                cases.append(hosted.lexical_oracle(record, oracle))
        hosted.lexical_cohort(cases)
        for missing in range(len(cases)):
            with self.subTest(missing=cases[missing]), self.assertRaisesRegex(ValueError, 'every existing role'):
                hosted.lexical_cohort(cases[:missing] + cases[missing + 1:])
        with self.assertRaises(ValueError):
            hosted.lexical_cohort(cases + cases[:1])

    def test_missing_or_mislabeled_runtime_evidence_rejected(self):
        record, oracle = self.fixture()
        for key, value in (('status', 'PASS'), ('oracleStatus', 'PASS'), ('target', 'aarch64'),
                ('javaRuntime', 21), ('role', 'unknown'), ('discontiguous', 0), ('calls', True),
                ('sourceLines', 8.0), ('observations', 0), ('outputPair', []), ('protected', {}),
                ('measurement', {'directAnalyzerSessions': 3, 'unmeasuredNestedDrivers': ['unknown']})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                hosted.lexical_oracle(record, {**oracle, key: value})
        for sessions in ([], record['sessions'][1:], list(reversed(record['sessions']))):
            with self.assertRaises(ValueError):
                hosted.lexical_oracle({'sessions': sessions}, oracle)
        record, oracle = self.fixture(gap=True, calls=True, lines=8)
        with self.assertRaises(ValueError):
            hosted.lexical_oracle(record, {**oracle, 'sourceInventory': {}})

    def test_negative_controls_and_unmeasured_children_are_disclosed(self):
        for args, key in ((('exec', True, True, None), 'controls'),
                (('pie-rebased', False, False, None), 'coverageStaging')):
            record, oracle = self.fixture(*args)
            with self.assertRaises(ValueError):
                hosted.lexical_oracle(record, {**oracle, key: None})
            oracle['measurement']['unmeasuredNestedDrivers'] = []
            with self.assertRaises(ValueError):
                hosted.lexical_oracle(record, oracle)


class ObjectOracleAdmission(unittest.TestCase):
    def fixture(self, role='exec', mode='inferred'):
        returning = mode == 'return'
        suite = 'object-return' if returning else 'object-parameter'
        marker = 'OBJECT_RETURN' if returning else 'OBJECT_PARAMETER'
        record = {'suite': suite, 'layer': 'headless',
            'sessions': [{'label': label} for label in ('import', 'export-first', 'export-repeat')]}
        children = ['failure'] if mode == 'explicit' else ['cancellation'] if mode in ('stale', 'conflict') else []
        oracle = {'status': 'PASS_' + marker + '_MEASUREMENT', 'oracleStatus': marker + '_PASS',
            'target': 'x86_64', 'javaRuntime': 25, 'role': role, 'outputPair': ['a' * 64, 'b' * 64],
            'protected': {'fixture': 'c' * 64}, 'explicitBinding': mode == 'explicit',
            'bindingControl': mode if mode in ('stale', 'conflict') else None,
            'measurement': {'directAnalyzerSessions': 3, 'unmeasuredNestedDrivers': children},
            'observations': [{'status': 'PASS', 'aggregate': [10, 4, 21], 'ordinaryReturn': 42,
                'exitCodes': [0], 'bias': 0x100000} for _ in range(2)] if returning else [
                {'objectValue': 7, 'amount': 3}, {'ordinaryName': 'this', 'ordinaryValue': 41}]}
        return record, oracle

    def test_full_existing_matrix_required(self):
        cases = [hosted.object_oracle(*self.fixture(role, mode)) for role in ('exec', 'pie', 'pie-rebased')
            for mode in ('inferred', 'explicit', 'stale', 'conflict', 'return')]
        hosted.object_cohort(cases)
        for missing in range(len(cases)):
            with self.subTest(missing=cases[missing]), self.assertRaisesRegex(ValueError, 'every existing'):
                hosted.object_cohort(cases[:missing] + cases[missing + 1:])
        with self.assertRaises(ValueError):
            hosted.object_cohort(cases[:-1] + cases[:1])

    def test_incomplete_or_changed_analyzer_evidence_rejected(self):
        record, oracle = self.fixture()
        for field, value in (('status', 'PASS'), ('oracleStatus', 'PASS'), ('target', 'aarch64'),
                ('javaRuntime', 21), ('role', 'shared'), ('outputPair', []), ('protected', {}),
                ('explicitBinding', 1), ('bindingControl', 'unknown'), ('observations', [])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                hosted.object_oracle(record, {**oracle, field: value})
        with self.assertRaises(ValueError):
            hosted.object_oracle({**record, 'layer': 'native-java'}, oracle)
        with self.assertRaises(ValueError):
            hosted.object_oracle({**record, 'sessions': record['sessions'][1:]}, oracle)

    def test_debugger_values_and_pie_bias_are_required(self):
        for mode, field, value in (('inferred', 'objectValue', 8), ('return', 'aggregate', [0, 0, 0]),
                ('return', 'ordinaryReturn', 0), ('return', 'exitCodes', [1]), ('return', 'bias', 0)):
            record, oracle = self.fixture('pie', mode)
            oracle['observations'][0][field] = value
            with self.subTest(mode=mode, field=field), self.assertRaises(ValueError):
                hosted.object_oracle(record, oracle)

    def test_failure_and_cancellation_children_cannot_be_claimed_measured(self):
        for mode in ('explicit', 'stale', 'conflict'):
            record, oracle = self.fixture(mode=mode)
            oracle['measurement']['unmeasuredNestedDrivers'] = []
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                hosted.object_oracle(record, oracle)


class FormatterOracleAdmission(unittest.TestCase):
    def fixture(self, role='exec', compression='none', companions=True, lines=None):
        labels = ['prepare', 'default-before', 'enabled', 'repeat', 'default-after',
            'restored-enabled', 'cancellation', 'missing-key', 'wrong-kind']
        record = {'suite': 'formatter-export', 'layer': 'headless',
            'sessions': [{'label': label, 'session': 'fixture-' + label} for label in labels],
            'launcherInvocations': [{'label': label, 'sessions': ['fixture-' + label]}
                for label in labels if label not in ('prepare', 'cancellation')]}
        oracle = {'status': 'PASS_BASIC_PRODUCTION_FORMATTERS', 'target': 'x86_64',
            'role': role, 'compression': compression, 'allCompanions': companions, 'sourceLines': lines,
            'lldb': True, 'gdbVersion': 'GNU gdb fixture; no real execution claimed',
            'measurement': {'directAnalyzerSessions': 2, 'wrapperAnalyzerSessions': 7,
                'exportRoute': 'production-wrapper'},
            'enabledSha256': ['a' * 64, 'b' * 64, 'c' * 64], 'defaultSha256': ['d' * 64, 'b' * 64],
            'testedSources': {'fixture': 'e' * 64}, 'originalSha256': 'f' * 64, 'selectionSha256': '0' * 64}
        return record, oracle

    def test_every_existing_formatter_profile_required(self):
        cases = [hosted.formatter_oracle(*self.fixture(*args)) for args in [
            ('exec', 'none', True, None), ('pie', 'zlib', False, None), ('pie', 'zlib', True, 8)]]
        hosted.formatter_cohort(cases)
        for index in range(3):
            with self.assertRaises(ValueError):
                hosted.formatter_cohort(cases[:index] + cases[index + 1:])
        with self.assertRaises(ValueError):
            hosted.formatter_cohort(cases[:-1] + cases[:1])

    def test_local_or_changed_workflow_cannot_claim_hosted_acceptance(self):
        record, oracle = self.fixture()
        for field, value in [('lldb', False), ('lldb', 1), ('target', 'arm32'), ('status', 'PASS'),
                ('role', 'shared'), ('compression', 'unknown'), ('sourceLines', 8.0),
                ('allCompanions', 1), ('measurement', {'directAnalyzerSessions': 9}),
                ('enabledSha256', []), ('defaultSha256', ['a' * 64, 'x' * 64]),
                ('testedSources', {}), ('originalSha256', None), ('gdbVersion', 'unavailable')]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                hosted.formatter_oracle(record, {**oracle, field: value})
        with self.assertRaises(ValueError):
            hosted.formatter_oracle({**record, 'layer': 'native-java'}, oracle)

    def test_wrapper_invocations_cannot_be_missing_duplicated_or_misattributed(self):
        for mutation in ('missing-session', 'missing-wrapper', 'duplicate-wrapper', 'foreign-session'):
            record, oracle = self.fixture()
            if mutation == 'missing-session':
                record['sessions'].pop()
            elif mutation == 'missing-wrapper':
                record['launcherInvocations'].pop()
            elif mutation == 'duplicate-wrapper':
                record['launcherInvocations'][-1] = record['launcherInvocations'][0]
            else:
                record['launcherInvocations'][0]['sessions'] = ['fixture-prepare']
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                hosted.formatter_oracle(record, oracle)


class CallAbiOracleAdmission(unittest.TestCase):
    def fixture(self, suite='calling-convention', role='exec', profile='gcc'):
        custom = suite == 'custom-call-storage'
        record = {'suite': suite, 'layer': 'headless',
            'sessions': [{'label': label} for label in ('import', 'fixed', 'repeat')]}
        oracle = {'status': 'PASS_CALL_ABI_MEASUREMENT', 'target': 'x86_64', 'role': role,
            'compilerProfile': profile, 'previousPackageCompared': False, 'protectedUnchanged': True,
            'rebaseDelta': 0x2000000 if role == 'pie-rebased' else 0,
            'hashes': ['a' * 64, 'b' * 64], 'inputSha256': 'c' * 64, 'protected': {'fixture': 'd' * 64},
            'measurement': {'directAnalyzerSessions': 3, 'unmeasuredPreviousComparisons': []}, 'observations': []}
        for variant in ('compiler', 'fixed'):
            fixed = variant == 'fixed'
            observation = {'status': 'PASS', 'variant': variant, 'exitCodes': [0], 'ordinaryCalls': []}
            for name in ['sysv_function', 'microsoft_function', *(['custom_return'] if custom else [])]:
                observation['ordinaryCalls'].append({'name': name,
                    'entryValues': [1227] if name == 'custom_return' else [1, 2, 3, 4],
                    'returnedRegisterValue': 1234,
                    'gdbReturnUnavailable': fixed and (name != 'sysv_function' or profile == 'windows')})
            for name, blocked, value in [('Microsoft', fixed, 4389),
                    ('Sysv', fixed and profile == 'windows', 1234), ('Return', fixed, 7)]:
                observation['injected' + name + 'Value'] = None if blocked else value
                observation['injected' + name + 'Error'] = 'does not follow the target calling convention' if blocked else None
            oracle['observations'].append(observation)
        return record, oracle

    def test_all_nine_existing_profiles_required(self):
        cases = [hosted.call_abi_oracle(*self.fixture(suite, role, profile))
            for role in ('exec', 'pie', 'pie-rebased') for suite, profile in (
                ('calling-convention', 'gcc'), ('custom-call-storage', 'gcc'), ('custom-call-storage', 'windows'))]
        hosted.call_abi_cohort(cases)
        for index in range(len(cases)):
            with self.assertRaises(ValueError):
                hosted.call_abi_cohort(cases[:index] + cases[index + 1:])
        with self.assertRaises(ValueError):
            hosted.call_abi_cohort(cases[:-1] + cases[:1])

    def test_missing_provenance_and_previous_package_comparison_rejected(self):
        record, oracle = self.fixture(role='pie-rebased')
        for field, value in [('status', 'PASS'), ('target', 'aarch64'), ('role', 'shared'),
                ('previousPackageCompared', True), ('protectedUnchanged', False), ('rebaseDelta', 0),
                ('rebaseDelta', float(0x2000000)), ('hashes', []), ('protected', {}), ('inputSha256', None),
                ('observations', []), ('measurement', {'directAnalyzerSessions': 4, 'unmeasuredPreviousComparisons': []})]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                hosted.call_abi_oracle(record, {**oracle, field: value})
        with self.assertRaises(ValueError):
            hosted.call_abi_oracle({**record, 'sessions': record['sessions'][:-1]}, oracle)
        with self.assertRaises(ValueError):
            hosted.call_abi_oracle({**record, 'layer': 'windows'}, oracle)

    def test_ordinary_calls_must_keep_arguments_returns_and_restrictions(self):
        for field, value in [('entryValues', [0, 0, 0, 0]), ('returnedRegisterValue', 7),
                ('gdbReturnUnavailable', False), ('name', 'other')]:
            record, oracle = self.fixture('custom-call-storage', 'pie', 'windows')
            oracle['observations'][1]['ordinaryCalls'][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                hosted.call_abi_oracle(record, oracle)

    def test_injected_call_restrictions_and_compiler_limitations_are_required(self):
        for variant, field, value in [(1, 'injectedMicrosoftError', None), (1, 'injectedReturnValue', 7),
                (1, 'injectedSysvError', 'unrelated error'), (0, 'injectedMicrosoftValue', 1234),
                (0, 'injectedReturnError', 'unexpected failure'), (1, 'exitCodes', [1])]:
            record, oracle = self.fixture('custom-call-storage', 'exec', 'windows')
            oracle['observations'][variant][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                hosted.call_abi_oracle(record, oracle)


class ReportDependencies(unittest.TestCase):
    def test_changed_or_unrecorded_tool_jars_rejected(self):
        with tempfile.TemporaryDirectory(prefix='forge-report-tools-') as temporary:
            root = Path(temporary)
            (root / 'tools').mkdir()
            tool = root / 'tools/tool.jar'
            tool.write_bytes(b'fixture, actual Java compilation verifies the dependency APIs')
            hosted.files.save(root / 'tools.json', {'schema': 1, 'jacocoVersion': hosted.files.JACOCO_VERSION,
                'files': {'tool.jar': hosted.files.digest(tool)}})
            self.assertEqual(hosted.tools_classpath(root), str(tool.resolve()))
            tool.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError, 'changed or excessive'):
                hosted.tools_classpath(root)


class EquateAdmission(unittest.TestCase):
    """Schema controls; real producer/debugger evidence comes from integration."""

    def setUp(self):
        self.constants = ({'suite': 'equate-constants', 'layer': 'native-java',
            'sessions': [{'label': name} for name in ('one', 'two')]},
            {'status': 'PASS_ISOLATED_PRODUCTION_CONSTANTS', 'constants': 52, 'gdbChecks': 104,
                'gdbSha256': 'a' * 64, 'artifactSha256': 'b' * 64, 'deterministic': True,
                'protected': {str(i): 'c' * 64 for i in range(4)}})
        self.retained = ({'suite': 'equate-retained-names', 'layer': 'headless',
            'sessions': [{'label': name} for name in ('setup', 'read1', 'read2')]},
            {'status': 'PASS_RETAINED_DEMANGLED_EQUATES', 'gdbChecks': 20, 'gdbSha256': 'a' * 64,
                'runtime': {'exitCodes': [0],
                    'stoppedFunctions': ['curated_retained_function', 'curated_type_named_function']},
                'generations': [{'forge.dbg': 'b' * 64, 'forge.dbg.c': 'c' * 64} for _ in range(2)],
                'projectBackupChanges': ['Retained.rep/idata/~index.bak'],
                'protected': {str(i): 'd' * 64 for i in range(7)}})

    def test_complete_receipts(self):
        for record, oracle in (self.constants, self.retained):
            hosted.equate_oracle(record, oracle)

    def test_unmeasured_or_wrong_layer(self):
        for pair in (self.constants, self.retained):
            for key, value in [('sessions', []), ('layer', 'javaexec')]:
                with self.subTest(suite=pair[0]['suite'], key=key):
                    record, oracle = copy.deepcopy(pair)
                    record[key] = value
                    with self.assertRaisesRegex(ValueError, 'measured exports'):
                        hosted.equate_oracle(record, oracle)

    def test_missing_consumer_or_preservation(self):
        for pair in (self.constants, self.retained):
            for key, value in [('gdbSha256', 'invalid'), ('gdbChecks', True), ('protected', {})]:
                with self.subTest(suite=pair[0]['suite'], key=key):
                    record, oracle = copy.deepcopy(pair)
                    oracle[key] = value
                    with self.assertRaisesRegex(ValueError, 'GDB checks and preserved inputs'):
                        hosted.equate_oracle(record, oracle)

    def test_constants_require_all_lookups_and_determinism(self):
        for key, value in [('constants', 51), ('gdbChecks', 102), ('deterministic', False),
                ('artifactSha256', None)]:
            with self.subTest(key=key):
                record, oracle = copy.deepcopy(self.constants)
                oracle[key] = value
                with self.assertRaisesRegex(ValueError, 'deterministic production output'):
                    hosted.equate_oracle(record, oracle)

    def test_retained_requires_actual_stops_and_exit(self):
        for runtime in [{}, {'exitCodes': [1], 'stoppedFunctions': self.retained[1]['runtime']['stoppedFunctions']},
                {'exitCodes': [0], 'stoppedFunctions': ['retained_lookup', 'forge_equate_type_u64']}]:
            with self.subTest(runtime=runtime):
                record, oracle = copy.deepcopy(self.retained)
                oracle['runtime'] = runtime
                with self.assertRaisesRegex(ValueError, 'live GDB stops'):
                    hosted.equate_oracle(record, oracle)

    def test_retained_rejects_changed_generation_or_project(self):
        for key, value in [('generations', []), ('generations', [{'forge.dbg': 'a' * 64}] * 2),
                ('generations', [self.retained[1]['generations'][0],
                    {'forge.dbg': 'e' * 64, 'forge.dbg.c': 'c' * 64}]),
                ('projectBackupChanges', ['Retained.rep/idata/analyst-data'])]:
            with self.subTest(key=key, value=value):
                record, oracle = copy.deepcopy(self.retained)
                oracle[key] = value
                with self.assertRaisesRegex(ValueError, 'preserved project'):
                    hosted.equate_oracle(record, oracle)


class BitfieldAdmission(unittest.TestCase):
    def setUp(self):
        self.record = {'suite': 'bitfield-values', 'layer': 'headless',
            'sessions': [{'label': label} for label in ('export', 'repeat')]}
        observations = [{'name': name, 'size': size, 'fields': [
            {'name': 'a', 'value': 5, 'bits': 3, 'offset': 0},
            {'name': 'b', 'value': 17, 'bits': 5, 'offset': 3}]}
            for name, size in [('word_value', 4), ('byte_value', 1)]]
        self.oracle = {'status': 'PASS_MEASURED_BITFIELDS', 'target': 'x86_64',
            'deterministic': True, 'strictUncorroboratedErrors': 0,
            'inputSha256': 'a' * 64, 'artifactSha256': 'b' * 64, 'sourceSha256': 'c' * 64,
            'protected': {str(i): 'd' * 64 for i in range(6)},
            'gdb': [{'values': ['word={a=5,b=17}', 'byte={a=5,b=17}'],
                'logSha256': 'e' * 64, 'exit': 'normal'} for _ in range(2)],
            'lldb': {'status': 'PASS_LLDB_BITFIELDS', 'target': 'x86_64',
                'cases': [{'mode': mode, 'observations': copy.deepcopy(observations)}
                    for mode in ('compiler', 'forge')]}}

    def test_complete_receipt(self):
        hosted.bitfield_oracle(self.record, self.oracle)

    def test_gdb_only_evidence_is_not_hosted_acceptance(self):
        self.oracle['lldb'] = None
        hosted.bitfield_oracle(self.record, self.oracle, require_lldb=False)
        with self.assertRaisesRegex(ValueError, 'LLDB'):
            hosted.bitfield_oracle(self.record, self.oracle)

    def test_measurement_preservation_and_determinism_required(self):
        for owner, key, value in [('record', 'sessions', []), ('record', 'layer', 'native-java'),
                ('oracle', 'protected', {}), ('oracle', 'inputSha256', 'invalid'),
                ('oracle', 'deterministic', False), ('oracle', 'strictUncorroboratedErrors', 1)]:
            with self.subTest(owner=owner, key=key):
                record, oracle = copy.deepcopy(self.record), copy.deepcopy(self.oracle)
                (record if owner == 'record' else oracle)[key] = value
                with self.assertRaisesRegex(ValueError, 'repeated measured exports'):
                    hosted.bitfield_oracle(record, oracle)

    def test_wrong_bitfield_value_or_failed_exit_rejected(self):
        for key, value in [('values', ['word={a=5,b=13}', 'byte={a=5,b=17}']), ('exit', 'signal')]:
            with self.subTest(key=key):
                oracle = copy.deepcopy(self.oracle)
                oracle['gdb'][1][key] = value
                with self.assertRaisesRegex(ValueError, 'GDB values'):
                    hosted.bitfield_oracle(self.record, oracle)

    def test_matching_but_wrong_lldb_offsets_rejected(self):
        for row in self.oracle['lldb']['cases']:
            row['observations'][1]['fields'][0]['offset'] = 24
        with self.assertRaisesRegex(ValueError, 'LLDB'):
            hosted.bitfield_oracle(self.record, self.oracle)


if __name__ == '__main__':
    unittest.main()
