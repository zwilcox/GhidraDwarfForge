#!/usr/bin/env python3
"""Verify one CI cohort, union its Java probes, and enforce the accepted coverage targets."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile


HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('combined_report', HERE / 'combined-report.py')
combined = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(combined)
changed = combined.module('changed_code', HERE / 'changed-code.py')
files = combined.javaexec
call_sites = combined.module('call_site_admission', HERE / 'call-site-admission.py')
static_scopes = combined.module('static_scope_admission', HERE / 'static-scope-admission.py')
stack_flow = combined.module('stack_flow_admission', HERE / 'stack-flow-admission.py')
saved_inheritance = combined.module('saved_inheritance_admission', HERE / 'saved-inheritance-admission.py')
external_declarations = combined.module('external_declaration_admission', HERE / 'external-declaration-admission.py')
recovered_signatures = combined.module('recovered_signature_admission', HERE / 'recovered-signature-admission.py')
stack_transitions = combined.module('stack_transition_admission', HERE / 'stack-transition-admission.py')
producer_failures = combined.module('producer_failure_admission', HERE / 'producer-failure-admission.py')
qualified_types = combined.module('qualified_type_admission', HERE / 'qualified-type-admission.py')
callable_types = combined.module('callable_type_admission', HERE / 'callable-type-admission.py')
mips_truncated = combined.module('mips_truncated_admission', HERE / 'mips-truncated-admission.py')
location_width = combined.module('location_width_admission', HERE / 'location-width-admission.py')
mmio_failures = combined.module('mmio_failure_admission', HERE / 'mmio-failure-admission.py')
namespace_globals = combined.module('namespace_global_admission', HERE / 'namespace-global-admission.py')
function_entries = combined.module('function_entry_admission', HERE / 'function-entry-admission.py')
grouped_coverage = combined.module('grouped_coverage_admission', HERE.parents[2] / 'support/ci/integration-coverage-groups.py')
GROUP_INVENTORY = HERE.parents[2] / 'support/ci/integration-groups.json'
REQUIRED = {
    'linux': ('target-coverage', {'headless', 'native-java'}, {
        'gdb-companion', 'source-relocation', 'multifile-bundle',
        'callable-type-producer', 'location-width-producer',
        'instruction-context', 'source-context', 'annotation-inventory', 'equate-evidence',
        'equate-constants', 'equate-retained-names', 'bitfield-values',
        'annotation-export', 'failed-source-export', 'class-scopes', 'inheritance-producer',
        'inheritance-names', 'cfi-encoder', 'cfi-composition-explicit',
        'cfi-composition-plain', 'cfi-composition-gabi', 'cfi-composition-gnu', 'cfi-composition-zstd',
        'function-entry-export', 'function-entry-alias-export',
        'gui-script-manager', 'gui-script-manager-loader', 'gui-script-manager-compressed',
        'gui-script-manager-unwind', 'lexical-shadow', 'object-parameter', 'object-return', 'formatter-export',
        'calling-convention', 'custom-call-storage', 'call-site-packaged',
        'lexical-statics', 'lexical-statics-controls', 'recovered-statics-positive', 'recovered-statics-controls',
        'stack-control-flow', 'saved-inheritance', 'external-declarations', 'recovered-returns', 'recovered-parameters',
        'stack-value-transitions', 'producer-failures', 'qualified-type-producer', 'namespace-globals', 'mmio-failure-controls'}),
    'linux_aarch64': ('target-coverage', {'headless', 'native-java'}, {
        'stack-value-transitions', 'bitfield-values', 'namespace-globals', 'location-width-producer', 'cfi-composition-zstd'}),
    'linux_arm32': ('target-coverage', {'headless', 'native-java'}, {'location-width-producer', 'context-boundaries'}),
    'linux_mips32be': ('target-coverage', {'headless', 'native-java'}, {'mips-truncated-space', 'location-width-producer', 'context-boundaries'}),
    'linux_mips32le': ('target-coverage', {'headless', 'native-java'}, {'mips-truncated-space', 'location-width-producer', 'context-boundaries'}),
    'linux_host': ('linux-x86-export-reference', {'headless'}, {
        'host-elf-export', 'host-pe-export', 'host-pe-names', 'host-pe-lines', 'host-pe-locals', 'host-pe-machines',
        'host-pe-classes', 'host-pe-experimental'}),
    'firmware': ('cortex-m-profile', {'headless'}, {'raw-firmware'}),
    'windows': ('windows-host', {'windows'}, {'host-elf-export', 'windows-publication'}),
}


def tools_classpath(bundle):
    metadata = files.read(bundle / 'tools.json')
    libraries = metadata.get('files', {})
    if (metadata.get('schema') != 1 or metadata.get('jacocoVersion') != files.JACOCO_VERSION
            or not isinstance(libraries, dict) or not 0 < len(libraries) <= 16):
        raise ValueError('invalid JaCoCo report dependency manifest')
    files.exact_files(bundle / 'tools', libraries)
    paths, size = [], 0
    for name, digest in sorted(libraries.items()):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+\.jar', name) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('invalid report dependency name or digest')
        path = files.regular(bundle / 'tools' / name, 16 * 1024 * 1024)
        size += path.stat().st_size
        if size > 64 * 1024 * 1024 or files.digest(path) != digest:
            raise ValueError('changed or excessive report dependencies')
        paths.append(str(path.resolve()))
    return os.pathsep.join(paths)


def host_export_oracle(record, oracle):
    if ([session.get('label') for session in record['sessions']] != ['export']
            or oracle.get('status') != 'PASS_HOST_ELF_EXPORT'
            or any(not re.fullmatch(r'[0-9a-f]{64}', str(oracle.get(field, '')))
                for field in ('inputSha256', 'sidecarSha256', 'sourceSha256'))
            or oracle['inputSha256'] != oracle.get('afterSha256')
            or not re.fullmatch(r'[0-9a-f]{40}', str(oracle.get('inputBuildId', '')))
            or oracle['inputBuildId'] != oracle.get('sidecarBuildId')):
        raise ValueError('host export requires one measured analyzer, both outputs and preserved input identity')


def host_pe_export_oracle(record, oracle):
    architectures = ('x64', 'arm64')
    variants = ('RSDS', 'NB10', 'RSDS-build-id', 'IMAGE_SHA256')
    names = {'matched-rsds': 'analysis-symbols.pdb', 'matched-nb10': 'legacy.pdb',
        'build-id-match': 'fixture.pdb', 'forced-no-directory': 'fixture.pdb'}
    labels = [f'{arch}-{variant}-{attempt}' for arch in architectures for variant in variants
        for attempt in ('first', 'repeat')]
    exports = oracle.get('exports')
    if (oracle.get('status') != 'PASS_HOST_PE_EXPORT'
            or [session.get('label') for session in record['sessions']] != labels
            or not isinstance(exports, dict) or set(exports) != set(architectures)):
        raise ValueError('host PE coverage requires both architectures and every repeated identity export')
    for entries in exports.values():
        if not isinstance(entries, dict) or set(entries) != set(names):
            raise ValueError('host PE coverage is missing a debugger input')
        for variant, row in entries.items():
            if (not isinstance(row, dict) or row.get('pdb') != names[variant]
                    or any(not re.fullmatch(r'[0-9a-f]{64}', str(row.get(field, '')))
                        for field in ('imageSha256', 'pdbSha256', 'sourceSha256'))):
                raise ValueError('host PE coverage lacks the original image, PDB or source evidence')


def host_pe_names_oracle(record, oracle):
    refused = ('foreign', 'lone-pdb', 'edited-source', 'orphan-source')
    labels = ['case-0-first', 'case-0-repeat', *(f'publication-logs-{case}' for case in refused),
        'cancelled-staged-source', 'unsupported-pe-option', 'case-0x2000000-first', 'case-0x2000000-repeat',
        'owned-replacement-before', 'owned-replacement-after']
    recorded = [row.get('label') for row in record['sessions']]
    labels.append('shared-pdb-name-first')
    # Only case-insensitive input filesystems can exercise the alternate spelling.
    if 'shared-pdb-name-alternate-spelling' in recorded:
        labels.append('shared-pdb-name-alternate-spelling')
    labels.extend(('shared-pdb-name-different', 'shared-pdb-name-same-name', 'shared-pdb-name-rebuilt'))
    publication = {**dict.fromkeys(refused, 'FATAL'), 'cancelled': 'CANCELLED', 'unsupported-pe-option': 'FATAL'}
    if (oracle.get('status') != 'PASS_HOST_PE_NAMES' or recorded != labels
            or oracle.get('publication') != publication):
        raise ValueError('PE names coverage requires repeat, rebased, cancellation and ownership checks')
    runs = oracle.get('runs', {})
    fixture = oracle.get('fixture', {})
    if (not isinstance(runs, dict) or set(runs) != {'0', '0x2000000'} or not isinstance(fixture, dict)
            or not re.fullmatch(r'[0-9a-f]{64}', str(fixture.get('inputSha256', '')))):
        raise ValueError('PE names coverage lacks the original image or the rebased export')
    for run in runs.values():
        if (not isinstance(run, dict) or run.get('recordCounts') != {'procedure': 2, 'data': 1, 'public': 1}
                or any(not re.fullmatch(r'[0-9a-f]{64}', str(run.get(key, ''))) for key in ('debugSha256', 'sourceSha256'))):
            raise ValueError('PE names coverage lacks recovered symbols or their published pair')
    original, rebased = (runs[case].get('coordinates') for case in ('0', '0x2000000'))
    if not isinstance(original, dict) or set(original) != {'curated_entry', 'curated_scale', 'curated_counter'} or original != rebased:
        raise ValueError('Rebasing changed the recovered PE symbol coordinates')
    replacement = oracle.get('ownedReplacement', {})
    if (not isinstance(replacement, dict) or replacement.get('oldName') != 'curated_scale'
            or replacement.get('newName') != 'revised_scale'
            or any(not re.fullmatch(r'[0-9a-f]{64}', str(replacement.get(prefix + kind + 'Sha256', '')))
                for kind in ('Pdb', 'Source') for prefix in ('before', 'after'))
            or any(replacement['before' + kind + 'Sha256'] == replacement['after' + kind + 'Sha256']
                for kind in ('Pdb', 'Source'))):
        raise ValueError('PE names coverage lacks the distinct replacement PDB and source')


def host_pe_lines_oracle(record, oracle):
    labels = ['single-first', 'single-repeat', 'split-first', 'split-repeat']
    layouts = oracle.get('layouts')
    image = oracle.get('inputSha256', '')
    if (oracle.get('status') != 'PASS_HOST_PE_LINES' or [row['label'] for row in record['sessions']] != labels
            or not isinstance(layouts, dict) or set(layouts) != {'single', 'split'}
            or not re.fullmatch(r'[0-9a-f]{64}', str(image))):
        raise ValueError('PE line coverage requires both repeated source layouts and an original image')
    positions = []
    for mode, layout in layouts.items():
        digest_map = layout.get('files', {})
        stops = layout.get('stops', [])
        source_files = {name for name in digest_map if name.endswith('.c')}
        index = 'steps.pdb.c'
        step_files = {stop.get('file') for stop in stops}
        if (digest_map.get('steps.exe') != image or not layout.get('failedFunction')
                or layout.get('continuedFunction') != 'curated_after_gap'
                or not {'steps.pdb', index} <= digest_map.keys() or len(stops) != 4
                or not step_files <= (source_files - {index} if mode == 'split' else {index})
                or any(type(stop.get('rva')) is not int or not isinstance(stop.get('text'), str) for stop in stops)
                or any(not re.fullmatch(r'[0-9a-f]{64}', str(digest)) for digest in digest_map.values())):
            raise ValueError('PE line coverage lacks published source, instruction stops or the failed-function check')
        positions.append([(stop.get('rva'), stop.get('text')) for stop in stops])
    if positions[0] != positions[1]:
        raise ValueError('PE source layouts associate different instructions or text with the same stops')


def host_pe_locals_oracle(record, oracle):
    if (oracle.get('status') != 'PASS_HOST_PE_LOCALS'
            or [row['label'] for row in record['sessions']] != ['exports-first', 'exports-repeat']):
        raise ValueError('PE locals coverage requires both measured exports')
    artifacts = oracle.get('artifacts', {})
    manifest = oracle.get('manifest', {})
    pdbs = manifest.get('pdbSha256', {})
    if (set(artifacts) != {'input', 'output', 'source'} or set(pdbs) != {'compiler', 'forge'}
            or any(not re.fullmatch(r'[0-9a-f]{64}', str(digest)) for digest in (*artifacts.values(), *pdbs.values()))
            or artifacts['input'] != manifest.get('imageSha256') or artifacts['output'] != pdbs['forge']
            or pdbs['forge'] == pdbs['compiler']):
        raise ValueError('PE locals coverage requires the original image and distinct compiler and Forge PDBs')
    stop_names = ('forge_locals_stop_one', 'forge_locals_stop_two')
    rvas = [manifest.get('rva', {}).get(name) for name in stop_names]
    values = manifest.get('stops', [])
    observed = oracle.get('locations', [])
    variables = {'incoming', 'increment', 'stack_value', 'changing', 'split_value'}
    if (any(type(rva) is not int for rva in rvas) or rvas[0] >= rvas[1]
            or [row.get('stack_value') for row in values] != [18, 31]
            or len(observed) != 2 or any(set(row) != variables or not all(row.values()) for row in observed)):
        raise ValueError('PE locals coverage lacks known locations and values at both instructions')
    inventory = oracle.get('inventory', {})
    omissions = inventory.get('omissions', [])
    if (not omissions or inventory.get('unavailable') != len(omissions)
            or any(not item.get('reason') for item in omissions)):
        raise ValueError('PE locals coverage lacks reported omissions and their reasons')


def host_pe_machines_oracle(record, oracle):
    architectures = ('x86', 'arm64')
    labels = [f'{arch}-{attempt}' for arch in architectures for attempt in ('first', 'repeat')]
    targets = oracle.get('targets', {})
    if (oracle.get('status') != 'PASS_HOST_PE_MACHINES' or set(targets) != set(architectures)
            or [row['label'] for row in record['sessions']] != labels):
        raise ValueError('PE machine coverage requires the repeat exports for both architectures')
    for arch, result in targets.items():
        artifacts = result.get('artifacts', {})
        manifests = result.get('manifests', {})
        if set(artifacts) != {'input', 'output', 'source'} or set(manifests) != {'compiler', 'forge'}:
            raise ValueError('PE machine coverage lacks the original image, PDB or source receipt')
        compiler, forge = (manifests[name] for name in ('compiler', 'forge'))
        if (not isinstance(forge.get('code'), dict) or compiler.get('code') != forge['code']
                or compiler.get('pdbSha256') == forge.get('pdbSha256')
                or forge.get('pdbSha256') != artifacts['output'] or forge.get('sourceSha256') != artifacts['source']):
            raise ValueError('PE machine coverage requires distinct PDBs with the same linked instructions')
        for output in manifests.values():
            addresses = [row.get('rva') for row in output.get('steps', [])]
            if (output.get('architecture') != arch or output.get('imageSha256') != artifacts['input']
                    or any(not re.fullmatch(r'[0-9a-f]{64}', str(output.get(key, '')))
                        for key in ('imageSha256', 'pdbSha256', 'sourceSha256'))
                    or len(addresses) != 4 or any(type(rva) is not int for rva in addresses)
                    or addresses != sorted(set(addresses))
                    or not output.get('locationsAtStops') or not output.get('stepLocations')):
                raise ValueError('PE machine coverage lacks the recovered source steps and argument locations')
            chain = output['code'].get('chain', [])
            if arch == 'x86' and (len(chain) != 5 or set(output.get('unwindAtStops', {})) != set(chain)):
                raise ValueError('x86 coverage lacks all five frame records')


def host_pe_classes_oracle(record, oracle):
    architectures = ('x64', 'arm64')
    labels = [f'{arch}-{attempt}' for arch in architectures for attempt in ('first', 'repeat')]
    targets = oracle.get('targets', {})
    if (oracle.get('status') != 'PASS_HOST_PE_CLASSES' or set(targets) != set(architectures)
            or [row['label'] for row in record['sessions']] != labels):
        raise ValueError('PE class coverage requires repeat exports for both architectures')
    for arch, result in targets.items():
        if (result.get('target') != arch or result.get('deterministicRuns') != 2
                or any(not re.fullmatch(r'[0-9a-f]{64}', str(result.get(field, '')))
                    for field in ('imageSha256', 'pdbSha256', 'compilerPdbSha256', 'sourceSha256'))
                or result['pdbSha256'] == result['compilerPdbSha256']):
            raise ValueError('PE class coverage requires the original image and independently produced PDBs')
        methods = result.get('decoratedMethods', {})
        members = result.get('memberLocations', {})
        if (len(methods) != 4 or any(type(rva) is not int or rva <= 0 for rva in methods.values())
                or len(set(methods.values())) != 4
                or any(type(members.get(key)) is not int for key in (
                    'callRva', 'returnRva', 'argumentRegister', 'stackRegister', 'stackOffset'))
                or members['callRva'] >= members['returnRva']):
            raise ValueError('PE class coverage lacks the four linked methods or the recovered this locations')


def host_pe_experimental_oracle(record, oracle):
    machines = {'arm32': 0x1c4, 'mips': 0x166, 'powerpc': 0x1f0, 'sh4': 0x1a6}
    labels = [f'{name}-{attempt}' for name in machines for attempt in ('first', 'repeat')]
    targets = oracle.get('targets', {})
    if (oracle.get('status') != 'PASS_HOST_PE_EXPERIMENTAL' or set(targets) != set(machines)
            or [row['label'] for row in record['sessions']] != labels):
        raise ValueError('Experimental PE coverage requires repeat exports of all four machines')
    for name, row in targets.items():
        scope = 'Experimental target. Static validation only. This target has not been live-tested.'
        if row.get('profile') != name or row.get('machine') != machines[name] or row.get('targetScope') != scope:
            raise ValueError('Experimental PE coverage requires the recorded machine and static scope')
        hashes = row.get('hashes', {})
        compiler = row.get('compilerPdbSha256')
        expected = [*hashes.values(), row.get('pdbutil'), row.get('ghidra')]
        if name == 'arm32':
            expected.append(compiler)
        if (set(hashes) != {'input', 'output', 'source'}
                or any(not re.fullmatch(r'[0-9a-f]{64}', str(value)) for value in expected)
                or (name != 'arm32' and compiler is not None) or compiler == hashes['output']):
            raise ValueError('Experimental PE coverage lacks original, generated, LLVM or Ghidra evidence')
        symbols = row.get('staticSymbols', {})
        if (any(type(row.get(key)) is not int or row[key] <= 0 or row[key] != symbols.get(key)
                for key in ('functionRva', 'globalRva'))
                or symbols.get('members') != [['first', 116, 0], ['second', 116, 4]]):
            raise ValueError('Experimental PE coverage lacks the verified addresses and member offsets')


def windows_publication_oracle(record, oracle):
    if (record['host'] != 'nt' or record['layer'] != 'windows'
            or [session['label'] for session in record['sessions']] != ['publication-and-recovery']
            or oracle.get('status') != 'PASS_WINDOWS_PUBLICATION'
            or type(oracle.get('observationChecks')) is not int or oracle['observationChecks'] < 1
            or oracle.get('checks') != ['windows-locked-publication', 'generation-overlap-and-process-interruption',
                'companion-artifact-publisher-smoke']):
        raise ValueError('Windows publication requires measured locked-file, interrupted recovery and publication checks')


def multifile_bundle_oracle(record, oracle):
    expected = ['GdbBundleCompanionSmoke', 'SourceBundleRelocationSmoke']
    if (oracle.get('status') != 'PASS_MULTIFILE_BUNDLE' or oracle.get('probes') != expected
            or [session['label'] for session in record['sessions']] != expected
            or any(not re.fullmatch(r'[0-9a-f]{64}', str(oracle.get(field, '')))
                for field in ('originalSha256', 'sidecarSha256', 'relocatedSha256', 'gdbTransportReceiptSha256'))):
        raise ValueError('multifile bundle requires both measured probes and their debugger evidence')


def equate_oracle(record, oracle):
    suite = record.get('suite')
    retained = suite == 'equate-retained-names'
    expected_labels = ['setup', 'read1', 'read2'] if retained else ['one', 'two']
    protected = oracle.get('protected')
    def sha(value):
        return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None
    if (suite not in ('equate-constants', 'equate-retained-names')
            or record.get('layer') != ('headless' if retained else 'native-java')
            or [row.get('label') for row in record.get('sessions', [])] != expected_labels
            or not sha(oracle.get('gdbSha256'))
            or type(oracle.get('gdbChecks')) is not int
            or not isinstance(protected, dict) or len(protected) != (7 if retained else 4)
            or not all(sha(value) for value in protected.values())):
        raise ValueError('equate coverage requires measured exports, GDB checks and preserved inputs')
    if not retained:
        if (oracle.get('status') != 'PASS_ISOLATED_PRODUCTION_CONSTANTS'
                or oracle.get('constants') != 52 or oracle['gdbChecks'] != 104
                or oracle.get('deterministic') is not True or not sha(oracle.get('artifactSha256'))):
            raise ValueError('equate constants require deterministic production output and all GDB lookups')
        return
    generations = oracle.get('generations')
    changes = oracle.get('projectBackupChanges')
    if (oracle.get('status') != 'PASS_RETAINED_DEMANGLED_EQUATES' or oracle['gdbChecks'] != 20
            or oracle.get('runtime') != {'exitCodes': [0],
                'stoppedFunctions': ['curated_retained_function', 'curated_type_named_function']}
            or not isinstance(generations, list) or len(generations) != 2
            or not all(isinstance(row, dict) and set(row) == {'forge.dbg', 'forge.dbg.c'}
                and all(sha(value) for value in row.values()) for row in generations)
            or generations[0] != generations[1]
            or not isinstance(changes, list)
            or any(value not in ('Retained.rep/idata/~index.bak', 'Retained.rep/idata/~journal.bak')
                for value in changes)):
        raise ValueError('retained equates require repeatable exports, preserved project and live GDB stops')


def bitfield_oracle(record, oracle, *, require_lldb=True):
    def sha(value):
        return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value) is not None
    observations = oracle.get('gdb')
    protected = oracle.get('protected')
    if (record.get('suite') != 'bitfield-values' or record.get('layer') != 'headless'
            or [row.get('label') for row in record.get('sessions', [])] != ['export', 'repeat']
            or oracle.get('status') != 'PASS_MEASURED_BITFIELDS'
            or oracle.get('target') not in ('x86_64', 'aarch64', 'arm32', 'mips32be', 'mips32le')
            or oracle.get('deterministic') is not True
            or type(oracle.get('strictUncorroboratedErrors')) is not int
            or oracle['strictUncorroboratedErrors'] != 0
            or not all(sha(oracle.get(name)) for name in ('inputSha256', 'artifactSha256', 'sourceSha256'))
            or not isinstance(protected, dict) or len(protected) != 6
            or not all(sha(value) for value in protected.values())
            or not isinstance(observations, list) or len(observations) != 2
            or any(not isinstance(row, dict) or row.get('values') != ['word={a=5,b=17}', 'byte={a=5,b=17}']
                or row.get('exit') != 'normal' or not sha(row.get('logSha256')) for row in observations)):
        raise ValueError('bitfield coverage requires repeated measured exports and compiler/Forge GDB values')
    if require_lldb:
        lldb = oracle.get('lldb')
        expected = [{'name': name, 'size': size, 'fields': [
            {'name': 'a', 'value': 5, 'bits': 3, 'offset': 0},
            {'name': 'b', 'value': 17, 'bits': 5, 'offset': 3}]}
            for name, size in [('word_value', 4), ('byte_value', 1)]]
        if (not isinstance(lldb, dict) or lldb.get('status') != 'PASS_LLDB_BITFIELDS'
                or lldb.get('target') != oracle['target']
                or not isinstance(lldb.get('cases'), list) or len(lldb['cases']) != 2
                or any(not isinstance(row, dict) for row in lldb['cases'])
                or [row.get('mode') for row in lldb['cases']] != ['compiler', 'forge']
                or any(row.get('observations') != expected for row in lldb['cases'])):
            raise ValueError('hosted bitfield coverage requires matching real LLDB observations')


def gui_oracle(record, oracle):
    suffix = record['suite'].removeprefix('gui-script-manager')
    mode = suffix.removeprefix('-') if suffix else 'default'
    required = {'installed-unwind-chooser=PASS', 'choices=7', 'exports=4', 'cancellations=3'} if mode == 'unwind' else {
        'script-manager-export-selection=PASS', 'script-manager-export-cancellation=PASS',
        'script-manager-structural-validation=PASS', 'script-manager-gdb=PASS'}
    if (mode not in ('default', 'loader', 'compressed', 'unwind')
            or oracle.get('status') != 'PASS_INTERACTIVE_GUI_MEASUREMENT' or oracle.get('mode') != mode
            or oracle.get('mainJvmSessions') != 1 or len(record['sessions']) != 1
            or oracle.get('desktop') != 'owned Xvfb and Openbox; actual Swing interactions'
            or not required.issubset(oracle.get('outcome', {}).get('requiredChecks', []))
            or oracle.get('unmeasuredNestedJvmKinds') != ['geometry calibration', 'report CLI']):
        raise ValueError('hosted GUI measurement requires actual interactive completion and nested-process disclosure')


def lexical_oracle(record, oracle):
    role = oracle.get('role')
    gap, calls, lines = (oracle.get(key) for key in ('discontiguous', 'calls', 'sourceLines'))
    labels = ['import', *(['export-baseline'] if lines is not None else []), 'export-first', 'export-repeat']
    nested = []
    if lines is None and gap:
        if oracle.get('controls') != ['stale', 'coalesced', 'native-decompiler-failure', 'copy-cancellation']:
            raise ValueError('lexical measurement lacks existing negative controls')
        nested = ['negative', 'failure']
    elif lines is None and role == 'pie-rebased':
        if oracle.get('coverageCuration') != 'PASS' or oracle.get('coverageStaging') != 'PASS':
            raise ValueError('lexical measurement lacks coverage publication controls')
        nested = ['coverage-staging', 'coverage-limit', 'coverage-byte-limit', 'coverage-curation']
    pair = oracle.get('outputPair')
    protected = oracle.get('protected')
    if (oracle.get('status') != 'PASS_LEXICAL_SHADOW_MEASUREMENT'
            or oracle.get('oracleStatus') != 'LEXICAL_SHADOW_PASS' or oracle.get('target') != 'x86_64'
            or oracle.get('javaRuntime') != 25 or role not in ('exec', 'pie', 'pie-rebased')
            or type(gap) is not bool or type(calls) is not bool
            or (lines is not None and type(lines) is not int)
            or (gap, calls, lines) not in ((False, False, None), (True, False, None), (True, True, None), (True, True, 8))
            or [row.get('label') for row in record['sessions']] != labels
            or oracle.get('measurement') != {'directAnalyzerSessions': len(labels), 'unmeasuredNestedDrivers': nested}
            or type(oracle.get('observations')) is not int or oracle['observations'] <= 0
            or not isinstance(pair, list) or len(pair) != 2
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in pair)
            or not isinstance(protected, dict) or not protected
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in protected.values())
            or (lines is not None and not oracle.get('sourceInventory'))):
        raise ValueError('lexical measurement lacks exact runtime, preservation or session evidence')
    return role, gap, calls, lines


def lexical_cohort(cases):
    expected = {(role, gap, calls, lines) for role in ('exec', 'pie', 'pie-rebased')
        for gap, calls, lines in ((False, False, None), (True, False, None), (True, True, None), (True, True, 8))}
    if len(cases) != len(expected) or set(cases) != expected:
        raise ValueError('lexical coverage requires every existing role, gap, call and partitioned-source case')


def object_oracle(record, oracle):
    suite, role = record['suite'], oracle.get('role')
    returning = suite == 'object-return'
    marker = 'OBJECT_RETURN' if returning else 'OBJECT_PARAMETER'
    pair, protected = oracle.get('outputPair'), oracle.get('protected')
    if (suite not in ('object-parameter', 'object-return') or record.get('layer') != 'headless'
            or oracle.get('status') != 'PASS_' + marker + '_MEASUREMENT'
            or oracle.get('oracleStatus') != marker + '_PASS'
            or oracle.get('target') != 'x86_64' or oracle.get('javaRuntime') != 25
            or role not in ('exec', 'pie', 'pie-rebased')
            or [row.get('label') for row in record['sessions']] != ['import', 'export-first', 'export-repeat']
            or not isinstance(pair, list) or len(pair) != 2
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in pair)
            or not isinstance(protected, dict) or not protected
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in protected.values())):
        raise ValueError('object measurement lacks exact analyzer, preservation or cohort evidence')
    observations = oracle.get('observations')
    if not isinstance(observations, list) or len(observations) != 2 or any(not isinstance(row, dict) for row in observations):
        raise ValueError('object measurement lacks both debugger observations')
    if returning:
        if any(row.get('status') != 'PASS' or row.get('aggregate') != [10, 4, 21]
                or row.get('ordinaryReturn') != 42 or row.get('exitCodes') != [0]
                or (role != 'exec' and (type(row.get('bias')) is not int or row['bias'] == 0)) for row in observations):
            raise ValueError('object-return measurement lacks compiler-correlated aggregate values')
        mode, children = 'return', []
    else:
        explicit, control = oracle.get('explicitBinding'), oracle.get('bindingControl')
        if type(explicit) is not bool or control not in (None, 'stale', 'conflict') or (explicit and control is not None):
            raise ValueError('object parameter measurement has invalid binding profile')
        mode = control or ('explicit' if explicit else 'inferred')
        children = ['failure'] if explicit else ['cancellation'] if control else []
        if (observations[0].get('objectValue') != 7 or observations[0].get('amount') != 3
                or observations[1].get('ordinaryValue') != 41 or observations[1].get('ordinaryName') != 'this'):
            raise ValueError('object parameter measurement lacks real object and ordinary-name values')
    if oracle.get('measurement') != {'directAnalyzerSessions': 3, 'unmeasuredNestedDrivers': children}:
        raise ValueError('object measurement must disclose its unmeasured failure/cancellation drivers')
    return suite, role, mode


def object_cohort(cases):
    expected = {('object-parameter', role, mode) for role in ('exec', 'pie', 'pie-rebased')
        for mode in ('inferred', 'explicit', 'stale', 'conflict')}
    expected.update(('object-return', role, 'return') for role in ('exec', 'pie', 'pie-rebased'))
    if len(cases) != len(expected) or set(cases) != expected:
        raise ValueError('object coverage requires every existing return, binding and ELF role case')


def formatter_oracle(record, oracle):
    labels = ['prepare', 'default-before', 'enabled', 'repeat', 'default-after',
        'restored-enabled', 'cancellation', 'missing-key', 'wrong-kind']
    wrapper_labels = [label for label in labels if label not in ('prepare', 'cancellation')]
    if (record.get('suite') != 'formatter-export' or record.get('layer') != 'headless'
            or oracle.get('status') != 'PASS_BASIC_PRODUCTION_FORMATTERS'
            or oracle.get('target') != 'x86_64' or oracle.get('lldb') is not True
            or type(oracle.get('allCompanions')) is not bool
            or oracle.get('role') not in ('exec', 'pie') or oracle.get('compression') not in ('none', 'zlib')
            or (oracle.get('sourceLines') is not None and type(oracle['sourceLines']) is not int)
            or [row.get('label') for row in record['sessions']] != labels
            or oracle.get('measurement') != {'directAnalyzerSessions': 2, 'wrapperAnalyzerSessions': 7,
                'exportRoute': 'production-wrapper'}):
        raise ValueError('formatter coverage requires production wrapper, cancellation and both debuggers')
    invocations = record.get('launcherInvocations', [])
    by_label = {row['label']: row['session'] for row in record['sessions']}
    if ([row.get('label') for row in invocations] != wrapper_labels
            or any(row.get('sessions') != [by_label[row['label']]] for row in invocations)):
        raise ValueError('formatter wrapper sessions do not match the actual analyzer invocations')
    enabled, default = oracle.get('enabledSha256'), oracle.get('defaultSha256')
    protected = oracle.get('testedSources')
    if (not isinstance(enabled, list) or len(enabled) < 3
            or not isinstance(default, list) or len(default) < 2 or enabled[1] != default[1]
            or not isinstance(protected, dict) or not protected
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value)
                for value in [*enabled, *default, *protected.values(),
                    oracle.get('originalSha256'), oracle.get('selectionSha256')])
            or not isinstance(oracle.get('gdbVersion'), str) or not oracle['gdbVersion'].startswith('GNU gdb')):
        raise ValueError('formatter coverage lacks artifact preservation and debugger evidence')
    return (oracle.get('role'), oracle.get('compression'), oracle['allCompanions'], oracle.get('sourceLines'))


def formatter_cohort(cases):
    expected = {('exec', 'none', True, None), ('pie', 'zlib', False, None), ('pie', 'zlib', True, 8)}
    if len(cases) != len(expected) or set(cases) != expected:
        raise ValueError('formatter coverage requires all three production wrapper profiles')


def call_abi_oracle(record, oracle):
    custom = record.get('suite') == 'custom-call-storage'
    profile = oracle.get('compilerProfile') if custom else 'gcc'
    role = oracle.get('role')
    hashes, protected = oracle.get('hashes'), oracle.get('protected')
    if (record.get('suite') not in ('calling-convention', 'custom-call-storage')
            or record.get('layer') != 'headless' or oracle.get('status') != 'PASS_CALL_ABI_MEASUREMENT'
            or oracle.get('target') != 'x86_64' or role not in ('exec', 'pie', 'pie-rebased')
            or profile not in ('gcc', 'windows') or oracle.get('previousPackageCompared') is not False
            or oracle.get('protectedUnchanged') is not True
            or type(oracle.get('rebaseDelta')) is not int
            or (role == 'pie-rebased' and oracle['rebaseDelta'] < 0x2000000)
            or [row.get('label') for row in record['sessions']] != ['import', 'fixed', 'repeat']
            or oracle.get('measurement') != {'directAnalyzerSessions': 3, 'unmeasuredPreviousComparisons': []}
            or not isinstance(hashes, list) or len(hashes) != 2
            or not isinstance(protected, dict) or not protected
            or any(not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value)
                for value in [*hashes, *protected.values(), oracle.get('inputSha256')])):
        raise ValueError('call ABI coverage lacks exact current-package analyzer and preservation evidence')
    observations = oracle.get('observations')
    if (not isinstance(observations, list) or len(observations) != 2
            or any(not isinstance(row, dict) for row in observations)
            or [row.get('variant') for row in observations] != ['compiler', 'fixed']):
        raise ValueError('call ABI coverage requires both debugger observations')
    for observed in observations:
        fixed = observed['variant'] == 'fixed'
        expected = {'sysv_function', 'microsoft_function'} | ({'custom_return'} if custom else set())
        calls = observed.get('ordinaryCalls')
        if (observed.get('status') != 'PASS' or observed.get('exitCodes') != [0]
                or not isinstance(calls, list) or len(calls) != len(expected)
                or any(not isinstance(row, dict) for row in calls)
                or {row.get('name') for row in calls} != expected):
            raise ValueError('call ABI coverage lacks successful ordinary execution')
        for call in calls:
            name = call['name']
            blocked = fixed and (name != 'sysv_function' or profile == 'windows')
            if (call.get('entryValues') != ([1227] if name == 'custom_return' else [1, 2, 3, 4])
                    or call.get('returnedRegisterValue') != 1234 or call.get('gdbReturnUnavailable') is not blocked):
                raise ValueError('call ABI coverage lost arguments, return value or honest debugger restriction')
        injections = [('Microsoft', fixed, 4389)]
        if custom:
            injections += [('Sysv', fixed and profile == 'windows', 1234), ('Return', fixed, 7)]
        for name, blocked, value in injections:
            error, actual = observed.get('injected' + name + 'Error'), observed.get('injected' + name + 'Value')
            if ((blocked and (actual is not None or not isinstance(error, str)
                    or 'does not follow the target calling convention' not in error))
                    or (not blocked and (error is not None or actual != value))):
                raise ValueError('call ABI coverage lacks rejected injected-call and compiler-reference controls')
    return record['suite'], role, profile


def call_abi_cohort(cases):
    expected = {(suite, role, profile) for role in ('exec', 'pie', 'pie-rebased')
        for suite, profile in [('calling-convention', 'gcc'), ('custom-call-storage', 'gcc'),
            ('custom-call-storage', 'windows')]}
    if len(cases) != len(expected) or set(cases) != expected:
        raise ValueError('call ABI coverage requires all nine existing ELF and compiler profiles')


def load_job(root, jar, kind, commit, run, *, run_attempt=None):
    job, expected_layers, expected_suites = REQUIRED[kind]
    grouped = job == 'target-coverage'
    files.exact_files(root, {'collections', 'report', 'groups.json'} if grouped else {'collections', 'report'})
    group_origin = None
    if grouped:
        target = 'x86_64' if kind == 'linux' else kind.removeprefix('linux_')
        group_origin = grouped_coverage.verify_merged(root, jar, files.read(GROUP_INVENTORY),
            commit=commit, run=run, target=target)
        if run_attempt is not None and group_origin['attempt'] != run_attempt:
            raise ValueError('integration groups belong to a stale run attempt')
    summary = files.read(root / 'report/summary.json')
    if (summary.get('schema') != 1 or summary.get('status') != 'PASS' or summary.get('fixtureOnly')
            or summary.get('commit') != commit or summary.get('productionJarSha256') != files.digest(jar)
            or summary.get('cohort') != {'commit': commit, 'run': run, 'job': job}
            or set(summary.get('layers', {})) != expected_layers):
        raise ValueError('missing or mismatched CI integration cohort: ' + kind)
    rows, suites, known, unmeasured, lexical_cases, object_cases, formatter_cases = [], set(), set(), [], [], [], []
    call_abi_cases, call_site_cases, static_cases = [], [], []
    stack_flow_cases = []
    saved_inheritance_cases = []
    external_declaration_cases = []
    recovered_signature_cases = []
    stack_transition_cases = []
    producer_failure_cases = []
    qualified_type_cases = []
    callable_type_cases = []
    mips_truncated_cases = []
    location_width_cases = []
    mmio_failure_cases = []
    namespace_global_cases = []
    for layer, measured in sorted(summary['layers'].items()):
        xml = files.regular(root / 'report' / (layer + '.xml'), 32 * 1024 * 1024)
        if files.digest(xml) != measured.get('xmlSha256'):
            raise ValueError('CI integration layer report changed')
        layer_rows, layer_suites, layer_halts = [], set(), []
        receipts = measured.get('receipts', {})
        if not isinstance(receipts, dict) or not 0 < len(receipts) <= 1000:
            raise ValueError('invalid CI integration collection inventory')
        for name, digest in sorted(receipts.items()):
            if not re.fullmatch(r'[A-Za-z0-9_-]{1,100}', name) or name in known:
                raise ValueError('invalid or duplicate CI integration collection')
            known.add(name)
            directory = root / 'collections' / name
            if directory.is_symlink() or files.digest(files.regular(directory / 'receipt.json', 1024 * 1024)) != digest:
                raise ValueError('CI integration receipt changed')
            record = combined.integration.validate_collection(directory, jar)
            if (record['layer'] != layer or record['host'] != ('nt' if kind == 'windows' else 'posix')
                    or record['productionClasses'] != measured['productionClasses']):
                raise ValueError('integration execution host, layer or class population mismatch')
            if record['suite'] == 'host-elf-export':
                host_export_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-export':
                host_pe_export_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-names':
                host_pe_names_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-lines':
                host_pe_lines_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-locals':
                host_pe_locals_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-machines':
                host_pe_machines_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-classes':
                host_pe_classes_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'host-pe-experimental':
                host_pe_experimental_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'windows-publication':
                windows_publication_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'multifile-bundle':
                multifile_bundle_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] in ('equate-constants', 'equate-retained-names'):
                equate_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'bitfield-values':
                oracle = files.read(directory / 'oracle.json')
                bitfield_oracle(record, oracle)
                if oracle['target'] != ('aarch64' if kind == 'linux_aarch64' else 'x86_64'):
                    raise ValueError('bitfield target differs from hosted lane')
            if record['suite'] in ('function-entry-export', 'function-entry-alias-export'):
                function_entries.oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'].startswith('gui-script-manager'):
                gui_oracle(record, files.read(directory / 'oracle.json'))
            if record['suite'] == 'lexical-shadow':
                lexical_cases.append(lexical_oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] in ('object-parameter', 'object-return'):
                object_cases.append(object_oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'formatter-export':
                formatter_cases.append(formatter_oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] in ('calling-convention', 'custom-call-storage'):
                call_abi_cases.append(call_abi_oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'call-site-packaged':
                call_site_cases.append(call_sites.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] in static_scopes.SUITES:
                static_cases.append(static_scopes.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'stack-control-flow':
                stack_flow_cases.append(stack_flow.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'saved-inheritance':
                saved_inheritance_cases.append(saved_inheritance.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'external-declarations':
                external_declaration_cases.append(external_declarations.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] in ('recovered-returns', 'recovered-parameters'):
                recovered_signature_cases.append(recovered_signatures.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'producer-failures':
                producer_failure_cases.append(producer_failures.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'qualified-type-producer':
                qualified_type_cases.append(qualified_types.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'callable-type-producer':
                callable_type_cases.append(callable_types.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'mips-truncated-space':
                mips_truncated_cases.append(mips_truncated.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'location-width-producer':
                location_width_cases.append(location_width.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'mmio-failure-controls':
                mmio_failure_cases.append(mmio_failures.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'namespace-globals':
                namespace_global_cases.append(namespace_globals.oracle(record, files.read(directory / 'oracle.json')))
            if record['suite'] == 'stack-value-transitions':
                stack_transition_cases.append(stack_transitions.oracle(record, files.read(directory / 'oracle.json')))
            layer_suites.add(record['suite'])
            layer_rows.extend((layer, row['session'], directory / row['file']) for row in record['sessions'])
            layer_halts.extend({'suite': record['suite'], **row} for row in record.get('unmeasuredForcedHalts', []))
        if (len(layer_rows) != measured.get('sessions') or sorted(layer_suites) != measured.get('suites')
                or layer_halts != measured.get('unmeasuredForcedHalts', [])):
            raise ValueError('CI integration report omits or changes recorded sessions')
        rows.extend(layer_rows)
        suites.update(layer_suites)
        unmeasured.extend(layer_halts)
    files.exact_files(root / 'collections', known)
    if suites != expected_suites:
        raise ValueError('missing or unexpected required CI integration suite: ' + kind)
    if kind == 'linux':
        lexical_cohort(lexical_cases)
        object_cohort(object_cases)
        formatter_cohort(formatter_cases)
        call_abi_cohort(call_abi_cases)
        call_sites.cohort(call_site_cases)
        static_scopes.cohort(static_cases)
        stack_flow.cohort(stack_flow_cases)
        saved_inheritance.cohort(saved_inheritance_cases)
        external_declarations.cohort(external_declaration_cases)
        recovered_signatures.cohort(recovered_signature_cases)
        producer_failures.cohort(producer_failure_cases)
        qualified_types.cohort(qualified_type_cases)
        callable_types.cohort(callable_type_cases)
    if kind == 'linux':
        mmio_failures.cohort(mmio_failure_cases)
    if kind in ('linux', 'linux_aarch64'):
        stack_transitions.cohort(stack_transition_cases, ['x86_64' if kind == 'linux' else 'aarch64'])
        namespace_globals.cohort(namespace_global_cases, 'x86_64' if kind == 'linux' else 'aarch64')
    if kind in ('linux_mips32be', 'linux_mips32le'):
        mips_truncated.cohort(mips_truncated_cases, kind.removeprefix('linux_'))
    if kind in ('linux', 'linux_aarch64', 'linux_arm32', 'linux_mips32be', 'linux_mips32le'):
        location_width.cohort(location_width_cases, 'x86_64' if kind == 'linux' else kind.removeprefix('linux_'))
    return rows, {'kind': kind, 'commit': commit, 'run': run, 'job': job,
        **({'integrationGroups': group_origin} if grouped else {}),
        'summarySha256': files.digest(root / 'report/summary.json'),
        'receipts': {name: files.digest(root / 'collections' / name / 'receipt.json') for name in sorted(known)},
        'sessions': len(rows), 'suites': sorted(suites), 'unmeasuredForcedHalts': unmeasured}


def targets_met(summary):
    metrics = list(summary['overall'].values())
    for group in ('binaryAndLocationCorrectness', 'fileTransactionsAndValidation'):
        metrics.extend(summary['groups'][group]['metrics'].values())
    return all(value['targetMet'] is True for value in metrics)


def report(args):
    if not re.fullmatch(r'[0-9a-f]{40}', args.commit) or not re.fullmatch(r'[1-9][0-9]*', args.run_id):
        raise ValueError('invalid CI coverage cohort')
    contents = {'production.jar', 'collection', 'tools', 'tools.json'}
    codec = args.bundle / 'checker-codec.jar'
    if codec.exists():
        contents.add(codec.name)
        files.regular(codec, 1024 * 1024)
        pin = (HERE.parents[2] / 'support/ci/checker-codec.sha256').read_text().split()[0]
        if files.digest(codec) != pin:
            raise ValueError('unexpected checker codec digest')
    files.exact_files(args.bundle, contents)
    jar = files.regular(args.bundle / 'production.jar', 64 * 1024 * 1024).resolve()
    args.javaexec = args.bundle / 'collection'
    manifest = files.validate_collection(args.javaexec, jar, files.read(args.expected_tasks), args.commit, args.run_id)
    rows = [('javaexec', row['session'], args.javaexec / 'execution' / (row['task'] + '.exec'))
        for row in manifest['sessions']]
    origins = [{'kind': 'javaexec', 'commit': args.commit, 'run': args.run_id, 'job': 'extension-build',
        'manifestSha256': files.digest(args.javaexec / 'manifest.json'), 'sessions': len(rows)}]
    for kind in REQUIRED:
        executions, origin = load_job(getattr(args, kind), jar, kind, args.commit, args.run_id,
            run_attempt=args.run_attempt)
        rows.extend(executions)
        origins.append(origin)
    classpath = tools_classpath(args.bundle)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='combined-report-', dir=args.output.parent) as temporary:
        args.jacoco_classpath = Path(temporary) / 'classpath.txt'
        args.jacoco_classpath.write_text(classpath)
        result = combined.write_combined(args, jar, rows, origins,
            cohort={'commit': args.commit, 'run': args.run_id})
    return finish_report(args, result)


def finish_report(args, result):
    """Apply the checked-in policy and retain diagnostics even when its gate fails."""
    result['changedCode'] = changed.report(args.sources.resolve().parents[2], args.base_commit,
        args.commit, args.output / 'xml/combined.xml', files.read(args.inventory)['targets']['substantialChangedLogic'])
    result['targetsMet'] = targets_met(result) and result['changedCode']['targetsMet']
    files.save(args.output / 'summary.json', result)
    renderer = combined.module('combined_public_report', HERE.parents[2] / 'support/combined-coverage-report.py')
    renderer.generate(args.output, args.output / 'public', args.inventory, args.sources,
        args.repository, args.commit, int(args.run_id))
    # Preserve diagnostics when targets fail. An unmet goal is never a passing gate.
    print(json.dumps({'status': 'COVERAGE_TARGETS_MET' if result['targetsMet'] else 'COVERAGE_TARGETS_UNMET'}))
    return 0 if result['targetsMet'] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('bundle', 'expected-tasks', 'linux', 'linux-host', 'linux-aarch64',
            'linux-arm32', 'linux-mips32be', 'linux-mips32le', 'firmware', 'windows',
            'inventory', 'sources', 'java', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--commit', required=True)
    parser.add_argument('--base-commit', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', type=int, default=int(os.environ.get('GITHUB_RUN_ATTEMPT', '1')))
    parser.add_argument('--repository', required=True)
    raise SystemExit(report(parser.parse_args()))


if __name__ == '__main__':
    main()
