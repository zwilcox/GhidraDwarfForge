#!/usr/bin/env python3
"""Saved merged-local assignments, register changes and updates through real export."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
from urllib.parse import unquote, urlsplit

source = Path(__file__).resolve().parent
repository = source.parents[2]
spec = importlib.util.spec_from_file_location('support', source.parent / 'performance/export-benchmark.py')
support = importlib.util.module_from_spec(spec)
spec.loader.exec_module(support)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ghidra', type=Path)
    parser.add_argument('target', choices=('x86_64', 'aarch64'))
    parser.add_argument('--previous-ghidra', type=Path)
    parser.add_argument('--role', choices=('exec', 'pie', 'pie-rebased'), default='exec')
    args = parser.parse_args()
    ghidra = args.ghidra.resolve(strict=True)
    module = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
    root = repository / 'build/test-results' / 'merged-local-mappings'
    root.mkdir(parents=True, exist_ok=True)
    case = Path(tempfile.mkdtemp(prefix=args.target + '.' + args.role + '.', dir=root))
    print(case, flush=True)

    def write(name, value):
        (case / name).write_text(json.dumps(value, indent=4) + '\n')

    def run(name, command, **kwargs):
        result = support.run(command, case / (name + '.log'), **kwargs)
        if Path(command[0]).name != 'analyzeHeadless':
            support.require_clean(case / (name + '.log'))
        return result

    fixture = source.parent / 'fixtures' / 'merged-local-mappings.c'
    protected = [fixture, Path(__file__).resolve(), source / 'merged-local-mappings-gdb.py',
        source / 'local-variables-gdb.sh', source / 'dwarf_list_entries.py', source / 'check-merged-local-mappings-locations.py',
        source / 'ghidra_scripts/PrepareMergedLocalMappings.java', source / 'ghidra_scripts/RebaseFixtureProgram.java']
    protected += [p for p in module.rglob('*') if p.is_file()]
    before = {str(p): support.digest(p) for p in protected}
    write('protected-before.json', before)
    cc, objcopy = ('gcc', 'objcopy') if args.target == 'x86_64' else (
        'aarch64-linux-gnu-gcc', 'aarch64-linux-gnu-objcopy')
    reference, binary = case / 'local.reference', case / 'local.input'
    flags = ['-fno-pie', '-no-pie'] if args.role == 'exec' else ['-fPIE', '-pie']
    run('compile', [cc, '-O2', '-g3', '-gdwarf-5', '-gno-variable-location-views', '-fno-inline', '-fno-ipa-sra', '-fno-ipa-icf',
        '-fomit-frame-pointer', *flags, '-Wl,--build-id=none', fixture, '-o', reference])
    run('strip', [objcopy, '--strip-debug', reference, binary])
    before.update({str(binary): support.digest(binary), str(reference): support.digest(reference)})
    write('protected-before.json', before)
    run('compiler-symbols', ['readelf', '-sW', reference])
    symbols, sizes = {}, {}
    for line in (case / 'compiler-symbols.log').read_text().splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[7].startswith('merged_'):
            assert fields[7] not in symbols
            symbols[fields[7]] = int(fields[1], 16)
            if fields[3] == 'FUNC':
                sizes[fields[7]] = int(fields[2])
    labels = {}
    for name, size in sorted(sizes.items()):
        row = {key[len(name) + 1:]: value for key, value in symbols.items() if key.startswith(name + '_')}
        row.update(entry=symbols[name], end=symbols[name] + size, width=4 if name.endswith('32') else 8)
        first, second = (10, 11) if args.target == 'x86_64' else (9, 10)
        if name.startswith('merged_branch'):
            intervals = [(row['ready'], row['copied'], first), (row['copied'], row['skipped'], second),
                (row['skipped'], row['join'], first), (row['resetready'], row['lost'], second)]
        else:
            intervals = [(row['ready'], row['copied'], first), (row['copied'], row['lost'], second)]
        row['intervals'] = intervals
        row['available'] = []
        for a, b, register in intervals:
            if row['available'] and row['available'][-1][1] == a:
                row['available'][-1][1] = b
            else:
                row['available'].append([a, b])
        row['body'] = [(row['entry'], row['end'])]
        row['mappings'] = [{'pc': row['definition'], 'carrier': 0}, {'pc': row['copy'], 'carrier': 1}]
        if name.startswith('merged_branch'):
            row['mappings'].append({'pc': row['reset'], 'carrier': 1})
        row['mappings'].append({'pc': row['update'], 'carrier': 1})
        labels[name] = row
    assert len(labels) == 8
    write('boundaries.json', labels)
    project = case / 'project'
    project.mkdir()
    rebase = ['-postScript', 'RebaseFixtureProgram.java', '0x2000000'] if args.role == 'pie-rebased' else []
    run('import', [ghidra / 'support/analyzeHeadless', project, 'Local', '-import', binary,
        '-analysisTimeoutPerFile', '120', '-scriptPath', source / 'ghidra_scripts',
        *rebase], timeout=240)
    assert 'REPORT: Analysis succeeded' in (case / 'import.log').read_text()
    run('curate', [ghidra / 'support/analyzeHeadless', project, 'Local', '-process', binary.name,
        '-noanalysis', '-scriptPath', source / 'ghidra_scripts', '-postScript', 'PrepareMergedLocalMappings.java',
        'curate', case / 'import.json', case / 'boundaries.json'], timeout=240)
    assert len(json.loads((case / 'import.json').read_text())['functions']) == 8
    project_before = {str(p.relative_to(project)): support.digest(p) for p in project.rglob('*') if p.is_file()}
    write('project-before.json', project_before)
    variants = [('fixed', ghidra), ('repeat', ghidra)]
    if args.previous_ghidra:
        variants.insert(0, ('previous', args.previous_ghidra.resolve(strict=True)))
    hashes = None
    for variant, installation in variants:
        output = case / ('previous.dbg' if variant == 'previous' else 'local.dbg')
        run(variant, [installation / 'support/analyzeHeadless', project, 'Local', '-process', binary.name,
            '-readOnly', '-noanalysis', '-scriptPath', source / 'ghidra_scripts',
            '-postScript', 'PrepareMergedLocalMappings.java', 'observe', case / (variant + '.json'), case / 'boundaries.json',
            '-postScript', 'GhidraDwarfForge.java', '--export', '--output=' + str(output)], timeout=240)
        assert 'GhidraDwarfForge symbol export PASS' in (case / (variant + '.log')).read_text()
        if variant == 'previous':
            continue
        current = [support.digest(output), support.digest(Path(str(output) + '.c'))]
        if hashes is not None:
            assert hashes == current
        hashes = current
        if variant == 'fixed':
            shutil.copyfile(output, case / 'first.dbg')
            shutil.copyfile(Path(str(output) + '.c'), case / 'first.dbg.c')
    model = json.loads((case / 'fixed.json').read_text())
    assert model == json.loads((case / 'repeat.json').read_text())
    assert model['functions'] == json.loads((case / 'import.json').read_text())['functions']
    assert Path(unquote(urlsplit(model['origin']).path)).resolve() == (module / 'lib/GhidraDwarfForge.jar').resolve()
    delta = model['imageBase'] - model['originalImageBase']
    model.update(role=args.role, rebaseDelta=delta)
    for function in model['functions']:
        name = function['name']
        row = labels[name]
        assert int(function['entry'], 16) - delta == row['entry']
        assert int(function['end'], 16) - delta == row['end']
        assert all(m['source'] == 'USER_DEFINED' for m in function['mappings'])
        assert [m['firstUse'] + row['entry'] for m in function['mappings']] == [m['pc'] for m in row['mappings']]
        assert row['entry'] + function['firstUse'] == row['definition']
        assert [(int(a, 16) - delta, int(b, 16) - delta) for a, b in function['bodyRanges']] == row['body']
        instructions = function['instructions']
        by_address = {int(i['address'], 16) - delta: i for i in instructions}
        assert int(by_address[row['definition']]['next'], 16) - delta == row['ready']
        row['instructions'] = [{**i, 'address': int(i['address'], 16) - delta,
            'next': int(i['next'], 16) - delta} for i in instructions]
        row['return'] = row['instructions'][-1]['address']
    elf = reference.read_bytes()
    assert int.from_bytes(elf[16:18], 'little') == (2 if args.role == 'exec' else 3)
    if args.role == 'pie-rebased':
        assert ' by 0x2000000' in (case / 'import.log').read_text() and delta >= 0x2000000
    write('model.json', model)
    write('boundaries.json', labels)
    report, = [json.JSONDecoder().raw_decode(line.split('GhidraDwarfForge report: ', 1)[1])[0]
        for line in (case / 'fixed.log').read_text().splitlines() if 'GhidraDwarfForge report: {' in line]
    assert not report['failedFunctions'] and report['failure'] is None
    for name, row in labels.items():
        omitted = [r for r in report['omittedLocations'] if r['function'] == name and r['variable'] == 'curated_value']
        expected = []
        for body_low, body_high in row['body']:
            cursor = body_low
            for low, high in row['available']:
                if high <= body_low or low >= body_high:
                    continue
                if cursor < low:
                    expected.append((cursor, low, 'UNKNOWN_LIFETIME'))
                cursor = high
            if cursor < body_high:
                expected.append((cursor, body_high, 'UNKNOWN_LIFETIME'))
        actual = sorted((int(r['startAddress'], 16), int(r['endAddress'], 16), r['reason']) for r in omitted)
        assert actual == expected, (name, actual, expected)
        assert any('proven merged-local lifetime for ' + name + '::curated_value:' in line for line in report['diagnostics'])
    write('report.json', report)
    for variant, artifact in [('compiler', reference), ('forge', case / 'local.dbg')]:
        for view in ('info', 'abbrev', 'aranges', 'decodedline', 'loc', 'Ranges'):
            run(variant + '-' + view, ['readelf', '--debug-dump=' + view, artifact])
        for name, option in [('header', '-h'), ('sections', '-SW'), ('notes', '-n')]:
            run(variant + '-' + name, ['readelf', option, artifact])
        run(variant + '-llvm', ['llvm-dwarfdump', '--verify', artifact], timeout=60)
        assert 'No errors.' in (case / (variant + '-llvm.log')).read_text()
    run('locations', ['python3', source / 'check-merged-local-mappings-locations.py', case / 'local.dbg', case / 'boundaries.json', args.target])
    run('strict', ['python3', source / 'check-dwarfdump.py', case / 'local.dbg', case / 'strict-checks.log', '--original', binary])
    os.environ['LOCAL_PREVIOUS'] = 'previous' if args.previous_ghidra else ''
    run('gdb-driver', ['bash', source / 'local-variables-gdb.sh', repository, case, args.target, 'merged-local-mappings'], timeout=240)
    after = {name: support.digest(Path(name)) for name in before}
    write('protected-after.json', after)
    assert before == after
    project_after = {str(p.relative_to(project)): support.digest(p) for p in project.rglob('*') if p.is_file()}
    write('project-after.json', project_after)
    changes = [name for name in sorted(project_before.keys() | project_after.keys()) if project_before.get(name) != project_after.get(name)]
    assert set(changes) <= {'Local.rep/idata/~index.bak', 'Local.rep/idata/~journal.bak'}, changes
    write('result.json', {'status': 'PASS', 'target': args.target, 'role': args.role, 'rebaseDelta': delta,
        'inputSha256': before[str(binary)], 'artifactSha256': hashes, 'javaVersion': model['java'],
        'projectBackupChanges': changes, 'protectedUnchanged': True, 'previousPackageCompared': bool(args.previous_ghidra)})
    print('merged-local-mappings-export=PASS ' + str(case), flush=True)


if __name__ == '__main__':
    main()
