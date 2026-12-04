#!/usr/bin/env python3
"""Saved automatic THIS semantics, raw references and compiler-correlated values."""
import argparse
from collections import Counter
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from integration_coverage import Collection


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('ghidra', type=Path)
    parser.add_argument('target', choices=['x86_64', 'aarch64'])
    parser.add_argument('--role', choices=['exec', 'pie', 'pie-rebased'], default='exec')
    parser.add_argument('--explicit-binding', action='store_true')
    parser.add_argument('--failure-control', action='store_true')
    parser.add_argument('--binding-control', choices=['stale', 'conflict'])
    parser.add_argument('--cancellation-control', action='store_true')
    args = parser.parse_args()
    assert not args.binding_control or not (args.explicit_binding or args.failure_control)
    ghidra = args.ghidra.resolve(strict=True)
    repository = Path(__file__).resolve().parents[3]
    harness = repository / 'src/test/integration'
    results = repository / 'build/test-results/object-parameter'
    results.mkdir(parents=True, exist_ok=True)
    case = Path(tempfile.mkdtemp(prefix=args.target + '-' + args.role + '-', dir=results))
    print('object-parameter-results=' + str(case), flush=True)
    commands = []
    collection = Collection('object-parameter',
        ghidra / 'Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar', 'headless')

    def run(label, command, timeout=240):
        command = list(map(str, command))
        commands.append({'label': label, 'argv': command})
        (case / 'commands.json').write_text(json.dumps(commands, indent=4) + '\n')
        context = collection.session(command, label, headless=True) if Path(command[0]).name == 'analyzeHeadless' else nullcontext(command)
        with context as measured, (case / (label + '.log')).open('w') as log:
            subprocess.run(measured, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=timeout)

    prefix = '' if args.target == 'x86_64' else 'aarch64-linux-gnu-'
    flags = ['-fno-pie', '-no-pie'] if args.role == 'exec' else ['-fPIE', '-pie']
    source = repository / 'src/test/fixtures/object-parameter.cpp'
    reference, stripped, output = case / 'reference', case / 'stripped', case / 'forge.dbg'
    module = ghidra / 'Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar'
    protected = {str(p): digest(p) for p in [source, module, Path(__file__),
        harness / 'integration_coverage.py', harness / 'object-parameter-gdb.py',
        harness / 'object-parameter-gdb.sh', harness / 'check-object-parameters.py',
        harness / 'check-class-scopes.py', harness / 'check-unbound-class.py',
        harness / 'check-class-first-lookup.py', harness / 'check-dwarfdump.py',
        harness / 'class-scope-failure.py', harness / 'class-scope-cancellation.py',
        harness / 'ghidra_scripts/PrepareObjectParameter.java']}
    run('compile', [prefix + 'g++', '-O0', '-g', '-gdwarf-5', '-fno-stack-protector',
        '-fno-omit-frame-pointer', *flags, source, '-o', reference])
    run('strip', [prefix + 'objcopy', '--strip-all', reference, stripped])
    protected.update({str(p): digest(p) for p in [reference, stripped]})
    run('symbols', [prefix + 'nm', '-S', reference])
    run('disassembly', [prefix + 'objdump', '-d', reference])
    labels = {}
    for line in (case / 'symbols.log').read_text().splitlines():
        fields = line.split()
        name = fields[-1]
        if name in ['object_live', 'ordinary_live']:
            labels[name] = int(fields[0], 16)
        elif 'inspect_object' in name:
            assert 'method' not in labels
            labels['method'] = int(fields[0], 16)
    assert labels.keys() == {'method', 'object_live', 'ordinary_live'}
    (case / 'labels.json').write_text(json.dumps(labels, indent=4) + '\n')
    run('compiler-llvm', ['llvm-dwarfdump', '--verify', reference])
    run('compiler-gdb', ['bash', harness / 'object-parameter-gdb.sh', case, args.target, 'compiler', reference])
    assert 'object-parameter-gdb=compiler PASS' in (case / 'compiler-gdb.log').read_text()
    project_parent = os.environ.get('FORGE_GHIDRA_PROJECT_TMPDIR')
    project = Path(project_parent) / case.name if project_parent else case / 'project'
    project.mkdir()
    rebase = ['-postScript', 'RebaseFixtureProgram.java', '0x2000000'] if args.role == 'pie-rebased' else []
    run('import', [ghidra / 'support/analyzeHeadless', project, 'Object', '-import', reference,
        '-loader', 'ElfLoader', '-analysisTimeoutPerFile', '120', '-scriptPath', harness / 'ghidra_scripts',
        *rebase, '-postScript', 'PrepareObjectParameter.java', case / 'prepared.json',
        args.binding_control or ('explicit' if args.explicit_binding else 'inferred')])
    assert 'object-parameter-preparation=PASS' in (case / 'import.log').read_text()
    assert json.loads((case / 'prepared.json').read_text())['javaVersion'].startswith('25.')
    prepared = json.loads((case / 'prepared.json').read_text())
    assert prepared['explicitBinding'] == args.explicit_binding
    if args.explicit_binding:
        assert sum(item.get('binding') == 'VALID' for item in prepared['parameters']) == 1
    if args.binding_control:
        expected = 'REJECTED' if args.binding_control == 'stale' else 'VALID'
        assert sum(item.get('binding') == expected for item in prepared['parameters']) == 1
        assert prepared['bindingControl'] == args.binding_control
    before = {str(p): digest(p) for p in project.rglob('*') if p.is_file() and not p.name.endswith('.lock')}
    pair = None
    for iteration in ['first', 'repeat']:
        run('export-' + iteration, [ghidra / 'support/analyzeHeadless', project, 'Object', '-process', 'reference',
            '-readOnly', '-noanalysis', '-postScript', 'GhidraDwarfForge.java', '--export', '--output=' + str(output)])
        assert 'GhidraDwarfForge symbol export PASS' in (case / ('export-' + iteration + '.log')).read_text()
        if args.binding_control:
            expected = 'saved class type identity is stale' if args.binding_control == 'stale' else 'current method object types contradict the class layout'
            assert expected in (case / ('export-' + iteration + '.log')).read_text()
        current = [digest(output), digest(Path(str(output) + '.c'))]
        assert pair is None or pair == current
        pair = current
    after = {str(p): digest(p) for p in project.rglob('*') if p.is_file() and not p.name.endswith('.lock')}
    changed = {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)}
    allowed = {str(project / 'Object.rep/idata' / name) for name in ['~index.bak', '~journal.bak']}
    assert changed <= allowed, changed
    (case / 'project-backup-changes.json').write_text(json.dumps(sorted(changed), indent=4) + '\n')
    for name, artifact in [('original', reference), ('output', output)]:
        run(name + '-elf', ['readelf', '-hSWn', artifact])
    assert reference.read_bytes()[:20] == output.read_bytes()[:20]
    assert reference.read_bytes()[48:52] == output.read_bytes()[48:52]
    assert re.findall(r'Build ID: (\w+)', (case / 'original-elf.log').read_text()) == re.findall(
        r'Build ID: (\w+)', (case / 'output-elf.log').read_text())
    for view in ['info', 'abbrev', 'aranges', 'decodedline', 'Ranges', 'loc']:
        run(view, ['readelf', '--debug-dump=' + view, output])
        assert 'Warning:' not in (case / (view + '.log')).read_text()
    run('references', ['python3', harness / 'check-object-parameters.py', case / 'info.log'])
    checker = 'check-unbound-class.py' if args.binding_control else 'check-class-scopes.py'
    run('classes', ['python3', harness / checker, case / 'info.log'])
    run('class-lookup', ['python3', harness / 'check-class-first-lookup.py', stripped, output,
        *(['--unbound'] if args.binding_control else [])])
    run('llvm', ['llvm-dwarfdump', '--verify', output])
    assert 'No errors.' in (case / 'llvm.log').read_text()
    run('strict', ['python3', harness / 'check-dwarfdump.py', output, case / 'dwarfdump.log', '--original', reference])
    mode = 'unbound' if args.binding_control else 'forge'
    run('forge-gdb', ['bash', harness / 'object-parameter-gdb.sh', case, args.target, mode, output])
    assert 'object-parameter-gdb=' + mode + ' PASS' in (case / 'forge-gdb.log').read_text()
    diagnostics = []
    for phase in ['compiler', 'forge']:
        warnings = [line for line in (case / (phase + '-gdb.log')).read_text().splitlines()
            if re.match(r'\s*(warning:|error:)', line, re.I)]
        if args.target == 'x86_64':
            assert not warnings, warnings
        else:
            assert all(re.fullmatch(r'warning: BFD: warning: system-supplied DSO at 0x[0-9a-f]+ '
                r'has a corrupt string table index', line) for line in warnings), warnings
        diagnostics.append(Counter(re.sub(r'0x[0-9a-f]+', 'ADDRESS', line) for line in warnings))
    assert diagnostics[0] == diagnostics[1], diagnostics
    assert protected == {p: digest(Path(p)) for p in protected}
    assert not list(case.glob('.*.tmp'))
    (case / 'acceptance.json').write_text(json.dumps({'status': 'OBJECT_PARAMETER_PASS',
        'target': args.target, 'role': args.role, 'explicitBinding': args.explicit_binding,
        'bindingControl': args.binding_control,
        'protected': protected, 'outputPair': pair, 'projectDirectory': str(project),
        'observations': json.loads((case / (mode + '-observations.json')).read_text())}, indent=4) + '\n')
    print('object-parameter-export=PASS', flush=True)
    if args.failure_control:
        run('failure-driver', ['python3', harness / 'class-scope-failure.py', case, ghidra], timeout=900)
    if args.cancellation_control:
        run('cancellation-driver', ['python3', harness / 'class-scope-cancellation.py', case, ghidra], timeout=900)
    assert protected == {p: digest(Path(p)) for p in protected}
    if collection.enabled:
        receipt = json.loads((case / 'acceptance.json').read_text())
        receipt.update(status='PASS_OBJECT_PARAMETER_MEASUREMENT', oracleStatus=receipt['status'], javaRuntime=25,
            measurement={'directAnalyzerSessions': 3, 'unmeasuredNestedDrivers': [name for enabled, name in (
                (args.failure_control, 'failure'), (args.cancellation_control, 'cancellation')) if enabled]})
        (case / 'coverage-oracle.json').write_text(json.dumps(receipt, indent=4) + '\n')
        collection.finish(case / 'coverage-oracle.json')


if __name__ == '__main__':
    main()
