#!/usr/bin/env python3
"""Compile selected encoding faults and require the real output oracle to detect them."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


FUNCTIONS = "DwarfFunctionDies.java"
UNIT = "DwarfUnitProducer.java"
TYPES = "DwarfTypeDies.java"

MUTANTS = (
    ('flexible-array-invents-byte-size', TYPES, 'if (array.byteSize() > 0) {',
        'if (true) {', ('incomplete-types', 'array-size')),
    ('flexible-array-invents-element', TYPES, 'array.elementCount());',
        'array.elementCount() + 1);', ('incomplete-types', 'count')),
    ('incomplete-structure-invents-size', TYPES, 'if (aggregate.byteSize() > 0) {',
        'if (true) {', ('incomplete-types', 'incomplete-size')),
    ('atomic-as-const', TYPES, 'case ATOMIC -> DW_TAG_ATOMIC_TYPE;',
        'case ATOMIC -> DW_TAG_CONST_TYPE;', ('forge_atomic', 'type tag', 'DW_TAG_const_type')),
    ('utf-as-unsigned', TYPES, 'case UTF -> DW_ATE_UTF;',
        'case UTF -> DW_ATE_UNSIGNED;', ('forge_utf16', 'base encoding')),
    ('signed-char-as-unsigned', TYPES, 'case SIGNED_CHAR -> DW_ATE_SIGNED_CHAR;',
        'case SIGNED_CHAR -> DW_ATE_UNSIGNED_CHAR;', ('forge_schar', 'base encoding')),
    ('untyped-high-pc-off-by-one', FUNCTIONS, 'DW_AT_HIGH_PC, function.size());',
        'DW_AT_HIGH_PC, function.size() + 1);', ('untyped', 'high-pc')),
    ('untyped-invents-prototype', UNIT,
        'if (sourceFailed) sourceFailedFunctions.add(function.address());',
        'if (signature == null) die.flag(ghidradwarfforge.encoding.DwarfConstants.DW_AT_PROTOTYPED, true);\n'
        '            if (sourceFailed) sourceFailedFunctions.add(function.address());',
        ('invented signature/storage', 'DW_AT_prototyped')),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('baseline', 'output', 'java-home', 'ghidra'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[3]
    sys.path.insert(0, str(repo / 'src/test/integration'))
    spec = importlib.util.spec_from_file_location('qualified_types', repo / 'src/test/integration/qualified-type-producer.py')
    oracle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(oracle)
    baseline = args.baseline.resolve(strict=True)
    result = json.loads((baseline / 'result.json').read_text())
    assert result['status'] == 'PASS_QUALIFIED_TYPE_PRODUCER'
    assert all(oracle.digest(path) == sha for path, sha in result['protected'].items())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    commands = {row['label']: row for row in json.loads((baseline / 'commands.json').read_text())}
    command = [part for part in commands['producer']['command'] if not part.startswith('-javaagent:')]
    command[0] = str(args.java_home.resolve() / 'bin/java')
    cp_index = command.index('-cp') + 1
    main_index = command.index('ghidradwarfforge.nativeapi.QualifiedTypeProducerProbe')
    assert len(command) == main_index + 4
    classpath = command[cp_index]
    package = Path('ghidradwarfforge/dwarf')
    sources = {name: repo / 'src/main/java' / package / name for name in (FUNCTIONS, UNIT, TYPES)}
    original = {name: path.read_text() for name, path in sources.items()}
    request = json.loads((baseline / 'request.json').read_text())
    symbols = {row['name']: row for row in request['globals']}
    parser_path = repo / 'src/test/integration/check-object-parameters.py'
    outcomes = []
    for label, filename, before, after, expected in (('baseline', FUNCTIONS, '', '', None), *MUTANTS):
        source_text = original[filename]
        assert not before or source_text.count(before) == 1, label
        with tempfile.TemporaryDirectory(prefix=label + '-', dir=output) as temp:
            root = Path(temp)
            changed = root / package / filename
            changed.parent.mkdir(parents=True)
            changed.write_text(source_text.replace(before, after) if before else source_text)
            compile_path = os.pathsep.join([classpath,
                *map(str, sorted(args.ghidra.resolve().glob('Ghidra/**/lib/*.jar')))])
            compile_command = [str(args.java_home.resolve() / 'bin/javac'), '-proc:none',
                '-Xlint:all,-serial,-path', '-Werror', '-cp', compile_path, '-d', str(root), str(changed)]
            compiled = subprocess.run(compile_command, capture_output=True, text=True, timeout=60)
            (output / (label + '-compile.log')).write_text(compiled.stdout + compiled.stderr)
            assert compiled.returncode == 0, 'compilation failure is not mutation detection'
            selected = list(command)
            selected[cp_index] = str(root) + os.pathsep + classpath
            selected[main_index + 2] = str(root / 'input.dbg')
            exported = subprocess.run(selected, capture_output=True, text=True, timeout=60)
            (output / (label + '-producer.log')).write_text(exported.stdout + exported.stderr)
            assert exported.returncode == 0 and 'qualified-type-producer=PASS' in exported.stdout, \
                'producer crash or exception is not output-oracle detection'
            untyped = label.startswith('untyped-')
            artifact = root / ('input.dbg.symbols' if untyped else 'input.dbg')
            readelf = subprocess.run(['readelf', '--debug-dump=info', artifact],
                capture_output=True, text=True, timeout=30)
            assert readelf.returncode == 0 and not readelf.stderr.strip()
            (output / (label + '-info.log')).write_text(readelf.stdout)
            try:
                if untyped:
                    oracle.untyped_oracle(readelf.stdout, request['function'], parser_path, None)
                else:
                    oracle.type_oracle(readelf.stdout, symbols, parser_path)
            except AssertionError as error:
                assert expected is not None and error.args == (expected,), (label, error.args)
                detection = repr(error.args[0])
            else:
                assert expected is None, 'real output oracle missed ' + label
                detection = 'BASELINE_PASS'
            outcomes.append({'name': label, 'status': 'DETECTED' if expected else 'BASELINE_PASS',
                'detection': detection, 'compileCommand': compile_command, 'command': selected})
    assert all(path.read_text() == original[name] for name, path in sources.items())
    assert all(oracle.digest(path) == sha for path, sha in result['protected'].items())
    (output / 'result.json').write_text(json.dumps({'status': 'PASS', 'mutantsDetected': len(MUTANTS),
        'coverageCollected': False, 'productionSourceSha256': oracle.digest(sources[FUNCTIONS]),
        'unitSourceSha256': oracle.digest(sources[UNIT]), 'typeSourceSha256': oracle.digest(sources[TYPES]),
        'baselineResultSha256': oracle.digest(baseline / 'result.json'), 'results': outcomes,
        'scope': 'Selected incomplete-type/modifier/encoding/untyped-symbol faults; no repository-wide mutation score'}, indent=4) + '\n')
    print('qualified-type-mutations=PASS faults=' + str(len(MUTANTS)))


if __name__ == '__main__':
    main()
