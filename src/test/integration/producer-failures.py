#!/usr/bin/env python3
"""Java DWARF encoding, staged publication and independently validated same-process retries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from integration_coverage import Collection


MODES = {
    'elf-magic': 'not an ELF file',
    'elf-machine': 'unsupported ELF machine 0; add an audited DWARF target description before exporting',
    'empty-functions': 'at least one function is required',
    'cancel-export': 'DWARF export cancelled',
    'unit-cancel-emit': 'DWARF emission cancelled',
    'unit-cancel-reference': 'DWARF emission cancelled',
    'unit-reference': 'DIE reference outside compilation unit',
    'unit-offset': 'offset outside .debug_line',
    'unit-section': 'duplicate section .debug_info',
    'source-write': 'source write interrupted',
    'pre-publish': 'cancelled before publication',
}


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'jar', 'test-classes', 'ghidra', 'java'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--dwarfdump', required=True)
    parser.add_argument('--mode', action='append', choices=sorted(MODES))
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    jar = args.jar.resolve(strict=True)
    scripts = Path(__file__).resolve().parent
    repo = scripts.parents[2]
    commands = []

    def run(name, command, timeout=60):
        command = list(map(str, command))
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=timeout)
        (root / (name + '.log')).write_text(completed.stdout + completed.stderr)
        commands.append({'name': name, 'command': command, 'exit': completed.returncode})
        (root / 'commands.json').write_text(json.dumps(commands, indent=4) + '\n')
        assert completed.returncode == 0, name + ': inspect retained log'
        if name.endswith('-readelf'):
            assert not completed.stderr.strip(), 'readelf diagnostic: ' + completed.stderr
        return completed.stdout

    fixture = root / 'fixture.c'
    fixture.write_text('__attribute__((noinline)) int forge_probe(int value) { return value + 7; }\n'
        'int main(void) { return forge_probe(35) == 42 ? 0 : 1; }\n')
    binary = root / 'fixture'
    run('compile-fixture', ['cc', '-O0', '-g0', '-fno-pie', '-no-pie', fixture, '-o', binary])
    symbols = run('symbols', ['nm', '-S', '--defined-only', binary])
    symbol, = [line.split() for line in symbols.splitlines() if line.split()[-1] == 'forge_probe']
    address, size = int(symbol[0], 16), int(symbol[1], 16)
    protected = {str(path): digest(path) for path in (binary, jar)}
    jna, = args.ghidra.resolve().glob('Ghidra/Framework/Pty/lib/jna-[0-9]*.jar')
    classpath = os.pathsep.join(map(str, (jar, args.test_classes.resolve(), jna)))
    coverage = Collection('producer-failures', jar, 'native-java',
        test_classes=('ghidradwarfforge.nativeapi.ProducerFailureProbe',
            'ghidradwarfforge.output.FixtureArtifactPairPublisher'))
    results = []
    for mode in args.mode or MODES:
        directory = root / mode
        command = [str(args.java.resolve()), '--enable-native-access=ALL-UNNAMED',
            '-Djava.io.tmpdir=' + str(root), '-Djna.tmpdir=' + str(root), '-cp', classpath,
            'ghidradwarfforge.nativeapi.ProducerFailureProbe', str(binary),
            str(directory), hex(address), hex(size), mode, MODES[mode]]
        with coverage.session(command, mode) as measured:
            text = run(mode, measured)
            marker, = [line for line in text.splitlines() if line.startswith('producer-failure=')]
            assert marker == (f'producer-failure=PASS mode={mode} faults=2 '
                'existing-preserved=true absent-preserved=true retry-identical=true')
        sidecar = directory / 'fixture.dbg'
        run(mode + '-readelf', ['readelf', '-h', '-S', '--debug-dump=info', '--debug-dump=abbrev',
            '--debug-dump=aranges', '--debug-dump=decodedline', sidecar])
        run(mode + '-llvm', ['llvm-dwarfdump', '--verify', sidecar])
        run(mode + '-strict', [sys.executable, '-B', scripts / 'check-dwarfdump.py', sidecar,
            directory / 'strict.log', '--original', binary, '--tool', args.dwarfdump])
        gdb_script = directory / 'check.gdb'
        gdb_script.write_text('set pagination off\nset confirm off\nset debuginfod enabled off\n'
            'set auto-solib-add off\nset disable-randomization off\nfile ' + json.dumps(str(binary)) + '\n'
            'symbol-file ' + json.dumps(str(sidecar)) + '\n'
            'python exit_codes = []; gdb.events.exited.connect(lambda event: exit_codes.append(getattr(event, "exit_code", None)))\n'
            'info functions forge_probe\nlist forge_probe\n'
            'python assert gdb.execute("ptype forge_probe", to_string=True).strip() == "type = int (int)"\n'
            'break *forge_probe\nrun\n'
            'python assert gdb.selected_frame().find_sal().symtab.fullname() == ' + json.dumps(str(directory / 'fixture.dbg.c')) + '\n'
            f'python assert int(gdb.parse_and_eval("$pc")) == {address}\n'
            'python assert int(gdb.parse_and_eval("$edi")) == 35\n'
            'finish\npython assert int(gdb.parse_and_eval("$eax")) == 42\ncontinue\n'
            'python assert exit_codes == [0]\necho PRODUCER_FAILURE_RETRY_GDB_PASS\\n\n')
        gdb = run(mode + '-gdb', ['gdb-multiarch', '-nx', '-q', '-batch', '-x', gdb_script])
        assert 'PRODUCER_FAILURE_RETRY_GDB_PASS' in gdb and 'return value + 7' in gdb
        assert all(digest(path) == expected for path, expected in protected.items())
        results.append({'mode': mode, 'faults': 2,
            'existingPreserved': True, 'absentPreserved': True, 'retryIdentical': True,
            'validators': ['readelf', 'llvm', 'strict'], 'gdb': 'PASS',
            'sidecarSha256': digest(sidecar), 'sourceSha256': digest(directory / 'fixture.dbg.c')})
        print('producer-failure-validated=' + mode, flush=True)
    harnesses = [Path(__file__).resolve(), repo / 'src/test/java/ghidradwarfforge/nativeapi/ProducerFailureProbe.java',
        scripts / 'check-dwarfdump.py', scripts / 'integration_coverage.py']
    result = {'status': 'PASS_ISOLATED_PRODUCER_FAILURES', 'target': 'x86_64', 'host': 'linux',
        'producer': 'GhidraDwarfForge Java DWARF 5', 'productionJarSha256': digest(jar),
        'inputSha256': digest(binary), 'protected': protected, 'controls': results,
        'harnessSha256': {p.relative_to(repo).as_posix(): digest(p) for p in harnesses},
        'scope': 'Java encoder rejection, cancellation and transactional publication on x86-64'}
    (root / 'result.json').write_text(json.dumps(result, indent=4) + '\n')
    coverage.finish(root / 'result.json')


if __name__ == '__main__':
    main()
