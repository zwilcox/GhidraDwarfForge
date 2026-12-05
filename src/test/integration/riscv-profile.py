#!/usr/bin/env python3
"""Build, curate, export and debug the RV32 and RV64 RISC-V profiles.

Each profile builds the freestanding fixture as a non-PIE executable and a
static PIE. The compiler's own DWARF first validates the debugger oracle.
Ghidra then imports the stripped original, the analyst-style curation script
applies compiler-derived names and signatures, and the installed package
exports the program twice. The suite requires byte-identical output, an
unchanged original, independent structural validation and the same GDB
observations under QEMU user mode as the compiler reference.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
FIXTURES = HERE.parent / 'fixtures'
SOURCES = [FIXTURES / 'riscv-start.S', FIXTURES / 'riscv-profile.c']
PROFILES = {
    'rv32': {'march': 'rv32gc', 'mabi': 'ilp32d', 'bits': 32, 'qemu': 'qemu-riscv32-static',
        'language': 'RISCV:LE:32:default', 'elfClass': 'ELF32'},
    'rv64': {'march': 'rv64gc', 'mabi': 'lp64d', 'bits': 64, 'qemu': 'qemu-riscv64-static',
        'language': 'RISCV:LE:64:default', 'elfClass': 'ELF64'},
}
ROLES = {
    'exec': {'flags': ['-static', '-fno-pie', '-no-pie'], 'type': 'EXEC'},
    'pie': {'flags': ['-fPIE', '-static-pie', '-Wl,--no-dynamic-linker'], 'type': 'DYN'},
}
FUNCTIONS = ['rv_combine', 'rv_scale', 'rv_average', 'rv_count_down', 'main']
GLOBALS = ['rv_int_sink', 'rv_float_sink', 'rv_double_sink', 'rv_pair_global']
# Values the fixture passes or has stored when each function is entered.
STOPS = [
    ('rv_combine', {'left': 11, 'right': 31}),
    ('rv_scale', {'value': 2.25, 'factor': 4.0, 'rv_int_sink': 42}),
    ('rv_average', {'pair->left': 11, 'pair->right': 31, 'rv_double_sink': 9.0}),
    ('rv_count_down', {'start': 126, 'rv_float_sink': 21.0, 'rv_pair_global.right': 31}),
]
COMMON_FLAGS = ['-O0', '-g', '-gdwarf-5', '-ffreestanding', '-fno-builtin', '-nostdlib',
    '-fno-omit-frame-pointer', '-Wall', '-Wextra', '-Werror',
    '-ffile-prefix-map=' + str(FIXTURES) + '=/ghidra-dwarf-forge-fixture', '-Wl,--build-id=sha1']


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(root):
    return {str(p.relative_to(root)): digest(p) for p in sorted(root.rglob('*')) if p.is_file()}


class Case:
    def __init__(self, root, label):
        self.root = root
        self.label = label
        self.commands = []
        root.mkdir(parents=True)

    def run(self, label, argv, timeout=300, env=None, check=True):
        argv = [str(part) for part in argv]
        self.commands.append({'label': label, 'argv': argv})
        (self.root / 'commands.json').write_text(json.dumps(self.commands, indent=4) + '\n')
        log = self.root / (label + '.log')
        with log.open('w') as output:
            completed = subprocess.run(argv, stdout=output, stderr=subprocess.STDOUT, timeout=timeout,
                env=env, check=False)
        text = log.read_text()
        if check and completed.returncode != 0:
            raise AssertionError(f'{self.label}/{label} exited {completed.returncode}:\n{text[-6000:]}')
        return text


def tool_versions(case, prefix, qemu):
    versions = {}
    for name, argv in (('gcc', [prefix + 'gcc', '--version']), ('binutils', [prefix + 'objcopy', '--version']),
            ('qemu', [qemu, '--version']), ('gdb', ['gdb-multiarch', '--version']),
            ('llvm-dwarfdump', ['llvm-dwarfdump', '--version']),
            ('forge-dwarf-check', [os.environ['DWARFDUMP'], '--version'])):
        lines = [line for line in case.run('version-' + name, argv).splitlines() if line.strip()]
        versions[name] = lines[0].strip() if name != 'llvm-dwarfdump' else \
            next(line.strip() for line in lines if 'version' in line.lower())
    return versions


def inspect_elf(case, prefix, reference, original, profile, role):
    header = case.run('original-header', [prefix + 'readelf', '-hW', original])
    fields = dict(re.findall(r'^\s*([A-Za-z ()\-]+):\s+(.*?)\s*$', header, re.M))
    assert fields['Class'] == profile['elfClass'], header
    assert fields['Machine'] == 'RISC-V', header
    assert fields['Type'].startswith(ROLES[role]['type']), header
    assert fields['Data'].startswith("2's complement, little endian"), header
    assert fields['Flags'] == '0x5, RVC, double-float ABI', header
    attributes = case.run('attributes', [prefix + 'readelf', '-A', reference])
    arch, = re.findall(r'Tag_RISCV_arch: "([^"]+)"', attributes)
    assert arch.startswith(profile['march'][:4] + 'i'), attributes
    for extension in ('_m', '_a', '_f', '_d', '_c'):
        assert extension in arch, 'missing ' + extension + ' in ' + arch
    programs = case.run('original-programs', [prefix + 'readelf', '-lW', original])
    assert 'INTERP' not in programs, 'freestanding fixture requested a dynamic loader'
    sections = case.run('original-sections', [prefix + 'readelf', '-SW', original])
    assert '.debug_' not in sections, 'stripped original retains DWARF'
    assert 'There are no relocations' in case.run('original-relocations', [prefix + 'readelf', '-rW', original])
    if role == 'pie':
        dynamic = case.run('original-dynamic', [prefix + 'readelf', '-dW', original])
        assert re.search(r'FLAGS_1\)\s+Flags: .*\bPIE\b', dynamic), dynamic
    notes = case.run('original-notes', [prefix + 'readelf', '-nW', original])
    build_id, = re.findall(r'Build ID: ([0-9a-f]+)', notes)
    return {'elfClass': fields['Class'], 'type': fields['Type'], 'flags': fields['Flags'],
        'march': profile['march'], 'mabi': profile['mabi'], 'tagRiscvArch': arch, 'buildId': build_id}


def symbols(case, prefix, reference):
    table = case.run('symbols', [prefix + 'readelf', '-sW', reference])
    labels, sizes = {}, {}
    for line in table.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[0].rstrip(':').isdigit() and fields[7] in FUNCTIONS + GLOBALS:
            labels[fields[7]] = int(fields[1], 16)
            sizes[fields[7]] = int(fields[2], 0)
    assert sorted(labels) == sorted(FUNCTIONS + GLOBALS), labels
    return labels, sizes


def debugger(case, label, qemu, original, symbols_path, source, labels, sizes, mode):
    plan_path = case.root / (label + '-plan.json')
    output = case.root / (label + '-gdb.json')
    socket_directory = Path(tempfile.mkdtemp(prefix='forge-rv-', dir='/tmp'))
    socket = socket_directory / 'gdb.socket'
    plan = {'mode': mode, 'original': str(original), 'symbols': str(symbols_path), 'source': str(source),
        'labels': labels, 'functions': FUNCTIONS, 'globals': GLOBALS, 'socket': str(socket),
        'stops': [{'function': name, 'size': sizes[name], 'values': values,
            'registers': ['pc', 'sp', 'ra']} for name, values in STOPS]}
    plan_path.write_text(json.dumps(plan, indent=4) + '\n')
    with (case.root / (label + '-qemu.log')).open('w') as log:
        process = subprocess.Popen([qemu, '-g', str(socket), str(original)], stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 15
        while not socket.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert socket.exists() and process.poll() is None, 'QEMU did not open its debugger socket'
        env = dict(os.environ, FORGE_RV_PLAN=str(plan_path), FORGE_RV_OUTPUT=str(output))
        transcript = case.run(label + '-gdb', ['gdb-multiarch', '-q', '-nx', '-batch',
            '-x', HERE / 'riscv-profile-gdb.py'], timeout=180, env=env, check=False)
        observed = json.loads(output.read_text())
        assert observed['status'] == 'PASS', observed.get('error', transcript[-6000:])
        process.wait(timeout=30)
        assert process.returncode == 0, 'QEMU exited ' + str(process.returncode)
        return observed
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        socket.unlink(missing_ok=True)
        socket_directory.rmdir()


def report_from(log):
    text = log.read_text()
    marker = 'GhidraDwarfForge report: '
    reports = [json.JSONDecoder().raw_decode(line.split(marker, 1)[1])[0]
        for line in text.splitlines() if marker + '{' in line]
    assert len(reports) == 1, f'expected one export report in {log}'
    return reports[0]


def run_case(results, ghidra, prefix, profile_name, role):
    profile = PROFILES[profile_name]
    case = Case(results / (profile_name + '-' + role), profile_name + '-' + role)
    reference, original = case.root / 'reference.elf', case.root / 'original.elf'
    environment = dict(os.environ, SOURCE_DATE_EPOCH='1750550400')
    case.run('compile', [prefix + 'gcc', '-march=' + profile['march'], '-mabi=' + profile['mabi'],
        *COMMON_FLAGS, *ROLES[role]['flags'], *SOURCES, '-o', reference], env=environment)
    case.run('strip', [prefix + 'strip', '--strip-all', '-o', original, reference])
    identity = inspect_elf(case, prefix, reference, original, profile, role)
    original_sha = digest(original)
    labels, sizes = symbols(case, prefix, reference)
    (case.root / 'labels.txt').write_text(''.join(f'{name} {hex(address)}\n' for name, address in labels.items()))
    case.run('reference-verify', ['llvm-dwarfdump', '--verify', reference])
    compiler = debugger(case, 'compiler', profile['qemu'], original, reference,
        FIXTURES / 'riscv-profile.c', labels, sizes, 'compiler')

    settings = case.root / 'ghidra-settings'
    settings.mkdir()
    ghidra_env = dict(os.environ, XDG_CONFIG_HOME=str(settings), XDG_CACHE_HOME=str(settings / 'cache'))
    project = case.root / 'project'
    project.mkdir()
    imported = case.run('import', [ghidra / 'support/analyzeHeadless', project, 'RiscvProfile',
        '-import', original, '-processor', profile['language'], '-cspec', 'gcc',
        '-analysisTimeoutPerFile', '120', '-scriptPath', HERE / 'ghidra_scripts',
        '-postScript', 'PrepareRiscvProfile.java', case.root / 'labels.txt'], timeout=600, env=ghidra_env)
    assert 'riscv-profile-curation=PASS' in imported, imported[-8000:]
    assert 'REPORT SCRIPT ERROR' not in imported
    saved = inventory(project)
    wrapper = ghidra / 'Ghidra/Extensions/GhidraDwarfForge/support/ghidra-dwarf-forge-headless'
    forge = case.root / 'forge'
    forge.mkdir()
    sidecar = forge / 'original.elf.dbg'
    source = Path(str(sidecar) + '.c')
    hashes, reports = None, []
    for phase in ('first', 'repeat'):
        log = case.root / ('export-' + phase + '-transcript.log')
        case.run('export-' + phase, [wrapper, '--ghidra-dir=' + str(ghidra), '--project-dir=' + str(project),
            '--project-name=RiscvProfile', '--program=original.elf', '--input=' + str(original),
            '--output=' + str(sidecar), '--log=' + str(log)], timeout=600, env=ghidra_env)
        report = report_from(log)
        (case.root / ('report-' + phase + '.json')).write_text(json.dumps(report, indent=4) + '\n')
        assert report['status'] in ('SUCCESS', 'PARTIAL') and report['failure'] is None, report['failure']
        assert not report['failedFunctions'], report['failedFunctions']
        assert report['target'] == {'architecture': 'riscv' + str(profile['bits']),
            'addressBits': profile['bits'], 'byteOrder': 'LITTLE_ENDIAN'}, report['target']
        assert report['counts']['functionsExported'] >= len(FUNCTIONS), report['counts']
        reports.append(report)
        current = [digest(sidecar), digest(source)]
        assert hashes is None or current == hashes, 'repeated export changed the sidecar or source'
        hashes = current
        assert digest(original) == original_sha, 'export changed the original ELF'
        assert inventory(project) == saved, 'export changed the saved Ghidra project'

    case.run('forge-dwarf-check', ['python3', HERE / 'check-dwarfdump.py', sidecar,
        case.root / 'forge-dwarf-check.txt', '--original', original])
    assert 'No errors.' in case.run('llvm-verify', ['llvm-dwarfdump', '--verify', sidecar])
    readelf = subprocess.run([prefix + 'readelf', '-hSWn', '--debug-dump=info,abbrev,aranges,decodedline,loc',
        str(sidecar)], capture_output=True, text=True, check=True)
    (case.root / 'readelf.txt').write_text(readelf.stdout)
    assert not readelf.stderr.strip(), readelf.stderr
    info = case.run('llvm-info', ['llvm-dwarfdump', '--debug-info', sidecar])
    assert re.search(r'version = 0x0005', info), 'sidecar is not DWARF 5'
    sidecar_header = case.run('sidecar-header', [prefix + 'readelf', '-hW', sidecar])
    original_header = (case.root / 'original-header.log').read_text()
    for field in ('Class', 'Data', 'Machine', 'Flags'):
        expected = re.search(r'^\s*' + field + r':\s+(.*?)\s*$', original_header, re.M).group(1)
        actual = re.search(r'^\s*' + field + r':\s+(.*?)\s*$', sidecar_header, re.M).group(1)
        assert actual == expected, f'sidecar {field} {actual!r} differs from original {expected!r}'
    sidecar_notes = case.run('sidecar-notes', [prefix + 'readelf', '-nW', sidecar])
    assert 'Build ID: ' + identity['buildId'] in sidecar_notes, 'sidecar build ID differs'

    forge_observed = debugger(case, 'forge', profile['qemu'], original, sidecar, source, labels, sizes, 'forge')
    for expected, actual in zip(compiler['stops'], forge_observed['stops']):
        assert expected['function'] == actual['function'] and expected['values'] == actual['values'], \
            f'compiler/Forge disagreement: {expected} {actual}'
    assert [digest(sidecar), digest(source)] == hashes
    assert digest(original) == original_sha
    result = {'status': 'PASS', 'profile': profile_name, 'role': role, 'identity': identity,
        'language': profile['language'], 'compilerSpec': 'gcc', 'originalSha256': original_sha,
        'sidecarSha256': hashes[0], 'sourceSha256': hashes[1], 'counts': reports[0]['counts'],
        'reportStatus': reports[0]['status'], 'labels': labels,
        'compilerStops': compiler['stops'], 'forgeStops': forge_observed['stops']}
    (case.root / 'result.json').write_text(json.dumps(result, indent=4) + '\n')
    print(f'riscv-profile-case={profile_name}-{role} PASS', flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra', type=Path, required=True, help='Ghidra with the extension installed')
    parser.add_argument('--results', type=Path, required=True)
    parser.add_argument('--toolchain-prefix', default='riscv64-linux-gnu-')
    parser.add_argument('--profiles', default='rv32,rv64')
    parser.add_argument('--roles', default='exec,pie')
    args = parser.parse_args()
    assert os.environ.get('DWARFDUMP'), 'DWARFDUMP must name the forge-dwarf-check executable'
    for tool in (args.toolchain_prefix + 'gcc', 'gdb-multiarch', 'llvm-dwarfdump'):
        assert shutil.which(tool), tool + ' is required on PATH'
    ghidra = args.ghidra.resolve(strict=True)
    results = args.results.resolve()
    # Ghidra rejects project paths with a component that begins with '.'.
    assert not any(part.startswith('.') for part in results.parts), 'results path has a dot component'
    results.mkdir(parents=True, exist_ok=False)
    package = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
    package_before = inventory(package)
    protected = {str(path): digest(path) for path in SOURCES}
    selected = [(p, r) for p in args.profiles.split(',') for r in args.roles.split(',')]
    versions = {}
    cases = []
    for profile_name, role in selected:
        if profile_name not in versions:
            probe = Case(results / ('tools-' + profile_name), 'tools-' + profile_name)
            versions[profile_name] = tool_versions(probe, args.toolchain_prefix, PROFILES[profile_name]['qemu'])
        cases.append(run_case(results, ghidra, args.toolchain_prefix, profile_name, role))
    assert inventory(package) == package_before, 'export modified the installed package'
    assert {path: digest(path) for path in protected} == protected, 'fixture sources changed'
    summary = {'status': 'PASS', 'versions': versions,
        'cases': [{key: case[key] for key in ('profile', 'role', 'identity', 'language', 'compilerSpec',
            'originalSha256', 'sidecarSha256', 'sourceSha256', 'reportStatus')} for case in cases]}
    (results / 'result.json').write_text(json.dumps(summary, indent=4) + '\n')
    print('riscv-profile=PASS ' + str(results))


if __name__ == '__main__':
    main()
