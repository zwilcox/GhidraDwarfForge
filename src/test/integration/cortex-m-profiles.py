#!/usr/bin/env python3
"""Build, curate, export and debug every raw Cortex-M firmware profile.

Each profile builds the shared freestanding fixture with GCC's matching
-mcpu, -mfpu and -mfloat-abi options. objcopy produces the raw firmware image.
The compiler's own DWARF first validates the GDB oracle under QEMU. Ghidra
then imports the raw image at the board's code address, and the analyst-style
scripts apply the memory map, compiler-derived names and signatures and one
read-only MMIO register. A deliberately wrong profile must be refused. The
installed package exports the program twice with --raw-firmware and --mmio.
The suite requires byte-identical outputs and unchanged inputs, project and
package. It requires independent structural validation, profile attributes
equal to the compiler's, and the same GDB observations as the compiler
reference.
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
SOURCES = [FIXTURES / 'cortex-m-profiles-start.S', FIXTURES / 'cortex-m-profiles.c']
LINKER = FIXTURES / 'cortex-m-profiles.ld'
CORTEX, V8M = 'ARM:LE:32:Cortex', 'ARM:LE:32:v8-m'
SCB_CPUID = 0xe000ed00
# QEMU 8.2 boards: code and data origins, and the core QEMU models there.
BOARDS = {
    'microbit': {'flash': 0x0, 'ram': 0x20000000, 'core': 'Cortex-M0', 'partno': 0xc20},
    'lm3s6965evb': {'flash': 0x0, 'ram': 0x20000000, 'core': 'Cortex-M3', 'partno': 0xc23},
    'mps2-an386': {'flash': 0x0, 'ram': 0x20000000, 'core': 'Cortex-M4', 'partno': 0xc24},
    'mps2-an500': {'flash': 0x0, 'ram': 0x20000000, 'core': 'Cortex-M7', 'partno': 0xc27},
    # Secure-state aliases: VTOR_S resets to 0x10000000, SSRAM1 data at 0x38000000.
    'mps2-an505': {'flash': 0x10000000, 'ram': 0x38000000, 'core': 'Cortex-M33', 'partno': 0xd21},
}
SOFT, HARD = '0x5000200, Version5 EABI, soft-float ABI', '0x5000400, Version5 EABI, hard-float ABI'
# fpu: 0 none, 1 single precision, 2 double precision. wrong: a contradicting
# profile and the refusal it must produce for this profile's decoded code.
PROFILES = {
    'cortex-m0': {'cflags': ['-mcpu=cortex-m0', '-mfloat-abi=soft'], 'board': 'microbit', 'language': CORTEX,
        'gdb': 'armv6s-m', 'fpu': 0, 'flags': SOFT, 'wrong': ('cortex-m33', 'disagrees with Ghidra language')},
    'cortex-m0plus': {'cflags': ['-mcpu=cortex-m0plus', '-mfloat-abi=soft'], 'board': 'microbit',
        'language': CORTEX, 'gdb': 'armv6s-m', 'fpu': 0, 'flags': SOFT,
        'wrong': ('cortex-m33f', 'disagrees with Ghidra language')},
    'cortex-m3': {'cflags': ['-mcpu=cortex-m3', '-mfloat-abi=soft'], 'board': 'lm3s6965evb', 'language': CORTEX,
        'gdb': 'armv7', 'fpu': 0, 'flags': SOFT, 'wrong': ('cortex-m0', 'outside the ARMv6-M Thumb instruction set')},
    'cortex-m4': {'cflags': ['-mcpu=cortex-m4', '-mfloat-abi=soft'], 'board': 'mps2-an386', 'language': CORTEX,
        'gdb': 'armv7e-m', 'fpu': 0, 'flags': SOFT,
        'wrong': ('cortex-m0plus', 'outside the ARMv6-M Thumb instruction set')},
    'cortex-m4f': {'cflags': ['-mcpu=cortex-m4', '-mfpu=fpv4-sp-d16', '-mfloat-abi=hard'], 'board': 'mps2-an386',
        'language': CORTEX, 'gdb': 'armv7e-m', 'fpu': 1, 'flags': HARD, 'wrong': ('cortex-m4', 'has no FPU')},
    'cortex-m7': {'cflags': ['-mcpu=cortex-m7', '-mfloat-abi=soft'], 'board': 'mps2-an500', 'language': CORTEX,
        'gdb': 'armv7e-m', 'fpu': 0, 'flags': SOFT, 'wrong': ('cortex-m0', 'outside the ARMv6-M Thumb instruction set')},
    'cortex-m7f': {'cflags': ['-mcpu=cortex-m7', '-mfpu=fpv5-d16', '-mfloat-abi=hard'], 'board': 'mps2-an500',
        'language': CORTEX, 'gdb': 'armv7e-m', 'fpu': 2, 'flags': HARD,
        'wrong': ('cortex-m4f', 'single-precision only')},
    'cortex-m33': {'cflags': ['-mcpu=cortex-m33', '-mfloat-abi=soft'], 'board': 'mps2-an505', 'language': V8M,
        'gdb': 'armv8-m.main', 'fpu': 0, 'flags': SOFT, 'wrong': ('cortex-m4', 'disagrees with Ghidra language')},
    'cortex-m33f': {'cflags': ['-mcpu=cortex-m33', '-mfpu=fpv5-sp-d16', '-mfloat-abi=hard'], 'board': 'mps2-an505',
        'language': V8M, 'gdb': 'armv8-m.main', 'fpu': 1, 'flags': HARD, 'wrong': ('cortex-m33', 'has no FPU')},
}
# Profile-declared attributes. The sidecar must carry exactly the compiler's values for these.
DECLARED_TAGS = ('Tag_CPU_arch', 'Tag_CPU_arch_profile', 'Tag_THUMB_ISA_use', 'Tag_FP_arch',
    'Tag_ABI_HardFP_use', 'Tag_ABI_VFP_args', 'Tag_DSP_extension')
# name: (return type, parameters, no-return, minimum FPU)
SIGNATURES = {
    'Reset_Handler': ('void', [], True, 0),
    'Default_Handler': ('void', [], True, 0),
    'profile_combine': ('int', [('left', 'int'), ('right', 'int')], False, 0),
    'profile_sum_pair': ('int', [('pair', 'pair*')], False, 0),
    'profile_count_down': ('int', [('start', 'int')], False, 0),
    'profile_scale': ('float', [('value', 'float'), ('factor', 'float')], False, 1),
    'profile_mix': ('double', [('value', 'double'), ('weight', 'double')], False, 2),
    'profile_main': ('void', [], False, 0),
}
OBJECTS = {'profile_status': ('uint', 0), 'profile_int_sink': ('int', 0), 'profile_bss_counter': ('int', 0),
    'profile_pair_global': ('pair', 0), 'profile_float_sink': ('float', 1), 'profile_double_sink': ('double', 2)}
# (function, values, FPU registers, return value, minimum FPU); values are
# those passed or stored on entry.
STOPS = [
    ('profile_combine', {'left': 11, 'right': 31}, {}, 126, 0),
    ('profile_sum_pair', {'pair->left': 11, 'pair->right': 31, 'profile_int_sink': 42}, {}, 42, 0),
    ('profile_count_down', {'start': 126, 'profile_pair_global.right': 31}, {}, 18, 0),
    ('profile_scale', {'value': 2.25, 'factor': 4.0, 'profile_bss_counter': 18}, {'$s0': 2.25, '$s1': 4.0}, 9.5, 1),
    ('profile_mix', {'value': 2.5, 'weight': 0.75, 'profile_float_sink': 9.0}, {'$d0': 2.5, '$d1': 0.75},
        2.125, 2),
]
FINAL = [('profile_status', 0x600d600d, 0), ('profile_int_sink', 42, 0), ('profile_bss_counter', 18, 0),
    ('profile_float_sink', 9.0, 1), ('profile_double_sink', 1.875, 2)]
COMMON_FLAGS = ['-mthumb', '-O1', '-g', '-gdwarf-5', '-ffreestanding', '-fno-builtin', '-fno-common',
    '-fno-omit-frame-pointer', '-fno-optimize-sibling-calls', '-Wall', '-Wextra', '-Werror', '-nostdlib',
    '-static', '-ffile-prefix-map=' + str(FIXTURES) + '=/ghidra-dwarf-forge-fixture', '-Wl,--build-id=sha1',
    '-Wl,-z,noexecstack']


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

    def run(self, label, argv, timeout=300, env=None, expect=0):
        argv = [str(part) for part in argv]
        self.commands.append({'label': label, 'argv': argv})
        (self.root / 'commands.json').write_text(json.dumps(self.commands, indent=4) + '\n')
        log = self.root / (label + '.log')
        with log.open('w') as output:
            completed = subprocess.run(argv, stdout=output, stderr=subprocess.STDOUT, timeout=timeout,
                env=env, check=False)
        text = log.read_text()
        if expect is not None and completed.returncode != expect:
            raise AssertionError(f'{self.label}/{label} exited {completed.returncode}, expected {expect}:\n'
                f'{text[-6000:]}')
        return text


def attributes(text):
    """readelf -A file-scope attributes as {tag: value}."""
    return dict(re.findall(r'^\s*(Tag_\w+): (.*?)\s*$', text, re.M))


def tool_versions(case):
    versions = {}
    for name, argv in (('gcc', ['arm-none-eabi-gcc', '--version']),
            ('binutils', ['arm-none-eabi-objcopy', '--version']), ('qemu', ['qemu-system-arm', '--version']),
            ('gdb', ['gdb-multiarch', '--version']), ('llvm-dwarfdump', ['llvm-dwarfdump', '--version']),
            ('forge-dwarf-check', [os.environ['DWARFDUMP'], '--version'])):
        lines = [line for line in case.run('version-' + name, argv).splitlines() if line.strip()]
        versions[name] = lines[0].strip() if name != 'llvm-dwarfdump' else \
            next(line.strip() for line in lines if 'version' in line.lower())
    return versions


def manifest(case, reference, profile_name, profile, board):
    """Compiler facts an analyst would supply: functions, data, layout and expected storage."""
    table = case.run('symbol-table', ['arm-none-eabi-readelf', '-sW', reference])
    records = []
    for line in table.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[0].rstrip(':').isdigit():
            records.append({'address': int(fields[1], 16), 'size': int(fields[2], 0), 'type': fields[3],
                'section': fields[6], 'name': fields[7]})
    labels = {r['name']: r['address'] & ~1 if r['type'] == 'FUNC' else r['address'] for r in records
        if r['type'] in ('FUNC', 'OBJECT', 'NOTYPE') and not r['name'].startswith('$')}
    mappings = sorted((r for r in records if r['name'] in ('$t', '$d')), key=lambda r: r['address'])
    functions, pools = [], []
    fpu = profile['fpu']
    expected = {name: row for name, row in SIGNATURES.items() if row[3] <= fpu}
    for symbol in sorted((r for r in records if r['type'] == 'FUNC'), key=lambda r: r['address']):
        assert symbol['address'] & 1, 'compiler function is not tagged Thumb: ' + symbol['name']
        start = symbol['address'] & ~1
        end = start + symbol['size']
        regions = [m for m in mappings if m['section'] == symbol['section']]
        ranges = []
        for index, mapping in enumerate(regions):
            limit = regions[index + 1]['address'] if index + 1 < len(regions) else end
            low, high = max(start, mapping['address']), min(end, limit)
            if low < high:
                (ranges if mapping['name'] == '$t' else pools).append([low, high])
        assert len(ranges) == 1 and ranges[0][0] == start, symbol
        result, parameters, no_return, _ = expected[symbol['name']]
        registers = {'int': iter(['r0', 'r1', 'r2', 'r3']), 'pair*': None, 'float': iter(['s0', 's1']),
            'double': iter(['d0', 'd1'])}
        registers['pair*'] = registers['int']
        storage = [next(registers[kind]) + (':8' if kind == 'double' else ':4') for _, kind in parameters]
        functions.append({'name': symbol['name'], 'entry': start, 'size': symbol['size'], 'ranges': ranges,
            'returnType': result, 'parameters': [{'name': n, 'type': t} for n, t in parameters],
            'storage': storage, 'noReturn': no_return,
            'returnStorage': {'void': '<VOID>', 'int': 'r0:4', 'float': 's0:4', 'double': 'd0:8'}[result]})
    assert sorted(f['name'] for f in functions) == sorted(expected), functions
    objects = [{'name': r['name'], 'address': r['address'], 'size': r['size'], 'type': OBJECTS[r['name']][0]}
        for r in records if r['type'] == 'OBJECT']
    assert sorted(o['name'] for o in objects) == sorted(n for n, (_, f) in OBJECTS.items() if f <= fpu), objects
    assert labels['profile_vectors'] == board['flash'] and labels['_sdata'] == board['ram']
    layout = {key: labels['_' + key] for key in ('sdata', 'edata', 'sidata', 'sbss', 'ebss')}
    layout['flash'] = board['flash']
    stack_top = labels['_stack_top']
    return {'profile': profile_name, 'language': profile['language'], 'layout': layout, 'functions': functions,
        'literalPools': pools, 'vectors': {'address': board['flash'], 'count': 16}, 'objects': objects,
        'stackTop': stack_top, 'labels': labels,
        'mmio': {'address': SCB_CPUID, 'architecture': profile['gdb'],
            'transport': 'qemu-' + profile['board'] + '-gdbstub',
            'evidence': 'QEMU ' + profile['board'] + ' gdbstub memory read of the System Control Block CPUID '
                'register, which the ARMv6-M, ARMv7-M and ARMv8-M architectures define as read-only with no '
                'read side effects'}}


def debugger(case, label, firmware, symbols_path, source, curation, profile, mode, mmio=None):
    plan_path = case.root / (label + '-plan.json')
    output = case.root / (label + '-gdb.json')
    socket_directory = Path(tempfile.mkdtemp(prefix='forge-cm-'))
    socket = socket_directory / 'gdb'
    assert len(str(socket)) < 100, 'socket path is too long for AF_UNIX'
    fpu = profile['fpu']
    plan = {'mode': mode, 'symbols': str(symbols_path), 'source': str(source), 'socket': str(socket),
        'architecture': profile['gdb'], 'labels': curation['labels'],
        'functions': [{'name': f['name'], 'entry': f['entry'], 'size': f['size'],
            'source': f['name'].startswith('profile_')} for f in curation['functions']],
        'globals': [o['name'] for o in curation['objects']],
        'vectorBase': curation['vectors']['address'], 'stackTop': curation['stackTop'],
        'stops': [{'function': name, 'values': values, 'registers': registers, 'returns': returns}
            for name, values, registers, returns, minimum in STOPS if minimum <= fpu],
        'final': {name: expected for name, expected, minimum in FINAL if minimum <= fpu}, 'mmio': mmio}
    plan_path.write_text(json.dumps(plan, indent=4) + '\n')
    board = BOARDS[profile['board']]
    command = ['qemu-system-arm', '-M', profile['board'], '-device',
        f'loader,file={firmware},addr={board["flash"]:#x}', '-display', 'none', '-serial', 'none',
        '-monitor', 'none', '-nic', 'none', '-S', '-gdb', f'unix:{socket},server=on,wait=off']
    (case.root / (label + '-qemu-command.json')).write_text(json.dumps(command, indent=4) + '\n')
    with (case.root / (label + '-qemu.log')).open('w') as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    try:
        deadline = time.monotonic() + 15
        while not socket.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert socket.exists() and process.poll() is None, 'QEMU did not open its debugger socket'
        env = dict(os.environ, FORGE_CORTEX_PROFILE_PLAN=str(plan_path), FORGE_CORTEX_PROFILE_OUTPUT=str(output))
        transcript = case.run(label + '-gdb', ['gdb-multiarch', '-q', '-nx', '-batch',
            '-x', HERE / 'cortex-m-profiles-gdb.py'], timeout=180, env=env, expect=None)
        observed = json.loads(output.read_text())
        assert observed['status'] == 'PASS', observed.get('error', transcript[-6000:])
        assert process.poll() is None, 'QEMU exited during the debugger session'
        return observed
    finally:
        if process.poll() is None:
            process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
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


def run_case(results, ghidra, profile_name):
    profile = PROFILES[profile_name]
    board = BOARDS[profile['board']]
    case = Case(results / profile_name, profile_name)
    reference, firmware = case.root / 'reference.elf', case.root / 'firmware.bin'
    linker = case.root / 'fixture.ld'
    linker.write_text(LINKER.read_text().replace('@FLASH_ORIGIN@', hex(board['flash']))
        .replace('@RAM_ORIGIN@', hex(board['ram'])))
    defines = ['-DFORGE_FPU'] * (profile['fpu'] >= 1) + ['-DFORGE_FPU_DOUBLE'] * (profile['fpu'] >= 2)
    environment = dict(os.environ, SOURCE_DATE_EPOCH='1750550400')
    case.run('compile', ['arm-none-eabi-gcc', *profile['cflags'], *defines, *COMMON_FLAGS,
        '-Wl,-T,' + str(linker), *SOURCES, '-o', reference], env=environment)
    case.run('raw', ['arm-none-eabi-objcopy', '-O', 'binary', reference, firmware])
    firmware_sha = digest(firmware)
    header = case.run('reference-header', ['arm-none-eabi-readelf', '-hW', reference])
    flags = re.search(r'^\s*Flags:\s+(.*?)\s*$', header, re.M).group(1)
    assert flags == profile['flags'], flags
    compiled = attributes(case.run('reference-attributes', ['arm-none-eabi-readelf', '-A', reference]))
    assert compiled['Tag_CPU_arch_profile'] == 'Microcontroller', compiled
    disassembly = case.run('disassembly', ['arm-none-eabi-objdump', '-d', reference])
    floating = re.findall(r'\tv\w+\.f(32|64)\b', disassembly)
    assert bool(floating) == (profile['fpu'] > 0) and ('64' in floating) == (profile['fpu'] == 2), \
        'fixture floating-point instructions do not match the profile'
    curation = manifest(case, reference, profile_name, profile, board)
    (case.root / 'curation.json').write_text(json.dumps(curation, indent=4) + '\n')
    case.run('reference-verify', ['llvm-dwarfdump', '--verify', reference])
    compiler = debugger(case, 'compiler', firmware, reference, FIXTURES / 'cortex-m-profiles.c', curation,
        profile, 'compiler')
    cpuid = compiler['reset']['cpuid']
    assert cpuid >> 24 == 0x41 and (cpuid >> 4) & 0xfff == board['partno'], f'unexpected CPUID {cpuid:#x}'

    settings = case.root / 'ghidra-settings'
    settings.mkdir()
    ghidra_env = dict(os.environ, XDG_CONFIG_HOME=str(settings), XDG_CACHE_HOME=str(settings / 'cache'))
    project = case.root / 'project'
    project.mkdir()
    imported = case.run('import', [ghidra / 'support/analyzeHeadless', project, 'CortexMProfile',
        '-import', firmware, '-loader', 'BinaryLoader', '-loader-baseAddr', hex(board['flash']),
        '-processor', profile['language'], '-cspec', 'default', '-analysisTimeoutPerFile', '120',
        '-scriptPath', HERE / 'ghidra_scripts',
        '-preScript', 'MapRawCortexMProfile.java', case.root / 'curation.json',
        '-postScript', 'PrepareCortexMProfile.java', case.root / 'curation.json', case.root / 'receipt.json',
        case.root / 'mmio-selection.json'], timeout=600, env=ghidra_env)
    assert 'raw-cortex-m-profile-map=PASS' in imported and 'cortex-m-profile-curation=PASS' in imported, \
        imported[-8000:]
    assert 'REPORT SCRIPT ERROR' not in imported and 'Script error' not in imported
    saved = inventory(project)
    wrapper = ghidra / 'Ghidra/Extensions/GhidraDwarfForge/support/ghidra-dwarf-forge-headless'
    forge = case.root / 'forge'
    forge.mkdir()
    sidecar = forge / 'firmware.dbg'
    outputs = [sidecar, Path(str(sidecar) + '.c'), Path(str(sidecar) + '.firmware.json'),
        Path(str(sidecar) + '.mmio.json')]

    def export(label, selected, expect):
        log = case.root / (label + '-transcript.log')
        case.run(label, [wrapper, '--ghidra-dir=' + str(ghidra), '--project-dir=' + str(project),
            '--project-name=CortexMProfile', '--program=/' + firmware.name, '--raw-firmware=' + selected,
            '--input=' + str(firmware), '--output=' + str(sidecar), '--mmio', '--log=' + str(log)],
            timeout=600, env=ghidra_env, expect=expect)
        report = report_from(log)
        (case.root / (label + '-report.json')).write_text(json.dumps(report, indent=4) + '\n')
        assert digest(firmware) == firmware_sha, 'export changed the raw firmware input'
        assert inventory(project) == saved, 'export changed the saved Ghidra project'
        return report

    wrong, reason = profile['wrong']
    refused = export('wrong-profile', wrong, 10)
    assert refused['status'] == 'FATAL' and reason in refused['failure']['message'], refused['failure']
    assert not any(path.exists() for path in outputs), 'a refused profile published outputs'
    hashes, reports = None, []
    for phase in ('first', 'repeat'):
        report = export('export-' + phase, profile_name, 0)
        assert report['status'] in ('SUCCESS', 'PARTIAL') and report['failure'] is None, report['failure']
        assert not report['failedFunctions'], report['failedFunctions']
        assert report['counts']['functionsExported'] >= len(curation['functions']), report['counts']
        reports.append(report)
        current = [digest(path) for path in outputs]
        assert hashes is None or current == hashes, 'repeated export changed an output'
        hashes = current
    record = json.loads(outputs[2].read_text())
    assert record['target']['profile'] == profile_name and record['target']['languageId'] == profile['language']
    assert record['target']['elfFlags'] == (0x05000400 if profile['fpu'] else 0x05000000), record['target']
    assert record['inputs'][0]['sha256'] == firmware_sha and len(record['inputs']) == 1
    assert record['artifacts']['sidecarSha256'] == hashes[0] and record['artifacts']['sourceSha256'] == hashes[1]
    regions = {r['address']: r for r in record['regions']}
    assert len(regions) == 4 and regions[hex(SCB_CPUID)]['size'] == 4, record['regions']
    assert not regions[hex(SCB_CPUID)]['fileSpans'], 'MMIO register must not be file backed'
    selected = json.loads(outputs[3].read_text())
    assert selected['sidecar_sha256'] == hashes[0] and selected['architecture'] == profile['gdb'], selected
    assert selected['registers'][0]['read_effect'] == 'none', selected

    case.run('forge-dwarf-check', ['python3', HERE / 'check-dwarfdump.py', sidecar, case.root / 'forge-dwarf-check.txt'])
    assert 'No errors.' in case.run('llvm-verify', ['llvm-dwarfdump', '--verify', sidecar])
    readelf = subprocess.run(['arm-none-eabi-readelf', '-hSWnA', '--debug-dump=info,abbrev,aranges,decodedline,loc',
        str(sidecar)], capture_output=True, text=True, check=True)
    (case.root / 'readelf.txt').write_text(readelf.stdout)
    assert not readelf.stderr.strip(), readelf.stderr
    assert re.search(r'version = 0x0005', case.run('llvm-info', ['llvm-dwarfdump', '--debug-info', sidecar])), \
        'sidecar is not DWARF 5'
    declared = attributes(readelf.stdout)
    assert declared == {tag: value for tag, value in compiled.items() if tag in DECLARED_TAGS}, \
        f'sidecar attributes {declared} differ from the compiler {compiled}'
    sidecar_flags = re.search(r'^\s*Flags:\s+(.*?)\s*$', readelf.stdout, re.M).group(1)
    assert sidecar_flags == (HARD if profile['fpu'] else '0x5000000, Version5 EABI'), sidecar_flags

    mmio = {'helper': str(ghidra / 'Ghidra/Extensions/GhidraDwarfForge/support/mmio/forge_mmio.py'),
        'profile': str(outputs[3]), 'transport': curation['mmio']['transport']}
    observed = debugger(case, 'forge', firmware, sidecar, outputs[1], curation, profile, 'forge', mmio)
    for expected, actual in zip(compiler['stops'], observed['stops'], strict=True):
        assert all(expected[key] == actual[key] for key in ('function', 'values', 'registers', 'returned')), \
            f'compiler/Forge disagreement: {expected} {actual}'
    assert observed['final'] == compiler['final'] and observed['reset']['cpuid'] == cpuid
    assert [digest(path) for path in outputs] == hashes and digest(firmware) == firmware_sha
    result = {'status': 'PASS', 'profile': profile_name, 'cflags': profile['cflags'] + defines,
        'board': profile['board'], 'emulatedCore': board['core'], 'cpuid': hex(cpuid),
        'gdbArchitecture': observed['architecture'], 'language': profile['language'], 'compilerSpec': 'default',
        'attributes': declared, 'sidecarFlags': sidecar_flags, 'flashBase': hex(board['flash']),
        'firmwareSha256': firmware_sha, 'outputsSha256': hashes, 'reportStatus': reports[0]['status'],
        'counts': reports[0]['counts'], 'refusal': {'profile': wrong, 'message': refused['failure']['message']},
        'compilerStops': compiler['stops'], 'forgeStops': observed['stops'], 'final': observed['final'],
        'mmio': observed['mmio']}
    (case.root / 'result.json').write_text(json.dumps(result, indent=4) + '\n')
    print(f'cortex-m-profile-case={profile_name} PASS', flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra', type=Path, required=True, help='Ghidra with the extension installed')
    parser.add_argument('--results', type=Path, required=True)
    parser.add_argument('--profiles', default=','.join(PROFILES))
    args = parser.parse_args()
    assert os.environ.get('DWARFDUMP'), 'DWARFDUMP must name the forge-dwarf-check executable'
    for tool in ('arm-none-eabi-gcc', 'qemu-system-arm', 'gdb-multiarch', 'llvm-dwarfdump'):
        assert shutil.which(tool), tool + ' is required on PATH'
    ghidra = args.ghidra.resolve(strict=True)
    results = args.results.resolve()
    # Ghidra rejects project paths with a component that begins with '.'.
    assert not any(part.startswith('.') for part in results.parts), 'results path has a dot component'
    results.mkdir(parents=True, exist_ok=False)
    package = ghidra / 'Ghidra/Extensions/GhidraDwarfForge'
    package_before = inventory(package)
    protected = {str(path): digest(path) for path in [*SOURCES, LINKER]}
    versions = tool_versions(Case(results / 'tools', 'tools'))
    cases = [run_case(results, ghidra, name) for name in args.profiles.split(',')]
    assert inventory(package) == package_before, 'export modified the installed package'
    assert {path: digest(path) for path in protected} == protected, 'fixture sources changed'
    summary = {'status': 'PASS', 'versions': versions,
        'cases': [{key: case[key] for key in ('profile', 'cflags', 'board', 'emulatedCore', 'cpuid',
            'gdbArchitecture', 'language', 'attributes', 'sidecarFlags', 'flashBase', 'firmwareSha256',
            'outputsSha256', 'reportStatus', 'refusal')} for case in cases]}
    (results / 'result.json').write_text(json.dumps(summary, indent=4) + '\n')
    print('cortex-m-profiles=PASS ' + str(results))


if __name__ == '__main__':
    main()
