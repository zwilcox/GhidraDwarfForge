#!/usr/bin/env python3
"""Validator supervisor behavior, process cleanup and exact argument controls."""
import argparse
from contextlib import nullcontext
import ctypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import time
import zipfile


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def alive(pid):
    if os.name == 'nt':
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel.OpenProcess.restype = ctypes.c_void_p
        kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel.OpenProcess(0x100000, False, pid)
        if not handle:
            require(ctypes.get_last_error() == 87, 'could not establish child exit')
            return False
        try:
            observed = kernel.WaitForSingleObject(handle, 0)
            require(observed in (0, 258), 'could not wait on the observed child handle')
            return observed == 258
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


CHILD = r'''
import json, os, signal, subprocess, sys, time
from pathlib import Path
mode = sys.argv[1]
root = Path(sys.argv[2])
if mode == 'arguments':
    sys.stdout.buffer.write(json.dumps(sys.argv[3:], ensure_ascii=True).encode('ascii'))
    sys.stderr.buffer.write(b'expected-stderr\x00bytes')
elif mode == 'multiple-children':
    children = [subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])
                for _ in range(3)]
    (root / 'pids.json').write_text(json.dumps([child.pid for child in children]))
elif mode == 'exit-259':
    sys.exit(259)
elif mode == 'joined-child':
    subprocess.run([sys.executable, '-c', 'pass'], check=True)
elif mode == 'finishing-child':
    child = subprocess.Popen([sys.executable, __file__, 'finish', str(root)], close_fds=False)
    while not (root / 'ready').exists():
        time.sleep(.01)
    (root / 'pids.json').write_text(json.dumps([child.pid]))
elif mode == 'finish':
    (root / 'ready').touch()
    while not (root / 'pids.json').exists():
        time.sleep(.01)
    time.sleep(.1)
    print('last child output', flush=True)
elif mode == 'error':
    print('intentional tool failure', flush=True)
    sys.exit(7)
elif mode == 'signal':
    os.kill(os.getpid(), signal.SIGTERM)
elif mode.startswith('flood'):
    descriptor = 1 if mode == 'flood-out' else 2
    while True:
        os.write(descriptor, b'x' * 16384)
elif mode == 'leaf':
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    (root / 'leaf-ready').write_text(str(os.getpid()))
    while True:
        time.sleep(.02)
elif mode == 'branch':
    leaf = subprocess.Popen([sys.executable, __file__, 'leaf', str(root)],
                            start_new_session=os.name != 'nt', close_fds=False)
    while not (root / 'leaf-ready').exists():
        time.sleep(.01)
    temporary = root / 'pids.tmp'
    temporary.write_text(json.dumps([os.getpid(), leaf.pid]))
    temporary.replace(root / 'pids.json')
elif mode in ('orphan', 'orphan-closed'):
    options = {'stdout': subprocess.DEVNULL, 'stderr': subprocess.DEVNULL} if mode == 'orphan-closed' else {}
    branch = subprocess.Popen([sys.executable, __file__, 'branch', str(root)],
                              start_new_session=os.name != 'nt', close_fds=False, **options)
    branch.wait(timeout=5)
elif mode in ('hang', 'cancel', 'term'):
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    leaf = subprocess.Popen([sys.executable, __file__, 'leaf', str(root)],
                            start_new_session=os.name != 'nt', close_fds=False)
    while not (root / 'leaf-ready').exists():
        time.sleep(.01)
    temporary = root / 'pids.tmp'
    temporary.write_text(json.dumps([os.getpid(), leaf.pid]))
    temporary.replace(root / 'pids.json')
    while True:
        time.sleep(.02)
elif mode == 'breakaway':
    try:
        subprocess.Popen([sys.executable, __file__, 'leaf', str(root)], creationflags=0x01000000)
    except OSError as error:
        assert error.winerror == 5, error
        print('breakaway=refused', flush=True)
    else:
        raise AssertionError('child escaped the Windows job')
else:
    raise AssertionError(mode)
'''


def check_java_protocol(launch, coverage, root):
    # Each rejection must precede evidence creation and validator startup.
    directory = root / 'protocol'
    directory.mkdir()
    marker = directory / 'validator-started'
    command = [sys.executable, '-c', 'import pathlib,sys; pathlib.Path(sys.argv[1]).touch()', str(marker)]
    output = [str(directory / name) for name in ('status', 'stdout', 'stderr')]
    options = ['1', '1', *output]
    cases = [('short', options, 'expected timeout-ms'),
             ('separator', [*options, '-', *command], 'expected timeout-ms'),
             ('relative-tool', [*options, '--', 'tool'], 'expected timeout-ms')]
    for label, value, diagnostic in [
            ('empty', '', 'invalid positive decimal'), ('sign', '+1', 'invalid positive decimal'),
            ('above-digit', ':', 'invalid positive decimal'), ('zero', '0', 'number outside bounds'),
            ('timeout-limit', '3600001', 'number outside bounds')]:
        cases.append((label, [value, '1', *output, '--', *command], diagnostic))
    cases.append(('capture-limit', ['1', str(256 * 1024 * 1024 + 1), *output, '--', *command],
                  'number outside bounds'))
    observations = []
    for label, args, diagnostic in cases:
        invocation = [*launch, *args]
        session = coverage.session(invocation, 'protocol-' + label) if coverage else nullcontext(invocation)
        with session as measured:
            result = subprocess.run(measured, capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        require(result.returncode == 64 and not result.stdout and diagnostic.encode() in result.stderr,
                'wrong argument refusal for ' + label + ': ' + repr(result.stderr))
        require(not list(directory.iterdir()), 'malformed invocation created files: ' + label)
        observations.append(label)
    host_cases = [('control-device', [], 'supervisor requires a cancellation pipe'),
                  ('unsupported-cpu', ['-Dos.arch=unsupported'], 'validator supervision requires x86-64')]
    if os.name != 'nt':
        host_cases.append(('unsupported-os', ['-Dos.name=Other'], 'unsupported supervisor host'))
    for label, vm_flags, diagnostic in host_cases:
        invocation = [launch[0], *vm_flags, *launch[1:], *options, '--', *command]
        session = coverage.session(invocation, 'protocol-' + label) if coverage else nullcontext(invocation)
        with session as measured:
            result = subprocess.run(measured, capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        require(result.returncode == 70 and not result.stdout and diagnostic.encode() in result.stderr,
                'wrong host refusal for ' + label + ': ' + repr(result.stderr))
        require(not list(directory.iterdir()), 'host refusal created files: ' + label)
        observations.append(label)
    return observations


WINDOWS_PROBES = ('WindowsValidatorPipeSmoke', 'WindowsValidatorJobSmoke')


def windows_probes(java, jar, jna, root, coverage):
    classes = root / 'probe-classes'
    classes.mkdir()
    sources = Path(__file__).resolve().parents[1] / 'java/ghidradwarfforge/supervisor'
    classpath = os.pathsep.join(map(str, [jar, jna, classes]))
    subprocess.run([java.with_name('javac.exe'), '--release', '25', '-cp', classpath, '-d', classes,
        *(sources / (name + '.java') for name in WINDOWS_PROBES)], check=True, timeout=60)
    evidence = {}
    for name, arguments, marker in (
            ('WindowsValidatorPipeSmoke', [sys.executable, root / 'pipe'], 'windows-supervisor-pipe=PASS cases=5'),
            ('WindowsValidatorJobSmoke', [], 'windows-validator-job-failures=PASS')):
        command = [str(java), '--enable-native-access=ALL-UNNAMED', '-cp', classpath,
            'ghidradwarfforge.supervisor.' + name, *map(str, arguments)]
        session = coverage.session(command, name) if coverage else nullcontext(command)
        with session as measured:
            run = subprocess.run(measured, capture_output=True, timeout=60)
            (root / (name + '.stdout')).write_bytes(run.stdout)
            (root / (name + '.stderr')).write_bytes(run.stderr)
            require(run.returncode == 0 and marker.encode() in run.stdout.splitlines(),
                    name + ' failed: ' + run.stderr.decode(errors='replace'))
        evidence[name] = marker
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--helper', type=Path, required=True)
    parser.add_argument('--java', type=Path, help='JDK launcher for a Java supervisor JAR')
    parser.add_argument('--jna', type=Path, help='Ghidra JNA JAR for the Java supervisor')
    parser.add_argument('--measure', action='store_true', help='collect coverage for the installed supervisor JAR')
    parser.add_argument('--supervisor-only', action='store_true', help='test the standalone supervisor build without a DWARF checker')
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args()
    root = args.results.resolve()
    root.mkdir(parents=True, exist_ok=False)
    helper = args.helper.resolve(strict=True)
    if bool(args.java) != bool(args.jna):
        parser.error('--java and --jna must be supplied together')
    launch = [str(helper)]
    if args.java:
        launch = [str(args.java.resolve(strict=True)), '--enable-native-access=ALL-UNNAMED',
                  '-cp', os.pathsep.join(map(str, [helper, args.jna.resolve(strict=True)])),
                  'ghidradwarfforge.supervisor.ValidatorSupervisorMain']
    coverage = None
    if args.measure:
        if not args.java:
            parser.error('--measure requires the Java supervisor')
        from integration_coverage import Collection
        windows = os.name == 'nt'
        coverage = Collection('windows-validator-supervisor' if windows else 'linux-validator-supervisor',
                              helper, 'windows' if windows else 'native-java',
                              test_classes=tuple('ghidradwarfforge.supervisor.' + name for name in WINDOWS_PROBES)
                              if windows else ())
    helper_hash = hashlib.sha256(helper.read_bytes()).hexdigest()
    child = root / 'child with spaces é.py'
    child.write_text(CHILD)
    version_command = [*launch, '--version']
    session = coverage.session(version_command, 'version') if coverage else nullcontext(version_command)
    with session as measured:
        version = subprocess.run(measured, capture_output=True, timeout=10, check=True)
    (root / 'version.txt').write_bytes(version.stdout + version.stderr)
    require(version.stdout.startswith(b'forge-validator-supervisor 1 '), 'wrong helper version')
    protocol = check_java_protocol(launch, coverage, root) if args.java else []
    cases = []
    arguments = ['', 'a b', 'é', 'line\nsecond', '\\', 'trailing\\', 'a"b', '\\"', '\\\\"', '$(ignored)', '`literal`']

    def run(mode, expected, timeout=5000, extra=None, collision=None, label=None, parent=None, tool=None,
            environment_arguments=False, output_names=('status.json', 'stdout.bin', 'stderr.bin')):
        directory = (parent or root) / (label or mode)
        directory.mkdir()
        status, out, err = (directory / name for name in output_names)
        if collision:
            collision(directory)
        existing = {p for p in (status, out, err) if os.path.lexists(p)}
        if expected == 'rejected' and tool is None:
            tool = [sys.executable, '-c', 'import pathlib,sys; pathlib.Path(sys.argv[1]).touch()',
                    str(directory / 'launched')]
        if tool is None:
            tool = [sys.executable, str(child), mode, str(directory), *(extra or [])]
        helper_args = [str(timeout), '65536', str(status), str(out), str(err), '--', *tool]
        environment = None
        if args.java and (os.name == 'nt' or environment_arguments):
            environment = os.environ.copy()
            for index, value in enumerate(helper_args):
                environment['FORGE_VALIDATOR_ARGUMENT_' + str(index)] = '.' + value
            command = [*launch, '--windows-environment-arguments', str(len(helper_args))]
        else:
            command = [*launch, *helper_args]
        started = time.monotonic()
        bound_started = started
        session = coverage.session(command, f'{len(cases)}-{mode}') if coverage else nullcontext(command)
        with session as measured, (directory / 'helper.stdout').open('wb') as helper_out, (directory / 'helper.stderr').open('wb') as helper_err:
            (directory / 'argv.json').write_text(json.dumps(measured, indent=4) + '\n')
            process = subprocess.Popen(measured, stdin=subprocess.PIPE, stdout=helper_out, stderr=helper_err,
                                       env=environment)
            try:
                if mode in ('cancel', 'term'):
                    # Start the cancellation check after the validator publishes its descendants.
                    # JVM startup and fixture creation can take several seconds under QEMU.
                    deadline = time.monotonic() + 30
                    while not (directory / 'pids.json').exists():
                        require(process.poll() is None and time.monotonic() < deadline,
                                f'{mode} fixture did not publish its descendants before cancellation')
                        time.sleep(.01)
                    bound_started = time.monotonic()
                    if mode == 'cancel':
                        process.stdin.close()
                    else:
                        process.send_signal(signal.SIGTERM)
                code = process.wait(timeout=12)
                exited = time.monotonic()
            finally:
                if not process.stdin.closed:
                    process.stdin.close()
                if process.poll() is None:
                    process.wait(timeout=7)
        require(exited - bound_started < 12, 'supervisor exceeded outer bound')
        if expected == 'rejected':
            require(code != 0, 'unsafe/invalid invocation succeeded')
            require(not (directory / 'launched').exists(), 'rejected invocation launched child')
            require({p for p in (status, out, err) if os.path.lexists(p)} == existing,
                    'rejected setup left new output entries')
            cases.append({'mode': mode, 'exit': code, 'reason': 'rejected'})
            return
        if expected == 'internal_error':
            require(code != 0 and b'validator supervision failed:' in (directory / 'helper.stderr').read_bytes(),
                    'setup failure lost the OS diagnostic')
            record = json.loads(status.read_bytes())
            require(record == {'schemaVersion': 1, 'reason': 'internal_error', 'exitCode': -1,
                    'exitSignal': 0, 'cleanupComplete': False, 'stdoutObserved': 0, 'stdoutRetained': 0,
                    'stderrObserved': 0, 'stderrRetained': 0}, 'invalid setup failure record')
            require(out.read_bytes() == err.read_bytes() == b'', 'validator streams contain setup diagnostics')
            cases.append({'mode': mode, 'exit': code, 'record': record})
            return
        require(not (directory / 'helper.stdout').read_bytes() and not (directory / 'helper.stderr').read_bytes(),
                'unexpected supervisor diagnostics')
        record = json.loads(status.read_text())
        require(record['schemaVersion'] == 1 and record['reason'] == expected and record['cleanupComplete'],
                'wrong supervisor outcome: ' + repr(record))
        require((code == 0) == (expected == 'completed'), 'exit code contradicts status')
        for name, path in [('stdout', out), ('stderr', err)]:
            require(path.stat().st_size == record[name + 'Retained'] <= 65536 and
                    record[name + 'Observed'] >= record[name + 'Retained'], 'stream bounds/counts disagree')
        if (directory / 'pids.json').exists():
            for pid in json.loads((directory / 'pids.json').read_text()):
                require(not alive(pid), 'supervised descendant survived: ' + str(pid))
        cases.append({'mode': mode, 'exit': code, 'record': record, 'elapsed': time.monotonic() - started})

    run('arguments', 'completed', extra=arguments)
    require(json.loads((root / 'arguments/stdout.bin').read_bytes()) == arguments, 'argument codec changed bytes')
    require((root / 'arguments/stderr.bin').read_bytes() == b'expected-stderr\x00bytes', 'stderr bytes changed')
    if args.java and not args.supervisor_only:
        frames = runpy.run_path(str(Path(__file__).with_name('dwarfdump-eh-terminators.py')))
        copied_jar = root / 'extension λ 雪 🐉.jar'
        shutil.copyfile(helper, copied_jar)
        artifact = root / 'input λ 雪 🐉.dbg'
        checker = [str(args.java.resolve()), '--sun-misc-unsafe-memory-access=allow', '-cp', str(copied_jar),
                   'ghidradwarfforge.validation.StrictDwarfChecker', '--verify-original', str(artifact)]
        for segment_size, label, reason in [(0, 'java-checker', 'completed'), (1, 'segmented-cie', 'tool_error')]:
            # advance_loc 4 reaches the end of this four-byte function when code alignment is one.
            payload = frames['entries'](True, '<', bytes([0x44]) + bytes(7), version=4, segment_size=segment_size)
            data = frames['framed'](True, '<', '.eh_frame', payload)
            artifact.write_bytes(data)
            run(label, reason, tool=checker)
            if segment_size == 0:
                require(b' frames=2 frame_alignment=0' in (root / label / 'stdout.bin').read_bytes(),
                        'checker missed the version-4 CIE or its FDE')
                require(not (root / label / 'stderr.bin').read_bytes(), 'unexpected checker diagnostic')
            else:
                require(b'segmented CFI unsupported' in (root / label / 'stderr.bin').read_bytes(),
                        'checker failed for a different reason')
            require(artifact.read_bytes() == data, 'checker changed input')
        require(hashlib.sha256(copied_jar.read_bytes()).hexdigest() == helper_hash, 'checker JAR changed')
        version = [*checker[:-2], '--version']
        run('transported-version', 'completed', tool=version, environment_arguments=True)
        require((root / 'transported-version/stdout.bin').read_bytes().strip() == b'forge-dwarf-check 1.0.0',
                'transported checker version changed')
        artifact.write_bytes(frames['framed'](True, '<', '.eh_frame',
            frames['entries'](True, '<', bytes([0x44]) + bytes(7), version=4)))
        run('transported-checker', 'completed', tool=checker, environment_arguments=True)
        require(b' frames=2 frame_alignment=0' in (root / 'transported-checker/stdout.bin').read_bytes(),
                'transported checker missed the selected ELF')
        empty_jar = root / 'empty λ 雪.jar'
        with zipfile.ZipFile(empty_jar, 'w') as jar:
            jar.writestr('fixture.txt', b'no checker')
        run('wrong-archive', 'tool_error', tool=[*version[:3], str(empty_jar), *version[4:]], environment_arguments=True)
        require(b'ClassNotFoundException: ghidradwarfforge.validation.StrictDwarfChecker'
                in (root / 'wrong-archive/stderr.bin').read_bytes(), 'checker escaped the selected archive')
    if args.java:
        unicode_root = root / '雪 λ 🐉'
        unicode_root.mkdir()
        values = [*arguments, '雪 λ 🐉']
        run('arguments', 'completed', extra=values, parent=unicode_root, label='unicode-environment', environment_arguments=True)
        require(json.loads((unicode_root / 'unicode-environment/stdout.bin').read_bytes()) == values,
                'Unicode environment changed validator arguments')
    if os.name == 'nt':
        # A retained handle to the exited root formerly kept job accounting
        # nonzero and misclassified this ordinary exit as a descendant leak.
        for index in range(20):
            run('arguments', 'completed', extra=arguments, label='arguments-repeat-' + str(index))
        run('exit-259', 'tool_error')
        require(cases[-1]['record']['exitCode'] == 259, 'valid Windows exit code 259 was lost')
    run('joined-child', 'completed')
    run('finishing-child', 'completed')
    require((root / 'finishing-child/stdout.bin').read_bytes().splitlines() == [b'last child output'],
            'lost output from a finishing child')
    run('error', 'tool_error')
    require(cases[-1]['record']['exitCode'] == 7, 'child exit status lost')
    if os.name != 'nt':
        run('signal', 'tool_error')
        require(cases[-1]['record']['exitSignal'] == signal.SIGTERM, 'child signal lost')
    run('flood-out', 'output_limit')
    run('flood-err', 'output_limit')
    # The 12-second harness wait distinguishes prompt cleanup from waiting for the
    # configured one-minute validator deadline. Include descendants with closed pipes.
    for mode in ('orphan', 'orphan-closed', 'multiple-children'):
        run(mode, 'descendants', timeout=60_000)
        require(cases[-1]['record']['exitCode'] == 0, 'lost exited root status')
    run('hang', 'timeout', timeout=1000)
    run('cancel', 'cancelled', timeout=60_000)
    if os.name != 'nt':
        run('term', 'cancelled', timeout=60_000)
    else:
        run('breakaway', 'completed')
        require((root / 'breakaway/stdout.bin').read_bytes().strip() == b'breakaway=refused', 'breakaway was not refused')
    sentinel = b'original must remain unchanged\n'
    run('existing-status', 'rejected', collision=lambda directory: (directory / 'status.json').write_bytes(sentinel))
    require((root / 'existing-status/status.json').read_bytes() == sentinel, 'status collision truncated input')
    run('existing-output', 'rejected', collision=lambda directory: (directory / 'stdout.bin').write_bytes(sentinel))
    require((root / 'existing-output/stdout.bin').read_bytes() == sentinel, 'output collision truncated input')
    run('existing-stderr', 'rejected', collision=lambda directory: (directory / 'stderr.bin').write_bytes(sentinel))
    require((root / 'existing-stderr/stderr.bin').read_bytes() == sentinel, 'stderr collision truncated input')
    run('duplicate-output', 'rejected', collision=lambda directory: (directory / 'sub').mkdir(),
        output_names=('status.json', 'stdout.bin', 'sub/../stdout.bin'))
    run('missing-tool', 'rejected', tool=[str(root / 'missing-tool.exe')])
    invalid_tool = root / 'invalid-image.exe'
    invalid_tool.write_bytes(b'not an executable image')
    invalid_tool.chmod(0o700)
    run('invalid-image', 'internal_error', tool=[str(invalid_tool)])
    deep = root
    while len(str(deep)) < 310:
        deep = deep / ('long evidence é ' + 'x' * 40)
        deep.mkdir()
    run('arguments', 'completed', extra=arguments, parent=deep)
    require(json.loads((deep / 'arguments/stdout.bin').read_bytes()) == arguments, 'long-path output differs')
    run('existing-status', 'rejected', parent=deep,
        collision=lambda directory: (directory / 'status.json').write_bytes(sentinel))
    require((deep / 'existing-status/status.json').read_bytes() == sentinel, 'long status collision truncated input')
    run('existing-output', 'rejected', parent=deep,
        collision=lambda directory: (directory / 'stdout.bin').write_bytes(sentinel))
    require((deep / 'existing-output/stdout.bin').read_bytes() == sentinel, 'long output collision truncated input')
    if os.name != 'nt':
        selected = root / 'protected-original'
        selected.write_bytes(sentinel)
        run('linked-output', 'rejected', collision=lambda directory: (directory / 'stdout.bin').symlink_to(selected))
        require(selected.read_bytes() == sentinel, 'symlink collision truncated input')
        run('dangling-output', 'rejected', collision=lambda directory: (directory / 'stderr.bin').symlink_to(root / 'missing'))
        require((root / 'dangling-output/stderr.bin').is_symlink(), 'dangling link removed')
    probes = windows_probes(args.java.resolve(), helper, args.jna.resolve(), root, coverage) if (
        args.java and os.name == 'nt') else {}
    require(hashlib.sha256(helper.read_bytes()).hexdigest() == helper_hash, 'helper changed')
    (root / 'result.json').write_text(json.dumps({'status': 'PASS', 'host': sys.platform,
        'helperSha256': helper_hash, 'protocolRefusals': protocol, 'windowsProbes': probes, 'cases': cases}, indent=4) + '\n')
    if coverage:
        coverage.finish(root / 'result.json')
    print('validator-supervisor=PASS cases=' + str(len(cases)))


if __name__ == '__main__':
    main()
