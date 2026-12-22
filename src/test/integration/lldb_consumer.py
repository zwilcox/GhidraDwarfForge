"""Process isolation and retained commands for the pinned ELF LLDB consumers."""
import json
import os
import shlex
import signal
import subprocess
from qemu_socket import QemuSocket


def versions(debugger, target):
    version = subprocess.check_output([debugger, '--version'], text=True).strip()
    assert version == 'lldb version 18.1.3', version
    assert target in ('x86_64', 'aarch64')
    transport = subprocess.check_output(['qemu-aarch64-static', '--version'], text=True).splitlines()[0] \
        if target == 'aarch64' else 'native Linux'
    return {'debugger': version, 'transport': transport}


def run(original, symbols, output, debugger, target, before, after, environment,
        stop_at_entry=False, separate_symbol_module=False, qemu_cpu=None,
        setup=()):
    """Run commands at fresh CLI boundaries; callers validate their JSON result."""
    output.mkdir()
    commands = [*setup, 'target create ' + shlex.quote(str(original))]
    if symbols is not None:
        commands.append('target modules add ' + shlex.quote(str(symbols)) if separate_symbol_module else
            'target symbols add --shlib ' + shlex.quote(str(original)) + ' ' + shlex.quote(str(symbols)))
    else:
        assert not separate_symbol_module
    commands.extend(before)
    qemu = None
    try:
        if target == 'aarch64':
            cpu = ['-cpu', qemu_cpu] if qemu_cpu is not None else []
            qemu = QemuSocket(['qemu-aarch64-static', *cpu, '-L', '/usr/aarch64-linux-gnu'], [original],
                output / 'qemu.log')
            (output / 'qemu-command.json').write_text(json.dumps(qemu.command, indent=4) + '\n')
            commands.append('process connect --plugin gdb-remote ' + qemu.lldb_url())
            if not stop_at_entry:
                commands.append('continue')
        else:
            assert target == 'x86_64'
            commands.extend(['settings set target.disable-aslr false',
                'process launch --stop-at-entry' if stop_at_entry else 'run'])
        commands.extend(after)
        command = [debugger, '--no-lldbinit', '--batch']
        for item in commands:
            command.extend(['-o', item])
        # These fixtures supply their own symbols and local discovery roots.
        environment = dict(environment, DEBUGINFOD_URLS='')
        (output / 'command.json').write_text(json.dumps(command, indent=4) + '\n')
        (output / 'environment.json').write_text(json.dumps(environment, indent=4) + '\n')
        with (output / 'lldb.log').open('w') as log:
            process = subprocess.Popen(command, cwd=output, stdout=log, stderr=subprocess.STDOUT,
                env=dict(os.environ, **environment), start_new_session=True)
            try:
                status = process.wait(timeout=120)
            finally:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
        transcript = (output / 'lldb.log').read_text()
        assert status == 0 and 'Traceback' not in transcript, transcript[-5000:]
        assert not any(line.startswith(('error:', 'warning:')) for line in transcript.splitlines()), transcript[-5000:]
        if qemu is not None:
            assert qemu.wait(timeout=5) == 0
        return transcript
    finally:
        if qemu is not None:
            qemu.close()
