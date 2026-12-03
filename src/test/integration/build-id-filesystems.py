#!/usr/bin/env python3
"""Exercise build-ID publication as an ordinary user on a real, pre-mounted Linux filesystem."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import struct
import subprocess
import tempfile


ZFS_ARCHIVE = 0x800000000
ZFS_HIDDEN = 0x200000000


@contextmanager
def zfs_dos_flags(path, flags):
    # OpenZFS GETDOSFLAGS/SETDOSFLAGS expose attributes outside the generic Linux ioctls.
    with path.open('rb') as stream:
        saved = fcntl.ioctl(stream, 0x80088301, bytes(8))
        assert struct.unpack('=Q', saved) == (ZFS_ARCHIVE,)
        policy = struct.pack('=Q', flags)
        fcntl.ioctl(stream, 0x40088302, policy)
        try:
            yield
            assert fcntl.ioctl(stream, 0x80088301, bytes(8)) == policy
        finally:
            fcntl.ioctl(stream, 0x40088302, saved)


def digest(path):
    with Path(path).open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def metadata(path):
    facts = path.stat()
    return (stat.S_IMODE(facts.st_mode), facts.st_uid, facts.st_gid, facts.st_mtime_ns,
        {name: os.getxattr(path, name) for name in os.listxattr(path)})


def read_config(path):
    config = json.loads(path.read_text())
    config['files'] = {role: path.parent / filename for role, filename in config['files'].items()}
    return config


def stage(config, directory):
    directory.mkdir()
    files = {}
    for role, source in config['files'].items():
        path = directory / role / Path(source).name
        path.parent.mkdir()
        shutil.copyfile(source, path)
        os.chmod(path, 0o750 if role == 'original' else 0o640)
        os.setxattr(path, 'user.forge-build-id-test', b'filesystem-profile')
        subprocess.run(['setfacl', '-m', 'u:65534:r--', path], check=True)
        files[role] = str(path)
    return files


def check_consumer(original, root, installed, symbol):
    expected = repr(installed['source'])
    address = repr('&' + symbol)
    command = ['gdb', '-nx', '-q', '-batch']
    for item in ['set debuginfod enabled off', 'set auto-solib-add off', 'set debug-file-directory ' + str(root),
            'file ' + json.dumps(str(original)), 'list ' + symbol,
            f'python line = gdb.find_pc_line(int(gdb.parse_and_eval({address})))',
            f'python assert line.symtab.fullname() == {expected}; print("FORGE_SOURCE_FOUND")']:
        command += ['-ex', item]
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45)
    assert result.returncode == 0 and 'FORGE_SOURCE_FOUND' in result.stdout and 'Error' not in result.stdout, result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('updated', type=Path)
    parser.add_argument('mount', type=Path)
    parser.add_argument('--filesystem', required=True, choices=('ext4', 'xfs', 'btrfs', 'zfs'))
    parser.add_argument('--input-root', type=Path)
    launcher = parser.add_mutually_exclusive_group(required=True)
    launcher.add_argument('--classpath')
    launcher.add_argument('--ghidra', type=Path, help='run the installed build-ID launcher in this SDK')
    parser.add_argument('--java', default='java')
    parser.add_argument('--symbol', required=True)
    args = parser.parse_args()
    assert os.geteuid() != 0, 'run the installation and debugger as an ordinary user'
    actual = subprocess.check_output(['findmnt', '-no', 'FSTYPE', '-T', args.mount], text=True).strip()
    assert actual == args.filesystem, (args.mount, actual, args.filesystem)
    config, updated = map(read_config, (args.config, args.updated))
    if args.ghidra:
        extension = args.ghidra.resolve(strict=True) / 'Ghidra/Extensions/GhidraDwarfForge'
        helper = str((extension / 'lib/GhidraDwarfForge.jar').resolve(strict=True))
    else:
        helper = config['tools']['helper']
    machine = {'x86_64': 'x64', 'aarch64': 'aarch64'}[platform.machine()]
    with (tempfile.TemporaryDirectory(dir=args.mount) as temporary,
            tempfile.TemporaryDirectory(dir=args.input_root or args.mount) as inputs):
        work = Path(temporary)
        root = work / 'debug'
        root.mkdir()
        files = stage(config, Path(inputs) / 'first')
        replacement = stage(updated, Path(inputs) / 'second')
        selected = [Path(p) for group in (files, replacement) for p in group.values()]
        before = {p: (digest(p), metadata(p)) for p in selected}
        assert digest(files['original']) == digest(replacement['original'])
        assert digest(files['sidecar']) != digest(replacement['sidecar'])
        request = work / 'request.json'

        def run(action, expected, group=None):
            body = {'schema': 'forge-build-id-request-v1', 'action': action, 'root': str(root)}
            if group is None:
                body['buildId'] = config['buildId']
            else:
                body.update(files=group, tools={'helper': helper})
            request.write_text(json.dumps(body))
            if args.ghidra:
                command = ['bash', extension / 'support/ghidra-dwarf-forge-build-id',
                    f'--ghidra-dir={args.ghidra}', f'--request={request}', f'--request-sha256={digest(request)}']
            else:
                command = [args.java, '--enable-native-access=ALL-UNNAMED', '-cp', args.classpath,
                    'ghidradwarfforge.output.BuildIdHelper', '--request', request, '--request-sha256', digest(request)]
            proc = subprocess.run(command, text=True, capture_output=True, timeout=240)
            assert proc.stdout, proc.stderr
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            assert result['outcome'] == expected and result['exitCode'] == proc.returncode, result
            if expected != 'FAILED':
                assert result['host'] == f'linux-{machine}-{args.filesystem}-build-id-visible-metadata-v1', result
                assert result['buildId'] == config['buildId'] and not result['modifiesOriginal']
            return result

        # A refused input must not create a registry, even on an admitted filesystem.
        source = Path(files['source'])
        subprocess.run(['chattr', '+d', source], check=True)
        try:
            result = run('install', 'FAILED', files)
            assert 'inode' in result['error'] and not list(root.iterdir()), result
        finally:
            subprocess.run(['chattr', '-d', source], check=True)
        if subprocess.check_output(['findmnt', '-no', 'FSTYPE', '-T', source], text=True).strip() == 'zfs':
            for flags in (ZFS_ARCHIVE | ZFS_HIDDEN, 0):
                with zfs_dos_flags(source, flags):
                    result = run('install', 'FAILED', files)
                    assert 'ZFS inode DOS flags' in result['error'] and not list(root.iterdir()), result
        first = run('install', 'INSTALLED', files)
        assert run('install', 'ALREADY_INSTALLED', files)['source'] == first['source']
        registration = Path(first['registration'])
        assert metadata(registration) == metadata(Path(files['sidecar']))
        original_registration = digest(registration)
        if args.filesystem == 'zfs':
            with zfs_dos_flags(registration, ZFS_ARCHIVE | ZFS_HIDDEN):
                refused = run('update', 'FAILED', replacement)
                assert 'ZFS inode DOS flags' in refused['error'], refused
                assert digest(registration) == original_registration and Path(first['source']).is_file()
        # GDB prefers embedded compiler DWARF to any separate debug file.
        # Discover by build ID using an isolated copy with only that DWARF removed.
        consumer = work / 'consumer'
        subprocess.run(['objcopy', '--strip-debug', files['original'], consumer], check=True)
        check_consumer(consumer, root, first, args.symbol)
        second = run('update', 'UPDATED', replacement)
        assert second['registration'] == str(registration) and second['source'] != first['source']
        assert digest(registration) != original_registration
        assert metadata(registration) == metadata(Path(files['sidecar']))
        assert Path(first['source']).is_file() and metadata(Path(second['source'])) == metadata(Path(replacement['source']))
        check_consumer(consumer, root, second, args.symbol)
        run('remove', 'REMOVED')
        assert not registration.exists()
        assert before == {p: (digest(p), metadata(p)) for p in selected}
    print(f'build-id-filesystem=PASS fs={actual} input-root={args.input_root or args.mount}')


if __name__ == '__main__':
    main()
