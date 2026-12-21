#!/usr/bin/env python3
"""Build pinned, unmodified target debuggers used by register-piece acceptance."""
import argparse
import hashlib
import http.client
import json
import os
import platform
from pathlib import Path
import signal
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

VERSION = '17.1'
ARCHIVE_SHA256 = '14996f5f74c9f68f5a543fdc45bca7800207f91f92aeea6c2e791822c7c6d876'
URL = 'https://ftp.gnu.org/gnu/gdb/gdb-' + VERSION + '.tar.xz'
FALLBACK_URL = 'https://sourceware.org/pub/gdb/releases/gdb-' + VERSION + '.tar.xz'
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024


def download_archive(archive):
    """Retry transport failures across upstream hosts; publish only the pinned archive."""
    if archive.exists() or archive.is_symlink():
        raise FileExistsError(archive)
    for attempt, url in enumerate((URL, FALLBACK_URL, URL), start=1):
        with tempfile.TemporaryDirectory(prefix='gdb-download-', dir=archive.parent) as temporary:
            staged = Path(temporary) / 'source.tar.xz'
            digest = hashlib.sha256()
            size = 0
            try:
                with urllib.request.urlopen(url, timeout=60) as response, staged.open('xb') as output:
                    while block := response.read(1024 * 1024):
                        size += len(block)
                        if size > MAX_ARCHIVE_BYTES:
                            raise ValueError('GDB source archive exceeds download size bound')
                        output.write(block)
                        digest.update(block)
            except (urllib.error.URLError, TimeoutError, ConnectionError, http.client.IncompleteRead) as failure:
                print(f'GDB source download attempt {attempt}/3 failed ({url}): {failure}', flush=True)
                if attempt == 3:
                    raise
            else:
                if digest.hexdigest() != ARCHIVE_SHA256:
                    raise ValueError('GDB source archive SHA-256 does not match the pinned release')
                # Both names are on the same filesystem. link() publishes without
                # replacing a path created by another caller; cleanup removes only
                # our private staging name, including on failure or interruption.
                os.link(staged, archive)
                return url
        time.sleep(attempt * 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path, help='new scratch directory; never the system installation')
    parser.add_argument('--archive', type=Path, help='optional already downloaded, checksum-verified source')
    parser.add_argument('--jobs', type=int, default=2)
    parser.add_argument('--target-profile', choices=('mips', 'arm32', 'i386'), default='mips')
    args = parser.parse_args()
    if not 1 <= args.jobs <= 32:
        parser.error('--jobs must be between 1 and 32')
    if args.target_profile == 'i386' and (platform.system(), platform.machine()) != ('Linux', 'x86_64'):
        parser.error('i386 reference requires the selected native Linux x86-64 debugger host')
    root = args.directory.resolve()
    root.mkdir(parents=True, exist_ok=False)
    archive = args.archive.resolve(strict=True) if args.archive else root / ('gdb-' + VERSION + '.tar.xz')
    download_url = None if args.archive else download_archive(archive)
    with archive.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if digest != ARCHIVE_SHA256:
        raise ValueError('GDB source archive SHA-256 does not match the pinned release')
    with tarfile.open(archive) as source:
        source.extractall(root, filter='data')
    build = root / 'build'
    build.mkdir()
    commands = []

    def run(name, command, cwd=build):
        commands.append(dict(name=name, argv=list(map(str, command)), cwd=str(cwd)))
        (root / 'commands.json').write_text(json.dumps(commands, indent=4) + '\n')
        with (root / (name + '.log')).open('w') as output:
            process = subprocess.Popen(list(map(str, command)), cwd=cwd,
                stdout=output, stderr=subprocess.STDOUT, start_new_session=True)
            try:
                status = process.wait(timeout=1800)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait()
                raise
        if status:
            raise subprocess.CalledProcessError(status, command)

    for tool in ('gcc', 'g++', 'make', 'python3'):
        run(tool + '-version', [tool, '--version'])
    target, targets = ('arm-linux-gnueabihf', 'arm-linux-gnueabihf') if args.target_profile == 'arm32' else (
        'mips64-linux-gnu', 'mips-linux-gnu,mips64-linux-gnu')
    target_flags = [] if args.target_profile == 'i386' else ['--target=' + target, '--enable-targets=' + targets]
    run('configure', [root / ('gdb-' + VERSION) / 'configure',
        *target_flags,
        '--with-python=/usr/bin/python3', '--without-guile', '--without-debuginfod',
        '--disable-gdbtk', '--disable-tui', '--disable-werror', '--disable-binutils',
        '--disable-gas', '--disable-ld', '--disable-gprof', '--disable-gold', '--disable-sim'])
    run('make', ['make', '-j' + str(args.jobs), 'all-gdb'])
    executable = build / 'gdb/gdb'
    data = build / 'gdb/data-directory'
    run('gdb-version', [executable, '--data-directory=' + str(data), '--version'])
    run('gdb-python', [executable, '--data-directory=' + str(data), '-nx', '-q', '-batch',
        '-ex', 'python import gdb; print("FORGE_GDB_PYTHON_PASS")'])
    if 'FORGE_GDB_PYTHON_PASS' not in (root / 'gdb-python.log').read_text():
        raise RuntimeError('built GDB did not run Python; see ' + str(root / 'gdb-python.log'))
    with executable.open('rb') as stream:
        executable_sha256 = hashlib.file_digest(stream, 'sha256').hexdigest()
    (root / 'receipt.json').write_text(json.dumps(dict(version=VERSION, sourceUrl=URL, downloadUrl=download_url,
        sourceSha256=digest, executable=str(executable), executableSha256=executable_sha256,
        dataDirectory=str(data), targetProfile=args.target_profile,
        modifiedSource=False, systemInstallationChanged=False), indent=4) + '\n')
    print(args.target_profile + '-gdb-build=PASS ' + str(root), flush=True)


if __name__ == '__main__':
    main()
