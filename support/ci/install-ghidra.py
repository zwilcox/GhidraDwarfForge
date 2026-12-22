#!/usr/bin/env python3
"""Install the CI-pinned Ghidra SDK from the runner's archive cache."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile


def verify(archive, expected):
    with archive.open('rb') as stream:
        actual = hashlib.file_digest(stream, 'sha256').hexdigest()
    if actual != expected:
        raise ValueError(f'Ghidra SHA-256 mismatch for {archive.name}: {actual}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-only', action='store_true', help='print the verified archive path for isolated installations')
    args = parser.parse_args()
    root = Path(os.environ['RUNNER_TEMP'])
    download = root / 'ghidra-download'
    destination = root / 'ghidra'
    archive = download / os.environ['GHIDRA_ARCHIVE']
    expected = os.environ['GHIDRA_ARCHIVE_SHA256']
    download.mkdir(parents=True, exist_ok=True)
    if archive.exists():
        verify(archive, expected)
    else:
        with tempfile.TemporaryDirectory(dir=download) as temporary:
            candidate = Path(temporary) / archive.name
            subprocess.run(['curl', '-fL', '--retry', '3', os.environ['GHIDRA_DOWNLOAD_URL'],
                '-o', str(candidate)], check=True)
            verify(candidate, expected)
            candidate.replace(archive)

    if args.archive_only:
        print(archive)
        return
    destination.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as sdk:
        # The archive's single top-level folder names the release, as the workflow's pin does.
        roots = {name.split('/', 1)[0] for name in sdk.namelist()}
        if len(roots) != 1:
            raise ValueError('Ghidra archive must hold one top-level folder')
        if os.name == 'nt':
            sdk.extractall(destination)
    if os.name != 'nt':
        # Ghidra's launchers and native helper programs need the ZIP's Unix modes.
        subprocess.run(['unzip', '-oq', str(archive), '-d', str(destination)], check=True)
    install = destination / roots.pop()
    if not (install / 'support' / 'analyzeHeadless').is_file():
        raise ValueError('Ghidra archive is missing the headless launcher')
    with Path(os.environ['GITHUB_ENV']).open('a', encoding='utf-8') as output:
        print(f'GHIDRA_INSTALL_DIR={install}', file=output)


if __name__ == '__main__':
    main()
