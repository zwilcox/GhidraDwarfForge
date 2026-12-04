#!/usr/bin/env python3
"""Measure the installed analyzer during the existing native-host export comparison."""
import argparse
import os
from pathlib import Path
import re
import subprocess

from integration_coverage import Collection, digest, save


HERE = Path(__file__).resolve().parent


def build_id(path):
    notes = subprocess.check_output(['readelf', '-n', path], text=True)
    ids = set(re.findall(r'^\s*Build ID:\s*([0-9a-f]+)\s*$', notes, re.MULTILINE))
    if len(ids) != 1:
        raise ValueError(f'expected one build ID in {path}')
    return ids.pop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, required=True,
        help='x86-64 reference directory containing semantic.exec.stripped')
    parser.add_argument('--results', type=Path, required=True)
    args = parser.parse_args()
    ghidra = args.ghidra.resolve(strict=True)
    fixture = args.fixture.resolve(strict=True)
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    original = fixture / 'semantic.exec.stripped'
    before = digest(original)
    expected_id = build_id(original)
    jar = ghidra / 'Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar'
    environment = os.environ.copy()
    if os.name == 'nt':
        layer = 'windows'
        artifacts = results / 'work'
        command = ['pwsh', '-NoLogo', '-NoProfile', '-File', HERE / 'windows-headless-export.ps1',
            '-GhidraDirectory', ghidra, '-LinuxReferenceDirectory', fixture, '-Results', results]
    else:
        layer = 'headless'
        artifacts = fixture
        command = ['bash', HERE / 'headless-symbol-export.sh', ghidra, 'x86_64']
        environment.update(FORGE_SYMBOL_FIXTURES=str(fixture.parent), FORGE_SYMBOL_RESULTS=str(results),
            FIXTURE_ROLE='exec', GHIDRA_GDB_LOADER='1')
    collection = Collection('host-elf-export', jar, layer)
    with collection.jvm_option('export') as option:
        if option:
            # Both pinned analyzeHeadless launchers forward this variable to the analyzer JVM.
            # The Windows batch launcher and the POSIX launcher split the JVM argument list.
            if any(re.search(r'[\s"&|<>^()%!$\x60]', str(path)) for path in (collection.agent, collection.root)):
                raise ValueError('the headless coverage tool and output paths must be plain launcher arguments')
            environment['GHIDRA_HEADLESS_JAVA_OPTIONS'] = ' '.join(filter(None, (
                environment.get('GHIDRA_HEADLESS_JAVA_OPTIONS'), option)))
        subprocess.run(command, env=environment, check=True, timeout=600)
        sidecar = artifacts / 'semantic.exec.ghidra-forge.dbg'
        source = Path(str(sidecar) + '.c')
        after = digest(artifacts / original.name)
        actual_id = build_id(sidecar)
        if digest(original) != before or after != before or actual_id != expected_id:
            raise ValueError('host export changed the input or its build identity')
        if source.stat().st_size == 0:
            raise ValueError('host export produced an empty source file')
        evidence = {'status': 'PASS_HOST_ELF_EXPORT', 'inputSha256': before, 'afterSha256': after,
            'inputBuildId': expected_id, 'sidecarBuildId': actual_id, 'sidecarSha256': digest(sidecar),
            'sourceSha256': digest(source)}
    receipt = results / 'host-export.json'
    save(receipt, evidence)
    collection.finish(receipt)


if __name__ == '__main__':
    main()
