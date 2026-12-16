"""Measure the installed exporter during the native Windows publication and recovery tests."""
import argparse
import os
from pathlib import Path
import re
import subprocess

from integration_coverage import Collection, save


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ghidra', required=True, type=Path)
    parser.add_argument('--tests', required=True, type=Path)
    parser.add_argument('--results', required=True, type=Path)
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('this suite requires a Windows filesystem and JVM')
    framework = args.ghidra.resolve(strict=True) / 'Ghidra'
    jar = framework / 'Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar'
    jna = framework / 'Framework/Pty/lib'
    classpath = [jar, args.tests, jna / 'jna-5.14.0.jar', jna / 'jna-platform-5.14.0.jar']
    classes = ['ghidradwarfforge.output.' + name for name in ('CompanionArtifactPublisherSmoke',
        'CompanionObservationRecoverySmoke', 'PublicationInterruptionSmoke', 'PublicationRecoveryAccessSmoke',
        'FixtureArtifactPairPublisher')]
    measured = Collection('windows-publication', jar, 'windows', test_classes=classes)
    results = args.results.resolve()
    results.mkdir(parents=True, exist_ok=True)
    java = Path(os.environ['JAVA_HOME']) / 'bin/java.exe'
    command = [java, '-Djava.io.tmpdir=' + str(results), '-cp',
        os.pathsep.join(str(path.resolve(strict=True)) for path in classpath), classes[0]]
    log = results / 'publication.log'
    with measured.session(command, 'publication-and-recovery') as invocation:
        with log.open('wb') as output:
            status = subprocess.run(invocation, stdout=output, stderr=subprocess.STDOUT, timeout=180)
        lines = log.read_text(encoding='utf-8', errors='replace').splitlines()
        if status.returncode:
            raise RuntimeError('Windows publication test failed\n' + '\n'.join(lines[-30:]))
        observations = [int(m.group(1)) for line in lines
            if (m := re.fullmatch(r'companion-observation-recovery=PASS checks=([1-9][0-9]*)', line))]
        checks = ['windows-locked-publication', 'generation-overlap-and-process-interruption',
            'companion-artifact-publisher-smoke']
        if len(observations) != 1 or any(lines.count(check + '=PASS') != 1 for check in checks):
            raise ValueError('missing Windows locked-file, interrupted recovery or publication results')
    receipt = results / 'publication.json'
    save(receipt, {'status': 'PASS_WINDOWS_PUBLICATION', 'observationChecks': observations[0], 'checks': checks})
    measured.finish(receipt)


if __name__ == '__main__':
    main()
