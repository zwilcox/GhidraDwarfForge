#!/usr/bin/env python3
"""Check that each launcher selects one SDK runtime JAR per dependency."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('shell', choices=('bash', 'pwsh'))
    args = parser.parse_args()
    support = Path(__file__).resolve().parents[3] / 'support'
    with tempfile.TemporaryDirectory(prefix='forge sdk [λ] ') as directory:
        root = Path(directory).resolve()
        sdk = root / 'ghidra'
        module = root / 'extension'
        jar = module / 'lib/GhidraDwarfForge.jar'
        jna = sdk / 'Ghidra/Framework/Pty/lib/jna-5.15.1.jar'
        gson = sdk / 'Ghidra/Framework/Generic/lib/gson-2.14.jar'
        for path in (jar, jna, gson):
            path.parent.mkdir(parents=True)
            path.touch()
        for extra in ('jna-5.15.1-sources.jar', 'jna-5.15.1-javadoc.jar', 'jna-platform-5.15.1.jar'):
            (jna.parent / extra).touch()
        (jna.parent / 'jna-4.0.jar').mkdir()
        (gson.parent / 'jna-4.0.jar').touch()
        env = dict(os.environ, FORGE_TEST_SDK=str(sdk), FORGE_TEST_MODULE=str(module))
        if args.shell == 'bash':
            java = root / 'print-classpath'
            java.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$2"\n', encoding='utf-8')
            java.chmod(0o755)
            common = [f'--java={java}', f'--ghidra-dir={sdk}', f'--extension-dir={module}']
            commands = [[support / 'ghidra-dwarf-forge-report', '--report=fixture.json', *common],
                        [support / 'ghidra-dwarf-forge-recover-export', '--inventory=fixture.properties', *common]]
        else:
            env['FORGE_TEST_RUNTIME'] = str(support / 'forge-java-runtime.ps1')
            commands = [['pwsh', '-NoProfile', '-NonInteractive', '-Command', '''
                $ErrorActionPreference = 'Stop'
                [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
                . $env:FORGE_TEST_RUNTIME
                Get-ForgeClasspath $env:FORGE_TEST_SDK $env:FORGE_TEST_MODULE
            ''']]

        def check(error=None):
            for command in commands:
                run = subprocess.run(command, env=env, text=True, encoding='utf-8', capture_output=True, timeout=30)
                if error is None:
                    assert run.returncode == 0, run.stderr
                    assert run.stdout.splitlines() == [os.pathsep.join(map(str, (jar, jna, gson)))], run.stdout
                else:
                    assert run.returncode != 0 and not run.stdout.strip(), (run.returncode, run.stdout)
                    assert error.lower() in run.stderr.lower(), run.stderr
                    if args.shell == 'bash':
                        assert run.returncode == 64, run.returncode

        check()
        for runtime, name in ((jna, 'jna'), (gson, 'gson')):
            alternate = runtime.with_name(name + '-0.9.jar')
            alternate.touch()
            check('multiple installed ' + name)
            alternate.unlink()
            runtime.unlink()
            check('missing installed ' + name)
            runtime.touch()
        check()
        print('launcher-classpath=PASS ' + args.shell)


if __name__ == '__main__':
    main()
