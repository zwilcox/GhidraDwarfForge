#!/usr/bin/env python3
"""Keep the nativeapi compatibility package outside every package dependency cycle.

Only nativeapi may refer to nativeapi: the facade converts to the internal model,
target and request types, so no internal package can depend on it. Its public
types and members must also remain a superset of the reviewed release baseline,
so existing Java clients keep linking.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

PACKAGE = 'ghidradwarfforge.nativeapi'
SEPARATOR = ' :: '


def tool(name, java_home):
    if java_home:
        candidate = Path(java_home) / 'bin' / name
        if candidate.is_file():
            return str(candidate)
    found = shutil.which(name)
    if not found:
        raise SystemExit(f'nativeapi-boundary=FAIL missing JDK tool {name}')
    return found


def dependents(classes, jdeps):
    """Packages in the class tree that refer to nativeapi, excluding nativeapi itself."""
    output = subprocess.run([jdeps, '-verbose:package', '--ignore-missing-deps', '-filter:none', str(classes)],
        check=True, capture_output=True, text=True).stdout
    found = set()
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1] == '->' and fields[2] == PACKAGE and fields[0] != PACKAGE:
            found.add(fields[0])
    if not any(len(line.split()) >= 3 and line.split()[1] == '->' for line in output.splitlines()):
        raise SystemExit('nativeapi-boundary=FAIL jdeps reported no package dependencies')
    return sorted(found)


def public_api(classes, javap):
    """Lines of the form '<public type>' and '<public type> :: <public member>' for every nativeapi class."""
    root = Path(classes) / PACKAGE.replace('.', '/')
    names = sorted(str(path.relative_to(classes).with_suffix('')).replace(os.sep, '.')
        for path in root.glob('*.class'))
    if not names:
        raise SystemExit(f'nativeapi-boundary=FAIL no {PACKAGE} classes under {classes}')
    output = subprocess.run([javap, '-public', '-constants', '-cp', str(classes), *names],
        check=True, capture_output=True, text=True).stdout
    return parse(output)


def parse(output):
    api, current = set(), None
    for line in output.splitlines():
        if line.startswith('Compiled from') or not line.strip():
            continue
        if line.endswith('{') and not line.startswith(' '):
            # javap lists package-private types whose public members it omits; they are not API.
            current = line[:-1].strip() if line.startswith('public ') else None
            if current:
                api.add(current)
        elif line == '}':
            current = None
        elif current and line.startswith('  '):
            api.add(current + SEPARATOR + line.strip())
    return api


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--classes', type=Path, required=True, help='compiled production classes')
    parser.add_argument('--baseline', type=Path, required=True, help='reviewed public API listing')
    parser.add_argument('--java-home', default=os.environ.get('JAVA_HOME'))
    parser.add_argument('--write-baseline', metavar='HEADER',
        help='replace the baseline with the API of --classes, preceded by this provenance comment')
    args = parser.parse_args()
    javap = tool('javap', args.java_home)
    api = public_api(args.classes, javap)
    if args.write_baseline is not None:
        header = ''.join('# ' + line + '\n' for line in args.write_baseline.splitlines())
        args.baseline.write_text(header + ''.join(line + '\n' for line in sorted(api)))
        print(f'nativeapi-baseline={len(api)} lines')
        return 0
    failures = []
    for package in dependents(args.classes, tool('jdeps', args.java_home)):
        failures.append(f'{package} depends on {PACKAGE}; use the internal model, target and request types')
    baseline = {line for line in args.baseline.read_text().splitlines() if line and not line.startswith('#')}
    for line in sorted(baseline - api):
        failures.append('removed or changed public API: ' + line)
    for failure in failures:
        print('nativeapi-boundary: ' + failure, file=sys.stderr)
    added = len(api - baseline)
    print(f'nativeapi-boundary={"FAIL" if failures else "PASS"} baseline={len(baseline)} added={added}')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
