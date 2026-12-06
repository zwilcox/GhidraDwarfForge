#!/usr/bin/env python3
"""Ensure the nativeapi boundary check rejects a dependent package and a removed or changed member."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

script = Path(__file__).with_name('nativeapi-boundary.py')
java_home = os.environ.get('JAVA_HOME')
javac = str(Path(java_home) / 'bin/javac') if java_home else shutil.which('javac')

API = '''package ghidradwarfforge.nativeapi;
public final class Api {
    public static final long CODE = %s;
    public record Item(String name) {
    }
    public static Item item(String name) {
        return new Item(name);
    }
%s}
'''
EXTRA = '''    public static int retained() {
        return 1;
    }
'''


def build(root, api, files=()):
    source, classes = root / 'src', root / 'classes'
    shutil.rmtree(source, ignore_errors=True)
    shutil.rmtree(classes, ignore_errors=True)
    (source / 'ghidradwarfforge/nativeapi').mkdir(parents=True)
    (source / 'ghidradwarfforge/nativeapi/Api.java').write_text(api)
    (source / 'ghidradwarfforge/nativeapi/Hidden.java').write_text(
        'package ghidradwarfforge.nativeapi;\nfinal class Hidden {\n    public int ignored() { return 0; }\n}\n')
    (source / 'ghidradwarfforge/core').mkdir(parents=True)
    (source / 'ghidradwarfforge/core/Core.java').write_text(
        'package ghidradwarfforge.core;\npublic final class Core {\n    public static int value() { return 2; }\n}\n')
    for name, text in files:
        (source / name).write_text(text)
    subprocess.run([javac, '-d', str(classes), *map(str, sorted(source.rglob('*.java')))], check=True)
    return classes


def run(classes, baseline, success, expected, *extra):
    result = subprocess.run([sys.executable, '-B', str(script), '--classes', str(classes),
        '--baseline', str(baseline), *extra], capture_output=True, text=True, check=False)
    assert (result.returncode == 0) == success, result
    assert expected in result.stdout + result.stderr, result
    return result


with tempfile.TemporaryDirectory(prefix='forge-nativeapi-boundary-') as temporary:
    root = Path(temporary)
    baseline = root / 'api.txt'
    classes = build(root, API % ('28L', EXTRA))
    run(classes, baseline, True, 'nativeapi-baseline=', '--write-baseline', 'test baseline')
    text = baseline.read_text()
    assert text.startswith('# test baseline\n') and 'Hidden' not in text and 'Api$Item' in text, text
    assert 'public static final long CODE = 28l;' in text, text
    run(classes, baseline, True, 'nativeapi-boundary=PASS baseline=')

    # An additive public member is compatible.
    added = build(root, API % ('28L', EXTRA + '    public static int added() {\n        return 3;\n    }\n'))
    run(added, baseline, True, 'added=1')

    # An internal package that refers to nativeapi recreates the cycle.
    leak = ('ghidradwarfforge/core/Leak.java', 'package ghidradwarfforge.core;\npublic final class Leak {\n'
        '    public static Object item() { return ghidradwarfforge.nativeapi.Api.item("x"); }\n}\n')
    leaking = build(root, API % ('28L', EXTRA), [leak])
    run(leaking, baseline, False, 'ghidradwarfforge.core depends on ghidradwarfforge.nativeapi')

    # Removing a public member, or changing a constant, breaks existing clients.
    removed = build(root, API % ('28L', ''))
    run(removed, baseline, False, 'removed or changed public API: public final class ghidradwarfforge.nativeapi.Api :: '
        'public static int retained();')
    changed = build(root, API % ('29L', EXTRA))
    run(changed, baseline, False, 'public static final long CODE = 28l;')
print('nativeapi-boundary-smoke=PASS checks=7')
