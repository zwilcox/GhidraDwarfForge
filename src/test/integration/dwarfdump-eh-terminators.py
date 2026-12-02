#!/usr/bin/env python3
"""Check GNU frame terminators independently of legacy IRIX debug-frame lengths."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

source = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('elf_fixture', source / 'dwarfdump-extended-programs.py')
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)


def framed(wide, order, name, payload):
    return with_sections(wide, order, {name: payload})


def with_sections(wide, order, sections):
    data = fixtures.fixture(wide, order)
    word = 'Q' if wide else 'I'
    fmt = order + ('II4QII2Q' if wide else '10I')
    size = struct.calcsize(fmt)
    shoff = struct.unpack_from(order + word, data, 40 if wide else 32)[0]
    rows = [list(struct.unpack_from(fmt, data, shoff + index * size)) for index in range(5)]
    names = data[rows[4][4]:rows[4][4] + rows[4][5]]
    existing = {names[row[0]:].split(b'\0', 1)[0].decode(): row for row in rows}
    for name, payload in sections.items():
        if name in existing:
            existing[name][4:6] = [len(data), len(payload)]
        else:
            rows.append([len(names), 1, 0, 0, len(data), len(payload), 0, 0, 1, 0])
            names += name.encode() + b'\0'
        data.extend(payload)
    rows[4][4:6] = [len(data), len(names)]
    data.extend(names)
    data.extend(b'\0' * (-len(data) % 8))
    struct.pack_into(order + word, data, 40 if wide else 32, len(data))
    struct.pack_into(order + 'H', data, 60 if wide else 48, len(rows))
    for row in rows:
        data.extend(struct.pack(fmt, *row))
    return data


def entries(wide, order, instructions=b'', *, version=1, segment_size=0):
    pack = lambda fmt, *values: struct.pack(order + fmt, *values)
    # GNU CIE followed by an FDE covering the fixture's four text bytes.
    if version == 4:
        cie = pack('I', 0) + bytes([4, 0, 8 if wide else 4, segment_size, 1, 0x7c, 31, 0])
    else:
        assert version == 1 and segment_size == 0
        cie = pack('I', 0) + bytes([1, 0, 1, 0x7c, 31, 0x0d, 29, 0])
    cie = pack('I', len(cie)) + cie
    fde = pack('I' + ('QQ' if wide else 'II'), len(cie) + 4, 0x1000, 4) + instructions
    return cie + pack('I', len(fde)) + fde


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('tool', type=Path)
    args = parser.parse_args()
    root = source.parents[2] / 'build/test-results/dwarfdump-eh-terminators'
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='run.', dir=root))
    summary = {'positives': [], 'negatives': []}
    tool = args.tool.resolve(strict=True)
    inputs = [tool, Path(__file__).resolve(), source / 'dwarfdump-extended-programs.py',
        source / 'check-dwarfdump.py', tool.parent.parent / 'BUILD-METADATA.json',
        tool.parent.parent / 'SHA256SUMS']
    protected = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}

    def check(label, data, positive):
        path = work / (label + '.elf')
        path.write_bytes(data)
        log = work / (label + '.log')
        run = subprocess.run([sys.executable, source / 'check-dwarfdump.py', path, log,
            '--tool', tool], capture_output=True, text=True, timeout=30)
        (work / (label + '.runner.log')).write_text(run.stdout + run.stderr)
        metadata = json.loads(Path(str(log) + '.check.json').read_text())
        assert (run.returncode == 0 and metadata['status'] == 'PASS') == positive, (label, run.stdout, run.stderr)
        if not positive:
            assert metadata['status'] == 'FAILED' and metadata['exit_status'] == 1 and not log.read_bytes()
            diagnostic = Path(str(log) + '.stderr').read_text().lower()
            assert any(marker in diagnostic for marker in ('end of', 'unexpected', 'offset', 'irix frame', 'eof')), label
        assert path.read_bytes() == data, label
        summary['positives' if positive else 'negatives'].append(label)

    for wide in (False, True):
        for order in ('<', '>'):
            label = ('elf64' if wide else 'elf32') + ('-le' if order == '<' else '-be')
            for kind, payload in [('empty', bytes(4)), ('padded', bytes(8)),
                    ('entries', entries(wide, order) + bytes(4)),
                    ('stop-before-unused-tail', bytes(4) + b'ignored-after-terminator')]:
                data = framed(wide, order, '.eh_frame', payload)
                check(label + '-' + kind, data, True)
            for count in (1, 2, 3):
                check(label + '-short-' + str(count), framed(wide, order, '.eh_frame', bytes(count)), False)
                check(label + '-short-tail-' + str(count),
                    framed(wide, order, '.eh_frame', entries(wide, order) + bytes(count)), False)
            for kind, payload in [('nonzero', struct.pack(order + 'I', 8)),
                    ('extended', bytes([255]) * 4), ('truncated-entry', entries(wide, order)[:-1])]:
                check(label + '-' + kind, framed(wide, order, '.eh_frame', payload), False)
    # A four-byte prefix cannot introduce an IRIX eight-byte .debug_frame length.
    check('irix-short-debug-frame', framed(True, '>', '.debug_frame', bytes(4)), False)
    # Preserve the historical unmarked eight-byte IRIX .debug_frame format.
    cie = bytes([255]) * 8 + bytes([1, 0, 1, 0x7c, 31, 0x0d, 29, 0])
    cie = struct.pack('>Q', len(cie)) + cie
    fde = struct.pack('>QQQ', 0, 0x1000, 4)
    irix = framed(True, '>', '.debug_frame', cie + struct.pack('>Q', len(fde)) + fde)
    check('irix-valid-debug-frame', irix, True)
    assert protected == {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs}
    summary['status'] = 'PASS'
    summary['tools'] = protected
    (work / 'result.json').write_text(json.dumps(summary, indent=4) + '\n')
    print('dwarfdump-eh-terminators=PASS', work)


if __name__ == '__main__':
    main()
