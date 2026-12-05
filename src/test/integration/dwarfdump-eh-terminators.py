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


def with_sections(wide, order, sections, *, rename=None, flags=None):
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
            row = [len(names), 1, 0, 0, len(data), len(payload), 0, 0, 1, 0]
            rows.append(row)
            existing[name] = row
            names += name.encode() + b'\0'
        data.extend(payload)
    for name, new_name in (rename or {}).items():
        existing[name][0] = len(names)
        names += new_name.encode() + b'\0'
    for name, value in (flags or {}).items():
        existing[name][2] = value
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
        cie = pack('I', 0) + bytes([1, 0, 1, 0x7c, 31, 0x0c, 29, 0])
    cie = pack('I', len(cie)) + cie
    fde = pack('I' + ('QQ' if wide else 'II'), len(cie) + 4, 0x1000, 4) + instructions
    return cie + pack('I', len(fde)) + fde


def debug_frame_pairs(wide, order, offset64, second_target_delta=0):
    """Two CIE/FDE pairs at distinct PCs. Each FDE uses its own CIE's rule."""
    width = 8 if wide else 4
    addr = 'Q' if wide else 'I'
    offset = 'Q' if offset64 else 'I'
    id_size = struct.calcsize(offset)
    prefix_size = 12 if offset64 else 4

    def entry(body):
        body += bytes(-(prefix_size + len(body)) % width)  # DW_CFA_nop padding
        length = struct.pack(order + offset, len(body))
        return (b'\xff' * 4 if offset64 else b'') + length + body

    data = b''
    for i in range(2):
        cie_at = len(data)
        # DWARF4, absolute addresses, CFA register 7 with offset 8 or 16.
        cie = b'\xff' * id_size + bytes([4, 0, width, 0, 1, 0x78, 16, 0x0c, 7, 8 * (i + 1)])
        data += entry(cie)
        target = cie_at if i == 0 else cie_at + second_target_delta
        fde = struct.pack(order + offset + addr * 2, target, 0x1000 + 2 * i, 2)
        data += entry(fde + bytes([0x41, 0x0e, 24]))
    return data


def extended_eh(wide, order, id_bytes, fde_ops, version=1, *, ordinary_cie=False):
    width = 8 if wide else 4
    identity = 'Q' if id_bytes == 8 else 'I'

    def entry(body, extended=True):
        header = 12 if extended else 4
        body += bytes(-(header + len(body)) % width)
        length = struct.pack(order + 'IQ', 0xffffffff, len(body)) if extended else struct.pack(order + 'I', len(body))
        return length + body

    cie = entry(bytes(4 if ordinary_cie else id_bytes) + bytes([version]) + b'zR\0' +
        (bytes([width, 0]) if version == 4 else b'') +
        bytes([1, 0x7c, 8, 1, 0x1b, 0x0c, 7, 8]), not ordinary_cie)
    cie_pointer = len(cie) + 12
    return cie + entry(struct.pack(order + identity + 'iI', cie_pointer,
        0x1000 - cie_pointer - id_bytes, 127 if ordinary_cie else 4) + bytes([0]) + fde_ops)


def augmented_entries(wide, order, lsda=True, *, markers=None, fde_ops=bytes([0x41, 0x0e, 16])):
    """A personality routine, an optional LSDA and a PC-relative signed FDE."""
    width = 8 if wide else 4

    def entry(body):
        body += bytes(-(4 + len(body)) % width)
        return struct.pack(order + 'I', len(body)) + body

    # P is an absolute 32-bit personality, R is a PC-relative 32-bit FDE.
    # The marker fixtures use an absolute LSDA so LLVM can decode their rows.
    # The unmarked fixtures exercise the function-relative LSDA in GNU readelf.
    lsda_encoding = 0x02 if markers is not None else 0x42
    augmentation = (markers if markers is not None else (b'zPLRS' if lsda else b'zPRS')) + b'\0'
    extra = bytes([3]) + struct.pack(order + 'I', 0x1000) + (bytes([lsda_encoding]) if lsda else b'') + bytes([0x1b])
    cie = entry(bytes(4) + bytes([3]) + augmentation + bytes([1, 0x78, 16, len(extra)]) + extra +
        bytes([0x0c, 7, 8]))
    field_at = len(cie) + 8  # The fixture maps .eh_frame at zero.
    aug = struct.pack(order + 'H', 0x1002 if markers is not None else 2) if lsda else b''
    return cie + entry(struct.pack(order + 'Iii', len(cie) + 4, 0x1000 - field_at, 4) +
        bytes([len(aug)]) + aug + fde_ops)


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
    cie = bytes([255]) * 8 + bytes([1, 0, 1, 0x7c, 31, 0x0c, 29, 0])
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
