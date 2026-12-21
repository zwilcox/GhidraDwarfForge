#!/usr/bin/env python3
"""Compare ELF64 little-endian workload sidecars across production revisions.

For split declarators, reconstruct the only permitted row and DIE edits from
the baseline and unchanged C source. For compact DWARF 5, compare decoded rows, address
intervals and expression bytes, then account for each moved list reference.
The older compilation-directory comparison covers the original benchmark pair.
"""
from bisect import bisect_left
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def elf(data):
    require(data[:6] == b'\x7fELF\x02\x01', 'expected ELF64 little-endian workload')
    header = list(struct.unpack_from('<16sHHIQQQIHHHHHH', data))
    offset, size, count, strings_index = header[6], header[11], header[12], header[13]
    require(header[5] == header[10] == 0 and size == 64 and 0 < strings_index < count,
        'expected non-loadable sidecar with ordinary section table')
    require(offset + size * count <= len(data), 'truncated section table')
    headers = [struct.unpack_from('<IIQQQQIIQQ', data, offset + size * i) for i in range(count)]
    names_header = headers[strings_index]
    names = data[names_header[4]:names_header[4] + names_header[5]]
    sections, payloads = {}, {}
    for section in headers:
        name_offset, kind, flags, address, start, length, link, info, align, entsize = section
        require(name_offset < len(names) and b'\0' in names[name_offset:], 'bad section name')
        name = names[name_offset:names.index(b'\0', name_offset)].decode('utf-8')
        require(name not in sections, 'duplicate section ' + name)
        payload = None
        if kind != 8:  # SHT_NOBITS has no file bytes.
            require(start + length <= len(data), 'truncated section ' + name)
            payload = data[start:start + length]
        payloads[name] = payload
        sections[name] = {'metadata': [kind, flags, address, link, info, align, entsize],
            'size': length, 'sha256': digest(payload) if payload is not None else None}
    header[0] = header[0].hex()
    header[6] = '<section-table-offset>'
    return header, sections, payloads


def dies(text, directory, *, baseline):
    units = re.findall(r'^0x[0-9a-f]+: Compile Unit:.*$', text, re.M)
    require(len(units) == 1 and all(value in units[0] for value in (
        'format = DWARF32', 'version = 0x0005', 'unit_type = DW_UT_compile',
        'abbr_offset = 0x0000', 'addr_size = 0x08')), 'expected one ELF64 workload DWARF 5 CU')
    headers = list(re.finditer(r'^0x([0-9a-f]+):( +)(DW_TAG_\w+|NULL)\s*$', text, re.M))
    require(headers and headers[0][3] == 'DW_TAG_compile_unit', 'missing CU DIE')
    offsets = {int(header[1], 16): i for i, header in enumerate(headers)}
    require(len(offsets) == len(headers), 'duplicate DIE offsets')
    result = []
    for i, header in enumerate(headers):
        body = text[header.end():headers[i + 1].start() if i + 1 < len(headers) else len(text)]
        attrs = list(re.finditer(r'^\s+(DW_AT_\w+) \[(DW_FORM_\w+)\]\s+', body, re.M))
        require(not attrs or not body[:attrs[0].start()].strip(), 'unparsed attribute prefix')
        values = {}
        for j, attr in enumerate(attrs):
            value = body[attr.end():attrs[j + 1].start() if j + 1 < len(attrs) else len(body)].strip()
            name, form = attr[1], attr[2]
            require(name not in values, 'duplicate attribute ' + name)
            if form.startswith('DW_FORM_ref'):
                match = re.match(r'\((0x[0-9a-f]+)(.*)', value)
                require(match is not None and int(match[1], 16) in offsets, 'unresolved DIE reference')
                value = '(DIE#%d%s' % (offsets[int(match[1], 16)], match[2])
            values[name] = [form, value]
        require(attrs or not body.strip(), 'unparsed DIE body')
        if i == 0:
            if baseline:
                require('DW_AT_comp_dir' not in values, 'pinned baseline unexpectedly has comp_dir')
            else:
                expected = ['DW_FORM_strp', '(' + json.dumps(directory, ensure_ascii=False) + ')']
                require(values.pop('DW_AT_comp_dir', None) == expected, 'wrong/missing compilation directory')
        result.append({'depth': len(header[2]), 'tag': header[3], 'attributes': values})
    return result


def compare_decoded(old, new, directory):
    left, right = dies(old, directory, baseline=True), dies(new, directory, baseline=False)
    require(left == right, 'DWARF differs beyond the accepted compilation-directory addition')
    return len(left)


def first_abbreviation(data):
    cursor = 0

    def uleb():
        nonlocal cursor
        value, shift = 0, 0
        while True:
            require(cursor < len(data) and shift < 64, 'truncated/oversized abbreviation value')
            byte = data[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
            shift += 7

    code, tag = uleb(), uleb()
    require(code == 1 and tag == 0x11 and cursor < len(data), 'expected first CU abbreviation')
    children = data[cursor]
    cursor += 1
    require(children == 1, 'expected CU children')
    attrs = []
    while True:
        attr, form = uleb(), uleb()
        if attr == form == 0:
            break
        require(attr != 0 and form != 0 and form != 0x21, 'unexpected CU abbreviation encoding')
        attrs.append((attr, form))
    return attrs, data[cursor:]


def compare_sections(old, new, directory=None):
    old_header, old_sections, old_payloads = elf(old)
    new_header, new_sections, new_payloads = elf(new)
    require(old_header == new_header, 'ELF identity/header changed')
    require(old_sections.keys() == new_sections.keys(), 'ELF section inventory changed')
    encoding = {'.debug_info', '.debug_abbrev', '.debug_str'}
    require(encoding <= old_sections.keys(), 'missing producer sections')
    for name in old_sections:
        require(old_sections[name]['metadata'] == new_sections[name]['metadata'], 'section metadata changed: ' + name)
        if name not in encoding:
            require(old_sections[name] == new_sections[name], 'section bytes/size changed: ' + name)
    if directory is not None:
        old_attrs, old_tail = first_abbreviation(old_payloads['.debug_abbrev'])
        new_attrs, new_tail = first_abbreviation(new_payloads['.debug_abbrev'])
        addition = (0x1b, 0x0e)  # DW_AT_comp_dir, DW_FORM_strp
        require(addition not in old_attrs and new_attrs.count(addition) == 1, 'unexpected comp_dir abbreviation')
        new_attrs.remove(addition)
        require(old_attrs == new_attrs and old_tail == new_tail, 'other abbreviation bytes changed')
        added = directory.encode('utf-8') + b'\0'
        strings = new_payloads['.debug_str']
        require(strings.count(added) == 1 and strings.replace(added, b'', 1) == old_payloads['.debug_str'],
            'string table differs beyond exactly one compilation-directory string')
    return {name: row for name, row in new_sections.items() if name not in encoding}


def compact_list_offsets(name, old, new):
    readers = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'integration/dwarf_list_entries.py'))
    locations = name == '.debug_loclists'

    def lists(data):
        for start, entries in readers['section_lists'](data, 8, '<', locations=locations):
            if locations:
                entries = [(e.start, e.end, data[e.expression_at:e.following]) for e in entries]
            yield start, entries

    offsets = {}
    for (old_offset, old_entries), (new_offset, new_entries) in zip(lists(old), lists(new), strict=True):
        require(old_entries == new_entries, 'list entries or expressions changed: ' + name)
        offsets[old_offset] = new_offset
    return offsets


def remap_die_offsets(info, lines, offsets):
    # GNU readelf supplies the byte position of each attribute in .debug_info.
    # Rewrite only the four-byte DW_FORM_sec_offset operands at those positions.
    data = bytearray(info)
    sites = 0
    for line in lines:
        match = re.match(r'^\s*<([0-9a-fA-F]+)>\s+DW_AT_(ranges|location)\s*:\s*'
            r'\(sec_offset\)\s+(0x[\da-fA-F]+|0)\b', line)
        if not match:
            continue
        at, kind, value = int(match[1], 16), match[2], int(match[3], 0)
        name = '.debug_rnglists' if kind == 'ranges' else '.debug_loclists'
        require(value in offsets.get(name, {}), 'DIE references an unknown list')
        require(at + 4 <= len(data) and struct.unpack_from('<I', data, at)[0] == value,
            'readelf offset does not identify the raw DWARF32 operand')
        struct.pack_into('<I', data, at, offsets[name][value])
        sites += 1
    return bytes(data), sites


def decoded_lines(path, data):
    require(len(data) >= 12 and struct.unpack_from('<IHBB', data) == (len(data) - 4, 5, 8, 0),
        'expected one ELF64 DWARF 5 line contribution')
    prologue_end = 12 + struct.unpack_from('<I', data, 8)[0]
    require(prologue_end < len(data), 'missing line program')
    result = subprocess.run(['llvm-dwarfdump', '--debug-line', str(path)], check=True,
        capture_output=True, text=True, encoding='utf-8', timeout=300)
    require(not result.stderr, 'LLVM line-table diagnostic')
    _, marker, table = result.stdout.partition('.debug_line contents:')
    require(marker and table.count('debug_line[0x00000000]') == 1 and 'end_sequence' in table,
        'incomplete LLVM line-table dump')
    table, lengths = re.subn(r'(?m)^(\s*total_length:) 0x[0-9a-fA-F]+$', r'\1 <encoded length>', table)
    require(lengths == 1, 'unexpected number of line contributions')
    return data[4:prologue_end], table


def compact_layout(data, names):
    table = struct.unpack_from('<Q', data, 40)[0]
    headers = dict(zip(names, struct.iter_unpack('<IIQQQQIIQQ', data[table:]), strict=True))
    first = headers['.debug_info'][4]
    require(64 <= first <= table, 'invalid appended DWARF position')
    # Forge copies the whole original before appending DWARF. Only e_shoff in
    # that prefix can move when the appended sections shrink.
    prefix = data[:40] + data[48:first]
    original_offsets = {}
    appended = []
    for name, header in headers.items():
        _, kind, _, _, start, size, _, _, align, _ = header
        if start < first or kind == 8:
            original_offsets[name] = start
        else:
            appended.append((start, name, size, max(1, align)))
    position = first
    order = []
    for start, name, size, align in sorted(appended):
        require(0 <= start - position < align and not any(data[position:start]),
            'unexpected bytes or padding before ' + name)
        order.append(name)
        position = start + size
    require(table == (position + 7) // 8 * 8 and not any(data[position:table]),
        'invalid padding before the ELF section table')
    return prefix, original_offsets, order, [h[0] for h in headers.values()]


def paired_sections(old, new):
    old_header, old_sections, old_bytes = elf(old)
    new_header, new_sections, new_bytes = elf(new)
    require(old_header == new_header and list(old_sections) == list(new_sections),
        'ELF header or section inventory changed')
    require({'.debug_line', '.debug_info'} <= old_sections.keys(), 'missing workload DWARF')
    require(compact_layout(old, old_sections) == compact_layout(new, new_sections),
        'original ELF bytes, section order or name offsets changed')
    for name in old_sections:
        require(old_sections[name]['metadata'] == new_sections[name]['metadata'],
            'section metadata changed: ' + name)
        if old_bytes[name] is None:
            require(old_sections[name]['size'] == new_sections[name]['size'], 'NOBITS size changed: ' + name)
    return old_bytes, new_bytes


@contextmanager
def read_attributes(baseline):
    # The forms and offsets are ASCII. Other readelf output can include arbitrary input names.
    with tempfile.TemporaryFile(mode='w+', encoding='latin-1') as attributes:
        result = subprocess.run(['readelf', '-W', '--debug-dump=info', str(baseline)],
            stdout=attributes, stderr=subprocess.PIPE, timeout=300, check=True)
        require(not result.stderr, 'GNU readelf diagnostic')
        attributes.seek(0)
        yield attributes


def compare_compact(baseline, candidate, old, new):
    old_bytes, new_bytes = paired_sections(old, new)
    offsets = {}
    for name in old_bytes:
        if name in ('.debug_line', '.debug_rnglists', '.debug_loclists'):
            require(len(new_bytes[name]) <= len(old_bytes[name]),
                'compact encoding enlarged section: ' + name)
        if name in ('.debug_rnglists', '.debug_loclists'):
            offsets[name] = compact_list_offsets(name, old_bytes[name], new_bytes[name])
        elif name == '.debug_line':
            require(decoded_lines(baseline, old_bytes[name]) == decoded_lines(candidate, new_bytes[name]),
                'line prologue or decoded rows changed')
        elif name != '.debug_info':
            require(old_bytes[name] == new_bytes[name], 'section content changed: ' + name)
    with read_attributes(baseline) as attributes:
        expected, sites = remap_die_offsets(old_bytes['.debug_info'], attributes, offsets)
    require(expected == new_bytes['.debug_info'], 'DIE bytes changed beyond relocated list offsets')
    return {'listCounts': {name: len(entries) for name, entries in offsets.items()},
        'checkedListReferences': sites}


def split_declarations(lines, entries):
    """Only the pinned C workloads' unindented names followed by an indented parameter list."""
    changes = {}
    for index, line in enumerate(lines):
        if not line or line[0].isspace() or index + 1 == len(lines) or not lines[index + 1].lstrip().startswith('('):
            continue
        name = re.search(r'(?<![\w$])([A-Za-z_$][\w$]*)$', line)
        if name and name[1] in entries:
            require(name[1] not in changes, 'ambiguous split declaration')
            changes[name[1]] = (entries[name[1]], index + 1)
    return changes


def leb(value, signed=False):
    require(signed or value >= 0, 'negative address delta')
    result = bytearray()
    while True:
        byte, value = value & 127, value >> 7
        if value == (-1 if signed and byte & 64 else 0):
            return bytes(result) + bytes([byte])
        result.append(byte | 128)


def row_bytes(pc_delta, line_delta):
    # These two ELF64 workloads use line_base -5, line_range 14 and opcode_base 13.
    result = b''
    if not -5 <= line_delta <= 8:
        result = b'\x03' + leb(line_delta, signed=True)
        line_delta = 0
    special = 13 + line_delta + 5
    if special + 14 * pc_delta > 255:
        result += b'\x02' + leb(pc_delta)
        pc_delta = 0
    return result + bytes([special + 14 * pc_delta])


def corrected_rows(data, table, lines, changes):
    """Rebuild just the sequence prefixes from LLVM's baseline rows. Keep all other bytes."""
    rows = sorted((int(pc, 16), int(line)) for pc, line in re.findall(
        r'(?m)^0x([0-9a-fA-F]+)[ \t]+(\d+)[ \t]+.*\bis_stmt[ \t]*$', table))
    moved = {}
    for name, (entry, declaration) in changes.items():
        first = bisect_left(rows, (entry,))
        prefix = b'\x00\x09\x02' + struct.pack('<Q', entry) + b'\x04\x00'
        previous = prefix
        old_line = 1
        require(first < len(rows), 'missing baseline line sequence')
        if rows[first][0] == entry:
            old_line = rows[first][1]
            require(declaration < old_line <= len(lines) and
                re.search(r'(?<![\w$])' + re.escape(name) + r'\s*\(', lines[old_line - 1]),
                'old entry is not a body call')
            previous += row_bytes(0, old_line - 1)
            moved[name] = old_line
            first += 1
        require(first < len(rows), 'missing following token row')
        pc, line = rows[first]
        previous += row_bytes(pc - entry, line - old_line)
        replacement = prefix + row_bytes(0, declaration - 1) + row_bytes(pc - entry, line - declaration)
        require(data.count(previous) == 1, 'baseline entry bytes disagree with LLVM: ' + name)
        data = data.replace(previous, replacement, 1)
    return struct.pack('<I', len(data) - 4) + data[4:], moved


def corrected_info(attributes, data, changes, moved):
    expected = bytearray(data)
    pending = changes.copy()
    subprogram, name = False, None
    for line in attributes:
        if 'Abbrev Number:' in line:
            subprogram, name = '(DW_TAG_subprogram)' in line, None
        elif subprogram and 'DW_AT_name ' in line:
            name = line.rsplit(': ', 1)[-1].strip()
        elif name in pending and 'DW_AT_decl_line' in line:
            match = re.match(r'^\s*<([0-9a-fA-F]+)>\s+DW_AT_decl_line\s*:\s*\(data([124])\)\s+(\w+)', line)
            require(match, 'unsupported declaration operand')
            at, width, old = int(match[1], 16), int(match[2]), int(match[3], 0)
            _, new = pending.pop(name)
            require(old == moved[name] if name in moved else 0 < old < new, 'unexpected prior declaration')
            require(data[at:at + width] == old.to_bytes(width, 'little'), 'invalid declaration offset')
            expected[at:at + width] = new.to_bytes(width, 'little')
    require(not pending, 'missing split declarations in baseline DIEs')
    return bytes(expected)


def compare_split(baseline, old, new, lines, changes):
    before, after = paired_sections(old, new)
    _, table = decoded_lines(baseline, before['.debug_line'])
    before['.debug_line'], moved = corrected_rows(before['.debug_line'], table, lines, changes)
    with read_attributes(baseline) as attributes:
        before['.debug_info'] = corrected_info(attributes, before['.debug_info'], changes, moved)
    for name in before:
        require(before[name] == after[name], 'unexpected section changes beyond split declarations: ' + name)
    return {'splitDeclarations': len(changes), 'bodyCalls': len(moved)}


def compare(baseline, candidate, source, evidence, *, policy='compilation-directory', entries=None):
    require(policy in ('identical', 'compact', 'split-declarations', 'compilation-directory'),
        'unknown DWARF comparison policy')
    evidence.mkdir(parents=True, exist_ok=False)
    decoded = []
    for label, path in (('baseline', baseline), ('candidate', candidate)):
        inspections = [('verify', ['--verify'])]
        if policy == 'compilation-directory':
            inspections.append(('info', ['--debug-info', '--show-form']))
        for kind, options in inspections:
            command = ['llvm-dwarfdump', *options, str(path)]
            run = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', timeout=300)
            (evidence / (label + '-' + kind + '.txt')).write_text(run.stdout, encoding='utf-8')
            (evidence / (label + '-' + kind + '.stderr')).write_text(run.stderr, encoding='utf-8')
            require(run.returncode == 0 and not run.stderr, 'LLVM failed: ' + repr(command))
            require(not re.search(r'\b(?:warning|error):', run.stdout, re.I), 'LLVM diagnostic')
            if kind == 'verify':
                require('No errors.' in run.stdout, 'LLVM verification did not pass')
            else:
                decoded.append(run.stdout)
    old, new = baseline.read_bytes(), candidate.read_bytes()
    result = {'status': 'PASS', 'baselineSha256': digest(old), 'candidateSha256': digest(new)}
    if policy == 'split-declarations':
        lines = source.read_text(encoding='utf-8').splitlines()
        changes = split_declarations(lines, entries)
        if not changes:
            policy = 'identical'
    if policy == 'compact' and old != new:
        result.update(acceptedDifference='compact DWARF 5 line, range and location encodings',
            **compare_compact(baseline, candidate, old, new))
    elif policy == 'split-declarations':
        result.update(acceptedDifference='entry rows for split declarations',
            **compare_split(baseline, old, new, lines, changes))
    elif policy != 'compilation-directory':
        require(old == new, 'paired production sidecar bytes differ')
        result['acceptedDifference'] = None
    else:
        directory = str(source.parent).replace('\\', '/') if source.drive else str(source.parent)
        result.update(acceptedDifference='CU DW_AT_comp_dir added by 75860c6',
            diesIncludingNull=compare_decoded(*decoded, directory), directory=directory,
            stableSections=compare_sections(old, new, directory))
    (evidence / 'result.json').write_text(json.dumps(result, indent=4) + '\n', encoding='utf-8')
    return result
