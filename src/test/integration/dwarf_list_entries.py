"""Decode the Forge DWARF 5 range and location lists independently of the writers."""
import re
import struct
from typing import NamedTuple


class LocationEntry(NamedTuple):
    start: int
    end: int
    opcode: int
    base_at: int | None
    start_at: int
    end_at: int
    bounds_end: int
    expression_at: int
    following: int


def read_locations(data, cursor, width, order):
    return _read_list(data, cursor, width, order, locations=True)


def location_values(data, cursor, width, order):
    entries, _ = read_locations(data, cursor, width, order)
    return [(entry.start, entry.end, data[entry.expression_at:entry.following]) for entry in entries]


def read_ranges(data, cursor, width, order):
    return _read_list(data, cursor, width, order, locations=False)


def section_lists(data, width, order, *, locations):
    """Yield each list's section offset, including any initial base-address opcode."""
    assert len(data) >= 12 and struct.unpack_from(order + 'IHBBI', data) == (len(data) - 4, 5, width, 0, 0)
    cursor = 12
    while cursor < len(data):
        start = cursor
        entries, cursor = _read_list(data, start, width, order, locations=locations)
        yield start, entries


def readelf_location_rows(text, offset):
    """Return GNU's decoded rows for the list starting at the DIE's section offset."""
    _, marker, locations = text.partition('Contents of the .debug_loclists section:')
    assert marker, 'missing GNU location-list dump'
    rows, start = [], None
    for line in locations.partition('\nContents of the ')[0].splitlines():
        base = re.fullmatch(r'\s*([0-9a-f]+)\s+[0-9a-f]+\s+\(base address\)\s*', line)
        row = re.fullmatch(r'\s*([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+(\(.*\))\s*', line)
        if base or row:
            if start is None:
                start = int((base or row)[1], 16)
            if row and start == offset:
                rows.append((int(row[2], 16), int(row[3], 16), row[4]))
        elif re.fullmatch(r'\s*[0-9a-f]+\s+<End of list>\s*', line):
            if start == offset:
                return rows
            start = None
        elif start == offset:
            raise AssertionError('unexpected location-list row: ' + line)
    raise AssertionError(f'missing or unterminated location list at {offset:#x}')


def _read_list(data, cursor, width, order, *, locations):
    byteorder = {'<': 'little', '>': 'big'}[order]
    assert width in (4, 8) and 0 <= cursor < len(data)
    limit = 1 << (width * 8)
    set_base, start_end, start_length = (6, 7, 8) if locations else (5, 6, 7)

    def address():
        nonlocal cursor
        assert cursor + width <= len(data)
        value = int.from_bytes(data[cursor:cursor + width], byteorder)
        cursor += width
        return value

    def uleb():
        nonlocal cursor
        value = 0
        for shift in range(0, 64, 7):
            assert cursor < len(data)
            byte = data[cursor]
            cursor += 1
            assert shift != 63 or byte <= 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise AssertionError("unterminated list ULEB")

    entries = []
    base = base_at = None
    while cursor < len(data):
        opcode = data[cursor]
        cursor += 1
        if opcode == 0:
            return entries, cursor
        if opcode == set_base:
            base_at = cursor
            base = address()
            continue
        start_at = cursor
        if opcode == 4:
            assert base is not None, "missing explicit list base"
            low = base + uleb()
            end_at = cursor
            high = base + uleb()
        else:
            assert opcode in (start_end, start_length), f"unexpected list encoding {opcode}"
            low = address()
            end_at = cursor
            high = address() if opcode == start_end else low + uleb()
        assert 0 <= low < high <= limit
        if locations:
            bounds_end = cursor
            size = uleb()
            expression_at = cursor
            cursor += size
            assert cursor <= len(data), "truncated location expression"
            entries.append(LocationEntry(low, high, opcode, base_at, start_at, end_at, bounds_end, expression_at, cursor))
        else:
            entries.append((low, high))
    raise AssertionError("unterminated list")


def extend_location_end(data, entry, width, order, amount):
    """Extend a known fixture interval in place, keeping every DIE offset valid."""
    if entry.opcode == 7:
        data[entry.end_at:entry.bounds_end] = (entry.end + amount).to_bytes(width, {'<': 'little', '>': 'big'}[order])
        return
    # offset_pair and start_length both encode the upper operand as ULEB.
    original = data[entry.end_at:entry.bounds_end]
    value = sum((byte & 127) << (7 * index) for index, byte in enumerate(original)) + amount
    encoded = bytearray()
    while value >= 128:
        encoded.append(128 | (value & 127))
        value >>= 7
    encoded.append(value)
    assert len(encoded) == len(original), "fixture mutation would shift subsequent DIE references"
    data[entry.end_at:entry.bounds_end] = encoded
