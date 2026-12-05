"""Decode Forge range-list entries independently of the production writer."""


def read_ranges(data, cursor, width, order):
    byteorder = {'<': 'little', '>': 'big'}[order]
    assert width in (4, 8) and 0 <= cursor < len(data)
    limit = 1 << (width * 8)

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

    spans = []
    base = None
    while cursor < len(data):
        opcode = data[cursor]
        cursor += 1
        if opcode == 0:
            return spans, cursor
        if opcode == 5:
            base = address()
            continue
        if opcode == 4:
            assert base is not None, "missing explicit range base"
            low, high = base + uleb(), base + uleb()
        else:
            assert opcode in (6, 7), f"unexpected range encoding {opcode}"
            low = address()
            high = address() if opcode == 6 else low + uleb()
        assert 0 <= low < high <= limit
        spans.append((low, high))
    raise AssertionError("unterminated range list")
