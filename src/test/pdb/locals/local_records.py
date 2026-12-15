"""Read the module's numeric CodeView local records and apply their gaps at each debugger stop."""
import struct

REGISTER = 0x1141
FRAME = 0x1142
SUBFIELD = 0x1143
REGISTER_RELATIVE = 0x1145
PARAMETERS = ("incoming", "increment")
LOCALS = ("stack_value", "changing", "split_value")


def module_symbols(pdb):
    dbi = pdb.read(3)
    end = 64 + struct.unpack_from("<i", dbi, 24)[0]
    pos = 64
    while pos < end:
        stream, size = struct.unpack_from("<HI", dbi, pos + 34)
        if stream != 0xffff and size:
            data = pdb.read(stream)
            if size > len(data) or data[:4] != b"\x04\x00\x00\x00":
                raise ValueError("Invalid CodeView symbol stream")
            yield data[:size]
        pos = dbi.index(b"\x00", dbi.index(b"\x00", pos + 64, end) + 1, end) + 1
        pos = (pos + 3) & ~3
    if pos != end:
        raise ValueError("Invalid DBI module boundary")


def procedure(pdb, pe, machine, name="track_values"):
    selected = []
    for symbols in module_symbols(pdb):
        pos = 4
        records = {}
        while pos < len(symbols):
            size, kind = struct.unpack_from("<HH", symbols, pos)
            end = pos + size + 2
            if size < 2 or end > len(symbols):
                raise ValueError("Invalid symbol length")
            records[pos] = (kind, symbols[pos + 4:end])
            pos = end
        for pos, (kind, payload) in records.items():
            if kind not in (0x110f, 0x1110) or payload[35:].split(b"\x00", 1)[0] != name.encode("utf-8"):
                continue
            end = struct.unpack_from("<I", payload, 4)[0]
            size = struct.unpack_from("<I", payload, 12)[0]
            offset, segment = struct.unpack_from("<IH", payload, 28)
            if not 1 <= segment <= len(pe.sections) or end not in records or records[end][0] != 6:
                raise ValueError("Invalid procedure section or scope end")
            rva = pe.sections[segment - 1]["address"] + offset
            if machine is not None and (rva != machine["rva"]["track_values"] or rva + size != machine["end"]):
                raise ValueError("PDB procedure extent differs from the original image")
            selected.append([record for index, record in records.items() if pos < index < end])
    if len(selected) != 1:
        raise ValueError(f"Expected one {name} procedure")
    return selected[0]


def frame_fields(pdb, pe, name):
    frame, = (record for kind, record in procedure(pdb, pe, None, name) if kind == 0x1012)
    flags = struct.unpack_from("<I", frame, 22)[0]
    return (struct.unpack_from("<I", frame)[0], struct.unpack_from("<I", frame, 12)[0],
            (flags >> 14) & 3, (flags >> 16) & 3)


def active_spans(record, start, pe, machine):
    return defrange_spans(record, start, pe, machine["rva"]["track_values"], machine["end"])


def defrange_spans(record, start, pe, procedure_start, procedure_end):
    offset, segment, length = struct.unpack_from("<IHH", record, start)
    if not 1 <= segment <= len(pe.sections) or length == 0:
        raise ValueError("Invalid variable address range")
    rva = pe.sections[segment - 1]["address"] + offset
    if rva < procedure_start or rva + length > procedure_end:
        raise ValueError("Variable range outside procedure")
    cursor = 0
    for gap, size in struct.iter_unpack("<HH", record[start + 8:]):
        if gap < cursor or size == 0 or gap + size > length:
            raise ValueError("Invalid gap in variable lifetime")
        if gap > cursor:
            yield rva + cursor, rva + gap
        cursor = gap + size
    if cursor < length:
        yield rva + cursor, rva + length


def locations_at_stops(pdb, pe, machine, *, omissions=None, require_frame=False):
    local = None
    declared = {}
    frame = None
    stops = [machine["rva"][name] for name in ("forge_locals_stop_one", "forge_locals_stop_two")]
    result = [{} for _ in stops]
    ranges = []
    frame_stops = set()
    for kind, data in procedure(pdb, pe, machine):
        if kind == 0x1012:  # S_FRAMEPROC
            if frame is not None:
                raise ValueError("Duplicate fixture frame metadata")
            flags = struct.unpack_from("<I", data, 22)[0]
            frame = (struct.unpack_from("<I", data)[0], (flags >> 14) & 3, (flags >> 16) & 3)
        elif kind == 0x113e:  # S_LOCAL
            type_index, flags = struct.unpack_from("<IH", data)
            local = data[6:].split(b"\x00", 1)[0].decode("utf-8")
            if local in declared or not type_index or flags & 0x100:
                raise ValueError(f"Duplicate, untyped or optimized-away variable {local}")
            declared[local] = bool(flags & 1)
        elif kind in (REGISTER, FRAME, SUBFIELD, REGISTER_RELATIVE):
            if local is None:
                raise ValueError("A defrange has no owning variable")
            if kind == FRAME:
                if frame is None or frame[0] != machine["frameSize"] or frame[2 if declared[local] else 1] != 1:
                    raise ValueError("A frame-relative variable needs the measured RSP-based frame")
                location = ("stack", struct.unpack_from("<i", data)[0])
            else:
                register, flags = struct.unpack_from("<HH", data)
                if flags:
                    raise ValueError("Unexpected flags for a named fixture variable")
                if kind == REGISTER:
                    location = ("register", register)
                elif kind == SUBFIELD:
                    location = ("piece", struct.unpack_from("<I", data, 4)[0], register)
                else:
                    if register != 335:  # CV_AMD64_RSP
                        raise ValueError("Unexpected register-relative base in the fixture")
                    location = ("stack", struct.unpack_from("<i", data, 4)[0])
            for start, end in active_spans(data, 8 if kind in (SUBFIELD, REGISTER_RELATIVE) else 4, pe, machine):
                ranges.append((local, start, end, location))
                for at, seen in zip(stops, result):
                    if start <= at < end:
                        seen.setdefault(local, []).append(location)
                        if kind == FRAME and local == "stack_value":
                            frame_stops.add(at)
        else:
            local = None
    expected = {name: name in PARAMETERS for name in (*PARAMETERS, *LOCALS)}
    if declared != expected:
        raise ValueError(f"Missing or incorrectly scoped fixture declarations: {declared}")
    if require_frame and (frame != (machine["frameSize"], 1, 1) or frame_stops != set(stops)):
        raise ValueError("Forge did not emit the original fixed frame and frame-relative local at both stops")
    if omissions is not None:
        verify_location_report(ranges, omissions, pe.image_base, machine)
    return result


def verify_location_report(ranges, omissions, image_base, machine):
    entry, end = machine["rva"]["track_values"], machine["end"]
    # These curated locals first acquire their values when their defining instructions complete.
    after = {ins["rva"]: ins["rva"] + len(bytes.fromhex(ins["bytes"])) for ins in machine["instructions"]}
    first_value = {
        "stack_value": after[machine["stackDefinition"]],
        "changing": after[machine["changingDefinition"]],
        "split_value": max(after[machine["lowDefinition"]], after[machine["highDefinition"]]),
    }
    live = {name: {} for name in (*PARAMETERS, *LOCALS)}
    missing = {name: set() for name in live}
    for name, start, limit, location in ranges:
        if start < first_value.get(name, entry):
            raise ValueError(f"{name} has storage before its definition completed at {start:#x}")
        piece = location[1] if location[0] == "piece" else None
        for rva in range(start, limit):
            pieces = live[name].setdefault(rva, set())
            if piece in pieces:
                raise ValueError(f"{name} has overlapping CodeView locations at {rva:#x}")
            pieces.add(piece)
    reported_names = {f"parameter[{i}] {name}": name for i, name in enumerate(PARAMETERS)}
    reported_names.update({name: name for name in LOCALS})
    for row in omissions:
        if row["function"] != "track_values":
            continue
        name = reported_names.get(row["variable"])
        if name is None or row["kind"] != ("parameter" if name in PARAMETERS else "local"):
            raise ValueError(f"Incorrect fixture variable in omission: {row}")
        if int(row["ownerAddress"], 16) != image_base + entry or row["block"]:
            raise ValueError(f"Wrong owning scope for {name}")
        if not all(isinstance(row[k], str) and row[k].strip() for k in ("reason", "detail", "evidence")):
            raise ValueError(f"Missing omission reason or evidence for {name}")
        start, limit = (int(row[k], 16) - image_base for k in ("start", "end"))
        if not entry <= start < limit <= end:
            raise ValueError(f"Invalid omission interval for {name}")
        interval = range(start, limit)
        if not missing[name].isdisjoint(interval):
            raise ValueError(f"Duplicate omission for {name}")
        missing[name].update(interval)
    extent = set(range(entry, end))
    for name, emitted in live.items():
        if not missing[name].isdisjoint(emitted):
            raise ValueError(f"{name} has a location in an interval reported unavailable")
        if set(emitted) | missing[name] != extent:
            raise ValueError(f"Unexplained gap in the location report for {name}")
        expected = {0, 4} if name == "split_value" else {None}
        if any(pieces != expected for pieces in emitted.values()):
            raise ValueError(f"Incomplete or conflicting storage for {name}")


def verify_values(locations, machine, compiler):
    register_numbers = dict(zip(("EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"), range(17, 25)))
    register_numbers.update({f"R{i}D": 360+i-8 for i in range(8, 16)})
    copied = register_numbers[machine["incrementCopy"]]
    for index, seen in enumerate(locations):
        # The linked instructions preserve both copies of increment until EDX is reassigned.
        increment = seen.get("increment", [])
        if len(increment) != 1 or increment[0] not in {("register", copied), ("register", 19 if index == 0 else copied)}:
            raise ValueError(f"Unexpected increment location at stop {index+1}: {seen}")
        expected = {"incoming": [("register", 18)], "changing": [("register", (17, 19)[index])],
                    "stack_value": [("stack", machine["stackOffset"] + machine["frameSize"])],
                    "split_value": [("piece", 0, register_numbers[machine["lowRegister"]]),
                                    ("piece", 4, register_numbers[machine["highRegister"]])]}
        if any(sorted(seen.get(name, [])) != places for name, places in expected.items()):
            raise ValueError(f"Variable locations differ from the original instructions at stop {index+1}: {seen}")
        if sorted(seen["split_value"]) != sorted(compiler[index]["split_value"]):
            raise ValueError("Conflicting compiler and original-instruction evidence for the aggregate")
