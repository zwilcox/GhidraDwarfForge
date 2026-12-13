"""Read the compiler's CodeView locations in track_values at the two linker-map stops."""
import re


def field(record, key):
    entries = re.findall(r"(?m)^\s*" + key + r":[ \t]+(\S[^\r\n]*)", record)
    if len(entries) != 1:
        raise ValueError(f"Expected one {key} in compiler CodeView record")
    return entries[0].strip()


def compiler_locations(yaml, sections, stops):
    kinds = re.compile(r"(?m)^\s*- Kind:[ \t]+(S_\w+)[ \t]*$")
    records = kinds.split(yaml)[1:]
    found = [{} for _ in stops]
    owner = None
    selected = False
    for kind, record in zip(records[::2], records[1::2]):
        if kind in ("S_LPROC32", "S_GPROC32"):
            selected = field(record, "DisplayName") == "track_values"
            owner = None
        elif kind == "S_END":
            selected = False
            owner = None
        elif selected and kind == "S_LOCAL":
            owner = field(record, "VarName")
        elif selected and kind.startswith("S_DEFRANGE"):
            if owner is None or field(record, "Gaps") != "[]":
                raise ValueError(f"Unexpected gaps or missing variable in {kind}")
            segment = int(field(record, "ISectStart"))
            if not 1 <= segment <= len(sections):
                raise ValueError(f"Unmapped compiler location for {owner}")
            rva, size = sections[segment - 1]
            offset = int(field(record, "OffsetStart"))
            length = int(field(record, "Range"))
            if offset < 0 or length <= 0 or offset + length > size:
                raise ValueError(f"Invalid compiler range for {owner}")
            if kind == "S_DEFRANGE_REGISTER":
                place = ("register", int(field(record, "Register")))
            elif kind == "S_DEFRANGE_FRAMEPOINTER_REL":
                place = ("frame", int(field(record, "Offset")))
            elif kind == "S_DEFRANGE_SUBFIELD_REGISTER":
                place = ("piece", int(field(record, "OffsetInParent")), int(field(record, "Register")))
            else:
                raise ValueError(f"Unexpected compiler storage {kind} for {owner}")
            for index, stop in enumerate(stops):
                if rva + offset <= stop < rva + offset + length:
                    found[index].setdefault(owner, []).append(place)

    # The inline assembly constrains incoming to ECX and changing to EAX then EDX.
    # The compiler chooses the remaining registers and the stack slot.
    dword_registers = set(range(17, 25)) | set(range(360, 368))
    for index, seen in enumerate(found):
        if set(seen) != {"incoming", "increment", "stack_value", "changing", "split_value"}:
            raise ValueError(f"Missing or extra variables at stop {index + 1}: {seen}")
        if seen["incoming"] != [("register", 18)] or seen["changing"] != [("register", (17, 19)[index])]:
            raise ValueError(f"Wrong constrained register at stop {index + 1}: {seen}")
        increment, = seen["increment"]
        slot, = seen["stack_value"]
        low, high = sorted(seen["split_value"])
        if increment[0] != "register" or increment[1] not in dword_registers or slot[0] != "frame":
            raise ValueError(f"Missing parameter register or local stack slot at stop {index + 1}: {seen}")
        if (low[:2], high[:2]) != (("piece", 0), ("piece", 4)) or low[2] == high[2] or not {low[2], high[2]} <= dword_registers:
            raise ValueError(f"Split fields need different 32-bit registers at stop {index + 1}: {seen}")
    return found
