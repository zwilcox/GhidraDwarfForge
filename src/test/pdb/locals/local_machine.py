"""Bind this x64 fixture's analyst declarations to instructions in the linked image."""
import re
import struct


def fixed_stack_allocation(pe, entry, end):
    # The reference fixture allocates one fixed slot and saves no nonvolatile registers.
    # Match the original PE32+ exception directory and unwind record to this exact procedure.
    header = struct.unpack_from("<I", pe.data, 0x3c)[0]
    optional = header + 24
    if struct.unpack_from("<H", pe.data, optional)[0] != 0x20b or struct.unpack_from("<I", pe.data, optional + 108)[0] <= 3:
        raise ValueError("Missing x64 exception directory")
    rva, size = struct.unpack_from("<II", pe.data, optional + 112 + 3*8)

    def view(start, length):
        sections = [section for section in pe.sections if section["address"] <= start and
                    start + length <= section["address"] + min(section["raw_size"], section["virtual_size"])]
        if len(sections) != 1:
            raise ValueError("Unwind metadata lies outside file-backed PE sections")
        offset = pe.file_offset(start)
        return memoryview(pe.data)[offset:offset+length]

    if rva == 0 or rva % 4 or size == 0 or size % 12:
        raise ValueError("Invalid x64 runtime function table")
    rows = [(stop, info) for start, stop, info in struct.iter_unpack("<III", view(rva, size)) if start == entry]
    if len(rows) != 1 or rows[0][0] != end or rows[0][1] % 4:
        raise ValueError("The exception directory does not identify the exact linked function")
    info = rows[0][1]
    version_flags, prolog, slots, frame = view(info, 4)
    if version_flags != 1 or frame or not 1 <= slots <= 3 or prolog == 0:
        raise ValueError("Expected the fixture's one RSP-based prologue")
    codes = view(info + 4, 2*slots)
    op = codes[1] & 15
    operand = codes[1] >> 4
    if codes[0] != prolog:
        raise ValueError("Unwind operation ends at a different prologue boundary")
    if op == 2 and slots == 1:  # UWOP_ALLOC_SMALL
        allocation = 8 * (1 + operand)
    elif op == 1 and operand == 0 and slots == 2:  # UWOP_ALLOC_LARGE, scaled
        allocation = 8 * struct.unpack_from("<H", codes, 2)[0]
    elif op == 1 and operand == 1 and slots == 3:
        allocation = struct.unpack_from("<I", codes, 2)[0]
    else:
        raise ValueError("Unrecognized fixed stack allocation in the original fixture")
    return prolog, allocation


def machine_facts(pe, link_map, disassembly):
    if pe.machine != 0x8664 or pe.rsds()[2] != "locals.pdb":
        raise ValueError("Expected the x64 executable that requests locals.pdb")
    base = pe.image_base
    preferred = re.findall(r"Preferred load address is ([0-9a-fA-F]+)", link_map, re.I)
    if len(preferred) != 1 or int(preferred[0], 16) != base:
        raise ValueError("The linker map and original image disagree on their base")
    names = ("track_values", "entry")
    rvas = {}
    for name in names:
        values = re.findall(r"(?m)^\s*\w+:\w+\s+" + name + r"\s+([0-9a-fA-F]{16})\b", link_map)
        if len(values) != 1:
            raise ValueError(f"Missing or repeated linker symbol {name}")
        rvas[name] = int(values[0], 16) - base
    if sorted(rvas.values()) != list(rvas.values()) or len(set(rvas.values())) != len(names):
        raise ValueError("The linked entry must follow track_values")

    instructions = {}
    next_rva = rvas["track_values"]
    for line in disassembly.splitlines():
        match = re.fullmatch(r"\s*([\da-f]+):\s+((?:[\da-f]{2} )*[\da-f]{2})\s+(\S.*)", line, re.I)
        if not match:
            continue
        rva = int(match[1], 16) - base
        if not rvas["track_values"] <= rva < rvas["entry"]:
            continue
        raw = bytes.fromhex(match[2])
        offset = pe.file_offset(rva)
        if rva != next_rva or pe.data[offset:offset + len(raw)] != raw:
            raise ValueError(f"Disassembly differs from original executable at {rva:#x}")
        text = " ".join(match[3].split("#", 1)[0].lower().split())
        instructions[rva] = {"rva": rva, "bytes": raw.hex(), "text": text}
        next_rva += len(raw)
        if text == "ret":
            break
    if not instructions or list(instructions.values())[-1]["text"] != "ret":
        raise ValueError("Missing original function return")
    # A public symbol inside this procedure shadows its locals in cdb. Identify both
    # stops by the independently decoded, file-backed instructions instead.
    markers = [rva for rva, row in instructions.items() if row["bytes"] == "90" and row["text"] == "nop"]
    if len(markers) != 2:
        raise ValueError(f"Expected two plain NOPs inside the original track_values, found {len(markers)}")
    first, second = markers
    rvas.update(forge_locals_stop_one=first, forge_locals_stop_two=second)

    def find(pattern, start, end):
        matches = [(rva, match) for rva, row in instructions.items()
                   if start <= rva < end and (match := re.fullmatch(pattern, row["text"]))]
        if len(matches) != 1:
            raise ValueError(f"Expected one original instruction matching {pattern} between {start:#x} and {end:#x}")
        return matches[0]

    entry = rvas["track_values"]
    prolog = instructions[entry]["text"]
    if re.fullmatch(r"push r[a-z0-9]+", prolog):
        frame_size = 8
    elif match := re.fullmatch(r"sub rsp, (0x[0-9a-f]+|\d+)", prolog):
        frame_size = int(match[1], 0)
    else:
        raise ValueError(f"Unknown fixture frame setup {prolog}")
    if fixed_stack_allocation(pe, entry, next_rva) != (len(bytes.fromhex(instructions[entry]["bytes"])), frame_size):
        raise ValueError("The original x64 unwind record disagrees with the decoded stack adjustment")
    stack, store = find(r"mov dword ptr \[rsp \+ (0x[0-9a-f]+|\d+)\], eax", entry, first)
    slot = int(store[1], 0)
    update, operand = find(r"add dword ptr \[rsp \+ (0x[0-9a-f]+|\d+)\], (0x[0-9a-f]+|\d+)", first, second)
    if int(operand[1], 0) != slot or int(operand[2], 0) != 13:
        raise ValueError("Expected the second assignment to add 13 to the same original stack slot")
    changing, _ = find(r"add eax, [a-z0-9]+", stack, first)
    moved, _ = find("mov edx, eax", first, second)
    killed, _ = find("xor eax, eax", moved, second)
    if killed <= moved or slot < 0 or slot + 4 > frame_size:
        raise ValueError("Invalid stack object or moving register lifetime")
    _, copy = find(r"mov (\w+), edx", entry, first)
    low, low_op = find(r"lea (\w+), \[rcx \+ (?:0x)?3\]", entry, first)
    high, high_op = find(r"lea (\w+), \[\w+ - (?:0x)?2\]", entry, first)
    if low_op[1] == high_op[1]:
        raise ValueError("Both halves of the aggregate occupy the same register")
    return {"rva": rvas, "end": next_rva, "frameSize": frame_size, "incrementCopy": copy[1].upper(), "stackOffset": slot-frame_size, "stackDefinition": stack, "stackUpdate": update,
            "changingDefinition": changing, "changingMove": moved, "lowDefinition": low, "highDefinition": high,
            "lowRegister": low_op[1].upper(), "highRegister": high_op[1].upper(),
            "instructions": list(instructions.values())}
