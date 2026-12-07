"""Cross-check x86 FPO row coverage against the original caller and callee instructions."""
import re


def check_frames(dump, symbols, code):
    rows = []
    if "New FPO Data" not in dump:
        raise ValueError("No x86 frame-data stream was decoded")
    for line in dump.split("New FPO Data", 1)[1].splitlines():
        fields = [field.strip() for field in line.split("|")]
        if len(fields) != 11 or not re.fullmatch(r"[0-9a-fA-F]{8}", fields[0]):
            continue
        start = int(fields[0], 16)
        length, locals_size, params, _, prologue, saved = (int(item) for item in fields[1:7])
        if length <= 0 or min(locals_size, params, prologue, saved) < 0:
            raise ValueError("Invalid x86 frame-data extent")
        if fields[9] not in ("true", "false"):
            raise ValueError("Missing function-start flag in frame data")
        rows.append((start, start+length, fields[9] == "true", fields[10], params, saved))
    if not rows or sorted({row[0] for row in rows}) != [row[0] for row in rows]:
        raise ValueError("Missing, unordered or duplicate x86 unwind rows")
    result = {}
    for name in code["chain"]:
        symbol = symbols[name]
        begin, end = symbol["rva"], symbol["rva"]+symbol["size"]
        own = [row for row in rows if begin <= row[0] < end]
        if not own or own[0][0] != begin or [row[0] for row in own if row[2]] != [begin]:
            raise ValueError(f"Missing the initial unwind row for {name}")
        if any(row[1] > end for row in own):
            raise ValueError(f"Unwind row escapes {name}")
        # Cdecl and stdcall take their two arguments on the stack. The fixture's fastcall
        # takes only its third argument there and the member takes only delta there.
        stack_args = {"_cdecl_calc":8, "_stdcall_calc@8":8, "@fastcall_calc@12":4, "_entry":0}
        expected = 4 if name.startswith("?bump@Accumulator@@") else stack_args[name]
        if any(row[4] != expected for row in own):
            raise ValueError(f"Incorrect stack argument byte count in {name}")
        points = [code["stops"]["forge_cdecl_stop"]] if name == code["chain"][-1] else [
            call["return"] for call in code["calls"][name] if call["target"] in symbols]
        checked = []
        for pc in points:
            # FPO rows may overlap. The decoder selects the most recent start covering the PC.
            live = [row for row in own if row[0] <= pc < row[1]]
            if not live:
                raise ValueError(f"No unwind row at {pc:#x} in {name}")
            row = live[-1]
            program = row[3]
            if not re.search(r"\$eip (\$T[01]) \^ = \$esp \1 4 \+ =",program):
                raise ValueError(f"Frame program does not recover the return PC and caller SP in {name}")
            checked.append({"rva":pc, "rowRva":row[0], "program":program})
        result[name] = checked
    return result
