"""Read register values at two relocation-labelled calls in the fixture's unoptimized x64 COFF object."""
import re
import struct

INSTRUCTION = re.compile(r"^\s*[0-9a-f]+:\s+(?:[0-9a-f]{2}\s+)+([a-z][a-z0-9]*)\s*(.*?)\s*$", re.I)
RELOCATION = re.compile(r"^\s*[0-9a-f]+:\s+IMAGE_REL_AMD64_REL32\s+(\S+)\s*$", re.I)
SYMBOL = re.compile(r"^[0-9a-f]+\s+<([^>]+)>:$", re.I)


def register(name):
    for root, aliases in (("rcx", ("ecx", "cx", "cl", "ch")), ("rdx", ("edx", "dx", "dl", "dh")),
            ("rax", ("eax", "ax", "al", "ah")), ("r8", ("r8d", "r8w", "r8b")),
            ("r9", ("r9d", "r9w", "r9b"))):
        if name in aliases:
            return root
    return name


def stack_address(operand):
    match = re.fullmatch(r"\[rsp(?:\s*\+\s*(0x[0-9a-f]+|\d+))?\]", operand)
    return ("stack", int(match[1] or "0", 0)) if match else None


def caller_arguments(dump):
    values, calls = {}, {}
    last = pending_call = None
    caller = None
    for line in dump.splitlines():
        symbol = SYMBOL.fullmatch(line.strip())
        if symbol:
            caller = symbol[1]
            values.clear()
            last = pending_call = None
        if caller != "entry":
            continue
        relocation = RELOCATION.fullmatch(line)
        if relocation and last:
            target = relocation[1]
            mnemonic, dst, src = last
            if mnemonic == "call":
                if target in ("copy_odd", "variadic_probe"):
                    if target in calls:
                        raise ValueError("Duplicate fixture call to " + target)
                    calls[target] = pending_call
            elif mnemonic in ("movsd", "movq", "mov") and target.startswith("__real@") and "[rip" in src:
                values[dst] = int(target.removeprefix("__real@"), 16)
            continue
        instruction = INSTRUCTION.fullmatch(line.split("#", 1)[0])
        if not instruction:
            continue
        mnemonic, operands = instruction.groups()
        dst, _, src = operands.partition(",")
        original_dst = dst.strip()
        dst, src = register(original_dst), src.strip()
        last = mnemonic, dst, src
        if mnemonic == "call":
            pending_call = dict(values)
            values.clear()
            continue
        if mnemonic.startswith("j") or mnemonic in ("ret", "jmp"):
            values.clear()
            continue
        previous = values.get(register(src))
        values.pop(dst, None)
        if original_dst in ("cx", "cl", "ch", "dx", "dl", "dh", "ax", "al", "ah", "r8b", "r8w", "r9b", "r9w"):
            continue
        if mnemonic == "lea":
            value = stack_address(src)
        elif mnemonic in ("mov", "movabs", "movaps", "movapd", "movq", "movsd", "movss"):
            value = int(src, 0) if re.fullmatch(r"0x[0-9a-f]+|\d+", src) else previous
        else:
            value = None
        if value is not None:
            values[dst] = value
    return calls


def verify(dump):
    calls = caller_arguments(dump)
    variadic = calls.get("variadic_probe", {})
    floating_bits = struct.unpack("<Q", struct.pack("<d", 4.25))[0]
    if [variadic.get(key) for key in ("rcx", "xmm1", "rdx", "r8")] != [2, floating_bits, floating_bits, 8]:
        raise ValueError(f"Compiler call does not establish the 4.25 variadic mirror: {variadic}")
    odd = calls.get("copy_odd", {})
    output, source = odd.get("rcx"), odd.get("rdx")
    if not all(isinstance(value, tuple) and value[0] == "stack" for value in (output, source)):
        raise ValueError(f"Missing distinct result and argument storage for the three-byte union: {odd}")
    if abs(output[1] - source[1]) < 3 or odd.get("r8") != 1:
        raise ValueError(f"Overlapping union storage or wrong increment: {odd}")
    return {"variadic": {key:variadic[key] for key in ("rcx", "xmm1", "rdx", "r8")},
        "union": {key:odd[key] for key in ("rcx", "rdx", "r8")}}
