"""Check debugger frame names and return PCs against the CALLs in the linked executable."""
import re

ADDRESS = r"(?:[0-9a-fA-F]{8}`?[0-9a-fA-F]{8}|[0-9a-fA-F]{8})"
FRAME = re.compile(rf"^\s*(?:[0-9a-fA-F]{{1,3}}\s+)?({ADDRESS})\s+({ADDRESS})\s+(.+?)\s*$")


def number(text):
    return int(text.replace("`", ""),16)


def verify_stack(lines, facts, base):
    callers = list(reversed(facts["code"]["chain"]))
    frame_rows = [row for line in lines if (row := FRAME.match(line))]
    if len(frame_rows) < len(callers):
        raise ValueError("Stack ends before the original entry point")
    result = []
    for index, (name, row) in enumerate(zip(callers,frame_rows)):
        display = facts["symbols"][name]["display"]
        sp, ret = number(row[1]), number(row[2])
        spelling = re.search(r"\bmachines!(.+?)(?=\+0x[0-9a-fA-F]+|\s|$)", row[3], re.I)
        if not spelling or spelling[1] not in (name, display):
            raise ValueError(f"Frame {index} does not resolve to {name}: {row.string}")
        if result and sp <= result[-1]["sp"]:
            raise ValueError("Stack frames do not advance toward the caller")
        if index + 1 < len(callers):
            caller = callers[index+1]
            call, = [call for call in facts["code"]["calls"][caller] if call["target"] == name]
            if ret != base + call["return"]:
                raise ValueError(f"Return PC for {name} differs from the linked call in {caller}")
        result.append({"function":display,"sp":sp,"return":ret})
    return result
