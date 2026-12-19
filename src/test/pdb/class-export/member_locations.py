"""Read the typed receiver's actual location at the original call and return PCs."""
import re
import struct

from class_cdb import direct_observation_call
from local_records import FRAME, REGISTER, REGISTER_RELATIVE, defrange_spans, module_symbols
from machine_symbols import S_REGREL32, address, cv_records, root_symbols


def receiver(pdb, pe, member, stops):
    matches = []
    for stream in module_symbols(pdb):
        symbols = cv_records(stream, 4)
        for position, (kind, row) in symbols.items():
            if kind not in (0x110f, 0x1110) or row[35:].split(b"\0", 1)[0] != b"shapes::Drawing::measure":
                continue
            scope_end, = struct.unpack_from("<I", row, 4)
            size, = struct.unpack_from("<I", row, 12)
            relative, section = struct.unpack_from("<IH", row, 28)
            if address(pe, section, relative, size) != member or symbols[scope_end][0] != 6:
                raise ValueError("The recovered procedure differs from the original MSVC member")
            if not all(member <= pc < member + size for pc in stops):
                raise ValueError("The observation is outside the member")
            active = False
            parameter_frame = None
            observations = [[] for _ in stops]
            for kind, data in root_symbols(symbols, position, scope_end):
                if kind == 0x1012:  # S_FRAMEPROC
                    active = False
                    if parameter_frame is not None or len(data) < 26:
                        raise ValueError("Invalid receiver frame metadata")
                    flags, = struct.unpack_from("<I", data, 22)
                    parameter_frame = (flags >> 16) & 3
                elif kind == S_REGREL32:
                    active = False
                    if data[10:].split(b"\0", 1)[0] == b"this":
                        displacement, type_index, reg = struct.unpack_from("<iIH", data)
                        if not type_index:
                            raise ValueError("Untyped receiver")
                        for values in observations:
                            values.append(("memory", reg, displacement))
                elif kind == 0x113e:
                    type_index, flags = struct.unpack_from("<IH", data)
                    active = data[6:].split(b"\0", 1)[0] == b"this" and flags & 0x101 == 1 and type_index != 0
                elif kind in (REGISTER, REGISTER_RELATIVE) and active:
                    reg, flags = struct.unpack_from("<HH", data)
                    if flags:
                        raise ValueError("Unexpected subfield or attribute on receiver location")
                    location = ("register", reg, 0) if kind == REGISTER else ("memory", reg, struct.unpack_from("<i", data, 4)[0])
                    spans = list(defrange_spans(data, 4 if kind == REGISTER else 8, pe, member, member + size))
                    for pc, values in zip(stops, observations):
                        if any(start <= pc < end for start, end in spans):
                            values.append(location)
                elif kind == FRAME and active:
                    displacement, = struct.unpack_from("<i", data)
                    spans = list(defrange_spans(data, 4, pe, member, member + size))
                    for pc, values in zip(stops, observations):
                        if any(start <= pc < end for start, end in spans):
                            if pe.machine != 0x8664 or parameter_frame != 1:
                                raise ValueError("Frame-relative receiver lacks an AMD64 RSP parameter frame")
                            values.append(("memory", 335, displacement))  # CV_AMD64_RSP
                else:
                    active = False
            matches.append(observations)
    if len(matches) != 1 or any(len(locations) != 1 for locations in matches[0]):
        raise ValueError(f"Missing or ambiguous receiver at the original call or return PC: {matches}")
    return [locations[0] for locations in matches[0]]


def check_member_locations(pe, arch, member, compiler_report, transcript, compiler, exported):
    frame = transcript.split("CLASS-FRAME", 1)[1].split("CLASS-THIS", 1)[0]
    offsets = {int(value, 16) for value in re.findall(r"classes!shapes::Drawing::measure\+0x([0-9a-f]+)", frame, re.I)}
    if len(offsets) != 1 or not compiler_report["thisMatchesObject"]:
        raise ValueError("The reference debugger did not identify a unique suspended member")
    returned = member + offsets.pop()
    call = returned - (5 if arch == "x64" else 4)
    if not direct_observation_call(pe, call, compiler_report["stopRva"], arch):
        raise ValueError("The saved PC does not follow the original direct call")
    if compiler_report.get("activeMemberCallRva", call) != call:
        raise ValueError("The compiler debugger observed another call")
    expected = receiver(compiler, pe, member, [call, returned])
    actual = receiver(exported, pe, member, [call, returned])
    argument, stack = (330, 335) if arch == "x64" else (50, 81)
    if actual[0] != ("register", argument, 0) or actual[1] != expected[1] or expected[1][:2] != ("memory", stack):
        raise ValueError(f"The receiver differs from the actual argument or the compiler's saved home: {actual}, {expected}")
    return {"callRva": call, "returnRva": returned, "argumentRegister": argument,
            "stackRegister": stack, "stackOffset": actual[1][2]}
