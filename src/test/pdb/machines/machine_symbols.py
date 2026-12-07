"""Join compiler publics and procedure types to the original linked addresses."""
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("abi", "prototype", "locals")]
from build_prototype import MsfFile, PeImage
from check_numeric_types import records
from local_records import FRAME, REGISTER, REGISTER_RELATIVE, SUBFIELD, defrange_spans, module_symbols


def cv_records(data, start=0):
    result = {}
    pos = start
    while pos < len(data):
        length, kind = struct.unpack_from("<HH", data, pos)
        end = pos + length + 2
        if length < 2 or end > len(data):
            raise ValueError("Truncated CodeView symbol")
        result[pos] = (kind, data[pos+4:end])
        pos = end
    return result


def address(pe, segment, offset, size):
    if not 1 <= segment <= len(pe.sections):
        raise ValueError("Symbol uses an unknown original COFF section")
    section = pe.sections[segment-1]
    if not 0 <= offset < section["virtual_size"] or size > section["virtual_size"] - offset:
        raise ValueError("Symbol falls outside its section")
    return section["address"] + offset


def indexed_publics(pdb):
    dbi = pdb.read(3)
    stream = pdb.read(struct.unpack_from("<H", dbi, 16)[0])
    symbols = cv_records(pdb.read(struct.unpack_from("<H", dbi, 20)[0]))
    hash_size, addresses_size = struct.unpack_from("<II", stream)
    begin = 28 + hash_size
    if addresses_size % 4 or begin + addresses_size > len(stream):
        raise ValueError("Invalid public address map")
    public = {}
    for (pos,) in struct.iter_unpack("<I", stream[begin:begin+addresses_size]):
        kind, row = symbols[pos]
        if kind != 0x110e:
            raise ValueError("The public index points outside an S_PUB32 record")
        flags, offset, segment = struct.unpack_from("<IIH", row)
        name = row[10:row.index(0, 10)].decode()
        public.setdefault(name, []).append((segment, offset, flags))
    return public


S_BPREL32 = 0x110b
S_REGREL32 = 0x1111


def root_symbols(symbols, begin, end):
    skip_until = begin
    for position, (kind, data) in symbols.items():
        if not skip_until < position < end:
            continue
        if kind in (0x1103, 0x114d, 0x115d):  # block or inline site
            stop, = struct.unpack_from("<I", data, 4)
            if not position < stop < end or stop not in symbols:
                raise ValueError("Invalid nested symbol extent")
            skip_until = stop
            continue
        yield kind, data


def single_stack_record(kind, data):
    offset = 10 if kind == S_REGREL32 else 8
    name = data[offset:data.index(0, offset)].decode()
    type_id, = struct.unpack_from("<I", data, 4)
    if not name or not type_id or (kind == S_REGREL32 and not struct.unpack_from("<H", data, 8)[0]):
        raise ValueError("Invalid whole-procedure stack variable")
    return name, type_id


def parameters_from_records(rows, types, type_index):
    single = []
    formal = []
    ranged = False
    for kind, data in rows:
        if kind in (S_REGREL32, S_BPREL32):
            if ranged:
                raise ValueError("Whole-procedure stack record follows a ranged variable")
            single.append(single_stack_record(kind, data))
        elif kind == 0x113e:
            ranged = True
            type_id, flags = struct.unpack_from("<IH", data)
            if flags & 1:
                formal.append((data[6:data.index(0,6)].decode(), type_id))
    if not single:
        return formal
    if formal:
        raise ValueError("Ambiguous mixture of whole-procedure and ranged parameters")
    _, _, parameters = function_type(types, type_index)
    if types[type_index][0] == 0x1009:
        this_type, = struct.unpack_from("<I", types[type_index][1], 8)
        parameters = (this_type, *parameters)
    count = len(parameters)
    if tuple(type_id for _, type_id in single[:count]) != parameters:
        raise ValueError("Ordered stack declarations disagree with the procedure's TPI argument types")
    return single[:count]


def procedures(pdb, pe, types):
    found = {}
    for data in module_symbols(pdb):
        symbols = cv_records(data, 4)
        for begin, (kind, row) in symbols.items():
            if kind not in (0x110f, 0x1110):
                continue
            end, = struct.unpack_from("<I", row, 4)
            size, = struct.unpack_from("<I", row, 12)
            type_index, offset, segment = struct.unpack_from("<IIH", row, 24)
            if end not in symbols or symbols[end][0] != 6 or size == 0:
                raise ValueError("Incomplete procedure scope")
            name = row[35:row.index(0, 35)].decode()
            rva = address(pe, segment, offset, size)
            params = parameters_from_records(root_symbols(symbols, begin, end), types, type_index)
            found.setdefault(rva, []).append((name, type_index, size, params))
    return found


def function_type(table, index):
    kind, data = table[index]
    if kind == 0x1008:  # LF_PROCEDURE
        result, convention, _, count, arguments = struct.unpack_from("<IBBHI", data)
    elif kind == 0x1009:  # LF_MFUNCTION
        result, _, this_pointer, convention, _, count, arguments = struct.unpack_from("<IIIBBHI", data)
        if not this_pointer:
            raise ValueError("Expected a nonstatic member")
    else:
        raise ValueError(f"Procedure has unexpected type leaf {kind:#x}")
    arg_kind, arg_data = table[arguments]
    if arg_kind != 0x1201 or struct.unpack_from("<I",arg_data)[0] != count:
        raise ValueError("Procedure argument count mismatch")
    return result, convention, struct.unpack_from(f"<{count}I", arg_data, 4)


def linker_symbols(pe, text):
    preferred = re.findall(r"Preferred load address is ([0-9a-f]+)", text, re.I)
    if len(preferred) != 1 or int(preferred[0],16) != pe.image_base:
        raise ValueError("Link map disagrees with the preferred base in the PE")
    result = {}
    for segment, offset, name, va in re.findall(
            r"^\s*([\da-fA-F]{4}):([\da-fA-F]{8})\s+(\S+)\s+([\da-fA-F]{8,16})\s+(?:f\s+)?\S*machines\.obj\s*$", text, re.M):
        rva = address(pe, int(segment,16), int(offset,16), 1)
        if int(va,16) != pe.image_base+rva or name in result:
            raise ValueError(f"Unresolved original map entry for {name}")
        result[name] = rva
    return result


def original_instructions(pe, directory, arch, functions):
    listing = (directory/"instructions.txt").read_text()
    decoded = {}
    for line in listing.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )*[0-9a-f]{2}|[0-9a-f]{8})\s+(\S.*)$",
                         line, re.IGNORECASE)
        if not match:
            continue
        rva = int(match[1],16) - pe.image_base
        raw = match[2].strip()
        if arch == "arm64" and len(raw) == 8 and " " not in raw:
            physical = int(raw,16).to_bytes(4,"little")
        else:
            physical = bytes.fromhex(raw)
        file_offset = pe.file_offset(rva)
        if pe.data[file_offset:file_offset+len(physical)] != physical or rva in decoded:
            raise ValueError(f"Disassembly differs from original bytes at {rva:#x}")
        decoded[rva] = (physical,match[3].strip().lower())
    reverse = {row["rva"]:name for name,row in functions.items()}
    calls = {}
    for name, row in functions.items():
        cursor, end = row["rva"], row["rva"] + row["size"]
        targets = []
        while cursor < end:
            raw, text = decoded[cursor]
            target = None
            if arch == "x86" and len(raw) == 5 and raw[0] == 0xe8:
                target = cursor + len(raw) + int.from_bytes(raw[1:], "little", signed=True)
            if arch == "arm64" and len(raw) == 4:
                instruction = int.from_bytes(raw,"little")
                if instruction >> 26 == 0b100101:
                    immediate = instruction & 0x3ffffff
                    if immediate & 0x2000000:
                        immediate -= 0x4000000
                    target = cursor + immediate * 4
            if target in reverse:
                targets.append({"instruction":cursor, "return":cursor+len(raw), "target":reverse[target]})
            if arch == "x86" and re.match(r"(?:mov|lea)\s+ebp\s*,\s*(?:esp|\[esp\b)",text):
                raise ValueError(f"{name} establishes a frame pointer")
            cursor += len(raw)
        if cursor != end:
            raise ValueError(f"{name} ends inside an instruction")
        calls[name] = targets
    if arch == "x86":
        member, = [name for name in functions if name.startswith("?bump@Accumulator@@")]
        chain = ["_entry", member, "@fastcall_calc@12", "_stdcall_calc@8", "_cdecl_calc"]
        stops = {"forge_cdecl_stop":"_cdecl_calc"}
    else:
        chain = ["entry","arm_arguments","cdecl_calc"]
        stops = {"forge_cdecl_stop":"cdecl_calc","forge_arm_arguments_stop":"arm_arguments"}
    for caller,callee in zip(chain,chain[1:]):
        if [call["target"] for call in calls[caller]] != [callee]:
            raise ValueError(f"Expected the linked instruction in {caller} to call {callee}")
    breaks = {}
    # A named code label in the PDB can hide the enclosing private procedure from cdb.
    # The fixture places one plain NOP in each designated procedure. Match the linked bytes.
    marker = bytes.fromhex("90" if arch == "x86" else "1f2003d5")
    for label, owner in stops.items():
        start = functions[owner]["rva"]
        end = start + functions[owner]["size"]
        matches = [pc for pc, (raw, text) in decoded.items() if start <= pc < end and raw == marker and text == "nop"]
        if len(matches) != 1:
            raise ValueError(f"Expected one stop instruction in {owner}, found {len(matches)}")
        breaks[label] = matches[0]
    leaf = chain[-1]
    last = functions[leaf]["rva"] + functions[leaf]["size"]
    corridor = [pc for pc in sorted(decoded) if breaks["forge_cdecl_stop"] <= pc < last]
    if not corridor or any(re.match(r"(?:j\w+|call\w*|ret\w*|b(?:l|r|\.\w+)?|cbn?z|tbn?z)\s",
            decoded[pc][1]+" ") for pc in corridor[:-1]):
        raise ValueError("The debugger stepping interval includes a branch or call")
    return {"chain":chain, "calls":calls, "stops":breaks, "leafInstructions":corridor}


def aggregate(table, index):
    kind, data = table[index]
    if kind not in (0x1504, 0x1505):  # LF_CLASS and LF_STRUCTURE
        raise ValueError("Expected a saved class or structure")
    size, = struct.unpack_from("<H",data,16)
    if size >= 0x8000:
        raise ValueError("Unexpected aggregate size encoding")
    return data[18:data.index(0,18)].decode()


def object_parameter(table, index):
    kind, data = table[index]
    if kind == 0x1001:  # LF_MODIFIER
        index, = struct.unpack_from("<I",data)
        kind, data = table[index]
    if kind != 0x1002:
        raise ValueError("The this parameter must point to the recovered class")
    target, attrs = struct.unpack_from("<II",data)
    if attrs & 31 != 10 or (attrs >> 13) & 63 != 4 or aggregate(table,target) != "Accumulator":
        raise ValueError("Expected a 32-bit pointer to Accumulator")


def parameter_locations(pdb, pe, symbol, stop):
    """Require real CodeView coverage at the same instruction the live debugger will inspect."""
    begin = symbol["rva"]
    end = begin + symbol["size"]
    if not begin <= stop < end:
        raise ValueError("Parameter stop lies outside the procedure")
    observed = {name: [] for name in symbol["formalNames"]}
    for data in module_symbols(pdb):
        records = cv_records(data, 4)
        for offset, (kind, procedure) in records.items():
            if kind not in (0x110f, 0x1110):
                continue
            length, = struct.unpack_from("<I", procedure, 12)
            relative, section = struct.unpack_from("<IH", procedure, 28)
            if address(pe, section, relative, length) != begin:
                continue
            scope_end, = struct.unpack_from("<I", procedure, 4)
            active = None
            singles = 0
            ranged = False
            parameter_base = 0
            for record_type, record in root_symbols(records, offset, scope_end):
                if record_type == 0x1012:
                    parameter_base = (struct.unpack_from("<I", record, 22)[0] >> 16) & 3
                    active = None
                elif record_type in (S_REGREL32, S_BPREL32):
                    if ranged:
                        raise ValueError("Whole-procedure record follows S_LOCAL")
                    name, _ = single_stack_record(record_type, record)
                    if singles < len(observed):
                        if name != symbol["formalNames"][singles] or (record_type == S_BPREL32 and parameter_base != 2):
                            raise ValueError("Whole-procedure parameter lacks its ordered declaration or frame base")
                        observed[name].append((record_type, None))
                    singles += 1
                    active = None
                elif record_type == 0x113e:
                    ranged = True
                    flags, = struct.unpack_from("<H", record, 4)
                    name = record[6:record.index(0, 6)].decode()
                    active = name if flags & 1 and not flags & 0x100 and name in observed else None
                elif record_type in (REGISTER, FRAME, REGISTER_RELATIVE, SUBFIELD):
                    if active is None:
                        continue
                    span_offset = 8 if record_type in (REGISTER_RELATIVE, SUBFIELD) else 4
                    if any(start <= stop < finish for start, finish in
                           defrange_spans(record, span_offset, pe, begin, end)):
                        piece = struct.unpack_from("<I", record, 4)[0] if record_type == SUBFIELD else None
                        observed[active].append((record_type, piece))
                else:
                    active = None
    for name, records in observed.items():
        if len(records) == 1 and records[0][1] is None:
            continue
        if name == "weight" and sorted(piece for _, piece in records if piece is not None) == [0, 4] and len(records) == 2:
            continue
        raise ValueError(f"{symbol['display']}::{name} has no complete, unambiguous location at {stop:#x}: {records}")
    return observed


def verify(directory, architecture, pdb_file):
    pe = PeImage((directory/"machines.exe").read_bytes())
    pdb = MsfFile(pdb_file.read_bytes())
    if (pe.machine, pe.rsds()[2]) != ({"x86":0x14c, "arm64":0xaa64}[architecture], "machines.pdb"):
        raise ValueError("Wrong target or recorded PDB path")
    guid, age, _ = pe.rsds()
    if pdb.read(1)[12:28] != guid or struct.unpack_from("<I",pdb.read(1),8)[0] != age:
        raise ValueError("PDB identity differs from the original executable")
    original = linker_symbols(pe,(directory/"machines.map").read_text())
    public = indexed_publics(pdb)
    types = records(pdb.read(2))
    symbols = procedures(pdb, pe, types)
    if architecture == "x86":
        member, = [name for name in original if name.startswith("?bump@Accumulator@@")]
        expected = [("_entry",0,0), ("_cdecl_calc",0,2), ("_stdcall_calc@8",7,2),
                    ("@fastcall_calc@12",4,3), (member,11,1)]
    else:
        expected = [("entry",0,0), ("cdecl_calc",0,2), ("arm_arguments",0,11)]
    seen = {}
    for name, convention, count in expected:
        rva = original[name]
        (segment,offset,flags), = public[name]
        if address(pe,segment,offset,1) != rva or not flags & 2:
            raise ValueError(f"Wrong public code address or flags for {name}")
        (display, type_index, size, formals), = symbols[rva]
        result, actual_cc, parameters = function_type(types,type_index)
        formal_names = [param for param,_ in formals]
        if convention == 11:
            object_type, = [t for param,t in formals if param == "this"]
            object_parameter(types,object_type)
            if types[type_index][0] == 0x1008:
                if not parameters or parameters[0] != object_type:
                    raise ValueError("Plain thiscall procedure does not bind its explicit object parameter")
                parameters = parameters[1:]
        expected_formals = {
            "entry":[], "_entry":[], "arm_arguments":["first","scale","weight","second","third","fourth","fifth","sixth","seventh","eighth","ninth"],
            "@fastcall_calc@12":["first","second","third"],
        }.get(name,["this","delta"] if convention == 11 else ["first","second"])
        if formal_names != expected_formals:
            raise ValueError(f"{name} has different parameter names or order: {formal_names}")
        if actual_cc != convention or result != 0x74 or len(parameters) != count:
            raise ValueError(f"Incorrect signature for {name}: {result}, {actual_cc}, {parameters}")
        if name == "arm_arguments":
            if parameters[:2] != (0x74,0x41) or parameters[3:] != (0x74,)*8 or aggregate(types,parameters[2]) != "FloatPair":
                raise ValueError("Incorrect integer, double or HFA types in arm_arguments")
        elif parameters != (0x74,) * count:
            raise ValueError(f"Wrong argument types for {name}")
        seen[name] = {"display": display, "rva": rva, "size":size, "convention":actual_cc, "parameters":list(parameters),"formalNames":formal_names}
    code = original_instructions(pe,directory,architecture,seen)
    live = {"cdecl_calc": parameter_locations(pdb, pe, seen[code["chain"][-1]], code["stops"]["forge_cdecl_stop"])}
    if architecture == "arm64":
        live["arm_arguments"] = parameter_locations(pdb, pe, seen["arm_arguments"], code["stops"]["forge_arm_arguments_stop"])
    return {"architecture":architecture,"code":code,"imageSha256":hashlib.sha256(pe.data).hexdigest(),
            "pdbSha256":hashlib.sha256(pdb.data).hexdigest(),"symbols":seen,"locationsAtStops":live}


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for arch in ("x86","arm64"):
        out = root/arch
        report = verify(out,arch,out/"compiler.pdb")
        (out/"symbols.json").write_text(json.dumps(report,indent=4)+"\n")
        print(f"{arch}: verified {len(report['symbols'])} decorated publics, procedure addresses and signatures")
