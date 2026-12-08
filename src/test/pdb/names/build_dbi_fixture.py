"""Compile the freestanding x64 fixture and record the linked addresses without consulting Forge."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

RECORD = re.compile(r"(?m)^\s*- Kind:\s+(S_[A-Z0-9_]+)\s*$")
NAMES = {"entry":"curated_entry", "scale":"curated_scale", "global_counter":"curated_counter"}


def linked_rvas(image, yaml):
    pe = image.read_bytes()
    header = struct.unpack_from("<I", pe, 60)[0]
    if pe[header:header+4] != b"PE\0\0":
        raise ValueError("missing PE header")
    machine, sections, _, symtab, nsyms, optsize = struct.unpack_from("<HHIIIH", pe, header + 4)
    opt = header + 24
    if machine != 0x8664 or struct.unpack_from("<H",pe,opt)[0] != 0x20b or symtab or nsyms:
        raise ValueError("expected an x64 PE32+ with no COFF symbols")
    base = struct.unpack_from("<Q",pe,opt+24)[0]
    sections = [struct.unpack_from("<II",pe,opt+optsize+i*40+8) for i in range(sections)]
    unwind_rva, unwind_bytes = struct.unpack_from("<II",pe,opt+112+3*8)
    if unwind_rva == 0 or unwind_bytes < 12:
        raise ValueError("the x64 caller requires a runtime function table for the stack check")
    rows = list(RECORD.finditer(yaml))
    rvas = {}
    for i, record in enumerate(rows):
        kind = record[1]
        if kind not in ("S_GPROC32","S_LPROC32","S_PUB32"):
            continue
        block = yaml[record.end():rows[i+1].start() if i+1 < len(rows) else None]
        name = re.search(r"^\s*(?:Name|DisplayName):\s+(entry|scale|global_counter)\s*$", block, re.M)
        if not name or ((kind=="S_PUB32") != (name[1]=="global_counter")):
            continue
        def number(key):
            return int(re.search(r"^\s*"+key+r":\s+(\d+)\s*$", block, re.M)[1])
        section = number("Segment")
        if not 1 <= section <= len(sections):
            raise ValueError(f"invalid reference section for {name[1]}")
        size, rva = sections[section-1]
        offset = number("Offset")
        length = 4 if kind=="S_PUB32" else number("CodeSize")
        if length < 1 or offset+length > size or NAMES[name[1]] in rvas:
            raise ValueError(f"invalid or duplicate reference range for {name[1]}")
        rvas[NAMES[name[1]]] = rva + offset
        if name[1]=="entry":
            rvas["entryLength"]=length
    if set(rvas) != set(NAMES.values()) | {"entryLength"}:
        raise ValueError(f"reference symbol inventory incomplete: {rvas}")
    return base,rvas


def build(work, source, clang, linker, pdbutil, readobj):
    work=work.resolve()
    work.mkdir(parents=True)
    original=work/"reference.exe"
    for argv in ([clang, "--target=x86_64-pc-windows-msvc", "-g", "-gcodeview", "-O0", "-fno-inline",
            "-ffreestanding", "-fasynchronous-unwind-tables", "-c", str(source.resolve(strict=True)), "-o", "fixture.obj"],
            [linker, "/nologo", "/entry:entry", "/subsystem:console", "/nodefaultlib", "/machine:x64",
            "/debug:full", "/brepro", "/pdb:reference.pdb", "/pdbaltpath:fixture.pdb", "/out:reference.exe", "fixture.obj"]):
        subprocess.run(argv, cwd=work, check=True, timeout=120)
    def dump(program, *argv):
        return subprocess.check_output([program,*argv],cwd=work,text=True,timeout=90)
    records = dump(pdbutil, "pdb2yaml", "--modules", "--module-syms", "--publics-stream", "reference.pdb")
    (work/"reference-records.yaml").write_text(records,encoding="utf-8")
    unwind = dump(readobj, "--unwind", "reference.exe")
    (work/"unwind.txt").write_text(unwind,encoding="utf-8")
    if unwind.count("RuntimeFunction {") < 2:
        raise ValueError("missing unwind coverage for the two fixture functions")
    base,rvas=linked_rvas(original,records)
    case=work/"input"
    case.mkdir()
    stripped=case/"fixture.exe"
    shutil.copyfile(original,stripped)
    facts={"preferredBase":base,"rvas":rvas,"inputSha256":hashlib.sha256(stripped.read_bytes()).hexdigest()}
    (work/"reference.json").write_text(json.dumps(facts,indent=4)+"\n",encoding="utf-8")
    return facts
