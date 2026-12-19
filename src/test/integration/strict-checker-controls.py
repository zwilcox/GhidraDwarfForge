#!/usr/bin/env python3
"""Run the independent checker on known ELF/DWARF fixtures without a producer or target hardware."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile

import compiler_reader_corpus

HERE = Path(__file__).resolve().parent


def declaration_reference(order, width, version, attribute, owner, target, cross_unit, uleb):
    pack = lambda fmt, *values: struct.pack(order + fmt, *values)
    # Local references look backward. DW_FORM_ref_addr points forward into a different CU.
    declaration = b"\x3c\x19" if attribute == 0x47 else b""  # DW_AT_declaration / DW_FORM_flag_present
    abbrev = (b"\x01\x11\x01\x10\x17\0\0\x02" + uleb(owner) +
        bytes([0, attribute, 0x10 if cross_unit else 0x13, 0, 0, 3]) + uleb(target) + b"\0" + declaration + bytes(2) +
        b"\x04\x2e\x01\0\0\x05\x13\x01\0\0\x06" + uleb(0x4109) + b"\x01\0\0\x07\x11\x01\0\0\0")
    header = pack("HIB", 4, 0, width) if version == 4 else pack("HBBI", 5, 1, width, 0)
    root = header + b"\x01" + pack("I", 0)

    def unit(unit_root, children):
        body = unit_root + children + bytes(1)
        return pack("I", len(body)) + body

    # Members belong to an aggregate. Inline instances and GNU call sites
    # belong to a function, and GNU call-site parameters belong to a call site.
    parents = {0x0d: b"\x05", 0x05: b"\x04", 0x1d: b"\x04", 0x4109: b"\x04", 0x410a: b"\x04\x06"}
    owner_scope = parents.get(owner, b"")
    target_scope = parents.get(target, b"")
    destination = target_scope + b"\x03" + bytes(len(target_scope))
    declaration_root = header + b"\x07" if cross_unit else root
    target_offset = 4 + len(declaration_root) + len(target_scope)
    if cross_unit:
        target_offset += len(unit(root, owner_scope + bytes(5 + len(owner_scope))))
    origin = owner_scope + b"\x02" + pack("I", target_offset) + bytes(len(owner_scope))
    if cross_unit:
        info = unit(root, origin) + unit(declaration_root, destination)
    else:
        info = unit(root, destination + origin)
    return {".debug_info": info, ".debug_abbrev": abbrev}


def type_units(order, width, version, fault=None):
    pack = lambda fmt, *values: struct.pack(order + fmt, *values)
    signature = 0x8fc14a669f33ab28
    # CU -> variable with ref_sig8. TU -> base type and a pointer with ref4.
    abbrev = bytes([1, 0x11, 1, 0, 0, 2, 0x34, 0, 0x49, 0x20, 0, 0,
        3, 0x41, 1, 0, 0, 4, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0,
        5, 0x0f, 0, 0x49, 0x13, 0, 0, 0])
    legacy = pack("HIB", 4, 0, width)
    cu = legacy if version == 4 else pack("HBBI", 5, 1, width, 0)
    cu += bytes([1, 2]) + pack("Q", signature + (fault == "missing")) + bytes(1)
    info = pack("I", len(cu)) + cu
    tu = legacy if version == 4 else pack("HBBI", 5, 2, width, 0)
    root = 4 + len(tu) + 12
    base = root + 1
    target = {"wrong-tag": root, "interior": base + 1, "outside": 0xffffff}.get(fault, base)
    tu += pack("QI", signature, target) + b"\x03\x04int\0\x04\x05\x05" + pack("I", base) + bytes(1)
    types = pack("I", len(tu)) + tu
    sections = {".debug_abbrev": abbrev, ".debug_info": info}
    if version == 4:
        sections[".debug_types"] = types
    else:
        sections[".debug_info"] += types
    return sections


def root_sections(order, width, unit_type, root_tag):
    # Type headers reference a real base-type child, independent of the root tag under test.
    typed = unit_type in (2, 6)
    abbrev = bytes([1, root_tag, int(typed), 0, 0, 2, 0x24, 0, 3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, 0])
    header = struct.pack(order + "HBBI", 5, unit_type, width, 0)
    if unit_type in (2, 4, 5, 6):
        header += struct.pack(order + "Q", 1234)
    if typed:
        header += struct.pack(order + "I", 4 + len(header) + 4 + 1)
    body = header + b"\x01" + (b"\x02int\0\x04\x05\0" if typed else b"")
    return {".debug_abbrev": abbrev, ".debug_info": struct.pack(order + "I", len(body)) + body}


def list_sections(order, width, locations, fault=None, indexed=False, *, entries=None, addresses=None):
    pack = lambda fmt, *args: struct.pack(order + fmt, *args)
    attr = 0x02 if locations else 0x55
    base_attr = 0x8c if locations else 0x74
    form = (0x22 if locations else 0x23) if indexed else 0x17
    # Keep one variable or subprogram below the CU and target four text bytes.
    abbrev = bytes([1, 0x11, 1])
    if indexed:
        abbrev += (bytes([0x8c, 1]) if locations else bytes([base_attr])) + bytes([0x17])
    if addresses is not None:
        abbrev += bytes([0x73, 0x17])  # DW_AT_addr_base / DW_FORM_sec_offset
    abbrev += bytes([0, 0, 2, 0x34 if locations else 0x2e, 0, attr, form, 0, 0, 0])
    cu = pack("HBBI", 5, 1, width, 0) + bytes([1]) + (pack("I", 12) if indexed else b"")
    if addresses is not None:
        cu += pack("I", 8)
    cu += bytes([2]) + (bytes([int(fault == "index")]) if indexed else pack("I", 12)) + bytes(1)
    table = pack("I", 0 if fault == "table" else 4) if indexed else b""
    body = pack("HBBI", 4 if fault == "version" else 5,
        3 if fault == "width" else width, 0, int(indexed)) + table
    word = "Q" if width == 8 else "I"
    if entries is None:
        entries = bytes([8 if locations else 7]) + pack(word, 0x1000) + bytes([4])
        if locations:
            entries += bytes([2, 0x08, 0])  # DW_OP_const1u with a zero operand
    body += entries
    if fault not in ("end", "next"):
        body += bytes(1)
    length = {"empty": 0, "long": len(body) + 1}.get(fault, len(body))
    lists = pack("I", length) + body
    if fault == "next":
        # A second, valid contribution cannot terminate the first one.
        lists += pack("IHBBIB", 9, 5, width, 0, 0, 0)
    result = {".debug_info": pack("I", len(cu)) + cu, ".debug_abbrev": abbrev,
        ".debug_loclists" if locations else ".debug_rnglists": lists}
    if addresses is not None:
        addr = pack("HBB", 5, width, 0) + b"".join(pack(word, value) for value in addresses)
        result[".debug_addr"] = pack("I", len(addr)) + addr
    return result


def address_table(order, width, cu=0, begin=0x1000, length=4, terminated=True):
    word = "Q" if width == 8 else "I"
    body = struct.pack(order + "HIBB", 2, cu, width, 0)
    body += bytes(-(len(body) + 4) % (2 * width))
    body += struct.pack(order + word * 2, begin, length)
    if terminated:
        body += bytes(2 * width)
    return struct.pack(order + "I", len(body)) + body


def export_frames(order, starts):
    """A DWARF 4 CIE and a two-byte FDE at each start. The ELF64 fixture's four text bytes are at 0x1000."""
    cie = b'\xff' * 4 + bytes([4, 0, 8, 0, 1, 0x78, 16, 0x0c, 7, 8])
    cie += bytes(-(4 + len(cie)) % 8)
    data = struct.pack(order + 'I', len(cie)) + cie
    for start in starts:
        data += struct.pack(order + 'IIQQ', 20, 0, start, 2)
    return data


def relocatable_frames(work, checker):
    for name, obj, linked in compiler_reader_corpus.frame_objects(work):
        for image in (obj, linked):
            before = hashlib.sha256(image.read_bytes()).digest()
            report = subprocess.run([checker, "--verify-original", image], capture_output=True, text=True)
            if name == "backward":
                assert report.returncode == 1 and "goes backward" in report.stderr, report
            else:
                assert report.returncode == 0, report
                view = subprocess.check_output(["readelf", "--debug-dump=frames", image], text=True)
                records = len(re.findall(r"(?m)^\w+ .*? (?:CIE|FDE)\b", view))
                assert f" frames={records} " in report.stdout and records >= 2, (report, view)
                if name == "eh-groups":
                    assert len(re.findall(r"FDE cie=", view)) == 2, view
                if name in ("debug", "grouped"):
                    refs = re.findall(r"FDE cie=([0-9a-f]+)", view)
                    assert len(refs) == 2 and int(refs[0], 16) == 0, view
                    assert (int(refs[1], 16) == 0) == (name == "grouped" and image == obj), view
                else:
                    pc = int(re.search(r"FDE cie=\w+ pc=([0-9a-f]+)", view)[1], 16)
                    step = int(re.search(r"DW_CFA_set_loc: (?:0x)?([0-9a-f]+)", view)[1], 16)
                    assert step == pc + 1, view
            assert hashlib.sha256(image.read_bytes()).digest() == before


def gcc_controls(work, checker, dwarfdump):
    relocatable_frames(work, checker)
    for obj in (*compiler_reader_corpus.exception_personality_objects(work), *compiler_reader_corpus.cross_target_frame_objects(work, dwarfdump)):
        report = subprocess.check_output([checker, "--verify-original", obj], text=True)
        assert int(re.search(r" frames=(\d+)", report)[1]) >= 2, report
        if obj.name.endswith(('-debug.o', '-unwind.o')):
            rows = int(re.search(r' line_rows=(\d+)', report)[1])
            assert (rows >= 2 if obj.name.endswith('-debug.o') else rows == 0), report
    for obj, diagnostic in compiler_reader_corpus.riscv_difference_controls(work):
        result = subprocess.run([checker, "--verify-original", obj], capture_output=True, text=True)
        if diagnostic:
            assert result.returncode == 1 and diagnostic in result.stderr, result
        else:
            assert result.returncode == 0 and " frames=2 " in result.stdout, result
    for obj in compiler_reader_corpus.riscv_uleb_objects(work, dwarfdump):
        report = subprocess.check_output([checker, "--verify-original", obj], text=True)
        assert int(re.search(r" locations=(\d+)", report)[1]) > 0, report
    print("relocatable-frame-controls=PASS REL/RELA, two CIEs, PC-relative rows, C++ personalities")
    source = work / "legacy.cpp"
    source.write_text("""struct Point { int x, y; };
struct Rect { Point a, b; };
Rect rect;
__attribute__((noinline)) int work(int n) {
    int result = n + rect.a.x;
    result += result * n;
    return result - rect.b.y;
}
int main(int argc, char **) {
    return work(argc);
}
""", encoding="ascii")
    for version, bits in ((2, 32), (3, 32), (2, 64), (3, 64), (4, 32)):
        image = work / f"gcc-dwarf{version}-{bits}"
        subprocess.run(["g++", "-O2", "-fvar-tracking-assignments", f"-gdwarf-{version}",
            f"-gdwarf{bits}", "-fdebug-types-section", "-no-pie", source, "-o", image], check=True)
        abbrevs = subprocess.check_output(["readelf", "--debug-dump=abbrev", image], text=True)
        if version < 4:
            assert f"DW_AT_GNU_locviews DW_FORM_data{bits // 8}" in abbrevs, image
        else:
            assert "DW_TAG_type_unit" in abbrevs, image
        lines = subprocess.check_output(["readelf", "--debug-dump=decodedline", image], text=True)
        expected_rows = len(re.findall(r"^legacy\.cpp\s+(?:\d+|-)\s+0x", lines, re.MULTILINE))
        report = subprocess.check_output([checker, "--verify-original", image], text=True)
        assert expected_rows > 0 and f" line_rows={expected_rows} " in report, (image, lines, report)
        if version == 4:
            assert int(re.search(r" units=(\d+) ", report).group(1)) >= 3, report

    for _, obj, linked in compiler_reader_corpus.grouped_type_objects(work):
        for image in (obj, linked):
            before = hashlib.sha256(image.read_bytes()).digest()
            report = subprocess.check_output([checker, "--verify-original", image], text=True, timeout=45)
            assert " units=3 " in report and int(re.search(r" references=(\d+)", report)[1]) > 0, report
            assert before == hashlib.sha256(image.read_bytes()).digest()
    ambiguous = compiler_reader_corpus.duplicate_group_member_names(work)
    result = subprocess.run([checker, "--verify-original", ambiguous], capture_output=True, text=True, timeout=45)
    assert result.returncode == 1 and "duplicate DWARF section" in result.stderr, result


def rust_last_byte(work, checker, dwarfdump):
    # rustc emits a real data tuple in .debug_aranges; the code is linked separately.
    root = work / "rust-final-byte"
    root.mkdir()
    (root / "fixture.rs").write_text("""#![no_std]
#[used]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".last")]
pub static LAST_BYTE: u8 = 0;
#[unsafe(no_mangle)]
pub extern "C" fn entry() -> u8 { 7 }
""")
    (root / "layout.ld").write_text("""ENTRY(entry)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    .text 0x401000 : { *(.text .text.*) } :code
    .last 0xffffffffffffffff (NOLOAD) : { KEEP(*(.last)) } :data
    /DISCARD/ : { *(.eh_frame) *(.comment) *(.note*) }
}
""")

    def run(*command):
        return subprocess.run(command, cwd=root, check=True, capture_output=True, timeout=45).stdout

    run("rustc", "--edition=2024", "--crate-type=lib", "--emit=obj", "-Cpanic=abort",
        "-Crelocation-model=static", "-Cdebuginfo=2", "-Copt-level=1", "fixture.rs", "-o", "fixture.o")
    run("ld", "-T", "layout.ld", "fixture.o", "-o", "original")
    original = (root / "original").read_bytes()
    run(dwarfdump, "--verify", "original")
    run(checker, "--verify-original", "original")
    run("objcopy", "--dump-section", ".debug_aranges=tuples", "original", "dump-copy")
    tuples = (root / "tuples").read_bytes()
    last = (1 << 64) - 1
    entry = struct.pack("<QQ", last, 1)
    assert tuples.count(entry) == 1, "missing compiler tuple for LAST_BYTE"
    (root / "invalid-tuples").write_bytes(tuples.replace(entry, struct.pack("<QQ", last, 2)))
    run("objcopy", "--update-section", ".debug_aranges=invalid-tuples", "original", "past-end")
    bad = subprocess.run([checker, "--verify-original", "past-end"], cwd=root, capture_output=True, timeout=45)
    assert bad.returncode == 1 and b"outside a valid" in bad.stderr, bad
    assert (root / "original").read_bytes() == original


def check_frame_rows(path, name, expected_frames, dwarfdump):
    # GNU readelf can stop parsing an augmentation string at a zero-sized B/G marker.
    command = [dwarfdump, "--eh-frame"] if dwarfdump else ["readelf", "--debug-dump=frames"]
    dump = subprocess.run([*command, path], check=True,
        capture_output=True, text=True)
    fields = re.findall(r" FDE .*pc=([a-fA-F0-9]+)\.{2,3}([a-fA-F0-9]+)", dump.stdout)
    ranges = [(int(begin, 16), int(end, 16)) for begin, end in fields]
    expected = [(0x1000, 0x1002), (0x1002, 0x1004)] if expected_frames == 4 else [(0x1000, 0x1004)]
    assert not dump.stderr and ranges == expected, (name, ranges, dump.stderr)
    assert dump.stdout.count("DW_CFA_def_cfa_offset:") == len(expected), (name, dump.stdout)


def terminal_allocation(wide, order, data, size):
    # The appended section is NOBITS data at the last address of the target.
    word = "Q" if wide else "I"
    fmt = order + ("II4QII2Q" if wide else "10I")
    shoff = struct.unpack_from(order + word, data, 40 if wide else 32)[0]
    address = 2 ** (64 if wide else 32) - 1
    offset = shoff + 5 * struct.calcsize(fmt)
    name = struct.unpack_from(order + "I", data, offset)[0]
    struct.pack_into(fmt, data, offset, name, 8, 3, address, 0, size, 0, 0, 1, 0)
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checker", type=Path, nargs="?")
    parser.add_argument("--emit-corpus", action="store_true",
        help="write the same fixture bytes and diagnostic expectations for the Java test JVM")
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--gcc-tests", action="store_true")
    parser.add_argument("--rust-tests", action="store_true", help="link a rustc data tuple at the final ELF64 address on Linux x86-64")
    parser.add_argument("--gdb-values", action="store_true", help="verify typed values with gdb-multiarch and LLVM")
    args = parser.parse_args()
    if args.emit_corpus == bool(args.checker) or (args.emit_corpus and (args.gcc_tests or args.rust_tests or args.gdb_values)):
        parser.error("select a checker or --emit-corpus; external tool comparisons require a checker")
    checker = args.checker.resolve(strict=True) if args.checker else None
    dwarfdump = compiler_reader_corpus.llvm_dwarfdump() if args.gcc_tests or args.rust_tests or args.gdb_values else None
    args.results.mkdir(parents=True, exist_ok=True)
    evidence = args.results if args.emit_corpus else Path(tempfile.mkdtemp(dir=args.results, prefix="run."))
    cases = []
    extended = runpy.run_path(str(HERE / "dwarfdump-extended-programs.py"))
    vector = runpy.run_path(str(HERE / "dwarfdump-gnu-vector.py"))["fixture"]
    locviews = runpy.run_path(str(HERE / "dwarfdump-locviews.py"))["fixture"]
    conventions = runpy.run_path(str(HERE / "dwarfdump-subroutine-conventions.py"))["fixture"]
    bounds = runpy.run_path(str(HERE / "dwarfdump-elf-bounds.py"))["fixture"]
    scopes = runpy.run_path(str(HERE / "dwarfdump-scope-files.py"))["sections"]
    uleb = runpy.run_path(str(HERE / "dwarfdump-line-sequences.py"))["uleb"]
    frames = runpy.run_path(str(HERE / "dwarfdump-eh-terminators.py"))
    print(f"strict-checker-controls={evidence}", flush=True)
    with tempfile.TemporaryDirectory(dir=evidence) as work:
        path = Path(work) / "fixture.elf"
        if args.gcc_tests:
            gcc_controls(Path(work), checker, dwarfdump)
            subprocess.run([sys.executable, "-B", HERE / "linker-gc-original.py", "--rust-checker", checker,
                "--results", Path(work) / "linker-gc"], check=True)
        if args.rust_tests:
            rust_last_byte(Path(work), checker, dwarfdump)

        def check(name, data, diagnostic=None, *, mode="--verify", debugger_value=None, llvm_unit=None, llvm_frames=False, **counts):
            before = hashlib.sha256(data).hexdigest()
            if args.emit_corpus:
                filename = f"{len(cases)}.elf"
                (evidence / filename).write_bytes(data)
                case = {"case": name, "file": filename, "sha256": before, "diagnostic": diagnostic}
                if mode != "--verify":
                    case["mode"] = mode
                if counts:
                    case["expected_counts"] = counts
                cases.append(case)
                return
            path.write_bytes(data)
            result = subprocess.run([str(checker), mode, str(path)], capture_output=True,
                text=True, timeout=30)
            debugger = {}
            if diagnostic is None:
                assert result.returncode == 0 and not result.stderr, (name, result)
                unit_count = "0" if counts.get("units") == 0 else "[1-9][0-9]*"
                assert re.search(rf"^forge-dwarf-check 1 units={unit_count} .* frame_alignment=[0-9]+$",
                    result.stdout, re.MULTILINE), (name, result.stdout)
                for key, value in counts.items():
                    assert f"{key}={value}" in result.stdout.split(), (name, result.stdout)
                if debugger_value is not None and args.gdb_values:
                    gdb = subprocess.run(["gdb-multiarch", "-nx", "-batch", path, "-ex", "ptype answer", "-ex", "print answer"],
                        capture_output=True, text=True, timeout=30)
                    assert gdb.returncode == 0 and gdb.stdout.splitlines()[-2:] == [
                        "type = int", f"$1 = {debugger_value}"], (name, gdb.stdout, gdb.stderr)
                    debugger["gdb"] = gdb.stdout.strip()
                if (debugger_value is not None or llvm_unit is not None) and args.gdb_values:
                    llvm = subprocess.run([dwarfdump, "--verify", path], capture_output=True, text=True, timeout=30, check=True)
                    assert "No errors." in llvm.stdout, (name, llvm.stdout, llvm.stderr)
                    if llvm_unit is not None:
                        assert f'"{llvm_unit}"' in llvm.stdout, (name, llvm.stdout)
                    debugger["llvm"] = llvm.stdout.strip()
                if "frames" in counts and args.gcc_tests:
                    check_frame_rows(path, name, counts["frames"], dwarfdump if llvm_frames else None)
                if args.gcc_tests and name.startswith("line/") and name.endswith("/opcodes"):
                    decoded = subprocess.run(["readelf", "--debug-dump=decodedline", path],
                        capture_output=True, text=True, check=True)
                    positions = re.findall(r"^\S+\s+(\d+|-)\s+(0x[0-9a-f]+)", decoded.stdout, re.MULTILINE)
                    assert not decoded.stderr and positions == [("1", "0x1000"), ("6", "0x1002"), ("-", "0x1004")], (
                        name, positions, decoded.stderr)
            else:
                assert result.returncode == 1 and not result.stdout, (name, result)
                assert re.search(diagnostic, result.stderr, re.IGNORECASE), (name, result.stderr, diagnostic)
            assert hashlib.sha256(path.read_bytes()).hexdigest() == before, name
            cases.append({"case": name, "sha256": before, "exit": result.returncode,
                "report": result.stdout.strip(), "diagnostic": result.stderr.strip(), **debugger})

        relocated = runpy.run_path(str(HERE / "dwarfdump-relocated-address.py"))
        def check_relocation(name, data, diagnostic=None):
            if diagnostic is None:
                check(name, data, ranges=1)
            else:
                check(name, data, diagnostic)

        relocated["checks"](check_relocation, strict_headers=args.emit_corpus)
        relocated["overflow_checks"](check_relocation if args.emit_corpus else None, path if args.gcc_tests else None)
        relocated["operand_width_checks"](check_relocation if args.emit_corpus else None, path if args.gcc_tests else None)
        relocated["mips_halfwords"](check_relocation if args.emit_corpus else None, path if args.gcc_tests else None)
        relocated["mips64el_rel"](check_relocation if args.emit_corpus else None, path if args.gcc_tests else None)
        relocated["symbol_table_checks"](check_relocation, strict_headers=args.emit_corpus,
            gnu_object=path if args.gcc_tests else None)
        type_references = runpy.run_path(str(HERE / "dwarfdump-type-references.py"))
        type_references["checks"](frames["with_sections"], check)
        indexed_tables = runpy.run_path(str(HERE / "dwarfdump-indexed-tables.py"))
        indexed_tables["checks"](frames["with_sections"], check, strict_headers=args.emit_corpus)
        unit_bounds = runpy.run_path(str(HERE / "dwarfdump-unit-bounds.py"))
        unit_bounds["checks"](frames["with_sections"], check, strict_headers=args.emit_corpus)
        source_sections = scopes("<", 8, 5)
        original = frames["with_sections"](True, "<", {}, rename={".debug_info": ".unused_info", ".debug_abbrev": ".unused_abbrev"})
        check("cli/stripped-original", original, mode="--verify-original", units=0, entries=0)
        check("cli/stripped-as-sidecar", original, "compilation unit|missing .debug_info")
        check("cli/original-with-source", frames["with_sections"](True, "<", source_sections),
            mode="--verify-original", units=1)
        if args.emit_corpus:
            # The production Java CLI also has a stricter mode for newly exported sidecars.
            check("cli/export-with-source", frames["with_sections"](True, "<", source_sections),
                mode="--verify-export", units=1)
            # Every exported line table must be the one a unit references, and it must be DWARF 5.
            # A table with a valid file list and no rows still represents a failed decompilation.
            line = source_sections[".debug_line"]
            program = 19  # DW_LNE_set_address, one row and DW_LNE_end_sequence for an eight-byte address
            empty_table = struct.pack("<I", len(line) - 4 - program) + line[4:-program]
            check("cli/export-file-table-without-rows", frames["with_sections"](True, "<",
                {**source_sections, ".debug_line": empty_table}), mode="--verify-export", units=1, line_rows=0)
            unit = struct.pack("<HBBI", 5, 1, 8, 0) + b"\x01example.c\0"
            name_only = {".debug_abbrev": bytes([1, 0x11, 0, 3, 8, 0, 0, 0]),
                ".debug_info": struct.pack("<I", len(unit)) + unit}
            for label, table in (("byte", b"\xff"), ("table", line)):
                check(f"cli/export-unreferenced-line-{label}", frames["with_sections"](True, "<",
                    {**name_only, ".debug_line": table}), "line table is not referenced", mode="--verify-export")
            check("cli/general-unreferenced-line-table", frames["with_sections"](True, "<",
                {**name_only, ".debug_line": line}), units=1, line_rows=0)
            check("cli/export-trailing-line-table", frames["with_sections"](True, "<",
                {**source_sections, ".debug_line": line + line}), "line table is not referenced", mode="--verify-export")
            older = frames["with_sections"](True, "<", scopes("<", 8, 4))
            check("cli/export-line-version-4", older, "exported line program is not DWARF 5", mode="--verify-export")
            check("cli/general-line-version-4", older, units=1)
            for section in (".debug_info", ".debug_abbrev", ".debug_line"):
                empty = frames["with_sections"](True, "<", {**source_sections, section: b""})
                missing = {name: data for name, data in source_sections.items() if name != section}
                renamed = {} if section == ".debug_line" else {section: ".unused"}
                absent = frames["with_sections"](True, "<", missing, rename=renamed)
                for label, elf in (("empty", empty), ("absent", absent)):
                    check(f"cli/export-{label}-{section}", elf, re.escape("missing " + section), mode="--verify-export")
            # Forge writes an export's call-frame information, so each FDE there must describe code, once.
            # Original files keep what their producers wrote.
            def with_frames(*starts):
                return frames["with_sections"](True, "<", {**source_sections, ".debug_frame": export_frames("<", starts)})
            check("cli/export-frames", with_frames(0x1000, 0x1002), mode="--verify-export", units=1, frames=3)
            overlapping = with_frames(0x1000, 0x1001)
            check("cli/export-overlapping-frames", overlapping, re.escape("overlapping FDE ranges in .debug_frame at 0x1001"),
                mode="--verify-export")
            check("cli/original-overlapping-frames", overlapping, mode="--verify-original", units=1, frames=3)
            relocatable = bytearray(overlapping)
            struct.pack_into("<H", relocatable, 16, 1)
            check("cli/export-relocatable-frames", bytes(relocatable), mode="--verify-export", units=1, frames=3)
            check("cli/export-frame-outside-text", with_frames(0x1000, 0x1004),
                re.escape("FDE range 0x1004..0x1006 outside a valid .text range"), mode="--verify-export")
        compression = runpy.run_path(str(HERE / "dwarfdump-compression.py"))
        compression["checks"](frames["with_sections"], check, strict_headers=args.emit_corpus)
        line_tables = runpy.run_path(str(HERE / "dwarfdump-line-tables.py"))
        line_tables["checks"](frames["with_sections"], check, strict_headers=args.emit_corpus)
        variable_values = runpy.run_path(str(HERE / "dwarfdump-variable-values.py"))
        variable_values["checks"](frames["with_sections"], check)
        for wide in (False, True):
            for order in ("<", ">"):
                prefix = ("elf64" if wide else "elf32") + ("le/" if order == "<" else "be/")
                width = 8 if wide else 4
                limit = 1 << (width * 8)
                base = limit - 4
                last = struct.pack(order + ("Q" if wide else "I"), limit - 1)
                end_sequence = bytes([0, 1, 1])
                # Scope covers all four bytes. The parameter uses a register for three,
                # so both absolute loclist endpoints are representable.
                for label, ops, max_ops, error in (
                        ("advance", bytes([2, 4]), 1, None),
                        ("fixed", bytes([9]) + struct.pack(order + "H", 4), 1, None),
                        ("special", bytes([13 + 3 * 14, 2, 1]), 1, None),
                        ("const-add", bytes([8]), 4, None),
                        ("multi-op", bytes([2, 3, 2, 13]), 4, None),
                        ("set-last", bytes([0, width + 1, 2]) + last + bytes([1, 2, 1]), 1, None),
                        ("past", bytes([2, 5]), 1, "outside a valid"),
                        ("fixed-past", bytes([9]) + struct.pack(order + "H", 5), 1, "outside a valid")):
                    check(prefix + "line-ceiling-" + label, bounds(wide, order, base, base,
                        location_size=3, line_ops=bytes([1]) + ops + end_sequence, max_ops=max_ops), error)
                for length, error in ((1, None), (2, "outside a valid|address overflow")):
                    check(prefix + f"aranges-ceiling-{length}", bounds(wide, order, base, base,
                        location_size=3, aranges=address_table(order, width, begin=limit - 1, length=length)), error)
                ordinary = extended["fixture"](wide, order)
                check(prefix + "ordinary", ordinary)
                base = extended["Header"](ordinary)
                # With ordinary counts, all reserved fields in section zero must be zero.
                fields = (("flags", 8, base.word), ("address", 16 if wide else 12, base.word),
                    ("offset", 24 if wide else 16, base.word), ("size", 32 if wide else 20, base.word),
                    ("link", 40 if wide else 24, "I"), ("info", base.shinfo_field, "I"),
                    ("alignment", 48 if wide else 32, base.word), ("stride", 56 if wide else 36, base.word))
                for label, at, fmt in fields:
                    copy = bytearray(ordinary)
                    base.put(copy, fmt, base.shoff + at, 1)
                    check(prefix + "nonzero-section-zero-" + label, copy, "section.zero")
                copy = bytearray(ordinary)
                base.put(copy, "H", 52 if wide else 40, 65 if wide else 53)
                check(prefix + "oversized-elf-header", copy, "ELF header")
                for size, diagnostic in ((1, None), (2, "allocated section address overflow")):
                    data = frames["with_sections"](wide, order, {".bss": b""})
                    check(prefix + f"last-allocated-byte-{size}", terminal_allocation(wide, order, data, size),
                        diagnostic)
                for count in (65535, 65536):
                    check(prefix + f"extended-{count}", extended["extended"](ordinary, count))
                valid = extended["extended"](ordinary, 65535)
                header = extended["Header"](valid)
                for kind, field, at, value in (
                        ("small-count", "I", header.shoff + header.shinfo_field, 65534),
                        ("missing-table", header.word, header.phoff_field, 0),
                        ("nonzero-null-name", "I", header.shoff, 1),
                        ("zero-entry-size", "H", header.phsize_field, 0)):
                    copy = bytearray(valid)
                    header.put(copy, field, at, value)
                    check(prefix + kind, copy, "ELF|program header|section.*zero")
                for version in (4, 5):
                    for mode in ("flag", "flag-present", "bad-string", "bad-constant",
                            "bad-reference-form", "bad-expression", "bad-tag", "bad-type"):
                        error = None if not mode.startswith("bad-") else (
                            "reference outside|DIE boundary" if mode == "bad-type" else "DW_AT_GNU_vector")
                        check(prefix + f"vector-{version}-{mode}", vector(wide, order, version, mode), error)
                    for mode, options, error in (("valid", {}, None),
                            ("wrong-type", {"bad_type": True}, "DIE boundary"),
                            ("wrong-form", {"bad_view_form": True}, "DW_AT_GNU_locviews")):
                        check(prefix + f"locviews-{version}-{mode}", locviews(wide, order, version, **options), error)
                for mode, options, error in (("default", {"convention": 1}, None), ("nocall", {}, None),
                        ("llvm-win64", {"convention": 0xc1}, None),
                        ("invalid-low-pc", {"attribute": 0x11}, "invalid on DW_TAG_subroutine_type"),
                        ("invalid-return", {"attribute": 0x2a}, "invalid on DW_TAG_subroutine_type"),
                        ("invalid-form", {"form": 8}, "calling convention form"),
                        ("unknown", {"convention": 0x3f}, "calling_convention"),
                        ("invalid-reference", {"bad_reference": True}, "reference outside")):
                    check(prefix + "convention-" + mode, conventions(wide, order, **options), error)
                for base in (0, 0x100, 0x1fc, 0x200, 0x1000):
                    check(prefix + f"bounds-{base}", bounds(wide, order, base, base))
                    check(prefix + f"after-{base}", bounds(wide, order, base, base + 8), "outside a valid")
                    if base:
                        check(prefix + f"before-{base}", bounds(wide, order, base, base - 4), "outside a valid")
                if args.emit_corpus:
                    # These checks extend the Java verifier beyond the gimli oracle.
                    for label, attribute, owner, target, valid in (
                            ("spec-variable", 0x47, 0x34, 0x34, True), ("spec-method", 0x47, 0x2e, 0x2e, True),
                            ("spec-static-member", 0x47, 0x34, 0x0d, True), ("spec-base-type", 0x47, 0x34, 0x24, False),
                            ("spec-reversed-member", 0x47, 0x0d, 0x34, False), ("spec-inline", 0x47, 0x1d, 0x2e, False),
                            ("origin-variable", 0x31, 0x34, 0x34, True), ("origin-inline", 0x31, 0x1d, 0x2e, True),
                            ("origin-out-of-line", 0x31, 0x2e, 0x2e, True), ("origin-base-type", 0x31, 0x34, 0x24, False),
                            ("origin-member", 0x31, 0x34, 0x0d, False), ("origin-inline-root", 0x31, 0x1d, 0x1d, False),
                            ("gnu-origin-call", 0x31, 0x4109, 0x2e, True), ("gnu-origin-parameter", 0x31, 0x410a, 0x05, True),
                            ("gnu-origin-wrong-parameter", 0x31, 0x410a, 0x34, False)):
                        version = 4 if owner in (0x4109, 0x410a) else 5
                        sample = declaration_reference(order, width, version, attribute, owner, target, order == ">", uleb)
                        sample[".debug_line"] = scopes(order, width, version)[".debug_line"]
                        check(prefix + "declaration-" + label, frames["with_sections"](wide, order, sample),
                            None if valid else "incompatible")
                    for version in (4, 5):
                        for label, options, diagnostic in (
                                ("lexical", {}, None), ("second-range", {"discontiguous": True, "child": 3}, None),
                                ("range-hole", {"discontiguous": True, "child": 1}, "enclosing scope"),
                                ("sibling-code", {"child": 2}, "enclosing scope"),
                                ("partial-siblings", {"sibling": (1, 2)}, "overlapping sibling"),
                                ("contained-siblings", {"sibling": (0, 1)}, "overlapping sibling"),
                                ("folded-functions", {"sibling": (0, 2)}, None),
                                ("equal-non-functions", {"sibling": (0, 2), "sibling_tag": 0x0b}, "overlapping sibling"),
                                ("overlap-in-function", {"function_ranges": [(0, 3), (2, 4)]}, "overlapping ranges within"),
                                ("reversed-overlap", {"function_ranges": [(2, 4), (0, 3)]}, "overlapping ranges within"),
                                ("duplicate-in-function", {"function_ranges": [(0, 2), (0, 2)]}, "overlapping ranges within"),
                                ("adjacent-in-function", {"function_ranges": [(2, 4), (0, 2)]}, None),
                                ("folded-cu", {"cu_ranges": [(0, 2), (0, 2)], "sibling": (0, 2)}, None),
                                ("unproven-cu-duplicate", {"cu_ranges": [(0, 2), (0, 2), (2, 4)]}, "repeated CU range"),
                                ("excess-cu-duplicates", {"cu_ranges": [(0, 2)] * 3, "sibling": (0, 2)}, "repeated CU range"),
                                ("partial-cu-overlap", {"cu_ranges": [(0, 3), (2, 4)]}, "overlapping ranges within"),
                                ("empty-sibling", {"sibling": (1, 0)}, None),
                                ("sibling-in-gap", {"discontiguous": True, "sibling": (1, 2)}, None),
                                ("later-sibling-range", {"discontiguous": True, "sibling": (2, 2)}, "overlapping sibling"),
                                ("different-parents", {"sibling": (1, 2), "separate_namespaces": True}, None),
                                ("inline", {"tag": 0x1d}, None),
                                ("nested-function", {"tag": 0x2e, "child": 2}, None),
                                ("first-absent-file", {"file": 2 if version == 4 else 1}, "absent file"),
                                ("escaped-inline", {"tag": 0x1d, "child": 2}, "enclosing scope"),
                                ("decl-file", {"file": 255}, "absent file"),
                                ("call-file", {"tag": 0x1d, "file": 255}, "absent file"),
                                ("file-directory", {"directory": 127}, "absent directory")):
                            sample = scopes(order, width, version, **options)
                            check(prefix + f"scope-{version}-{label}", frames["with_sections"](wide, order, sample), diagnostic)
                    sample = scopes(order, width, 4, file=2, define_file=True)
                    check(prefix + "scope-4-defined-file", frames["with_sections"](wide, order, sample))
                for locations in (False, True):
                    name = "loclists" if locations else "rnglists"
                    word = lambda address: struct.pack(order + ("Q" if wide else "I"), address)
                    expression = bytes([1, 0x50]) if locations else b""  # DW_OP_reg0
                    base_op, start_end = (6, 7) if locations else (5, 6)
                    # Every description must resolve to precisely the four bytes of .text.
                    ranges = [
                        ("base-index", bytes([1, 0, 4, 0, 4])),
                        ("base-address", bytes([base_op]) + word(0x1000) + bytes([4, 0, 4])),
                        ("indexed-pair", bytes([2, 0, 1])),
                        ("indexed-length", bytes([3, 0, 4])),
                        ("address-pair", bytes([start_end]) + word(0x1000) + word(0x1004)),
                    ]
                    totals = {"locations": 1, "expressions": 1} if locations else {"ranges": 1}
                    for label, description in ranges:
                        sections = list_sections(order, width, locations, indexed=True, entries=description + expression,
                            addresses=[0x1000, 0x1004])
                        check(prefix + name + "/" + label, frames["with_sections"](wide, order, sections), **totals)
                    for label, description, error in (
                            ("bad-index", bytes([3, 2, 4]), "index|offset|end of input"),
                            ("past-end", bytes([3, 0, 5]), "outside a valid"),
                            ("bad-opcode", bytes([0x67]), "unknown|invalid")):
                        sections = list_sections(order, width, locations, entries=description + expression,
                            addresses=[0x1000, 0x1004])
                        check(prefix + name + "/" + label, frames["with_sections"](wide, order, sections), error)
                    if locations:
                        sections = list_sections(order, width, True, entries=bytes([5]) + expression)
                        check(prefix + "default-location", frames["with_sections"](wide, order, sections), **totals)
                        # Signed displacements start just after their operand. End-of-expression is a valid destination.
                        def branch(op, delta):
                            return bytes([op]) + struct.pack(order + "h", delta)

                        valid = b"\x30" + branch(0x28, -4) + branch(0x2f, 1) + b"\x96\x31"
                        for label, ops, error in (
                                ("conditional-backward", valid, None),
                                ("skip-to-end", b"\x31" + branch(0x2f, 1) + b"\x96", None),
                                ("conditional-before-start", b"\x30" + branch(0x28, -5), "branch outside"),
                                ("skip-past-end", branch(0x2f, 1), "branch outside"),
                                ("nested-escape", b"\xa3\x03" + branch(0x2f, 1) + b"\x31", "branch outside")):
                            sections = list_sections(order, width, True, entries=bytes([5, len(ops)]) + ops)
                            check(prefix + "expression-branch/" + label, frames["with_sections"](wide, order, sections),
                                error, **({} if error else totals))
                    for indexed in (False, True):
                        faults = [(None, None), ("end", "terminator"), ("next", "terminator"),
                            ("version", "version"), ("width", "address size"), ("empty", "end of|EOF"),
                            ("long", "end of|EOF")]
                        if indexed:
                            faults += [("index", "index"), ("table", "outside contribution entries")]
                        for fault, diagnostic in faults:
                            sections = list_sections(order, width, locations, fault, indexed)
                            check(prefix + f"{name}-indexed{int(indexed)}-{fault or 'valid'}",
                                frames["with_sections"](wide, order, sections), diagnostic)
                for unit_type, root_tag in ((1, 0x11), (2, 0x41), (3, 0x3c), (4, 0x4a), (5, 0x11), (6, 0x41)):
                    for tag in (0x11, 0x3c, 0x41, 0x4a):
                        sections = root_sections(order, width, unit_type, tag)
                        check(prefix + f"unit-{unit_type}-root-{tag:x}", frames["with_sections"](wide, order, sections),
                            None if tag == root_tag else "invalid root DIE")
                partial = scopes(order, width, 4)
                assert partial[".debug_abbrev"][:2] == bytes([1, 0x11])
                partial[".debug_abbrev"] = bytes([1, 0x3c]) + partial[".debug_abbrev"][2:]
                check(prefix + "v4-partial-root", frames["with_sections"](wide, order, partial))
                for version in (4, 5):
                    for fault, error in ((None, None), ("missing", "unknown type signature"),
                            ("wrong-tag", "refers to DW_TAG_type_unit"),
                            ("interior", "DIE boundary"), ("outside", "outside its unit")):
                        sections = type_units(order, width, version, fault)
                        check(prefix + f"signature-{version}-{fault or 'valid'}",
                            frames["with_sections"](wide, order, sections), error)
                for label, options, error in (("valid", {}, None), ("wrong-cu", {"cu": 1}, "incompatible CU"),
                        ("past-code", {"length": 5}, "tuple.*outside"),
                        ("unterminated", {"terminated": False}, "terminator")):
                    check(prefix + "aranges-" + label, frames["framed"](wide, order, ".debug_aranges",
                        address_table(order, width, **options)), error)
                for label, ops, error in (("remember-restore", bytes([10, 11, 0, 0]), None),
                        ("restore-empty", bytes([11, 0, 0, 0]), "empty stack")):
                    check(prefix + "cfi-" + label, frames["framed"](wide, order, ".eh_frame",
                        frames["entries"](wide, order, ops)), error)
                for offset64 in (False, True):
                    label = prefix + ("dwarf64" if offset64 else "dwarf32") + "-debug-frame-pairs"
                    pairs = frames["debug_frame_pairs"](wide, order, offset64)
                    check(label, frames["framed"](wide, order, ".debug_frame", pairs), frames=4, frame_alignment=0)
                    for delta in (1, -1):
                        invalid = frames["debug_frame_pairs"](wide, order, offset64, delta)
                        check(label + f"-reference-{delta}", frames["framed"](wide, order, ".debug_frame", invalid),
                            "CIE boundary|no entry")
                for id_bytes, version in ((4, 1), (8, 1), (8, 4)):
                    label = prefix + f"extended-eh-id{id_bytes}-v{version}"
                    for ops, error in ((bytes([0x41, 0x0e, 16]), None), (bytes([0x0b]), "empty stack")):
                        payload = frames["extended_eh"](wide, order, id_bytes, ops, version)
                        # LLVM decodes the LSB form. The GNU form is checked in a live GDB
                        # backtrace on x86-64; GNU readelf and LLVM disagree on its layout.
                        counts = {"frame_alignment": 0} if error is None else {}
                        if error is None and id_bytes == 4:
                            counts["frames"] = 2
                        check(label + ("-invalid-row" if error else ""),
                            frames["framed"](wide, order, ".eh_frame", payload), error, llvm_frames=True, **counts)
                for id_bytes in (4, 8):
                    payload = frames["extended_eh"](wide, order, id_bytes, bytes([0x41, 0x0e, 16]), ordinary_cie=True)
                    check(prefix + f"ordinary-cie-extended-fde-{id_bytes}", frames["framed"](wide, order, ".eh_frame", payload),
                        frame_alignment=0)
                if not wide and order == "<":
                    # This FDE has two different, internally consistent address ranges.
                    cie = struct.pack("<II", 12, 0) + bytes([1, 0, 1, 0x7c, 8, 0x0c, 7, 8])
                    fde = struct.pack("<IQQII", 0xffffffff, 16, len(cie) + 12, 1, 0)
                    check(prefix + "ambiguous-extended-eh", frames["framed"](wide, order, ".eh_frame", cie + fde),
                        "ambiguous extended")
                for lsda in (False, True):
                    payload = frames["augmented_entries"](wide, order, lsda)
                    check(prefix + f"eh-personality-lsda-{lsda}", frames["framed"](wide, order, ".eh_frame", payload),
                        frames=2, frame_alignment=0)
                if wide:
                    for spelling, machine, error in (
                            (b'zPBLSGR', 183, None), (b'zPLRSB', 183, None), (b'zGPLRS', 183, None),
                            (b'zPLRSB', 62, 'augmentation|marker'), (b'zPLRSG', 8, 'augmentation|marker'),
                            (b'zPBBLRS', 183, 'augmentation|marker'), (b'BzPLRS', 183, 'augmentation'),
                            (b'zPBLRX', 183, 'augmentation')):
                        payload = frames["augmented_entries"](wide, order, markers=spelling)
                        image = bytearray(frames["framed"](wide, order, ".eh_frame", payload))
                        struct.pack_into(order + "H", image, 18, machine)
                        check(prefix + f"cie-{machine}-{spelling.decode()}", image, error, llvm_frames=True,
                            **({"frames": 2, "frame_alignment": 0} if error is None else {}))
                    invalid_cfi = frames["augmented_entries"](wide, order, markers=b'zPBLRSG', fde_ops=bytes([11]))
                    image = bytearray(frames["framed"](wide, order, ".eh_frame", invalid_cfi))
                    struct.pack_into(order + "H", image, 18, 183)
                    check(prefix + "cie-aarch64-markers-invalid-cfi", image, "empty stack")
                entry = frames["entries"](wide, order)
                for mode, payload in (("empty", bytes(4)), ("padded", bytes(8)),
                        ("entries", entry + bytes(4)), ("unused-tail", bytes(4) + b"unused")):
                    check(prefix + mode, frames["framed"](wide, order, ".eh_frame", payload))
                for mode, payload in (("truncated-length", bytes(3)), ("partial-final", entry + bytes(1)),
                        ("truncated-frame", entry[:-1]), ("truncated-extended", bytes([255]) * 4)):
                    check(prefix + mode, frames["framed"](wide, order, ".eh_frame", payload),
                        "end of|unexpected|offset|EOF")
        cie = bytes([255]) * 8 + bytes([1, 0, 1, 0x7c, 31, 0x0c, 29, 0])
        fde = struct.pack(">QQQ", 0, 0x1000, 4)
        check("irix64be/debug-frame", frames["framed"](True, ">", ".debug_frame",
            struct.pack(">Q", len(cie)) + cie + struct.pack(">Q", len(fde)) + fde))
        check("irix64be/truncated", frames["framed"](True, ">", ".debug_frame", bytes(4)), "IRIX frame")
    (evidence / "results.json").write_text(json.dumps(cases, indent=4) + "\n")
    if args.emit_corpus:
        print(f"strict-checker-corpus={len(cases)}")
        return
    failures = sum(row["exit"] != 0 for row in cases)
    print(f"strict-checker-controls=PASS accepted={len(cases) - failures} rejected={failures}")


if __name__ == "__main__":
    main()
