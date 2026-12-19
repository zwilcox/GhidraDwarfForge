"""Retain compiler fixtures for replay by the measured Java reader smoke test."""
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path


def llvm_dwarfdump():
    executable = shutil.which("llvm-dwarfdump") or shutil.which("llvm-dwarfdump-18")
    if not executable:
        raise RuntimeError("llvm-dwarfdump is required to verify compiler objects")
    return executable


def fixture(results, image, mode, diagnostic):
    # Each independent compiler/LLVM run writes into a fresh child of its results directory.
    return {'case': image.name + ':' + mode, 'file': image.relative_to(results.resolve()).as_posix(),
        'sha256': hashlib.sha256(image.read_bytes()).hexdigest(), 'mode': mode,
        'diagnostic': None if diagnostic is None else re.escape(diagnostic)}


def save(results, cases):
    (results / 'results.json').write_text(json.dumps(cases, indent=2) + '\n', encoding='utf-8')


def grouped_type_objects(work):
    source = Path(__file__).resolve().parents[1] / 'fixtures' / 'grouped-type-units.cpp'
    for version in (4, 5):
        obj = work / f'grouped-types-v{version}.o'
        linked = obj.with_suffix('')
        subprocess.run(['g++', '-O0', f'-gdwarf-{version}', '-fdebug-types-section', '-c', source, '-o', obj],
            check=True, timeout=45)
        subprocess.run(['g++', '-no-pie', obj, '-o', linked], check=True, timeout=45)
        yield version, obj, linked


def duplicate_group_member_names(work):
    # Each member contains a complete DWARF 4 CU using the one global abbreviation table.
    assembly = '.section .debug_abbrev,"",@progbits\n.byte 1,0x11,0,0,0,0\n'
    for index in (1, 2):
        assembly += f'.section .debug_info,"G",@progbits,ambiguous,comdat,unique,{index}\n'
        assembly += '.long 8\n.short 4\n.long 0\n.byte 8,1\n'
    obj = work / 'ambiguous-group.o'
    subprocess.run(['as', '--64', '-o', obj], input=assembly, text=True, check=True, timeout=45)
    return obj


def frame_objects(work):
    # The first CIE describes the CFA with an expression. Only the second CIE's
    # register rule permits the second FDE to change its CFA offset.
    for bits in (32, 64):
        width = bits // 8
        pointer = ".quad" if bits == 64 else ".long"
        sp, ret = (7, 16) if bits == 64 else (4, 8)
        debug = f"""
.section .debug_frame,"",@progbits
.balign {width}
cie1: .long end1-body1
body1: .long -1
.byte 4,0,{width},0,1
.sleb128 -{width}
.byte {ret},0x0f,2,{0x70 + sp},{width}
.balign {width}
end1: .long end2-body2
body2: .long cie1
{pointer} first,2
.balign {width}
end2:
cie2: .long end3-body3
body3: .long -1
.byte 4,0,{width},0,1
.sleb128 -{width}
.byte {ret},0x0c,{sp},{width}
.balign {width}
end3: .long end4-body4
body4: .long cie2
{pointer} second,2
.byte 0x41,0x0e,{2 * width}
.balign {width}
end4:
"""
        eh = f"""
.section .eh_frame,"a",@progbits
.balign {width}
cie: .long fde-cbody
cbody: .long 0
.byte 1
.asciz "zR"
.byte 1
.sleb128 -{width}
.byte {ret},1,0x1b,0x0c,{sp},{width}
.balign {width}
fde: .long done-fbody
fbody: .long .-cie
.long second-.,2
.byte 0,1
.long next_pc-.
.balign {width}
done:
"""
        code = ".text\n.globl first\nfirst: nop\nret\nsecond: nop\nret\n"
        grouped = debug.replace('.section .debug_frame,"",@progbits',
            '.section .debug_frame,"G",@progbits,first,comdat').replace(
            'cie2: .long', '.section .debug_frame,"G",@progbits,second,comdat\ncie2: .long')
        eh_groups = []
        for symbol in ("first", "second"):
            fragment = eh.replace('.section .eh_frame,"a",@progbits',
                f'.section .eh_frame,"aG",@progbits,{symbol},comdat')
            fragment = fragment.replace(".long second-.,2", f".long {symbol}-.,2").replace("next_pc", f"({symbol}+1)")
            for label in ("cie", "cbody", "fde", "fbody", "done"):
                fragment = re.sub(r"\b" + label + r"\b", label + "_" + symbol, fragment)
            eh_groups.append(fragment)
        for name, frames in (("debug", debug), ("grouped", grouped), ("eh-groups", "".join(eh_groups)),
                ("eh", eh.replace("next_pc", "(second+1)")),
                ("backward", eh.replace("next_pc", "first"))):
            source = work / f"frame-{bits}-{name}.s"
            source.write_text(code + frames, encoding="ascii")
            obj = source.with_suffix(".o")
            subprocess.run(["as", f"--{bits}", "-o", obj, source], check=True)
            linked = source.with_suffix(".elf")
            subprocess.run(["ld", "-m", "elf_x86_64" if bits == 64 else "elf_i386",
                "-e", "first", "-o", linked, obj], check=True)
            yield name, obj, linked


def exception_personality_objects(work):
    exception = work / "exception.cpp"
    exception.write_text("extern void work(); int attempt() { try { work(); return 1; } catch (...) { return 0; } }\n")
    for name, flags in (("pic", ["-fPIC"]), ("static", ["-fno-pic", "-fno-pie"])):
        obj = work / f"exception-{name}.o"
        subprocess.run(["g++", "-gdwarf-5", *flags, "-c", exception, "-o", obj], check=True)
        relocations = subprocess.check_output(["readelf", "-Wr", obj], text=True)
        assert "__gxx_personality_v0" in relocations, relocations
        yield obj


def cross_target_frame_objects(work, dwarfdump):
    clang = shutil.which("clang") or shutil.which("clang-18") or shutil.which("clang-16")
    if not clang:
        raise RuntimeError("Clang is required for cross-target frame relocation controls")
    source = work / "increment.c"
    source.write_text("int increment(int value) { return value + 1; }\n")
    targets = (("powerpc-linux-gnu", "R_PPC_REL32"), ("powerpc64-linux-gnu", "R_PPC64_REL32"),
        ("powerpc64le-linux-gnu", "R_PPC64_REL32"), ("s390x-linux-gnu", "R_390_PC32"),
        ("riscv32-linux-gnu", "R_RISCV_32_PCREL"), ("riscv64-linux-gnu", "R_RISCV_32_PCREL"))
    for target, relocation in targets:
        for debug in (False, True):
            obj = work / (target + ("-debug.o" if debug else "-unwind.o"))
            flags = ["-gdwarf-5"] if debug else []
            subprocess.run([clang, "--target=" + target, *flags, "-funwind-tables", "-c", source, "-o", obj], check=True)
            table = subprocess.check_output(["readelf", "-Wr", obj], text=True)
            entries = re.search(r"Relocation section '\.rela.eh_frame'[^\n]*\n(.*?)(?:\n\n|\Z)", table, re.S)
            assert entries and relocation in entries[1], table
            if not target.startswith("riscv"):
                assert re.search(relocation + r"\s+.*\.text", entries[1]), table
            frames = subprocess.check_output(["readelf", "--debug-dump=frames", obj], text=True)
            pc = re.search(r"FDE cie=\w+ pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames)
            assert pc and int(pc[1], 16) < int(pc[2], 16), frames
            subprocess.run([dwarfdump, "--verify", obj], stdout=subprocess.DEVNULL, check=True)
            yield obj


def riscv_difference_controls(work):
    # Explicit .reloc keeps the composition independent of compiler relaxation defaults.
    clang = shutil.which("clang") or shutil.which("clang-18") or shutil.which("clang-16")
    source = work / "difference.s"
    prefix = """.text
.globl first, last
first: .zero 2
last: .zero 6
.section .debug_frame,"",@progbits
.balign 8
.long fde-body
body: .long -1
.byte 4,0,8,0,1,0x78,1,0x0c,2,0
.balign 8
fde: .long end-fields
fields: .long 0
.quad 0
length: .quad 2
advance: .byte 0x40,0x0e
cfa: .byte CFA
.byte 0x0f
expression: .byte LENGTH
.byte 0x30
.balign 8
end:
.reloc length,R_RISCV_ADD64,last
.reloc length,R_RISCV_SUB64,first
.reloc advance,R_RISCV_SET6,last+2
"""
    # ULEB128 cases pad the CFA offset and the CFA expression length to three bytes. A linker keeps
    # each field's encoded length. The expression length of 127 overruns the FDE unless rewritten to 1.
    complete = ".reloc advance,R_RISCV_SUB6,first\n"
    expression = ".reloc expression,R_RISCV_SET_ULEB128,last\n.reloc expression,R_RISCV_SUB_ULEB128,first+1\n"
    cfa = ".reloc cfa,R_RISCV_SET_ULEB128,last+{}\n.reloc cfa,R_RISCV_SUB_ULEB128,first+{}"
    tail = ".reloc tail,R_RISCV_SET_ULEB128,last\n.reloc tail,R_RISCV_SUB_ULEB128,first"
    for case, instruction, diagnostic in (
            ("boundary", complete, None),
            ("missing", "", "missing matching RISC-V difference"),
            ("offset", ".reloc advance+1,R_RISCV_SUB6,first", "missing matching RISC-V difference"),
            ("width", ".reloc advance,R_RISCV_SUB8,first", "missing matching RISC-V difference"),
            ("sections", ".reloc advance,R_RISCV_SUB6,fde", "difference spans unlinked sections"),
            ("uleb", complete + expression, None),
            ("uleb-largest", complete + expression + cfa.format(0x1ffffd, 0), None),
            ("uleb-overflow", complete + expression + cfa.format(0x1ffffe, 0), "ULEB128 difference exceeds its field"),
            ("uleb-widest", complete + expression + cfa.format(0, 3), None),
            ("uleb-missing", complete + ".reloc expression,R_RISCV_SET_ULEB128,last", "missing matching RISC-V difference"),
            ("uleb-unterminated", complete + expression + "tail: .byte 0x80\n" + tail,
                "ULEB128 relocation field is unterminated"),
            ("uleb-overlong", complete + expression + "tail: .fill 10,1,0x80\n.byte 0\n" + tail,
                "ULEB128 relocation field is unterminated")):
        fields = {"CFA": "8", "LENGTH": "1"}
        if case.startswith("uleb"):
            # The widest field holds any 64-bit difference, including one that wraps.
            fields = {"CFA": "0x88" + ",0x80" * 8 + ",0" if case == "uleb-widest" else "0x88,0x80,0", "LENGTH": "0xff,0x80,0"}
        source.write_text(prefix.replace("CFA", fields["CFA"]).replace("LENGTH", fields["LENGTH"]) + instruction + "\n")
        obj = work / f"riscv-difference-{case}.o"
        subprocess.run([clang, "--target=riscv64-linux-gnu", "-c", source, "-o", obj], check=True)
        yield obj, diagnostic


def riscv_uleb_objects(work, dwarfdump):
    # With linker relaxation, Clang encodes location-list offsets as ULEB128 label differences.
    clang = shutil.which("clang") or shutil.which("clang-18")
    if not clang:
        raise RuntimeError("Clang 18 or later is required for RISC-V ULEB128 relocations")
    source = work / "locations.c"
    source.write_text("""int sink(int);
int compute(int a, int b) {
    int t = a * 3;
    if (b > 4) t = sink(t + b);
    for (int i = 0; i < b; i++) t += sink(i ^ a);
    return t;
}
""")
    for target in ("riscv32-linux-gnu", "riscv64-linux-gnu"):
        obj = work / (target + "-uleb.o")
        subprocess.run([clang, "--target=" + target, "-O2", "-gdwarf-5", "-c", source, "-o", obj], check=True)
        table = subprocess.check_output(["readelf", "-Wr", obj], text=True)
        entries = re.search(r"Relocation section '\.rela\.debug_loclists'[^\n]*\n(.*?)(?:\n\n|\Z)", table, re.S)
        assert entries and "R_RISCV_SET_ULEB128" in entries[1] and "R_RISCV_SUB_ULEB128" in entries[1], table
        # LLVM 18 verifies the DWARF but warns that its relocation resolver lacks these types.
        result = subprocess.run([dwarfdump, "--verify", obj], capture_output=True, text=True)
        assert result.returncode == 0 and "No errors." in result.stdout, result
        yield obj
