"""Check linked GCC originals whose discarded function still has DWARF entries."""
import argparse
import hashlib
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile

import compiler_reader_corpus


def run(command):
    return subprocess.run(command, capture_output=True, text=True, timeout=45, check=True).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    tool = parser.add_mutually_exclusive_group(required=True)
    tool.add_argument("--jar", type=Path)
    tool.add_argument("--rust-checker", type=Path)
    parser.add_argument("--results", required=True, type=Path)
    args = parser.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run.", dir=args.results)).resolve()
    checker = ([args.rust_checker.resolve(strict=True)] if args.rust_checker else
        ["java", "-cp", str(args.jar.resolve(strict=True)), "ghidradwarfforge.validation.StrictDwarfChecker"])
    llvm = shutil.which("llvm-dwarfdump") or shutil.which("llvm-dwarfdump-18")
    if not llvm:
        raise RuntimeError("LLVM DWARF verifier is required")

    reader_cases = []

    def verify(image, mode, diagnostic=None):
        option = "--verify" if args.rust_checker and mode == "export" else "--verify-" + mode
        result = subprocess.run([*checker, option, image], capture_output=True, text=True, timeout=45)
        log = result.stdout + result.stderr
        (work / (image.name + "." + mode)).write_text(log)
        if diagnostic is None:
            assert result.returncode == 0 and "forge-dwarf-check 1" in log, (image, log)
        else:
            assert result.returncode == 1 and diagnostic in log, (image, log)
        reader_cases.append(compiler_reader_corpus.fixture(args.results, image, option, diagnostic))

    source = work / "input.c"
    source.write_text("""volatile int existing = 3;
__attribute__((noinline)) int discarded(int n) { int x = n + existing; return x * x; }
#ifdef SECOND_DISCARD
__attribute__((noinline)) int also_discarded(int n) { return n - 1; }
#endif
__attribute__((noinline)) int retained(int n) { return n + existing; }
int main(void) { return retained(2) != 5; }
""")
    def linked(version, level, second=False):
        image = work / (f"dwarf{version}-O{level}" + ("-two-discarded" if second else ""))
        flags = ["-DSECOND_DISCARD"] if second else []
        link = subprocess.run(["gcc", *flags, f"-gdwarf-{version}", f"-O{level}", "-ffunction-sections",
            "-fdata-sections", "-no-pie", "-Wl,--print-gc-sections,--gc-sections", source, "-o", image],
            capture_output=True, text=True, timeout=45, check=True)
        assert ".text.discarded" in link.stderr and (".text.also_discarded" in link.stderr) == second
        symbols = run(["nm", "--defined-only", image])
        assert re.search(r"\bretained$", symbols, re.M) and not re.search(r"\b(?:also_)?discarded$", symbols, re.M)
        original = hashlib.sha256(image.read_bytes()).digest()
        run([image])
        # LLVM 18 diagnoses overlapping siblings even when both were discarded by GNU ld.
        if version == 5 and not second:
            run([llvm, "--verify", "--debug-info", "--debug-line", image])
        verify(image, "original")
        # Forge exports only DWARF 5, so Java export mode rejects an older line table first.
        older = version < 5 and not args.rust_checker
        verify(image, "export", "exported line program is not DWARF 5" if older else "outside a valid")
        assert hashlib.sha256(image.read_bytes()).digest() == original

    for version in (4, 5):
        for level in (0, 2):
            linked(version, level)
    linked(5, 2, second=True)

    image = work / "dwarf5-O2"
    digest = hashlib.sha256(image.read_bytes()).digest()
    without_aranges = work / "without-aranges"
    run(["objcopy", "--remove-section", ".debug_aranges", image, without_aranges])
    verify(without_aranges, "original")
    # Replace only the selected section in a new ELF. The input always has a distinct output path.
    def change_section(name, section, update):
        payload = work / (name + ".section")
        run(["objcopy", "--dump-section", f"{section}={payload}", image, work / "dump-copy"])
        data = bytearray(payload.read_bytes())
        update(data)
        payload.write_bytes(data)
        output = work / name
        run(["objcopy", "--update-section", f"{section}={payload}", image, output])
        return output

    def move_line(data):
        # Ordinary little-endian ELF64 extended opcode DW_LNE_set_address(0).
        instruction = b"\0\x09\x02" + bytes(8)
        assert data.count(instruction) == 1
        data[data.index(instruction) + 3] = 1

    def extend_aranges(data):
        start, length = struct.unpack_from("<QQ", data, 16)
        assert start == 0 and length > 0
        struct.pack_into("<Q", data, 24, length + 4096)

    verify(change_section("live-unmapped-line", ".debug_line", move_line), "original", "outside a valid")
    verify(change_section("oversize-aranges", ".debug_aranges", extend_aranges), "original", "outside a valid address range")
    assert hashlib.sha256(image.read_bytes()).digest() == digest

    directory = Path(__file__).parent
    bounds = runpy.run_path(str(directory / "dwarfdump-elf-bounds.py"))["fixture"]
    scopes = runpy.run_path(str(directory / "dwarfdump-scope-files.py"))["sections"]
    elf = runpy.run_path(str(directory / "dwarfdump-eh-terminators.py"))["with_sections"]
    for wide in (False, True):
        for order in ("<", ">"):
            sample = work / f"mapped-zero-{int(wide)}-{int(order == '<')}"
            sample.write_bytes(bounds(wide, order, 0, 0))
            verify(sample, "original")
            outside = sample.with_suffix(".outside")
            outside.write_bytes(bounds(wide, order, 0, 1))
            verify(outside, "original", "outside a valid")
            width = 8 if wide else 4
            sections = scopes(order, width, 5)
            begin = bytes([0, width + 1, 2])
            live = begin + (0x1000).to_bytes(width, "little" if order == "<" else "big")
            assert sections[".debug_line"].count(live) == 1
            sections[".debug_line"] = sections[".debug_line"].replace(live, begin + bytes(width))
            missing = sample.with_suffix(".missing-function")
            missing.write_bytes(elf(wide, order, sections))
            verify(missing, "original", "exceeds discarded function evidence")
            # Each CU using a shared line table supplies its own discarded subprogram evidence.
            single_unit = sections[".debug_info"]
            address = (0x1000).to_bytes(width, "little" if order == "<" else "big")
            live_scope = b"\x02" + address + b"\x02\x03" + address
            cleared_scope = b"\x02" + bytes(width) + b"\x04\x03" + bytes(width)
            assert single_unit.count(live_scope) == 1
            with_evidence = single_unit.replace(live_scope, cleared_scope)
            for label, units, diagnostic in (
                    ("shared-proven", with_evidence * 2, None),
                    ("shared-unproven", with_evidence + single_unit, "exceeds discarded function evidence")):
                sections[".debug_info"] = units
                shared = sample.with_suffix("." + label)
                shared.write_bytes(elf(wide, order, sections))
                verify(shared, "original", diagnostic)
    compiler_reader_corpus.save(args.results, reader_cases)
    print(f"linker-gc-original=PASS results={work}")


if __name__ == "__main__":
    main()
