#!/usr/bin/env bash
set -euo pipefail

ghidra=$(realpath "${1:?select installed Ghidra}")
repo=$(realpath "$(dirname "$0")/../../..")
wrapper="$ghidra/Ghidra/Extensions/GhidraDwarfForge/support/ghidra-dwarf-forge-headless"
projects=$(mktemp -d "${FORGE_GHIDRA_PROJECT_TMPDIR:-${TMPDIR:-/tmp}}/forge-elf32-projects.XXXXXXXX")
trap 'rm -rf -- "$projects"' EXIT
mkdir -p "$repo/build/test-results/elf32-wrapped"
work=$(mktemp -d "$repo/build/test-results/elf32-wrapped/run.XXXXXXXX")
cd "$work"
mkdir .private-tmp
cat > fixture.S <<'ASM'
.section .text
.globl _start
.type _start,@function
_start:
    mov $37, %ecx
    call high_function
    mov $1, %eax
    xor %ebx, %ebx
    int $0x80
.size _start, .-_start
.section .high,"ax"
.globl high_function
.type high_function,@function
high_function:
    lea 5(%ecx), %eax
    ret
.size high_function, .-high_function
.data
.long 7
ASM
cat > layout.ld <<'LD'
ENTRY(_start)
PHDRS { low PT_LOAD FLAGS(5); high PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    .text 0x00401000 : { *(.text) } :low
    .high 0x81000000 : { *(.high) } :high
    .data 0x81001000 : { *(.data) } :data
}
LD
as --32 fixture.S -o fixture.o
ld -m elf_i386 -T layout.ld fixture.o -o example
sha256sum example > original.sha256
readelf -lW example > load-segments.txt

# Run the development guard from a primary checkout below a dot-directory.
mkdir -p "$work/.private-checkout/project"
git -C "$work/.private-checkout/project" init -q
python3 - "$repo/support/storage-guard.py" "$work/.private-checkout/project" "$wrapper" "$ghidra" "$work" <<'PY' > guarded-export.log
import importlib.util
from pathlib import Path
import sys

source, checkout, wrapper, ghidra, work = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location('storage_guard', source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
# Hosted runner free space varies. Exercise root selection, live accounting and
# cleanup with fixture-sized limits, inside the surrounding validation workspace.
guard = module.Guard(checkout, limits=dict.fromkeys(('scratch', 'cache', 'evidence'), 256 * 1024**2),
                     reserve=0, interval=1)
assert str(guard.project_parent) in guard.snapshot()['roots']['scratch']
assert not any(part.startswith('.') for part in guard.project_parent.parts)
assert not guard.project_parent.exists()
status = guard.run([str(wrapper), '--ghidra-dir=' + str(ghidra), '--import=' + str(work / 'example'),
                    '--output=' + str(work / 'guarded.dbg')])
assert status == 0, status
assert not guard.project_parent.exists(), guard.project_parent
PY
test -s guarded.dbg.c
llvm-dwarfdump --verify guarded.dbg > guarded.verify
python3 "$repo/src/test/integration/check-dwarfdump.py" guarded.dbg guarded.strict --original example
sha256sum -c original.sha256

# Exercise both public wrapper modes with a hidden scratch path. Ordinary
# scratch remains there while the disposable Ghidra project has a valid path.
TMPDIR="$work/.private-tmp" "$wrapper" --ghidra-dir="$ghidra" --import="$work/example" \
    --output="$work/import.dbg" > import.log 2>&1
llvm-dwarfdump --verify import.dbg > import.verify
cat > observe.gdb <<'GDB'
set debuginfod enabled off
python
for address, name, size in [(0x401000, "_start", 19), (0x81000000, "recovered_high", 4)]:
    block = gdb.block_for_pc(address)
    assert block.function.name == name and block.start == address and block.end == address + size
    rows = [(row.pc, row.line) for row in block.function.symtab.linetable() if address <= row.pc < block.end]
    assert rows and all(line > 0 for pc, line in rows)
    print("forge-observed", name, block.start, block.end, rows)
assert gdb.lookup_global_symbol("analyst_data_only") is None
end
break *0x81000000
run
python
arg = gdb.lookup_symbol("incoming")[0]
assert arg.is_argument and int(arg.value(gdb.selected_frame())) == 37
print("forge-observed", arg.name, str(arg.type), int(arg.value(gdb.selected_frame())))
end
GDB
for mode in linked rebase; do
    "$ghidra/support/analyzeHeadless" "$projects" "$mode" -import "$work/example" \
        -scriptPath "$repo/src/test/integration/ghidra_scripts" -postScript PrepareElf32Rebase.java "$mode" \
        > "$mode.prepare.log" 2>&1
    output="$work/$mode.dbg"
    TMPDIR="$work/.private-tmp" "$wrapper" --ghidra-dir="$ghidra" --project-dir="$projects" \
        --project-name="$mode" --program=/example --input="$work/example" --output="$output" \
        > "$mode.export.log" 2>&1
    grep -Fq 'analyst_data_only' "$mode.export.log"
    grep -Fq 'NON_EXECUTABLE_MEMORY' "$mode.export.log"
    llvm-dwarfdump --verify "$output" > "$mode.verify"
    readelf -hSW --debug-dump=info,abbrev,decodedline,loc "$output" > "$mode.readelf" 2> "$mode.readelf.stderr"
    test ! -s "$mode.readelf.stderr"
    python3 "$repo/src/test/integration/check-dwarfdump.py" "$output" "$mode.strict" --original example
    gdb -nx -batch -ex 'file example' -ex 'set auto-solib-add off' -ex "symbol-file $output" \
        -x observe.gdb > "$mode.gdb" 2>&1
    grep '^forge-observed ' "$mode.gdb" > "$mode.observations"
    sha256sum -c original.sha256
done
cmp linked.observations rebase.observations
test -z "$(find .private-tmp -mindepth 1 -print -quit)"
echo "elf32-wrapped-export=PASS artifacts=$work"
