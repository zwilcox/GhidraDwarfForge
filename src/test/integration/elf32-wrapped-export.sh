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

# Exercise both public wrapper modes with a hidden scratch path. Ordinary
# scratch remains there while the disposable Ghidra project has a valid path.
TMPDIR="$work/.private-tmp" "$wrapper" --ghidra-dir="$ghidra" --import="$work/example" \
    --output="$work/import.dbg" > import.log 2>&1
llvm-dwarfdump --verify import.dbg > import.verify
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
        -ex 'python assert int(gdb.parse_and_eval("&recovered_high")) == 0x81000000' \
        -ex 'python assert gdb.lookup_global_symbol("analyst_data_only") is None' \
        -ex 'python assert gdb.find_pc_line(0x81000000).symtab is not None' \
        -ex 'break *0x81000000' -ex run -ex 'python assert int(gdb.parse_and_eval("incoming")) == 37' \
        > "$mode.gdb" 2>&1
    sha256sum -c original.sha256
done
test -z "$(find .private-tmp -mindepth 1 -print -quit)"
echo "elf32-wrapped-export=PASS artifacts=$work"
