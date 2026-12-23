#!/usr/bin/env bash
set -euo pipefail

repository_dir=$(realpath "$(dirname "$0")/../../..")
wrapper="$repository_dir/support/ghidra-dwarf-forge-headless"
temporary_parent=$(realpath "${TMPDIR:-/tmp}")
work=$(mktemp -d -p "$temporary_parent" ghidra-dwarf-forge-wrapper-test.XXXXXXXX)
fake_ghidra="$work/fake-ghidra"
cp -R "$repository_dir/src/test/integration/fixtures/fake-ghidra" "$fake_ghidra"

cleanup() {
    case "$work" in
        "$temporary_parent"/ghidra-dwarf-forge-wrapper-test.*) rm -rf -- "$work" ;;
        *) echo "refusing to remove unexpected test path: $work" >&2 ;;
    esac
}
trap cleanup EXIT
python3 "$repository_dir/src/test/integration/headless-wrapper-fixture.py" \
    "${GHIDRA_INSTALL_DIR:?select the test Ghidra installation}" "$repository_dir/build/libs/GhidraDwarfForge.jar" "$fake_ghidra"

input="$work/fixture.elf"
output="$work/fixture.elf.dbg"
argument_log="$work/arguments.txt"
environment_log="$work/environment.txt"
printf '\177ELFinput sentinel\n' >"$input"

run_status() {
    local expected=$1 report_status=$2 launcher_status=$3
    shift 3
    set +e
    FAKE_ARGUMENT_LOG="$argument_log" FAKE_ENVIRONMENT_LOG="$environment_log" FAKE_REPORT_STATUS="$report_status" \
        FAKE_HEADLESS_EXIT="$launcher_status" "$wrapper" \
        --ghidra-dir="$fake_ghidra" \
        "$@" >"$work/output.txt" 2>"$work/error.txt"
    local actual=$?
    set -e
    if [[ "$actual" != "$expected" ]]; then
        echo "expected wrapper exit $expected, found $actual" >&2
        cat "$work/output.txt" "$work/error.txt" >&2
        exit 1
    fi
}

mkdir "$work/unsupported-host"
cat >"$work/unsupported-host/uname" <<'EOF'
#!/usr/bin/env bash
echo Darwin
EOF
chmod +x "$work/unsupported-host/uname"
PATH="$work/unsupported-host:$PATH" "$wrapper" --help >"$work/help.txt" 2>&1
PATH="$work/unsupported-host:$PATH" run_status 64 SUCCESS 0 --import="$input" \
    --output="$output" --log="$work/unsupported.log"
grep -Fq 'export requires a Linux or Windows host (found Darwin)' "$work/error.txt"
test ! -e "$argument_log"
test ! -e "$work/unsupported.log"

run_status 0 SUCCESS 0 --import="$input" --output="$output" \
    --analysis-timeout=45 --log="$work/success.log"
grep -Fxq -- '-deleteProject' "$argument_log"
grep -Fxq -- '-import' "$argument_log"
grep -Fxq -- "$input" "$argument_log"
awk '$0 == "-loader" { getline; if ($0 == "ElfLoader") found = 1 }
    END { exit !found }' "$argument_log"
grep -Fxq -- '-analysisTimeoutPerFile' "$argument_log"
grep -Fxq -- '45' "$argument_log"
grep -Fxq -- "--input=$input" "$argument_log"
grep -Fxq -- "--output=$output" "$argument_log"
pe="$fake_ghidra/format-probe"
run_status 0 SUCCESS 0 --import="$pe" --log="$work/pe.log"
awk '$0 == "-loader" { getline; if ($0 == "PeLoader") found = 1 }
    END { exit !found }' "$argument_log"
test -s "$work/pe.log"
# Only a log that the user keeps lists every PE location that the report counts.
grep -Fxq "keeps-log=1 umask=$(umask)" "$environment_log"
run_status 0 SUCCESS 0 --import="$pe"
grep -Fxq "keeps-log=0 umask=$(umask)" "$environment_log"
for name in symbols-λ.pdb symbols-λ.pdb.c; do
    run_status 64 SUCCESS 0 --import="$pe" --log="$fake_ghidra/$name"
    test ! -e "$fake_ghidra/$name"
done
printf 'foreign PDB' >"$work/other.pdb"
run_status 64 SUCCESS 0 --import="$pe" --output="$work/selected.pdb" --log="$work/other.pdb"
grep -Fxq 'foreign PDB' "$work/other.pdb"
printf 'unknown format' >"$work/unknown"
run_status 64 NONE 0 --import="$work/unknown"
grep -Fq 'unsupported executable format' "$work/error.txt"
run_status 0 SUCCESS 0 --import="$input" --output="$output" --analysis-timeout=2147483647
grep -Fxq -- '2147483647' "$argument_log"
for timeout in 0 2147483648 18446744073709551617; do
    run_status 64 SUCCESS 0 --import="$input" --output="$output" --analysis-timeout="$timeout"
    grep -Fq -- '--analysis-timeout' "$work/error.txt"
done

run_status 0 SUCCESS 0 --import="$input" --output="$output" --gdb-loader
grep -Fxq -- '--gdb-loader' "$argument_log"
run_status 0 SUCCESS 0 --import="$input" --output="$output" --mmio
grep -Fxq -- '--mmio' "$argument_log"
selection="$work/formatter selection λ.json"
printf 'selection sentinel\n' >"$selection"
run_status 0 SUCCESS 0 --import="$input" --output="$output" --formatters="$selection"
grep -Fxq -- "--formatters=$selection" "$argument_log"
run_status 0 SUCCESS 0 --import="$input" --output="$output" --target-profile=cortex-m3
grep -Fxq -- "--target-profile=cortex-m3" "$argument_log"
for profile in cortex-m4 armv7 '' ; do
    run_status 64 SUCCESS 0 --import="$input" --target-profile="$profile"
done
run_status 64 SUCCESS 0 --import="$input" --formatters=
run_status 0 SUCCESS 0 --import="$input" --output="$output" --compress-debug-sections=zlib
grep -Fxq -- '--compress-debug-sections=zlib' "$argument_log"
run_status 0 SUCCESS 0 --import="$input" --output="$output" --compress-debug-sections=none
if grep -Fq -- '--compress-debug-sections=' "$argument_log"; then
    echo 'explicit none unexpectedly changed default exporter arguments' >&2
    exit 1
fi
run_status 64 SUCCESS 0 --import="$input" --output="$output" --compress-debug-sections=zstd
for mode in assembly pcode both; do
    run_status 0 SUCCESS 0 --import="$input" --output="$output" --source-context="$mode"
    grep -Fxq -- "--source-context=$mode" "$argument_log"
done
run_status 0 SUCCESS 0 --import="$input" --output="$output" --source-context=off
if grep -Fq -- '--source-context=' "$argument_log"; then
    echo 'off unexpectedly changed default exporter arguments' >&2
    exit 1
fi
run_status 64 SUCCESS 0 --import="$input" --source-context=invalid
for seconds in 1 37 2147483; do
    run_status 0 SUCCESS 0 --import="$input" --decompile-timeout="$seconds"
    grep -Fxq -- "--decompile-timeout=$seconds" "$argument_log"
done
for seconds in 0 2147484 999999999999; do
    rm -f -- "$argument_log"
    run_status 64 SUCCESS 0 --import="$input" --decompile-timeout="$seconds"
    test ! -e "$argument_log"
    grep -Fq -- '--decompile-timeout must be' "$work/error.txt"
done
for target in 1 8 1000 2147483647; do
    run_status 0 SUCCESS 0 --import="$input" --output="$output" --source-lines="$target"
    grep -Fxq -- "--source-lines=$target" "$argument_log"
done
run_status 0 SUCCESS 0 --import="$input"
if grep -Fq -- '--source-lines=' "$argument_log"; then
    echo 'default unexpectedly selected multiple source files' >&2
    exit 1
fi
for target in '' 0 -1 +1 01 ' 8' 1.5 2147483648 999999999999999999999999; do
    rm -f -- "$argument_log"
    run_status 64 SUCCESS 0 --import="$input" --source-lines="$target" --log="$input"
    test ! -e "$argument_log"
    grep -Fq -- '--source-lines must be' "$work/error.txt"
done
run_status 0 SUCCESS 0 --import="$input" --output="$output" \
    --annotation-record-limit=123 --annotation-text-limit=456 --annotation-source-limit=789
for option in --annotation-record-limit=123 --annotation-text-limit=456 --annotation-source-limit=789; do
    grep -Fxq -- "$option" "$argument_log"
done

run_status 0 SUCCESS 0 --import="$input" --synthesize-unwind=conditioned \
    --unwind-stack-separation=100:107 --unwind-relocated-pointers=fixed
for option in --synthesize-unwind=conditioned --unwind-stack-separation=100:107 --unwind-relocated-pointers=fixed; do
    grep -Fxq -- "$option" "$argument_log"
done
rm -f -- "$argument_log"
for option in --synthesize-unwind=STRICT --synthesize-unwind=other --unwind-relocated-pointers=Fixed; do
    run_status 64 SUCCESS 0 --import="$input" "$option"
    grep -Fq -- "${option%%=*}" "$work/error.txt"
    test ! -e "$argument_log"
done

run_status 0 PARTIAL 0 --import="$input"
run_status 0 PATH_MARKER 0 --import="$input"
run_status 10 FATAL 0 --import="$input"
run_status 11 CANCELLED 0 --import="$input"
for malformed in NONE TRUNCATED INCOMPLETE TRAILING_SUCCESS; do
    run_status 12 "$malformed" 0 --import="$input"
done
for sample in "$fake_ghidra"/reports/MISSING_*.log; do
    test -s "$sample"
    run_status 12 "$(basename "$sample" .log)" 0 --import="$input"
done
# Real tee writes a completely valid transcript; its reported failure must still win.
mkdir "$work/tee-failure"
cat >"$work/tee-failure/tee" <<'SH'
#!/bin/sh
/usr/bin/tee "$@" || exit 1
exit 1
SH
chmod +x "$work/tee-failure/tee"
PATH="$work/tee-failure:$PATH" run_status 12 SUCCESS 0 --import="$input"
run_status 12 MULTIPLE 0 --import="$input"
run_status 12 SUCCESS 9 --import="$input"

project_dir="$work/projects"
mkdir "$project_dir"
run_status 0 SUCCESS 0 --project-dir="$project_dir" --project-name=Existing \
    --program=/folder/program --input="$input"
grep -Fxq -- 'GhidraDwarfForgeReadOnly.java' "$argument_log"
grep -Fxq -- '-noanalysis' "$argument_log"
grep -Fxq -- '/folder/program' "$argument_log"
test "$(head -n 1 "$argument_log")" != "$project_dir"
if grep -Eq -- '^(-process|-import|-loader|-readOnly)$' "$argument_log"; then
    echo "existing-project wrapper would open the saved project through the writable launcher" >&2
    exit 1
fi
run_status 0 SUCCESS 0 --project-dir="$project_dir" --project-name=Existing \
    --program=program --input="$input"
grep -Fxq -- '/program' "$argument_log"

# A byte-identical working copy cannot identify the path recorded in the saved program.
recorded="$work/recorded.elf"
cp -- "$input" "$recorded"
ln "$recorded" "$work/recorded-hardlink.log"
ln -s "$recorded" "$work/recorded-symlink.log"
saved=(--project-dir="$project_dir" --project-name=Existing --program=/folder/program --input="$input")
for existing in "$recorded" "$work/recorded-hardlink.log" "$work/recorded-symlink.log"; do
    rm -f -- "$argument_log"
    run_status 64 SUCCESS 0 "${saved[@]}" --log="$existing"
    test ! -e "$argument_log"
    cmp "$recorded" "$input"
done
run_status 10 FATAL 0 "${saved[@]}" --log="$work/saved-failure.log"
grep -Fq '"status":"FATAL"' "$work/saved-failure.log"
# A path created after admission must also survive, including its original bytes.
FAKE_NEW_LOG="$work/late.log" run_status 12 SUCCESS 0 "${saved[@]}" --log="$work/late.log"
grep -Fxq 'concurrent save' "$work/late.log"

raw_options=(--project-dir="$project_dir" --project-name=Existing --program=/folder/program
    --input="$input" --raw-firmware=cortex-m3)
run_status 0 SUCCESS 0 "${raw_options[@]}" --firmware-inputs="$selection"
grep -Fxq -- 'GhidraDwarfForgeReadOnly.java' "$argument_log"
grep -Fxq -- '--raw-firmware=cortex-m3' "$argument_log"
grep -Fxq -- "--firmware-inputs=$selection" "$argument_log"
grep -Fxq -- "$project_dir" "$argument_log"
if grep -Eq -- '^(-process|-import|-loader)$' "$argument_log"; then
    echo 'raw wrapper would open the saved project through the writable launcher' >&2
    exit 1
fi
test "$(head -n 1 "$argument_log")" != "$project_dir"
for invalid in --gdb-loader --target-profile=cortex-m3 --formatters=x --synthesize-unwind=strict --program=relative; do
    run_status 64 NONE 0 "${raw_options[@]}" "$invalid"
done
run_status 64 NONE 0 --import="$input" --raw-firmware=cortex-m3
run_status 64 NONE 0 --import="$input" --firmware-inputs="$selection"
run_status 64 NONE 0 "${raw_options[@]}" --firmware-inputs=
for profile in cortex-m0 cortex-m0plus cortex-m4 cortex-m4f cortex-m7 cortex-m7f cortex-m33 cortex-m33f; do
    run_status 0 SUCCESS 0 --project-dir="$project_dir" --project-name=Existing --program=/folder/program \
        --input="$input" --raw-firmware="$profile"
    grep -Fxq -- "--raw-firmware=$profile" "$argument_log"
done
for profile in cortex-m55 Cortex-M4 cortex-m4F cortex-m3f cortex-m0+ 'cortex-m4 ' ''; do
    run_status 64 NONE 0 "${raw_options[@]}" --raw-firmware="$profile"
done
rm -f -- "$argument_log"
run_status 64 NONE 0 "${raw_options[@]}" --firmware-inputs="$selection" --log="$input"
test ! -e "$argument_log"
grep -Fxq $'\177ELFinput sentinel' "$input"
run_status 64 NONE 0 "${raw_options[@]}" --output="$output" --log="$output.firmware.json"
test ! -e "$output.firmware.json"
run_status 64 NONE 0 "${raw_options[@]}" --output="$output" --mmio --log="$output.mmio.json"
test ! -e "$output.mmio.json"

run_status 64 NONE 0 --import="$input" --unknown=value

set +e
FAKE_ARGUMENT_LOG="$argument_log" FAKE_REPORT_STATUS=SUCCESS FAKE_HEADLESS_EXIT=0 \
    "$wrapper" --ghidra-dir="$fake_ghidra" --import="$input" \
    >"$work/output.txt" 2>"$work/error.txt"
packaged_status=$?
set -e
test "$packaged_status" = 0
grep -Fxq -- '--export' "$argument_log"

override="$work/override.elf"
explicit_output="$work/explicit.dbg"
project_database="$project_dir/Existing.rep/db.1"
packaged_library="$fake_ghidra/Ghidra/Extensions/GhidraDwarfForge/lib/GhidraDwarfForge.jar"
mkdir -p "$(dirname "$project_database")" "$(dirname "$packaged_library")"
mkdir -p "$work/lexical" "$work/physical/child"
ln -s "$work/physical/child" "$work/lexical/alias"
ambiguous_input="$work/lexical/alias/../original.elf"
formatter_hash=$(printf '%s' "$(basename "$explicit_output")" | sha256sum | cut -d ' ' -f 1)
formatter_output="$work/forge_formatters_$formatter_hash.py"
protected=("$input" "$selection" "$fake_ghidra/support/analyzeHeadless" "$packaged_library")
for protected_file in "$override" "$output" "$output.c" "$output.gdb.py" "$output.unwind.json" \
        "$override.dbg" "$override.dbg.c" "$override.dbg.gdb.py" "$override.dbg.unwind.json" \
        "$explicit_output" "$explicit_output.c" "$explicit_output.gdb.py" "$explicit_output.unwind.json" \
        "$project_dir/Existing.gpr" "$project_dir/Existing.lock" \
        "$project_database" "$formatter_output" \
        "$work/lexical/original.elf" "$work/physical/original.elf" \
        "$work/lexical/original.elf.dbg" "$work/lexical/original.elf.dbg.c"; do
    printf 'preserve this file: %s\n' "$protected_file" >"$protected_file"
    protected+=("$protected_file")
done
sha256sum "${protected[@]}" >"$work/protected.sha256"

# A project can hide its original path from the wrapper until after launch.
# An explicit log therefore requires an explicit original in this mode.
rm -f -- "$argument_log"
run_status 64 SUCCESS 0 --project-dir="$project_dir" --project-name=Existing \
    --program=/folder/program --log="$input"
test ! -e "$argument_log"
grep -Fq 'requires --input' "$work/error.txt"
sha256sum -c "$work/protected.sha256" >"$work/preservation.txt"
run_status 0 SUCCESS 0 --project-dir="$project_dir" --project-name=Existing \
    --program=/folder/program

reject_log() {
    local log=$1
    shift
    rm -f -- "$argument_log"
    run_status 64 SUCCESS 0 "$@" --log="$log"
    if [[ -e "$argument_log" ]]; then
        echo "colliding log launched Ghidra: $log" >&2
        exit 1
    fi
    grep -Eq 'log path (aliases|is inside)' "$work/error.txt"
    sha256sum -c "$work/protected.sha256" >"$work/preservation.txt"
}

# Protect previous generations even when this export keeps the single-file default.
source_hash=$(printf '%064d' 0)
source_part="forge-src-000001-$source_hash.c"
source_manifest="forge-src-$source_hash.json"
for name in "$source_part" "$source_manifest"; do
    printf 'source bundle sentinel\n' > "$work/$name"
    sha256sum "$work/$name" >> "$work/protected.sha256"
    reject_log "$work/$name" --import="$input"
    ln "$work/$name" "$work/$name-hard.log"
    ln -s "$work/$name" "$work/$name-symbolic.log"
    reject_log "$work/$name-hard.log" --import="$input" --source-lines=8
    reject_log "$work/$name-symbolic.log" --import="$input"
    for kind in lexical physical; do
        cp "$work/$name" "$work/$kind/$name"
        sha256sum "$work/$kind/$name" >> "$work/protected.sha256"
        reject_log "$work/$kind/$name" --import="$input" --output="$ambiguous_input.dbg"
    done
done
future_manifest="$work/forge-src-$(printf '%064d' 1).json"
reject_log "$future_manifest" --import="$input" --source-lines=8
test ! -e "$future_manifest"
ln -s "$future_manifest" "$work/dangling-part.log"
reject_log "$work/dangling-part.log" --import="$input"
test ! -e "$future_manifest"
mkdir "$work/independent-sources"
run_status 0 SUCCESS 0 --import="$input" --log="$work/independent-sources/$source_part"
reverse_log="$work/independent-sources/preserved.log"
printf 'reverse source alias sentinel\n' > "$reverse_log"
sha256sum "$reverse_log" >> "$work/protected.sha256"
ln -s "$reverse_log" "$work/forge-src-000002-$source_hash.c"
reject_log "$reverse_log" --import="$input"
reverse_future="$work/independent-sources/not-created.log"
ln -s "$reverse_future" "$work/forge-src-000003-$source_hash.c"
reject_log "$reverse_future" --import="$input"
test ! -e "$reverse_future"

reject_log "$input" --import="$input"
reject_log "$selection" --import="$input" --formatters="$selection"
reject_log "$formatter_output" --import="$input" --output="$explicit_output" --formatters="$selection"
ln "$selection" "$work/selection-hardlink.log"
reject_log "$work/selection-hardlink.log" --import="$input" --formatters="$selection"
ln -s "$formatter_output" "$work/formatter-symlink.log"
reject_log "$work/formatter-symlink.log" --import="$input" --output="$explicit_output" --formatters="$selection"
reject_log "$work/./fixture.elf" --import="$input"
ln -s "$input" "$work/input-symlink.log"
reject_log "$work/input-symlink.log" --import="$input"
ln "$input" "$work/input-hardlink.log"
reject_log "$work/input-hardlink.log" --import="$input"
ln -s "$work" "$work/alias-directory"
reject_log "$work/alias-directory/fixture.elf" --import="$input"
reject_log "$work/lexical/original.elf" --project-dir="$project_dir" \
    --project-name=Existing --program=/program --input="$ambiguous_input"
reject_log "$work/physical/original.elf" --import="$ambiguous_input"
reject_log "$work/lexical/original.elf.dbg" --import="$input" --input="$ambiguous_input"
reject_log "$work/lexical/original.elf.dbg.c" --import="$input" --input="$ambiguous_input"
reject_log "$work/lexical/original.elf.dbg" --import="$input" --output="$ambiguous_input.dbg"
reject_log "$work/lexical/original.elf.dbg.c" --import="$input" --output="$ambiguous_input.dbg"
# tee itself follows the raw path; log normalization must not change its meaning.
reject_log "$ambiguous_input" --import="$work/physical/original.elf"
reject_log "$input" --import="$input" --input="$override"
reject_log "$override" --import="$input" --input="$override"
reject_log "$explicit_output" --import="$input" --output="$explicit_output"
reject_log "$explicit_output.c" --import="$input" --output="$explicit_output"
reject_log "$explicit_output.unwind.json" --import="$input" --output="$explicit_output" --synthesize-unwind=strict
ln "$explicit_output.unwind.json" "$work/unwind-hardlink.log"
reject_log "$work/unwind-hardlink.log" --import="$input" --output="$explicit_output"
ln -s "$explicit_output.unwind.json" "$work/unwind-symlink.log"
reject_log "$work/unwind-symlink.log" --import="$input" --output="$explicit_output"
reject_log "$output.unwind.json" --import="$input"
reject_log "$override.dbg.unwind.json" --import="$input" --input="$override"
reject_log "$explicit_output.gdb.py" --import="$input" --output="$explicit_output" --gdb-loader
ln "$explicit_output.gdb.py" "$work/companion-hardlink.log"
reject_log "$work/companion-hardlink.log" --import="$input" --output="$explicit_output"
ln -s "$explicit_output.gdb.py" "$work/companion-symlink.log"
reject_log "$work/companion-symlink.log" --import="$input" --output="$explicit_output"
ln "$explicit_output" "$work/output-hardlink.log"
reject_log "$work/output-hardlink.log" --import="$input" --output="$explicit_output"
ln -s "$explicit_output.c" "$work/source-symlink.log"
reject_log "$work/source-symlink.log" --import="$input" --output="$explicit_output"
reject_log "$output" --import="$input"
reject_log "$output.c" --import="$input"
reject_log "$output.gdb.py" --import="$input"
reject_log "$override.dbg" --import="$input" --input="$override"
reject_log "$override.dbg.c" --import="$input" --input="$override"
reject_log "$override.dbg.gdb.py" --import="$input" --input="$override"
reject_log "$work/new.dbg" --import="$input" --output="$work/new.dbg"
test ! -e "$work/new.dbg"
reject_log "$work/new.dbg.c" --import="$input" --output="$work/new.dbg"
test ! -e "$work/new.dbg.c"
reject_log "$work/new.dbg.gdb.py" --import="$input" --output="$work/new.dbg" --gdb-loader
test ! -e "$work/new.dbg.gdb.py"
ln -s "$work/new.dbg" "$work/dangling-output.log"
reject_log "$work/dangling-output.log" --import="$input" --output="$work/new.dbg"
test ! -e "$work/new.dbg"
reject_log "$fake_ghidra/support/analyzeHeadless" --import="$input"
reject_log "$packaged_library" --import="$input"
ln "$packaged_library" "$work/packaged-hardlink.log"
reject_log "$work/packaged-hardlink.log" --import="$input"
for project_file in "$project_dir/Existing.gpr" "$project_dir/Existing.lock" \
        "$project_database" "$project_dir/Existing.rep/new-file"; do
    reject_log "$project_file" --project-dir="$project_dir" --project-name=Existing \
        --program=/folder/program --input="$input"
done
test ! -e "$project_dir/Existing.rep/new-file"
ln "$project_database" "$work/project-hardlink.log"
reject_log "$work/project-hardlink.log" --project-dir="$project_dir" \
    --project-name=Existing --program=/folder/program --input="$input"
ln -s "$project_dir/Existing.rep" "$work/project-symlink"
reject_log "$work/project-symlink/db.1" --project-dir="$project_dir" \
    --project-name=Existing --program=/folder/program --input="$input"

# Independent logs remain usable, including symlink and hardlink spellings.
touch "$work/independent.log"
ln -s "$work/independent.log" "$work/independent-symlink.log"
run_status 0 SUCCESS 0 --import="$input" --log="$work/independent-symlink.log"
ln "$work/independent.log" "$work/independent-hardlink.log"
run_status 0 SUCCESS 0 --import="$input" --log="$work/independent-hardlink.log"
(
    cd "$work"
    run_status 0 SUCCESS 0 --import="$input" --log=-report.log
    grep -Fq -- 'GhidraDwarfForge report: ' -report.log
)
sha256sum -c "$work/protected.sha256" >"$work/preservation.txt"

# A newline at the end of a directory component must not disappear while
# deriving the generated formatter path. The log can reach it through an alias
# in an ordinary directory even when the direct unusual log path is refused.
special_directory="$work/"$'formatter-directory\n'
mkdir -p "$special_directory"
special_output="$special_directory/linebreak.dbg"
special_hash=$(printf '%s' linebreak.dbg | sha256sum)
special_hash=${special_hash%% *}
special_formatter="$special_directory/forge_formatters_$special_hash.py"
printf 'formatter generation sentinel\n' > "$special_formatter"
cp "$special_formatter" "$work/formatter-expected.txt"
for kind in hard symbolic; do
    special_log="$work/formatter-$kind.log"
    if [[ "$kind" == hard ]]; then
        ln -- "$special_formatter" "$special_log"
    else
        ln -s -- "$special_formatter" "$special_log"
    fi
    rm -f "$argument_log"
    run_status 64 SUCCESS 0 --import="$input" --output="$special_output" --log="$special_log"
    test ! -e "$argument_log"
    cmp "$work/formatter-expected.txt" "$special_formatter"
    grep -Fq 'log path aliases a protected input/output file' "$work/error.txt"
done

for name in "$source_part" "$source_manifest"; do
    cp "$work/$name" "$special_directory/$name"
    for kind in hard symbolic; do
        special_log="$work/newline-$name-$kind.log"
        if [[ "$kind" == hard ]]; then ln -- "$special_directory/$name" "$special_log"
        else ln -s -- "$special_directory/$name" "$special_log"; fi
        rm -f "$argument_log"
        run_status 64 SUCCESS 0 --import="$input" --output="$special_output" --log="$special_log"
        test ! -e "$argument_log"
        cmp "$work/$name" "$special_directory/$name"
    done
done

# The symbol-export harness must use the selected Ghidra project root even when
# its diagnostic files live under a hidden directory. Inspect an actual launcher
# invocation and ensure a failed import removes only its private project.
mkdir -p "$work/project-root" "$work/harness-fixtures/x86_64"
cp -- "$input" "$work/harness-fixtures/x86_64/semantic.exec.no-sections.stripped"
touch "$work/project-root/keep"
status=0
FORGE_GHIDRA_PROJECT_TMPDIR="$work/project-root" FORGE_SYMBOL_RESULTS="$work/.harness-results" \
    FORGE_SYMBOL_FIXTURES="$work/harness-fixtures" FIXTURE_ROLE=exec.no-sections \
    FAKE_ARGUMENT_LOG="$argument_log" FAKE_HEADLESS_EXIT=19 \
    "$repository_dir/src/test/integration/headless-symbol-export.sh" "$fake_ghidra" x86_64 \
    > "$work/harness.log" 2>&1 || status=$?
test "$status" -eq 19
read -r project < "$argument_log"
[[ "$(dirname -- "$project")" == "$work/project-root" && ! -e "$project" ]]
test -f "$work/project-root/keep"
test -s "$work/.harness-results/x86_64.exec.no-sections.log"

python3 "$repository_dir/src/test/integration/headless-wrapper-fixture.py" --split-java "$fake_ghidra"
echo headless-wrapper=PASS
