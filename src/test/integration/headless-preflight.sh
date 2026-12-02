#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
    echo "usage: $0 <ghidra-install-directory> [target ...]" >&2
    exit 2
fi

ghidra_dir=$(realpath "$1")
shift
if [[ $# -eq 0 ]]; then
    targets=(x86_64 aarch64 arm32 mips32be mips32le)
else
    targets=("$@")
fi
repository_dir=$(realpath "$(dirname "$0")/../../..")
fixture_dir="$repository_dir/build/fixtures"
result_dir="$repository_dir/build/test-results/headless-preflight"
temporary_parent=$(realpath -- "${FORGE_GHIDRA_PROJECT_TMPDIR:-${TMPDIR:-/tmp}}")
temporary_projects=$(mktemp -d -- "$temporary_parent/ghidra-dwarf-forge-headless.XXXXXXXX")
fixture_suffix=${FIXTURE_SUFFIX:-exec.stripped}

cleanup() {
    case "$temporary_projects" in
        "$temporary_parent"/ghidra-dwarf-forge-headless.*)
            rm -rf -- "$temporary_projects"
            ;;
        *)
            echo "refusing to remove unexpected temporary path: $temporary_projects" >&2
            ;;
    esac
}
trap cleanup EXIT

mkdir -p "$result_dir"

for target in "${targets[@]}"; do
    fixture="$fixture_dir/$target/semantic.$fixture_suffix"
    log="$result_dir/$target.$fixture_suffix.log"
    if [[ ! -f "$fixture" ]]; then
        echo "missing fixture: $fixture; run make -C src/test/fixtures all" >&2
        exit 1
    fi

    # Direct script calls may select an input or formatting option for preflight.
    # Keep a prior pair next to a private input so any unintended publication is visible.
    input="$temporary_projects/$target.elf"
    cp -- "$fixture" "$input"
    printf 'prior sidecar\n' > "$input.dbg"
    printf 'prior source\n' > "$input.dbg.c"
    sha256sum "$input" "$input.dbg" "$input.dbg.c" > "$temporary_projects/$target.sha256"
    "$ghidra_dir/support/analyzeHeadless" \
        "$temporary_projects" "GhidraDwarfForge_$target" \
        -deleteProject \
        -import "$input" \
        -analysisTimeoutPerFile 120 \
        -postScript GhidraDwarfForge.java \
        -postScript GhidraDwarfForge.java "--input=$input" \
        -postScript GhidraDwarfForge.java --source-context=assembly 2>&1 | tee "$log"

    test "$(grep -c 'Symbol export was not requested' "$log")" = 3
    sha256sum -c "$temporary_projects/$target.sha256"
    grep -q "GhidraDwarfForge preflight" "$log"
    grep -q "REPORT: Import succeeded" "$log"
done

echo "headless-preflight=PASS"
