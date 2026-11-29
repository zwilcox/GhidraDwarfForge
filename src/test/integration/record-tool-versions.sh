#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <x86_64|aarch64|arm32|mips32be|mips32le> <output-file>" >&2
    exit 2
fi

target=$1
output_file=$2
: "${GHIDRA_INSTALL_DIR:?GHIDRA_INSTALL_DIR is required}"
: "${GHIDRA_ARCHIVE:?GHIDRA_ARCHIVE is required}"
: "${GHIDRA_ARCHIVE_SHA256:?GHIDRA_ARCHIVE_SHA256 is required}"

case "$target" in
    x86_64)
        compiler=gcc
        runtime=()
        ;;
    aarch64)
        compiler=aarch64-linux-gnu-gcc
        runtime=(qemu-aarch64-static)
        ;;
    arm32)
        compiler=arm-linux-gnueabihf-gcc
        runtime=(qemu-arm-static)
        ;;
    mips32be)
        compiler=mips-linux-gnu-gcc
        runtime=(qemu-mips-static)
        ;;
    mips32le)
        compiler=mipsel-linux-gnu-gcc
        runtime=(qemu-mipsel-static)
        ;;
    *)
        echo "unknown target: $target" >&2
        exit 2
        ;;
esac

mkdir -p "$(dirname "$output_file")"
properties="$GHIDRA_INSTALL_DIR/Ghidra/application.properties"
if [[ ! -f "$properties" ]]; then
    echo "Ghidra application properties are missing: $properties" >&2
    exit 1
fi

{
    printf 'target=%s\n' "$target"
    printf 'ghidra_archive=%s\n' "$GHIDRA_ARCHIVE"
    printf 'ghidra_archive_sha256=%s\n' "$GHIDRA_ARCHIVE_SHA256"
    grep -E '^application\.(version|release\.name|build\.date)=' "$properties"
    cat native-integration/SUPERVISOR-BUILD-METADATA.txt
    sha256sum native-integration/forge-validator-supervisor
    printf '\n[java]\n'
    java -version
    printf '\n[gradle]\n'
    ./gradlew --version
    printf '\n[compiler]\n'
    "$compiler" --version
    printf '\n[readelf]\n'
    readelf --version
    printf '\n[llvm-dwarfdump]\n'
    llvm-dwarfdump --version
    printf '\n[forge-dwarf-check]\n'
    "${DWARFDUMP:-forge-dwarf-check}" --version
    printf '\n[gdb]\n'
    gdb-multiarch --version
    if [[ "${#runtime[@]}" -eq 0 ]]; then
        printf '\n[runtime]\nnative x86-64 runner\n'
    else
        printf '\n[qemu]\n'
        "${runtime[@]}" --version
    fi
} 2>&1 | tee "$output_file"
