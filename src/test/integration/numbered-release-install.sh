#!/usr/bin/env bash
# Exercise the real headless exporter from both downloads in a disposable Ghidra SDK.
set -euo pipefail
downloads=$(realpath "$1")
sdk_source=$(realpath "$2")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
mkdir "$root/sdk"
if [[ -d "$sdk_source" ]]; then
    cp -a --reflink=auto "$sdk_source" "$root/sdk/"
else
    unzip -q "$sdk_source" -d "$root/sdk"
fi
sdks=("$root"/sdk/ghidra_*_PUBLIC)
[[ ${#sdks[@]} == 1 && -x "${sdks[0]}/support/analyzeHeadless" ]]
sdk=${sdks[0]}
extensions="$sdk/Ghidra/Extensions"
module="$extensions/GhidraDwarfForge"
if [[ -e "$module" || -L "$module" ]]; then
    echo 'test requires a stock SDK without an installed Forge extension' >&2
    exit 1
fi
(cd "$downloads" && sha256sum -c SHA256SUMS)
printf '%s\n' 'int forge_release_probe(void) { return 42; }' \
    'int main(void) { return forge_release_probe(); }' > "$root/probe.c"
gcc -O0 -fno-pie -no-pie "$root/probe.c" -o "$root/probe"
sha256sum "$root/probe" > "$root/input.sha256"
for format in zip tar; do
    if [[ $format == zip ]]; then
        unzip -q "$downloads"/*.zip -d "$extensions"
    else
        tar -xzf "$downloads"/*.tar.gz -C "$extensions"
    fi
    (cd "$module" && sha256sum -c RELEASE-SHA256SUMS)
    (cd "$module/lib" && sha256sum -c SHA256SUMS)
    (cd "$module" && find . -printf '%m %p\n' | LC_ALL=C sort) > "$root/$format.modes"
    "$module/support/ghidra-dwarf-forge-headless" --ghidra-dir="$sdk" --import="$root/probe" \
        --output="$root/$format.dbg" --log="$root/$format.log" >"$root/$format.stdout" 2>&1 || {
            tail -60 "$root/$format.stdout" >&2
            exit 1
        }
    test -s "$root/$format.dbg.c"
    readelf --debug-dump=info "$root/$format.dbg" > "$root/$format.dies"
    grep -Fq 'forge_release_probe' "$root/$format.dies"
    sha256sum -c "$root/input.sha256"
    echo "Ghidra headless export from $format passed"
    mv -- "$module" "$root/$format"
done
diff -qr "$root/zip" "$root/tar"
diff -u "$root/zip.modes" "$root/tar.modes"
