#!/usr/bin/env bash
# Exercise both user installation paths and the real headless exporter in private settings.
set -euo pipefail
umask 022
downloads=$(realpath "$1")
sdk=$(realpath "$2")
scripts=$(realpath "$(dirname "$0")/numbered-release")
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
cd "$root"
if [[ -f "$sdk" ]]; then
    unzip -q "$sdk" -d sdk
    sdks=("$root"/sdk/ghidra_*_PUBLIC)
    [[ ${#sdks[@]} == 1 ]]
    sdk=${sdks[0]}
fi
[[ -x "$sdk/support/analyzeHeadless" ]]
if [[ -e "$sdk/Ghidra/Extensions/GhidraDwarfForge" ]]; then
    echo 'test requires a stock SDK without an installed Forge extension' >&2
    exit 1
fi
(cd "$downloads" && sha256sum -c SHA256SUMS)
python3 - "$downloads"/*.zip "$downloads"/*.tar.gz <<'PY_MODES'
import stat
import sys
import tarfile
import zipfile

with zipfile.ZipFile(sys.argv[1]) as zipped, tarfile.open(sys.argv[2]) as tarred:
    zip_modes = {e.filename.rstrip("/"): (e.is_dir(), stat.S_IMODE(e.external_attr >> 16))
                 for e in zipped.infolist()}
    tar_modes = {e.name: (e.isdir(), e.mode) for e in tarred}
    if zip_modes != tar_modes:
        sys.exit("release archive entries or Unix permissions differ")
PY_MODES
printf '%s\n' 'int forge_release_probe(void) { return 42; }' \
    'int main(void) { return forge_release_probe(); }' > probe.c
gcc -O0 -fno-pie -no-pie probe.c -o probe
sha256sum probe > input.sha256

mkdir projects cache settings
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Dapplication.settingsdir=\"$root/settings\" -Dapplication.cachedir=\"$root/cache\""
# Ghidra rejects hidden components in project URLs. This path refers to the private scratch project.
"$sdk/support/analyzeHeadless" "/proc/$$/cwd/projects" installer -import "$root/probe" -noanalysis \
    -scriptPath "$scripts" -postScript InstallNumberedRelease.java "$downloads"/*.zip "$root/settings" \
    "$root/installed-path" -deleteProject > install.log 2>&1 || { tail -60 install.log >&2; exit 1; }
[[ -s installed-path ]] || { tail -60 install.log >&2; exit 1; }
module=$(cat installed-path)
for format in zip tar; do
    if [[ $format == tar ]]; then
        tar -xzf "$downloads"/*.tar.gz -C "$(dirname "$module")"
    fi
    (cd "$module" && sha256sum -c RELEASE-SHA256SUMS)
    (cd "$module/lib" && sha256sum -c SHA256SUMS)
    # The Ghidra installer creates directories under its own umask and preserves file modes.
    (cd "$module" && find . -type f -printf '%m %p\n' | LC_ALL=C sort) > "$format.modes"
    "$module/support/ghidra-dwarf-forge-headless" --ghidra-dir="$sdk" --import="$root/probe" \
        --output="$root/$format.dbg" --log="$root/$format.log" > "$format.stdout" 2>&1 || {
            tail -60 "$format.stdout" >&2
            exit 1
        }
    test -s "$format.dbg.c"
    # Older validated archives can still be promoted by the numbering workflow.
    if unzip -Z1 "$module/lib/GhidraDwarfForge.jar" | grep -Fx 'ghidradwarfforge/output/ReleaseVersion.class' >/dev/null; then
        python3 - "$module/VERSION" "$format.log" "$downloads"/*.zip <<'PY_REPORT'
import json
from pathlib import Path
import re
import sys

version = Path(sys.argv[1]).read_text(encoding="ascii").strip()
assert Path(sys.argv[3]).name.startswith(version + "_ghidra_version_"), version
transcript = Path(sys.argv[2]).read_text(encoding="utf-8")
report, = re.findall(r"GhidraDwarfForge report: (\{[^\n]+\})", transcript)
assert json.loads(report)["releaseVersion"] == version
PY_REPORT
    fi
    readelf --debug-dump=info "$format.dbg" > "$format.dies"
    grep -Fq 'forge_release_probe' "$format.dies"
    sha256sum -c input.sha256
    echo "Ghidra headless export from $format passed"
    mv -- "$module" "$root/$format"
done
diff -qr zip tar
diff -u zip.modes tar.modes
