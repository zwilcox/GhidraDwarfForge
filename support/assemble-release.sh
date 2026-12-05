#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <base-extension.zip> <output.zip>" >&2
    exit 64
fi

base_archive=$(realpath "$1")
output_parent=$(realpath "$(dirname "$2")")
output="$output_parent/$(basename "$2")"
repository_dir=$(realpath "$(dirname "$0")/..")
ghidra_version=12.2

[[ -f "$base_archive" ]] || { echo "base extension ZIP is missing" >&2; exit 1; }

temporary_parent=$(realpath "${TMPDIR:-/tmp}")
temporary_root=$(mktemp -d -p "$temporary_parent" ghidra-dwarf-forge-release.XXXXXXXX)
publish_directory=
cleanup() {
    if [[ -n $publish_directory ]]; then rm -rf -- "$publish_directory"; fi
    case "$temporary_root" in
        "$temporary_parent"/ghidra-dwarf-forge-release.*)
            rm -rf -- "$temporary_root"
            ;;
        *)
            echo "refusing to remove unexpected temporary path: $temporary_root" >&2
            ;;
    esac
}
trap cleanup EXIT

stage="$temporary_root/stage"
mkdir -p "$stage"
# Validate the distribution manifest before accepting any archive contents.
sed 's|^|GhidraDwarfForge/|' "$repository_dir/support/extension-files.txt" | LC_ALL=C sort > "$temporary_root/expected"
zipinfo -1 "$base_archive" | sed '/\/$/d' | LC_ALL=C sort > "$temporary_root/actual"
diff -u "$temporary_root/expected" "$temporary_root/actual"
unzip -q "$base_archive" -d "$stage"
module="$stage/GhidraDwarfForge"
while IFS= read -r member; do
    if [[ ! -f "$module/$member" || ! -s "$module/$member" || -L "$module/$member" ]]; then
        echo "required regular extension file is missing or empty: $member" >&2
        exit 1
    fi
done < "$repository_dir/support/extension-files.txt"
release_version=$(cat -- "$module/VERSION")
release_version=${release_version%$'\r'}
[[ "$release_version" =~ ^1\.(0|[1-9][0-9]*)$ ||
    "$release_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]] || {
    echo "invalid semantic version in VERSION: $release_version" >&2
    exit 1
}
expected_version=$(cat -- "$repository_dir/VERSION")
[[ "$release_version" == "${expected_version%$'\r'}" ]] || {
    echo "staged Forge VERSION does not match the release checkout" >&2
    exit 1
}
if [[ $(sed -n 's/^version=//p' "$module/extension.properties" | tr -d '\r') != "$ghidra_version" ]]; then
    echo "base extension must target Ghidra $ghidra_version" >&2
    exit 1
fi
for command in headless recover-export report; do
    chmod 755 "$module/support/ghidra-dwarf-forge-$command"
done

for directory in os third_party native; do
    if [[ -e "$module/$directory" || -L "$module/$directory" ]]; then
        echo "base ZIP already contains $directory; supply the unbundled extension" >&2
        exit 1
    fi
done
# Check the two archive digests against the staged files without trusting names
# in a supplied manifest as paths to read outside the staging directory.
(
    cd "$module/lib"
    sha256sum GhidraDwarfForge-src.zip GhidraDwarfForge.jar | cmp - SHA256SUMS
) || { echo "staged Java archive checksum mismatch" >&2; exit 1; }

{
    echo "release-version=$release_version"
    echo "ghidra-version=$ghidra_version"
    echo "dwarf-producer=java"
    echo "dwarf-validator=java"
    echo "host-platforms=linux_x86_64,win_x86_64"
} > "$module/RELEASE-MANIFEST.txt"

(
    cd "$module"
    find . -type f ! -name RELEASE-SHA256SUMS -printf '%P\0' |
        LC_ALL=C sort -z | xargs -0 sha256sum > RELEASE-SHA256SUMS
)

chmod 0644 "$module/RELEASE-MANIFEST.txt" "$module/RELEASE-SHA256SUMS"
find "$stage" -exec touch -h -t 198002010000.00 {} +
publish_directory=$(mktemp -d -- "$output_parent/.ghidra-dwarf-forge-release.XXXXXXXX")
temporary_archive="$publish_directory/release.zip"
(
    cd "$stage"
    find GhidraDwarfForge -print | LC_ALL=C sort | zip -X -q "$temporary_archive" -@
)
unzip -tq "$temporary_archive" >/dev/null
mv -fT -- "$temporary_archive" "$output"
sha256sum "$output"
