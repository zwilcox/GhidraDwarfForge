#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
    echo "usage: $0 <base-extension.zip> <linux-native-dir> <windows-native-dir> <output.zip>" >&2
    exit 64
fi

base_archive=$(realpath "$1")
linux_input=$(realpath "$2")
windows_input=$(realpath "$3")
output_parent=$(realpath "$(dirname "$4")")
output="$output_parent/$(basename "$4")"
repository_dir=$(realpath "$(dirname "$0")/..")
release_version=$(tr -d '\r\n' < "$repository_dir/VERSION")
ghidra_version=12.2

[[ "$release_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]] || {
    echo "invalid semantic version in VERSION: $release_version" >&2
    exit 1
}
[[ -f "$base_archive" ]] || { echo "base extension ZIP is missing" >&2; exit 1; }
[[ -d "$linux_input" ]] || { echo "Linux native directory is missing" >&2; exit 1; }
[[ -d "$windows_input" ]] || { echo "Windows native directory is missing" >&2; exit 1; }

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
if [[ $(sed -n 's/^version=//p' "$module/extension.properties" | tr -d '\r') != "$ghidra_version" ]]; then
    echo "base extension must target Ghidra $ghidra_version" >&2
    exit 1
fi
for command in attach build-id headless report; do
    chmod 755 "$module/support/ghidra-dwarf-forge-$command"
done

for directory in os third_party native/libdwarf; do
    if [[ -e "$module/$directory" || -L "$module/$directory" ]]; then
        echo "base ZIP already contains $directory; supply the unbundled extension" >&2
        exit 1
    fi
done
for platform in linux windows; do
    platform_directory=linux_x86_64
    supervisor_name=forge-validator-supervisor
    if [[ "$platform" == windows ]]; then
        platform_directory=win_x86_64
        supervisor_name=forge-validator-supervisor.exe
    fi
    input="$linux_input"
    if [[ "$platform" == windows ]]; then input="$windows_input"; fi
    destination="$module/os/$platform_directory"
    mkdir -p "$destination"
    for name in "$supervisor_name" SUPERVISOR-BUILD-METADATA.txt; do
        if [[ -L "$input/$name" || ! -f "$input/$name" || ! -s "$input/$name" ]]; then
            echo "required regular validator supervisor or provenance is missing: $input/$name" >&2
            exit 1
        fi
        cp -- "$input/$name" "$destination/$name"
    done
    metadata="$destination/SUPERVISOR-BUILD-METADATA.txt"
    for kind in source binary; do
        selected="$repository_dir/native/supervisor/forge-supervisor-$platform.c"
        if [[ "$kind" == binary ]]; then selected="$module/os/$platform_directory/$supervisor_name"; fi
        expected=$(sha256sum < "$selected")
        expected=${expected%% *}
        if ! observed=$(awk -v heading="$kind SHA-256:" '
            { sub(/\r$/, "") }
            $0 == heading {
                records++
                if (getline <= 0) invalid = 1
                sub(/\r$/, ""); sub(/^\\/, "")
                hash = substr($0, 1, 64)
                mode = substr($0, 65, 2)
                if (length(hash) != 64 || hash ~ /[^0-9a-f]/ || (mode != "  " && mode != " *")) invalid = 1
            }
            END { if (records != 1 || invalid) exit 1; print hash }
        ' "$metadata") || [[ "$observed" != "$expected" ]]; then
            echo "validator supervisor $kind provenance mismatch: $platform" >&2
            exit 1
        fi
    done
done
# Artifact downloads preserve bytes but normalize file permissions. Restore the
# executable contract in the assembled ZIP, after verifying exact provenance.
chmod 755 "$module/os/linux_x86_64/forge-validator-supervisor"
for platform in linux_x86_64 win_x86_64; do
    destination="$module/os/$platform"
    (
        cd "$destination"
        find . -maxdepth 1 -type f ! -name SHA256SUMS -printf '%P\0' |
            LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS
    )
done

{
    echo "release-version=$release_version"
    echo "ghidra-version=$ghidra_version"
    echo "dwarf-producer=java"
    echo "host-platforms=linux_x86_64,win_x86_64"
} > "$module/RELEASE-MANIFEST.txt"

(
    cd "$module"
    find . -type f ! -name RELEASE-SHA256SUMS -printf '%P\0' |
        LC_ALL=C sort -z | xargs -0 sha256sum > RELEASE-SHA256SUMS
)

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
