#!/usr/bin/env bash
set -euo pipefail

repository_dir=$(realpath "$(dirname "$0")/../../..")
assembler="$repository_dir/support/assemble-release.sh"
temporary_parent=$(realpath "${TMPDIR:-/tmp}")
work=$(mktemp -d -p "$temporary_parent" ghidra-dwarf-forge-release-test.XXXXXXXX)

cleanup() {
    case "$work" in
        "$temporary_parent"/ghidra-dwarf-forge-release-test.*) rm -rf -- "$work" ;;
        *) echo "refusing to remove unexpected test path: $work" >&2 ;;
    esac
}
trap cleanup EXIT

if (( $# > 1 )); then
    echo "usage: $0 [base-extension.zip]" >&2
    exit 64
fi
if (( $# == 1 )); then
    sed 's|^|GhidraDwarfForge/|' "$repository_dir/support/extension-files.txt" | LC_ALL=C sort > "$work/expected-files"
    zipinfo -1 "$1" | sed '/\/$/d' | LC_ALL=C sort > "$work/actual-files"
    diff -u "$work/expected-files" "$work/actual-files"
    unzip -q "$1" -d "$work/development"
    installed="$work/development/GhidraDwarfForge/support"
    for command in attach build-id headless report; do
        test "$(stat -c %a "$installed/ghidra-dwarf-forge-$command")" = 755
    done
    "$installed/ghidra-dwarf-forge-report" --help > "$work/development-report-help"
    grep -Fq 'Usage: ghidra-dwarf-forge-report' "$work/development-report-help"
fi

module="$work/base/GhidraDwarfForge"
mkdir -p "$work/linux" "$work/windows"
while IFS= read -r member; do
    mkdir -p "$module/$(dirname "$member")"
    if [[ -f "$repository_dir/$member" ]]; then
        cp "$repository_dir/$member" "$module/$member"
    else
        printf 'fixture %s\n' "$member" > "$module/$member"
    fi
done < "$repository_dir/support/extension-files.txt"
printf 'name=GhidraDwarfForge\nversion=12.2\n' > "$module/extension.properties"
chmod 644 "$module"/support/ghidra-dwarf-forge-*
(
    cd "$work/base"
    find GhidraDwarfForge -print | LC_ALL=C sort | zip -X -q "$work/base.zip" -@
)

for platform in linux windows; do
    helper=forge-validator-supervisor
    if [[ $platform == windows ]]; then helper+=.exe; fi
    binary="$work/$platform/$helper"
    printf 'test fixture for %s\n' "$platform" > "$binary"
    metadata="$work/$platform/SUPERVISOR-BUILD-METADATA.txt"
    {
        echo 'source SHA-256:'
        sha256sum "$repository_dir/native/supervisor/forge-supervisor-$platform.c"
        echo 'binary SHA-256:'
        sha256sum "$binary"
    } > "$metadata"
done

reject_package() {
    local base=$1 linux=$2 windows=$3 reason=$4
    if "$assembler" "$base" "$linux" "$windows" "$work/protected.zip" > "$work/rejected.log" 2>&1; then
        echo "release unexpectedly passed: $reason" >&2
        return 1
    fi
    grep -Fq -- "$reason" "$work/rejected.log"
    cmp "$work/old.zip" "$work/protected.zip"
}

printf 'existing archive\n' > "$work/old.zip"
cp "$work/old.zip" "$work/protected.zip"
cp "$work/base.zip" "$work/missing-jar.zip"
zip -qd "$work/missing-jar.zip" GhidraDwarfForge/lib/GhidraDwarfForge.jar
reject_package "$work/missing-jar.zip" "$work/linux" "$work/windows" 'GhidraDwarfForge/lib/GhidraDwarfForge.jar'

# Exercise the last validation point and check the candidate is on the
# destination volume even when the caller selects a different scratch parent.
mkdir "$work/bin" "$work/scratch"
assembly_scratch=${FORGE_TEST_RELEASE_SCRATCH:-$work/scratch}
if [[ -n ${FORGE_TEST_RELEASE_SCRATCH:-} ]]; then
    [[ $(stat -c %d "$assembly_scratch") != "$(stat -c %d "$work")" ]] || {
        echo 'cross-filesystem release test requires separate devices' >&2
        exit 1
    }
fi
export FORGE_TEST_UNZIP
FORGE_TEST_UNZIP=$(command -v unzip)
export FORGE_TEST_DESTINATION="$work"
cat > "$work/bin/unzip" <<'SH'
#!/usr/bin/env bash
if [[ $1 == -tq ]]; then
    [[ $(dirname "$(dirname "$2")") == "$FORGE_TEST_DESTINATION" ]] || exit 2
    echo 'injected archive validation failure' >&2
    exit 1
fi
exec "$FORGE_TEST_UNZIP" "$@"
SH
chmod 755 "$work/bin/unzip"
TMPDIR="$assembly_scratch" PATH="$work/bin:$PATH" reject_package "$work/base.zip" "$work/linux" "$work/windows" 'injected archive validation failure'
if compgen -G "$work/.ghidra-dwarf-forge-release.*" > /dev/null; then exit 1; fi
for platform in linux windows; do
    helper=forge-validator-supervisor
    if [[ $platform == windows ]]; then helper+=.exe; fi
    binary="$work/$platform/$helper"
    metadata="$work/$platform/SUPERVISOR-BUILD-METADATA.txt"
    mv "$binary" "$binary.saved"
    reject_package "$work/base.zip" "$work/linux" "$work/windows" 'required regular validator supervisor'
    ln -s "$binary.saved" "$binary"
    reject_package "$work/base.zip" "$work/linux" "$work/windows" 'required regular validator supervisor'
    unlink "$binary"
    cp "$binary.saved" "$binary"
    echo altered >> "$binary"
    reject_package "$work/base.zip" "$work/linux" "$work/windows" "binary provenance mismatch: $platform"
    mv "$binary.saved" "$binary"
    cp "$metadata" "$metadata.saved"
    cat "$metadata.saved" >> "$metadata"
    reject_package "$work/base.zip" "$work/linux" "$work/windows" "source provenance mismatch: $platform"
    mv "$metadata.saved" "$metadata"
done
for inherited in os third_party native/libdwarf; do
    candidate=$(mktemp -d "$work/inherited.XXXXXXXX")
    cp -R "$work/base/GhidraDwarfForge" "$candidate/"
    mkdir -p "$candidate/GhidraDwarfForge/$inherited"
    (cd "$candidate" && zip -qr "$candidate/base.zip" GhidraDwarfForge)
    reject_package "$candidate/base.zip" "$work/linux" "$work/windows" "base ZIP already contains $inherited"
done

# Match downloaded native artifacts, whose Unix executable bit is not retained.
chmod 644 "$work/linux/forge-validator-supervisor"
TMPDIR="$assembly_scratch" "$assembler" "$work/base.zip" "$work/linux" "$work/windows" "$work/first.zip"
"$assembler" "$work/base.zip" "$work/linux" "$work/windows" "$work/second.zip"
cmp "$work/first.zip" "$work/second.zip"
unzip -q "$work/first.zip" -d "$work/unpacked"
module="$work/unpacked/GhidraDwarfForge"
test ! -x "$work/linux/forge-validator-supervisor"
test -x "$module/os/linux_x86_64/forge-validator-supervisor"
cmp "$work/linux/forge-validator-supervisor" "$module/os/linux_x86_64/forge-validator-supervisor"
zipinfo -l "$work/first.zip" | grep -Eq \
    '^-rwxr-xr-x.*GhidraDwarfForge/os/linux_x86_64/forge-validator-supervisor$'
(
    cd "$module"
    sha256sum -c RELEASE-SHA256SUMS
    cd os/linux_x86_64
    sha256sum -c SHA256SUMS
    cd ../win_x86_64
    sha256sum -c SHA256SUMS
)
grep -Fxq 'dwarf-producer=java' "$module/RELEASE-MANIFEST.txt"
for platform in linux_x86_64 win_x86_64; do
    name=forge-validator-supervisor
    if [[ "$platform" == win_x86_64 ]]; then name+=.exe; fi
    printf '%s\n' SHA256SUMS SUPERVISOR-BUILD-METADATA.txt "$name" | LC_ALL=C sort > "$work/expected-host"
    find "$module/os/$platform" -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort > "$work/actual-host"
    diff -u "$work/expected-host" "$work/actual-host"
done
test -s "$module/THIRD_PARTY_NOTICES.md"
"$module/support/ghidra-dwarf-forge-report" --help > "$work/release-report-help"
grep -Fq 'Usage: ghidra-dwarf-forge-report' "$work/release-report-help"
for report_launcher in ghidra-dwarf-forge-report ghidra-dwarf-forge-report.ps1; do
    cmp "$repository_dir/support/$report_launcher" "$module/support/$report_launcher"
done
test -x "$module/support/ghidra-dwarf-forge-attach"
cmp "$repository_dir/support/ghidra-dwarf-forge-attach" "$module/support/ghidra-dwarf-forge-attach"
test -x "$module/support/ghidra-dwarf-forge-build-id"
"$module/support/ghidra-dwarf-forge-build-id" --help > "$work/build-id-help"
grep -Fq '"tools" selects helper, readelf, llvm and strict.' "$work/build-id-help"
for build_id_launcher in ghidra-dwarf-forge-build-id ghidra-dwarf-forge-build-id.ps1; do
    cmp "$repository_dir/support/$build_id_launcher" "$module/support/$build_id_launcher"
done
for entry_point in GhidraDwarfForge.java GhidraDwarfForgeReadOnly.java ExportGhidraDwarfForge.java ExportGhidraDwarfForgeMultiFile.java AttachGhidraDwarfForge.java RecoverGhidraDwarfForgeAttachment.java ExportAndAttachGhidraDwarfForge.java; do
    cmp "$work/base/GhidraDwarfForge/ghidra_scripts/$entry_point" \
        "$module/ghidra_scripts/$entry_point"
done
test ! -e "$module/third_party"
zipinfo -l "$work/first.zip" | grep -Eq \
    '^-rwxr-xr-x.*GhidraDwarfForge/support/ghidra-dwarf-forge-headless$'
# Inspect ZIP entries, not zipinfo's archive-path header. A managed TMPDIR
# inside the repository legitimately contains "GhidraDwarfForge" in that header.
python3 - "$work/first.zip" <<'PY_ZIP_TIMESTAMPS'
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    invalid = [entry.filename for entry in archive.infolist()
               if entry.date_time != (1980, 2, 1, 0, 0, 0)]
if invalid:
    raise SystemExit("release ZIP contains non-normalized timestamps: " + repr(invalid))
PY_ZIP_TIMESTAMPS

echo release-package=PASS
