#!/usr/bin/env bash
set -euo pipefail

# Only the disposable GitHub runner provisions this test authorization. Ghidra
# itself stays unprivileged and explicitly chooses the production pkexec path.
[[ ${GITHUB_ACTIONS:-} == true && $(id -u) != 0 && $# == 4 ]] || {
    echo 'requires an unprivileged disposable GitHub runner and four GUI fixture arguments' >&2
    exit 64
}
sudo -n true
command -v pkexec >/dev/null
command -v pkcheck >/dev/null
repository=$(realpath "$(dirname "$0")/../../..")
mkdir -p "$repository/build/test-results/gui-authorization"
work=$(mktemp -d "$repository/build/test-results/gui-authorization/run.XXXXXXXX")
policy="/etc/polkit-1/rules.d/00-forge-gui-$(basename "$work").rules"
installation=/usr/libexec/ghidra-dwarf-forge
installed=0
image=$(mktemp -d "${RUNNER_TEMP:?}/forge-attachment-jlink.XXXXXXXX")
cleanup() {
    local status=$?
    rm -rf -- "$image" || status=1
    sudo -n rm -f -- "$policy" || status=1
    if ((installed)); then sudo -n rm -rf -- "$installation" || status=1; fi
    # Native validation retains private root-owned logs. Preserve them without
    # changing their permissions/ownership to make the artifact uploader happy.
    if [[ -d "$repository/build/test-results/gui-script-manager" ]]; then
        # The unprivileged caller deliberately owns the new diagnostic archive.
        # shellcheck disable=SC2024
        sudo -n tar -czf - -C "$repository/build/test-results/gui-script-manager" . \
            > "$work/gui-native-artifacts.tar.gz" || status=1
    fi
    exit "$status"
}
trap cleanup EXIT
# Provision a dedicated, immutable runtime before the user starts Ghidra.
# mkdir refuses an existing installation, which the EXIT trap must preserve.
sudo -n mkdir -m 0755 -- "$installation"
installed=1
java=$(realpath "$(command -v "${JAVA_BIN:-java}")")
"${java%/java}/jlink" --add-modules java.se,jdk.unsupported,jdk.zipfs --output "$image/jdk"
sudo -n cp -RL -- "$image/jdk" "$installation/jdk"
sudo -n chmod -R go-w "$installation/jdk"
sudo -n install -m 0755 "$2/support/forge-authorized-attach" "$installation/attach"
sudo -n install -m 0644 "$2/lib/GhidraDwarfForge.jar" "$installation/GhidraDwarfForge.jar"
sudo -n install -m 0644 "$1/Ghidra/Framework/Pty/lib/jna-5.14.0.jar" "$installation/jna.jar"
sudo -n install -m 0644 "$1/Ghidra/Framework/Generic/lib/gson-2.13.2.jar" "$installation/gson.jar"
sudo -n mkdir -m 0755 "$installation/validators"
export FORGE_GUI_CANCEL_VALIDATOR="$work/cancel-validator"
cc -std=c11 -O2 -Wall -Wextra -Werror "$repository/src/test/native/attachment-cancel-validator.c" -o "$FORGE_GUI_CANCEL_VALIDATOR"
sudo -n install -m 0755 "$FORGE_GUI_CANCEL_VALIDATOR" "$installation/validators/readelf"
sudo -n install -m 0755 "$(command -v llvm-dwarfdump)" "$installation/validators/llvm"
sudo -n install -m 0755 "${DWARFDUMP:?independent checker selection required}" "$installation/validators/strict"
# Prove that a caller's unusable Java options do not enter the protected JVM.
JAVA_TOOL_OPTIONS='-XX:ForgeInvalidTestOption' "$installation/attach" --help > "$work/broker-help.txt"
grep -Fq 'Usage: AttachmentHelper' "$work/broker-help.txt"
python3 "$repository/src/test/integration/authorized-attachment.py" "$installation/attach"
python3 "$repository/src/test/integration/attachment-launcher.py"
export FORGE_GUI_CANCEL_MARKER="$installation/validators/readelf.started"
python3 - "$work/policy.rules" "$installation/attach" "$(id -un)" <<'PYTHON'
import json
from pathlib import Path
import sys
destination, broker, user = sys.argv[1:]
Path(destination).write_text('polkit.addRule(function(action, subject) {\n' +
    '    if (action.id === "org.freedesktop.policykit.exec" &&\n' +
    '        action.lookup("program") === ' + json.dumps(broker) + ' &&\n' +
    '        subject.user === ' + json.dumps(user) + ') {\n' +
    '        return polkit.Result.YES;\n    }\n});\n')
PYTHON
sudo -n install -o root -g root -m 0644 "$work/policy.rules" "$policy"
# A query containing action details requires a trusted caller. Query via the
# runner's existing sudo authority, but retain this unprivileged script PID as
# the subject. This does not launch Java or run Ghidra under sudo.
ready=0
for ((attempt=0; attempt<50; attempt++)); do
    # Diagnostic files deliberately remain owned by the unprivileged caller.
    # shellcheck disable=SC2024
    if sudo -n pkcheck --action-id org.freedesktop.policykit.exec --process "$$" \
        --detail program "$installation/attach" > "$work/policy-check.stdout" 2> "$work/policy-check.stderr"; then
        ready=1
        break
    fi
    sleep 0.1
done
if ((!ready)); then
    cat "$work/policy-check.stderr" >&2
    echo 'test authorization policy was not observed' >&2
    exit 1
fi
GHIDRA_GUI_NATIVE_ATTACHMENT=1 "$repository/src/test/integration/gui-script-manager.sh" "$@"
