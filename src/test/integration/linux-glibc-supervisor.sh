#!/usr/bin/env bash
# Exercise the installed Java supervisor as an ordinary user on the UBI 8 userspace.
# The bash -c children expand their own positional arguments and process IDs.
# shellcheck disable=SC2016
set -euo pipefail
[[ $(getconf GNU_LIBC_VERSION) == 'glibc 2.28' && $EUID != 0 ]]
work=$(mktemp -d)
cleanup() {
    local code=$?
    if [[ $code != 0 ]]; then
        for file in "$work"/*.json "$work"/*.err; do
            if [[ -f $file ]]; then cat "$file" >&2; fi
        done
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
mkfifo control
exec 8<>control
exec 155>inherited
java=(/opt/jre/bin/java --enable-native-access=ALL-UNNAMED)
main=(-cp /opt/forge/forge.jar:/opt/forge/jna.jar ghidradwarfforge.supervisor.ValidatorSupervisorMain)
start() {
    local name=$1
    shift
    "${java[@]}" "${main[@]}" 30000 4096 "$work/$name.json" "$work/$name.out" "$work/$name.err" -- "$@" <control 8>&- &
    supervisor=$!
}
launch() {
    start "$@"
    wait "$supervisor"
}
check_status() {
    grep -Fq "\"reason\":\"$2\",\"exitCode\":$3,\"exitSignal\":$4,\"cleanupComplete\":$5," "$1.json"
}

# A descriptor inherited from the invoking shell must stay out of the validator.
/bin/bash -c '[[ /proc/self/fd/155 -ef "$1" ]]' _ "$work/inherited"
launch ordinary /bin/bash -c '[[ ! -e /proc/self/fd/155 && /dev/null -ef /proc/self/fd/0 ]] && pwd && echo diagnostic >&2'
[[ $(<ordinary.out) == "$work" && $(<ordinary.err) == diagnostic ]]
check_status ordinary completed 0 0 true

mkdir "tool directory"
java+=("-Dghidradwarfforge.supervisor.toolDirectory=$work/tool directory")
launch cwd /bin/bash -c '[[ ! -e /proc/self/fd/155 && /proc/$PPID/cwd -ef "$1" ]] && pwd' _ "$work"
[[ $(<cwd.out) == "$work/tool directory" ]]
check_status cwd completed 0 0 true

code=0
launch signal /bin/bash -c 'kill -TERM $$' || code=$?
[[ $code == 20 ]]
check_status signal tool_error -1 15 true

printf 'intentionally invalid executable\n' >invalid
chmod +x invalid
code=0
launch invalid "$work/invalid" 2>invalid-supervisor.err || code=$?
[[ $code == 70 && ! -s invalid.out && ! -s invalid.err ]]
grep -Fq 'posix_spawn' invalid-supervisor.err
check_status invalid internal_error -1 0 false

code=0
launch orphan /bin/bash -c 'sleep 60 </dev/null >/dev/null 2>&1 & echo $! > "$1"' _ "$work/orphan.pid" || code=$?
[[ $code == 20 && ! -e /proc/$(<orphan.pid) ]]
check_status orphan descendants 0 0 true

start cancel /bin/bash -c 'sleep 60 & echo "$$ $!" > "$1"; wait' _ "$work/cancel.pid"
for ((i=0; i<200; i++)); do
    [[ ! -s cancel.pid ]] || break
    sleep .025
done
[[ -s cancel.pid ]]
exec 8>&-
code=0
wait "$supervisor" || code=$?
[[ $code == 20 ]]
grep -Fq '"reason":"cancelled"' cancel.json
grep -Fq '"cleanupComplete":true' cancel.json
read -r parent child <cancel.pid
[[ ! -e /proc/$parent && ! -e /proc/$child ]]
echo 'glibc-2.28-supervisor=PASS descriptors cwd streams signal setup descendants cancellation'
