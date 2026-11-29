#!/usr/bin/env bash
set -uo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: $0 <result-directory> <command> [argument ...]" >&2
    exit 2
fi

result_directory=$1
shift
mkdir -p "$result_directory"
log_file="$result_directory/producer.log"
status_file="$result_directory/producer-status.txt"

set +e
"$@" 2>&1 | tee "$log_file"
command_status=${PIPESTATUS[0]}
set -e

printf 'exit_status=%d\n' "$command_status" > "$status_file"
if [[ "$command_status" -ne 0 ]]; then
    printf '%s\n' \
        "::error title=Isolated DWARF producer failure::The isolated DWARF producer process failed (exit status $command_status). See producer.log." \
        >&2
    exit "$command_status"
fi

printf '%s\n' 'isolated-producer=PASS' | tee -a "$status_file"
