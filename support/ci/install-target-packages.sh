#!/usr/bin/env bash
# Install dependencies for an Ubuntu 24.04 CI job.
set -euo pipefail

diagnostics=build/test-results/target-toolchain
mkdir -p "$diagnostics"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

# All target packages come from Ubuntu. Keep the hosted runner's Ubuntu
# mirrors, security updates and signing keys for all three APT phases.
ubuntu_sources=(-o Dir::Etc::sourcelist=sources.list.d/ubuntu.sources -o Dir::Etc::sourceparts=-)

# Retry only the network phases. A second attempt can reuse complete or
# partial downloads from the first. Stagger retries from parallel groups.
fetch() {
    local phase=$1 status attempt deadline=10m
    shift
    for attempt in 1 2; do
        if sudo timeout --kill-after=15s "$deadline" apt-get "${ubuntu_sources[@]}" \
                -o Acquire::Retries=3 -o Acquire::http::Timeout=30 \
                -o Acquire::https::Timeout=30 "$@" 2>&1 \
                | tee "$log"; then
            status=0
        else
            status=$?
        fi
        tail -c 16384 "$log" > "$diagnostics/$phase-$attempt.log"
        if [[ $status == 0 ]]; then
            return 0
        fi
        if [[ $attempt == 1 ]]; then
            # Slow mirrors can need more than ten minutes for the remaining
            # cross-compiler and QEMU archives, even after a partial download.
            if [[ $phase == packages && $status == 124 ]]; then
                deadline=30m
            fi
            sleep "$((30 + RANDOM % 31))"
        fi
    done
    return "$status"
}

recommends=--no-install-recommends
if [[ ${1:-} == --install-recommends ]]; then
    recommends=--install-recommends
    shift
fi

fetch indexes -o APT::Update::Error-Mode=any update
fetch packages --download-only install "$recommends" -y "$@"
sudo apt-get "${ubuntu_sources[@]}" --no-download install "$recommends" -y "$@"
