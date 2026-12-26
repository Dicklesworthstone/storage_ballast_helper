#!/usr/bin/env bash
# scripts/dsr_native_checks.sh — run the native quality-gate stages for this
# exact commit on the dsr build hosts: a Linux one and a Mac, side by side.
#
# sbh does not use GitHub Actions. This replaces the btrfs-compression,
# systemd-namespace and source-root-safety workflows: it ships
# `git archive HEAD` (the commit, never the working tree) to each host over
# ssh, runs `scripts/quality-gate.sh --stage native-btrfs`, `native-systemd`,
# `native-deletion` and `native-ram-scratch` on HOST and `native-macos` on
# MAC_HOST (source-root runs with the ordinary stages), prints every stage log, and removes its
# remote directories. dsr runs it as a
# required check of storage_ballast_helper (`required_checks` in
# ~/.config/dsr/repos.yaml on the dsr host), so `dsr quality` and
# `dsr fallback` stop on a failure, even with --skip-checks.
#
# Usage: scripts/dsr_native_checks.sh [HOST] [MAC_HOST]
#   HOST      default: $SBH_NATIVE_HOST, else vmi1149989
#   MAC_HOST  default: $SBH_NATIVE_MAC_HOST, else mac-mini-max
#
# Never trj: it serves production, and its owner allows no builds or tests
# there except rch's (2026-10-18). vmi1149989 is an rch worker with room for
# the fresh cargo target dirs and a 1 GiB Btrfs image. mac-mini-max is the
# host dsr builds the darwin binaries on.
#
# HOST needs: Linux, passwordless sudo, systemd, btrfs-progs, mkfs.ext4, no sbh
# quarantine in /, /mnt, /home or the home directory, a C compiler,
# util-linux unshare with permission to create private mount namespaces, and
# rustup (the toolchain in rust-toolchain.toml is installed on demand).
# MAC_HOST needs: macOS, a C compiler and rustup.
# Exit: 0 all stages passed, 1 a stage failed, 2 a host could not be set up.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HOST="${1:-${SBH_NATIVE_HOST:-vmi1149989}}"
MAC_HOST="${2:-${SBH_NATIVE_MAC_HOST:-mac-mini-max}}"
REV="$(git -C "${ROOT}" rev-parse HEAD)"
# Relative to the remote home directory: never /tmp on a shared build host.
REMOTE="sbh-native-checks-${REV:0:12}-$$"

say() { echo "== $*"; }

# Ship the commit to a host, run its stages there, print their logs.
check_host() {
    local host="$1" stage rc=0
    shift
    say "native checks of ${REV} on ${host}"
    if ! git -C "${ROOT}" archive --format=tar HEAD \
        | ssh -o BatchMode=yes "${host}" "mkdir '${REMOTE}' && tar -x -C '${REMOTE}'"; then
        echo "dsr_native_checks: could not ship ${REV} to ${host}" >&2
        return 2
    fi

    for stage in "$@"; do
        say "${stage}"
        if ! ssh -o BatchMode=yes "${host}" \
            "cd '${REMOTE}' && SBH_QG_LOG_DIR=\"\$PWD/qg-logs\" ./scripts/quality-gate.sh --local --no-color --stage ${stage}"; then
            rc=1
        fi
        ssh -o BatchMode=yes "${host}" "cat '${REMOTE}/qg-logs/stages/${stage}.log'" || true
    done

    ssh -o BatchMode=yes "${host}" "rm -r '${REMOTE}'" \
        || echo "dsr_native_checks: could not remove ~/${REMOTE} on ${host}" >&2

    if [[ ${rc} -eq 0 ]]; then
        say "PASS: $* at ${REV} on ${host}"
    else
        say "FAIL: a native stage failed at ${REV} on ${host} (logs above)"
    fi
    return "${rc}"
}

# The Mac's output waits in a file so the two hosts' logs do not interleave.
mac_log="$(mktemp)"
trap 'rm "${mac_log}"' EXIT
check_host "${MAC_HOST}" native-macos > "${mac_log}" 2>&1 &
mac_pid=$!

rc=0
check_host "${HOST}" native-btrfs native-systemd native-deletion native-ram-scratch || rc=$?
mac_rc=0
wait "${mac_pid}" || mac_rc=$?
cat "${mac_log}"

# 2 (a host could not be set up) outranks 1 (a stage failed).
exit "$(( mac_rc > rc ? mac_rc : rc ))"
