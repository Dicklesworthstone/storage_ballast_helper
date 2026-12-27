#!/usr/bin/env bash
# Is sbh installed, running and able to clean? Reads only, reports every finding.
# Exit code: 0 nothing wrong (warnings allowed), 1 something has to be fixed.

set -uo pipefail

errors=0
warnings=0

pass() { printf '[PASS] %s\n' "$1"; }
fail() { printf '[FAIL] %s\n' "$1"; errors=$((errors + 1)); }
warn() { printf '[WARN] %s\n' "$1"; warnings=$((warnings + 1)); }

if ! command -v sbh >/dev/null 2>&1; then
    fail "sbh is not on PATH"
    exit 1
fi
pass "$(sbh --version) at $(command -v sbh)"

count=$(type -aP sbh | sort -u | wc -l)
if [ "$count" -gt 1 ]; then
    warn "$count copies of sbh on PATH: $(type -aP sbh | sort -u | tr '\n' ' ')"
fi

if message=$(sbh config validate 2>&1); then
    pass "configuration is valid: $(sbh config path 2>/dev/null | sed -n 's/.*"path":"\([^"]*\)".*/\1/p')"
else
    fail "configuration: $message"
fi

if sbh daemon ping >/dev/null 2>&1; then
    pass "the daemon answers"
elif pgrep -x sbh >/dev/null 2>&1; then
    warn "a daemon runs but does not answer this user (try: sudo sbh daemon ping)"
else
    fail "no daemon runs (sudo sbh install --auto)"
fi

# Without root the daemon cannot see other users' processes and keeps nearly everything.
owner=$(ps -o user= -p "$(pgrep -xo sbh 2>/dev/null || echo 0)" 2>/dev/null | tr -d ' ')
if [ -n "$owner" ] && [ "$owner" != root ]; then
    warn "the daemon runs as $owner, not as root"
fi

if sbh check >/dev/null 2>&1; then
    pass "enough free space here"
else
    warn "low on space here (sbh status)"
fi

printf '%s error(s), %s warning(s)\n' "$errors" "$warnings"
[ "$errors" -eq 0 ]
