#!/usr/bin/env bash
# quality-gate.sh — Authoritative quality-gate runbook for sbh
#
# Runs all verification stages in dependency order, emitting structured
# pass/fail results with timing, executed-test counts, artifacts, and
# failure triage guidance. A test stage that executes zero tests FAILS
# (status "vacuous"): a green run means tests ran, not that a filter
# selected nothing.
#
# Usage:
#   ./scripts/quality-gate.sh [OPTIONS]
#
# Options:
#   --local          Run cargo commands locally (skip rch exec)
#   --ci             CI mode: no rch, capture all artifacts, exit 1 on first HARD failure
#   --stage STAGE    Run only the named stage (e.g., "lint", "unit", "tui")
#   --skip STAGE     Skip the named stage (repeatable)
#   --native         Also run the Linux native-* stages (passwordless sudo:
#                    Btrfs, systemd, deletions as root, and private RAM-scratch
#                    namespaces). Off by default; --stage native-X runs that one
#                    stage either way,
#                    and is the only way to run native-macos (on a Mac).
#                    scripts/dsr_native_checks.sh runs all of them on dsr hosts.
#   --print-stages   Print the stage table (what would run) and exit
#   --markdown       With --print-stages: emit a Markdown table (docs embed it)
#   --write-stages   Rewrite the stage table embedded in the docs (between
#                    <!-- sbh-qg:stages:begin --> and <!-- sbh-qg:stages:end -->)
#   --check-stages   Exit 1 when an embedded stage table differs from this script
#   --self-test      Check the executed-test accounting and the vacuous
#                    failure path against fixtures, without cargo; exit 0/3
#   --verbose        Show full command output (default: summary only)
#   --no-color       Disable colored output
#   --help           Show this help
#
# Environment:
#   SBH_QG_LOG_DIR   Override artifact directory (default: /tmp/sbh-qg-TIMESTAMP)
#   SBH_QG_TIMEOUT   Per-stage timeout in seconds (default: 600)
#
# Exit codes:
#   0   All gates passed
#   1   One or more HARD gates failed (a vacuous test stage counts as failed)
#   2   One or more SOFT gates failed (all HARD gates passed)
#   3   Infrastructure error (rch unavailable, self-test failure, etc.)
#
# Stage kinds:
#   test   a cargo test run; must execute at least one test (else "vacuous")
#   e2e    scripts/e2e_test.sh; its "summary pass=N fail=M" line is the count
#   check  fmt/clippy: no tests by nature (allow-empty)
#   native cargo tests run locally plus a root-only proof; counted like test
#
# Features: `tui` is a default feature (bd-rc-master-ajg1.4.7); the TUI
# and fallback stages still pass `--features tui` explicitly so the gate
# stays honest if the default set changes again.
#
# Reference:
#   docs/tui-acceptance-gates-and-budgets.md (gate definitions)
#   docs/quality-gate-runbook.md (embeds `--print-stages --markdown`)
# There is no hosted CI: run this through rch before pushing.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
LOG_DIR="${SBH_QG_LOG_DIR:-${TMPDIR:-/tmp}/sbh-qg-${TIMESTAMP}}"
STAGE_TIMEOUT="${SBH_QG_TIMEOUT:-600}"

# Defaults
USE_RCH=1
CI_MODE=0
VERBOSE=0
NO_COLOR=0
ONLY_STAGE=""
SKIP_STAGES=()
PRINT_STAGES=0
MARKDOWN=0
SELF_TEST=0
STAGE_DOCS_MODE=""
NATIVE=0

# ── argument parsing ─────────────────────────────────────────────────────────

while [[ $# -gt 0 ]]; do
  case "$1" in
    --local)  USE_RCH=0; shift ;;
    --ci)     CI_MODE=1; USE_RCH=0; shift ;;
    --stage)  ONLY_STAGE="$2"; shift 2 ;;
    --skip)   SKIP_STAGES+=("$2"); shift 2 ;;
    --native) NATIVE=1; shift ;;
    --print-stages) PRINT_STAGES=1; shift ;;
    --markdown) MARKDOWN=1; shift ;;
    --write-stages) STAGE_DOCS_MODE="write"; shift ;;
    --check-stages) STAGE_DOCS_MODE="check"; shift ;;
    --self-test) SELF_TEST=1; USE_RCH=0; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --no-color) NO_COLOR=1; shift ;;
    --help)
      sed -n '2,/^$/{ s/^# //; s/^#$//; p }' "$0"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 3 ;;
  esac
done

# ── stage table ──────────────────────────────────────────────────────────────
# One record per stage, in execution order:
#   name|level|kind|group|dimension|command|triage
# `command` is a cargo invocation run through rch (or locally with --local /
# --ci), except the two local stages `fmt` and `e2e`. This table is the single
# source for the run, `--print-stages`, and the docs that embed the table.

STAGES=(
  "fmt|HARD|check|Code Quality|code-style|cargo fmt --check|Run 'cargo fmt' to auto-fix formatting"
  "clippy|HARD|check|Code Quality|correctness-warnings|cargo clippy --all-targets -- -D warnings|Fix clippy warnings — check stage log for specific lints"
  "docs-drift|SOFT|check|Code Quality|generated-docs|cargo run --quiet --bin sbh -- docs --check README.md AGENTS.md .claude/skills/sbh/references/ARCHITECTURE.md .claude/skills/sbh/references/COMMANDS.md .claude/skills/sbh/references/TROUBLESHOOTING.md|A generated region no longer matches the code: run 'sbh docs --render' with the same files and commit the result"
  "test-census|SOFT|check|Code Quality|generated-test-counts|./scripts/test-census.sh --check|The test counts in docs/testing-and-logging.md no longer match the targets: run './scripts/test-census.sh --write' and commit the result"
  "stage-docs|SOFT|check|Code Quality|generated-stage-table|./scripts/quality-gate.sh --check-stages|The stage table embedded in the docs no longer matches this script: run './scripts/quality-gate.sh --write-stages' and commit the result"
  "unit-lib|HARD|test|Unit Tests|core-logic|cargo test --lib -- --test-threads=4|Check failing test → module → recent changes. Run with --nocapture for details"
  "unit-bin|HARD|test|Unit Tests|cli-routing|cargo test --bin sbh -- --test-threads=4|CLI argument parsing or output formatting regression"
  "cli-exit-codes|HARD|test|Unit Tests|exit-code-contract|cargo test --test cli_exit_codes -- --test-threads=4|C-EXIT contract broken — a command's exit code or stream discipline changed"
  "integration|HARD|test|Integration Tests|pipeline-correctness|cargo test --test integration_tests -- --test-threads=4|Cross-module wiring failure — check state passing between scanner/ballast/daemon"
  "decision-plane|HARD|test|Integration Tests|policy-correctness|cargo test --test proof_harness -- --test-threads=4|Decision safety invariant violated — check proof_harness for specific property"
  "decision-e2e|HARD|test|Integration Tests|policy-lifecycle|cargo test --test decision_plane_e2e -- --test-threads=4|Policy lifecycle (observe→canary→enforce) regression — check decision_plane_e2e"
  "explain-ledger|HARD|test|Integration Tests|explainability|cargo test --test explain_ledger -- --test-threads=4|sbh explain no longer matches the decision ledger — check decision_log writes and the explain query"
  "source-root|HARD|test|Integration Tests|source-root-safety|cargo test --locked --lib source_root -- --test-threads=4|Source-root policy regression — a configured root inside a source tree must be reported or refused, never scanned blind"
  "fallback|HARD|test|Integration Tests|fallback-safety|cargo test --test fallback_verification --features tui -- --test-threads=4|Fallback/rollback path broken — check mode transition logic"
  "tui-unit|HARD|test|Dashboard / TUI Tests|dashboard-correctness|cargo test --lib --features tui tui:: -- --test-threads=4|TUI model/update/render regression — check which screen or overlay broke"
  "tui-replay|HARD|test|Dashboard / TUI Tests|deterministic-replay|cargo test --lib --features tui tui::test_replay -- --test-threads=4|Replay divergence — elm update loop produced different state for same inputs"
  "tui-scenarios|HARD|test|Dashboard / TUI Tests|operator-workflows|cargo test --lib --features tui tui::test_scenario_drills -- --test-threads=4|Scenario drill failure — check which phase/screen transition broke"
  "tui-properties|HARD|test|Dashboard / TUI Tests|invariant-safety|cargo test --lib --features tui tui::test_properties -- --test-threads=4|Property test failure — random input violated model invariant (check seed)"
  "tui-fault-injection|HARD|test|Dashboard / TUI Tests|degraded-recovery|cargo test --lib --features tui tui::test_fault_injection -- --test-threads=4|Fault injection failure — dashboard didn't degrade/recover safely"
  "tui-snapshots|SOFT|test|Dashboard / TUI Tests|visual-contract|cargo test --lib --features tui tui::test_snapshot_golden -- --test-threads=4|Snapshot mismatch — intentional render change? Update golden files if so"
  "tui-parity|HARD|test|Dashboard / TUI Tests|legacy-parity|cargo test --lib --features tui tui::parity_harness -- --test-threads=4|Legacy parity regression — new dashboard lost behavior the old one had"
  "tui-benchmarks|SOFT|test|Dashboard / TUI Tests|operator-efficiency|cargo test --lib --features tui tui::test_operator_benchmark -- --test-threads=4|Benchmark threshold exceeded — operator workflow takes too many keystrokes"
  "dashboard-integration|HARD|test|Dashboard / TUI Tests|dashboard-e2e|cargo test --test dashboard_integration_tests --features tui -- --test-threads=4|Dashboard integration test failure — check feature gating and runtime mode"
  "dashboard-pty|HARD|test|Dashboard / TUI Tests|dashboard-pty-session|cargo test --test dashboard_pty --features tui -- --test-threads=1|The cockpit on a pty against a sandbox daemon failed — check the stage log for the cockpit's own message (needs util-linux setsid)"
  "stress|HARD|test|Stress & Performance|daemon-stability|cargo test --test stress_tests -- --test-threads=2|Stress test failure — check for deadlocks, channel starvation, or OOM"
  "fuzz|SOFT|test|Stress & Performance|parser-robustness|cargo test --test fuzz_smoke|A harness in src/fuzzing.rs panicked: reproduce with 'cargo test --test fuzz_smoke', add the input as a seed under fuzz/corpus/<target>/ and fix the parser"
  "stress-harness|SOFT|test|Stress & Performance|concurrency-safety|cargo test --test stress_harness -- --test-threads=2|Stress harness failure — may indicate timing sensitivity (check thread count)"
  "tui-stress|SOFT|test|Stress & Performance|dashboard-endurance|cargo test --lib --features tui tui::test_stress -- --test-threads=4|TUI stress failure — long-run dashboard stability or memory growth issue"
  "daemon-e2e|SOFT|test|E2E & Installer|daemon-lifecycle|cargo test --release --test daemon_e2e -- --test-threads=1|Real daemon runs (start/stop, injected pressure, reclaim, events). --release because the idle-CPU limit is for the shipped program: a debug build uses about 1.8 times as much and mostly fails. On a host short of RAM the release build fails it too — rerun elsewhere before treating as a regression"
  "installer|HARD|test|E2E & Installer|install-safety|cargo test --test installer_e2e -- --test-threads=4|Installer test failure — check install/uninstall/rollback logic"
  "e2e|HARD|e2e|E2E & Installer|user-experience|./scripts/e2e_test.sh|E2E failure — check the e2e/ artifact dir for per-case logs and summary.json"
  "native-btrfs|HARD|native|Native Linux (--native, dsr)|btrfs-compression|./scripts/quality-gate.sh --stage native-btrfs|The C UAPI check, the sbh_btrfs or compression tests, or the root-only compression and reflink-refusal proof on a loop-mounted Btrfs image failed — check the stage log (needs passwordless sudo, btrfs-progs and a C compiler)"
  "native-systemd|HARD|native|Native Linux (--native, dsr)|systemd-namespace|./scripts/quality-gate.sh --stage native-systemd|The systemd service tests or the root-only strict-namespace startup proof (systemd-run) failed — check the stage log (needs passwordless sudo and systemd)"
  "native-deletion|HARD|native|Native Linux (--native, dsr)|root-deletion|./scripts/quality-gate.sh --stage native-deletion|A test in which sbh really deletes, purges or relocates something failed as root, or skipped because it could not see every process — check the stage log (needs passwordless sudo and mkfs.ext4)"
  "native-ram-scratch|HARD|native|Native Linux (--native, dsr)|ram-scratch-mount-identity|./scripts/quality-gate.sh --stage native-ram-scratch|The visible, covered, stacked, replaced or permission-denied tmpfs proof failed — check the stage log (needs Linux private mount namespaces, CAP_SYS_ADMIN and root or passwordless sudo); denied namespaces are a failure, not a passing skip"
  "native-macos|HARD|native|Native macOS (by name, dsr)|macos-behavior|./scripts/quality-gate.sh --stage native-macos|A Mach or libproc wrapper, library or CLI test failed on a Mac — check the stage log; rch workers are Linux, so no other stage runs the macOS code. On any other host the stage fails"
)

stage_field() {
  # $1 = record, $2 = 1-based field index
  local record="$1" index="$2"
  awk -F'|' -v i="${index}" '{ print $i }' <<< "${record}"
}

print_stages() {
  local n=0
  if [[ "${MARKDOWN}" -eq 1 ]]; then
    echo "| # | Stage | Gate | Kind | Group | Dimension | Command |"
    echo "| --- | --- | --- | --- | --- | --- | --- |"
  else
    printf '%-3s %-22s %-4s %-5s %-24s %-24s %s\n' "#" "STAGE" "GATE" "KIND" "GROUP" "DIMENSION" "COMMAND"
  fi
  for record in "${STAGES[@]}"; do
    n=$((n + 1))
    local name level kind group dimension command
    name="$(stage_field "${record}" 1)"
    level="$(stage_field "${record}" 2)"
    kind="$(stage_field "${record}" 3)"
    group="$(stage_field "${record}" 4)"
    dimension="$(stage_field "${record}" 5)"
    command="$(stage_field "${record}" 6)"
    if [[ "${MARKDOWN}" -eq 1 ]]; then
      printf '| %d | `%s` | %s | %s | %s | %s | `%s` |\n' "${n}" "${name}" "${level}" "${kind}" "${group}" "${dimension}" "${command}"
    else
      printf '%-3d %-22s %-4s %-5s %-24s %-24s %s\n' "${n}" "${name}" "${level}" "${kind}" "${group}" "${dimension}" "${command}"
    fi
  done
  local hard=0 soft=0
  for record in "${STAGES[@]}"; do
    if [[ "$(stage_field "${record}" 2)" == "HARD" ]]; then hard=$((hard + 1)); else soft=$((soft + 1)); fi
  done
  echo ""
  if [[ "${MARKDOWN}" -eq 1 ]]; then
    echo "${n} stages: ${hard} HARD, ${soft} SOFT."
  else
    echo "${n} stages: ${hard} HARD, ${soft} SOFT"
  fi
}

if [[ "${PRINT_STAGES}" -eq 1 ]]; then
  print_stages
  exit 0
fi

# The docs that embed the Markdown stage table (between the markers).
STAGE_DOCS=(
  "${ROOT_DIR}/docs/quality-gate-runbook.md"
  "${ROOT_DIR}/docs/testing-and-logging.md"
)
STAGE_DOCS_BEGIN="<!-- sbh-qg:stages:begin -->"
STAGE_DOCS_END="<!-- sbh-qg:stages:end -->"

extract_stage_region() {
  awk -v b="${STAGE_DOCS_BEGIN}" -v e="${STAGE_DOCS_END}" '$0==b{f=1;next} $0==e{f=0} f' "$1"
}

if [[ -n "${STAGE_DOCS_MODE}" ]]; then
  table="$(MARKDOWN=1; print_stages)"
  drifted=0
  for doc in "${STAGE_DOCS[@]}"; do
    if ! grep -qF "${STAGE_DOCS_BEGIN}" "${doc}"; then
      echo "stage-docs: ${doc} has no ${STAGE_DOCS_BEGIN} marker" >&2
      exit 3
    fi
    embedded="$(extract_stage_region "${doc}")"
    if [[ "${embedded}" == "${table}" ]]; then
      echo "stage-docs: ${doc} matches the script"
      continue
    fi
    if [[ "${STAGE_DOCS_MODE}" == "check" ]]; then
      echo "stage-docs: ${doc} has drifted from the script; run ./scripts/quality-gate.sh --write-stages" >&2
      diff <(printf '%s\n' "${embedded}") <(printf '%s\n' "${table}") >&2 || true
      drifted=1
      continue
    fi
    tmp="${doc}.stages.tmp"
    awk -v b="${STAGE_DOCS_BEGIN}" -v e="${STAGE_DOCS_END}" -v table="${table}" '
      $0==b { print; print table; skip=1; next }
      $0==e { skip=0 }
      !skip { print }
    ' "${doc}" > "${tmp}"
    mv -f "${tmp}" "${doc}"
    echo "stage-docs: ${doc} rewritten"
  done
  exit "${drifted}"
fi

# ── color helpers ────────────────────────────────────────────────────────────

if [[ "${NO_COLOR}" -eq 1 ]] || [[ ! -t 1 ]]; then
  RED="" GRN="" YLW="" BLU="" RST="" BLD=""
else
  RED=$'\033[31m' GRN=$'\033[32m' YLW=$'\033[33m'
  BLU=$'\033[34m' RST=$'\033[0m' BLD=$'\033[1m'
fi

# ── setup ────────────────────────────────────────────────────────────────────

mkdir -p "${LOG_DIR}/stages"

TRACE_ID="qg-${TIMESTAMP}-$$"
SUMMARY_JSON="${LOG_DIR}/summary.json"
GATE_RESULTS=()   # "stage:level:status:elapsed_s:executed"

# Check rch availability
if [[ "${USE_RCH}" -eq 1 ]]; then
  if ! command -v rch >/dev/null 2>&1; then
    echo "${RED}ERROR: rch not found. Use --local to skip remote compilation.${RST}" >&2
    exit 3
  fi
fi

# ── helpers ──────────────────────────────────────────────────────────────────

log() {
  printf '[%s] %s\n' "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" "$1"
}

should_skip() {
  local stage="$1"
  if [[ -n "${ONLY_STAGE}" && "${ONLY_STAGE}" != "${stage}" ]]; then
    return 0
  fi
  # Native stages need root on a Linux host: only with --native or by name.
  # native-macos needs a Mac, where the others cannot run: only by name.
  if [[ "${stage}" == native-* && "${ONLY_STAGE}" != "${stage}" ]] \
      && [[ "${NATIVE}" -eq 0 || "${stage}" == native-macos ]]; then
    return 0
  fi
  for s in "${SKIP_STAGES[@]+"${SKIP_STAGES[@]}"}"; do
    if [[ "${s}" == "${stage}" ]]; then
      return 0
    fi
  done
  return 1
}

run_cargo() {
  # Run a cargo command, routing through rch exec when enabled.
  local logfile="$1"
  shift
  local cmd="$*"

  if [[ "${USE_RCH}" -eq 1 ]]; then
    rch exec "${cmd}" > "${logfile}" 2>&1
  else
    (cd "${ROOT_DIR}" && eval "${cmd}") > "${logfile}" 2>&1
  fi
}

# Executed tests recorded in a stage log. Test stages: the sum of passed and
# failed over every `test result:` line (ignored tests did not execute). E2E:
# pass+fail from the suite's `summary pass=N fail=M ...` line. Check stages
# have no tests: -1 (not applicable).
count_executed() {
  local logfile="$1" kind="$2"
  case "${kind}" in
    check) echo -1 ;;
    e2e)
      awk '
        /^(\[[^]]*\] )?summary pass=/ {
          for (i = 1; i <= NF; i++) {
            if ($i ~ /^pass=/) { split($i, p, "="); n += p[2] }
            if ($i ~ /^fail=/) { split($i, f, "="); n += f[2] }
          }
        }
        END { print n + 0 }' "${logfile}"
      ;;
    *)
      awk '
        /^test result:/ {
          for (i = 1; i <= NF; i++) {
            if ($(i+1) == "passed;" || $(i+1) == "passed") n += $i
            if ($(i+1) == "failed;" || $(i+1) == "failed") n += $i
          }
        }
        END { print n + 0 }' "${logfile}"
      ;;
  esac
}

# The two stages that never go through rch.
stage_fmt() {
  local logfile="$1"
  (cd "${ROOT_DIR}" && cargo fmt --check) > "${logfile}" 2>&1
}

stage_e2e() {
  local logfile="$1"
  (cd "${ROOT_DIR}" && SBH_E2E_LOG_DIR="${LOG_DIR}/e2e" ./scripts/e2e_test.sh) > "${logfile}" 2>&1
}

# The native stages took over the retired btrfs-compression and
# systemd-namespace GitHub workflows, step for step. They build locally
# (never through rch: the root-only step runs the test binary this host
# built) in a scratch dir under target/ with its own CARGO_TARGET_DIR.
# RAM-scratch keeps its scratch directory for diagnostics; the older stages
# retain their existing cleanup.
native_scratch() {
  mkdir -p "${ROOT_DIR}/target"
  mktemp -d "${ROOT_DIR}/target/qg-native.XXXXXX"
}

# rustup's own cargo, not an rch shim earlier on PATH: the root-only step runs
# a test binary this host must have built itself. It still honors
# rust-toolchain.toml and installs that toolchain on demand.
# Native stages build on the host itself, so each one exports
# RCH_CARGO_WRAPPER_BYPASS=1 together with RCH_REQUIRE_REMOTE=0. rch's cargo
# shim (2.1.36) reads an unset RCH_REQUIRE_REMOTE as "remote required" and
# refuses a caller-set bypass, which failed every native stage in 0 s.
native_cargo() {
  local cargo="${HOME}/.cargo/bin/cargo"
  [[ -x "${cargo}" ]] || cargo="$(command -v cargo)"
  "${cargo}" "$@"
}

# The one test executable cargo builds for TARGET (file name TARGET-<hash>),
# taken from cargo's own JSON report: newer cargo keeps test binaries under
# build/<package>/<hash>/out, not debug/deps, so a path guess goes stale.
native_test_executable() {
  local target="$1"
  shift
  local found
  found="$(native_cargo test "$@" --no-run --message-format=json \
    | grep -o "\"executable\":\"[^\"]*/${target}-[0-9a-f]*\"" \
    | sed 's/^"executable":"//; s/"$//' | sort -u)"
  if [[ -z "${found}" || "$(printf '%s\n' "${found}" | wc -l)" -ne 1 ]]; then
    echo "expected one ${target} test executable, got: ${found:-none}" >&2
    return 1
  fi
  printf '%s\n' "${found}"
}

stage_native_btrfs() {
  local logfile="$1"
  (
    set -euo pipefail
    cd "${ROOT_DIR}"
    work="$(native_scratch)"
    mnt="${work}/mnt"
    cleanup() {
      if mountpoint -q "${mnt}" 2>/dev/null; then sudo -n umount "${mnt}"; fi
      rm -r "${work}"
    }
    trap cleanup EXIT
    export CARGO_TARGET_DIR="${work}/target" RCH_CARGO_WRAPPER_BYPASS=1 RCH_REQUIRE_REMOTE=0
    echo "== syscall ABI and pure tests"
    cc -std=c11 -Wall -Wextra -Werror crates/sbh_btrfs/tests/uapi_abi.c -o "${work}/sbh-uapi"
    "${work}/sbh-uapi"
    native_cargo test --locked --manifest-path crates/sbh_btrfs/Cargo.toml
    echo "== application admission and command wiring"
    native_cargo test --locked --no-default-features --features cli,daemon,sqlite --lib scanner::compression
    native_cargo test --locked --no-default-features --features cli,daemon,sqlite --bin sbh cli_compress
    echo "== real compression and reflink refusal on a disposable Btrfs filesystem"
    truncate -s 1G "${work}/sbh-btrfs.img"
    mkfs.btrfs -f "${work}/sbh-btrfs.img"
    mkdir "${mnt}"
    sudo -n mount -o loop "${work}/sbh-btrfs.img" "${mnt}"
    bin="$(native_test_executable btrfs_native --locked --manifest-path crates/sbh_btrfs/Cargo.toml --test btrfs_native)"
    sudo -n env SBH_BTRFS_TEST_ROOT="${mnt}" "${bin}" --ignored --nocapture
    echo "== cold walk CPU against walker threads (root)"
    bin="$(native_test_executable storage_ballast_helper --locked --no-default-features --features cli,daemon,sqlite --lib)"
    name='scanner::walker::tests::native_cold_btrfs_walk_costs_no_more_cpu_with_more_threads'
    "${bin}" --list | grep -F "${name}: test"
    sudo -n env SBH_BTRFS_TEST_ROOT="${mnt}" SBH_BTRFS_TEST_IMAGE="${work}/sbh-btrfs.img" \
      "${bin}" --exact "${name}" --ignored --nocapture
  ) > "${logfile}" 2>&1
}

stage_native_systemd() {
  local logfile="$1"
  (
    set -euo pipefail
    cd "${ROOT_DIR}"
    work="$(native_scratch)"
    trap 'rm -r "${work}"' EXIT
    export CARGO_TARGET_DIR="${work}/target" RCH_CARGO_WRAPPER_BYPASS=1 RCH_REQUIRE_REMOTE=0
    systemctl --version
    echo "== service contracts"
    native_cargo test --locked --no-default-features --features cli,daemon,sqlite --lib daemon::service::systemd
    bin="$(native_test_executable storage_ballast_helper --locked --no-default-features --features cli,daemon,sqlite --lib)"
    echo "== missing grant fails, prepared strict namespace can write (root)"
    name='daemon::service::systemd::namespace::tests::native_missing_grant_fails_then_prepared_namespace_can_write'
    "${bin}" --list | grep -F "${name}: test"
    sudo -n "${bin}" --exact "${name}" --ignored --nocapture
    echo "== catalog cleanup through a writable mount of the read-only root filesystem (root)"
    name='daemon::filesystem_reclaim::tests::native_strict_namespace_cleans_a_cache_of_the_read_only_root_filesystem'
    "${bin}" --list | grep -F "${name}: test"
    sudo -n "${bin}" --exact "${name}" --ignored --nocapture
  ) > "${logfile}" 2>&1
}

# The tests in which sbh really deletes something. sbh keeps every candidate
# while a process is hidden from it, so run by an ordinary user they skip and
# still count as passed. Here they run as root, and one that skips fails the
# stage. As root, `emergency` also reads the quarantines of the directories
# above it, the host's own included, and exits 4 over an entry it cannot
# account for: the tests get a filesystem of their own, and neither its parents
# nor those of the checkout, where cargo keeps their scratch directory, may
# hold a quarantine. The filesystem is mounted below /mnt and not in the
# checkout, because a daemon data directory with a long path has to put its
# control socket somewhere else.
stage_native_deletion() {
  local logfile="$1"
  (
    set -euo pipefail
    cd "${ROOT_DIR}"
    above=(/ /mnt)
    dir="${ROOT_DIR}"
    while [[ "${dir}" != / ]]; do
      above+=("${dir}")
      dir="$(dirname "${dir}")"
    done
    for dir in "${above[@]}"; do
      if sudo -n test -e "${dir%/}/.sbh/quarantine"; then
        echo "native-deletion: ${dir%/}/.sbh/quarantine belongs to this host and the tests would read it" >&2
        exit 1
      fi
    done
    work="$(native_scratch)"
    mnt="$(sudo -n mktemp -d /mnt/sbh-qg.XXXXXX)"
    cleanup() {
      if mountpoint -q "${mnt}" 2>/dev/null; then sudo -n umount "${mnt}"; fi
      sudo -n rmdir "${mnt}"
      rm -r "${work}"
    }
    trap cleanup EXIT
    export CARGO_TARGET_DIR="${work}/target" RCH_CARGO_WRAPPER_BYPASS=1 RCH_REQUIRE_REMOTE=0
    truncate -s 16G "${work}/scratch.img"
    mkfs.ext4 -q "${work}/scratch.img"
    sudo -n mount -o loop "${work}/scratch.img" "${mnt}"
    sudo -n mkdir "${mnt}/home" "${mnt}/tmp"
    features=(--locked --no-default-features --features "cli,daemon,sqlite")
    failed=()
    # root's emergency receipts are in /var/lib/sbh. Each program sees an empty
    # one of its own there: it neither reads this host's receipts nor adds any.
    run_as_root() {
      local name="$1"
      shift
      echo "== ${name} (root)"
      sudo -n mkdir "${mnt}/state-${name}"
      sudo -n env HOME="${mnt}/home" TMPDIR="${mnt}/tmp" SBH_E2E_SCRATCH="${mnt}/tmp" \
        CARGO_BIN_EXE_sbh="${CARGO_TARGET_DIR}/debug/sbh" \
        unshare --mount bash -c '
          set -e
          if [[ -d /var/lib/sbh ]]; then mount --bind "$1" /var/lib/sbh; fi
          shift
          exec "$@"
        ' bash "${mnt}/state-${name}" "$@" --nocapture || failed+=("${name}")
    }
    bin="$(native_test_executable storage_ballast_helper "${features[@]}" --lib)"
    run_as_root relocate "${bin}" relocate:: --test-threads=4
    # Every test program that asks whether it can see every process.
    for file in $(grep -l 'common::sees_every_process()' tests/*.rs); do
      name="$(basename "${file}" .rs)"
      options=(--test-threads=4)
      if [[ "${name}" == daemon_e2e ]]; then
        # The skipped test deletes nothing. It limits an idle daemon's CPU,
        # which a debug build exceeds on a busy host (bd-du48); the ordinary
        # end-to-end run keeps it.
        options=(--test-threads=1 --skip special_locations_stay_quiet_at_fourteen_percent_of_a_large_volume)
      fi
      bin="$(native_test_executable "${name}" "${features[@]}" --test "${name}")"
      run_as_root "${name}" "${bin}" "${options[@]}"
    done
    skipped="$(grep -c 'skipped: this user cannot see every process' "${logfile}" || true)"
    echo "native-deletion: ${skipped} skipped; failed: ${failed[*]:-none}"
    [[ "${skipped}" -eq 0 && ${#failed[@]} -eq 0 ]]
  ) > "${logfile}" 2>&1
}

stage_native_ram_scratch() {
  local logfile="$1"
  (
    set -euo pipefail
    cd "${ROOT_DIR}"
    as_root() {
      if [[ "${EUID}" -eq 0 ]]; then "$@"; else sudo -n "$@"; fi
    }
    echo "== require disposable, private Linux mount namespaces"
    if [[ "$(uname -s)" != Linux ]] \
        || ! as_root unshare --mount --propagation private -- true; then
      echo "native-ram-scratch: private mount namespaces unavailable; qualification FAILED (not skipped). Linux needs CAP_SYS_ADMIN and root or passwordless sudo." >&2
      exit 1
    fi
    work="$(native_scratch)" || exit 1
    # The fixtures are root-owned (the test runs as root and keeps them), so
    # a plain rm -r of the scratch dir fails: remove them as root on a pass
    # (a failed removal does not fail the stage), keep them on a failure.
    trap 'rc=$?
      if [[ ${rc} -eq 0 ]]; then
        as_root rm -r "${work}" || echo "native-ram-scratch: could not remove ${work}"
      else echo "native-ram-scratch: artifacts retained at ${work}"; fi' EXIT
    export CARGO_TARGET_DIR="${work}/target" RCH_CARGO_WRAPPER_BYPASS=1 RCH_REQUIRE_REMOTE=0
    echo "== visible, covered, stacked, replaced and denied tmpfs; library and CLI"
    if ! bin="$(native_test_executable ram_scratch_native --locked --no-default-features --features cli,daemon,sqlite --test ram_scratch_native)"; then
      exit 1
    fi
    # Every test creates its own private namespace before mounting anything,
    # and its parent verifies that no fixture mount escaped. Inherited host
    # visibility failures remain incomplete; the fixture is checked separately.
    as_root "${bin}" --ignored --nocapture --test-threads=1
  ) > "${logfile}" 2>&1
}

stage_native_macos() {
  local logfile="$1"
  (
    set -euo pipefail
    cd "${ROOT_DIR}"
    if [[ "$(uname -s)" != Darwin ]]; then
      echo "native-macos: this host is not a Mac; qualification FAILED (not skipped)." >&2
      exit 1
    fi
    work="$(native_scratch)"
    trap 'rm -r "${work}"' EXIT
    export CARGO_TARGET_DIR="${work}/target" RCH_CARGO_WRAPPER_BYPASS=1 RCH_REQUIRE_REMOTE=0
    # $TMPDIR is /var/folders/..., and /var is a link to /private/var. About 40
    # fixtures compare canonical paths with the spelling tempfile gave them, so
    # hand them the canonical one.
    TMPDIR="$(cd "${TMPDIR:-/tmp}" && pwd -P)/"
    export TMPDIR
    echo "== Mach, libproc and dispatch wrappers"
    native_cargo test --locked -p sbh_mach
    echo "== library"
    native_cargo test --locked --lib
    echo "== CLI"
    native_cargo test --locked --bin sbh
  ) > "${logfile}" 2>&1
}

# Run one stage record: run the command, count executed tests, classify.
#   pass      exit 0 and (kind=check or executed > 0)
#   vacuous   exit 0 but a test/e2e stage executed zero tests (a failure)
#   fail      non-zero exit
run_stage() {
  local record="$1"
  local stage level kind dimension command triage
  stage="$(stage_field "${record}" 1)"
  level="$(stage_field "${record}" 2)"
  kind="$(stage_field "${record}" 3)"
  dimension="$(stage_field "${record}" 5)"
  command="$(stage_field "${record}" 6)"
  triage="$(stage_field "${record}" 7)"

  if should_skip "${stage}"; then
    if [[ "${VERBOSE}" -eq 1 ]]; then
      log "SKIP  ${stage}"
    fi
    return 0
  fi

  local logfile="${LOG_DIR}/stages/${stage}.log"
  local start_s
  start_s="$(date +%s)"

  if [[ "${VERBOSE}" -eq 1 ]]; then
    log "${BLU}START${RST} ${BLD}${stage}${RST} [${level}] — ${dimension}"
  else
    printf "  %-35s " "${stage} (${level})"
  fi

  local rc=0
  case "${stage}" in
    fmt) stage_fmt "${logfile}" || rc=$? ;;
    e2e) stage_e2e "${logfile}" || rc=$? ;;
    # A native stage runs several commands in a subshell under `set -e`. Bash
    # ignores errexit for everything inside a `||` list, that subshell
    # included, so `stage || rc=$?` reported only the stage's LAST command:
    # 2 failed service-contract tests left native-systemd green on 2026-11-14.
    # Call them as plain commands with errexit off out here instead.
    native-*)
      set +e
      "stage_${stage//-/_}" "${logfile}"
      rc=$?
      set -e
      ;;
    *)   run_cargo "${logfile}" "${command}" || rc=$? ;;
  esac

  local end_s
  end_s="$(date +%s)"
  local elapsed=$(( end_s - start_s ))
  local executed
  executed="$(count_executed "${logfile}" "${kind}")"

  local status="pass"
  if [[ ${rc} -ne 0 ]]; then
    status="fail"
  elif [[ "${kind}" != "check" && "${executed}" -eq 0 ]]; then
    status="vacuous"
  fi
  GATE_RESULTS+=("${stage}:${level}:${status}:${elapsed}:${executed}")

  local count_text=""
  if [[ "${executed}" -ge 0 ]]; then
    count_text="${executed} tests"
  fi

  case "${status}" in
    pass)
      if [[ "${VERBOSE}" -eq 1 ]]; then
        log "${GRN}PASS${RST}  ${stage} (${elapsed}s${count_text:+, ${count_text}})"
      else
        printf "${GRN}PASS${RST}  %ds  %s\n" "${elapsed}" "${count_text}"
      fi
      ;;
    vacuous)
      if [[ "${VERBOSE}" -eq 1 ]]; then
        log "${RED}VACUOUS${RST}  ${stage} (${elapsed}s, 0 tests executed — the filter selected nothing)"
        log "  Log: ${logfile}"
      else
        printf "${RED}VACUOUS${RST}  %ds  0 tests executed\n" "${elapsed}"
        echo "    The command ran but selected no test; a green stage must execute tests."
        echo "    Log:    ${logfile}"
      fi
      ;;
    fail)
      if [[ "${VERBOSE}" -eq 1 ]]; then
        log "${RED}FAIL${RST}  ${stage} (${elapsed}s, exit ${rc}${count_text:+, ${count_text}})"
        log "  Triage: ${triage}"
        log "  Log: ${logfile}"
      else
        printf "${RED}FAIL${RST}  %ds  exit=%d  %s\n" "${elapsed}" "${rc}" "${count_text}"
        echo "    Triage: ${triage}"
        echo "    Log:    ${logfile}"
      fi
      ;;
  esac

  # In CI mode, abort on the first HARD failure (vacuous included).
  if [[ "${status}" != "pass" && "${CI_MODE}" -eq 1 && "${level}" == "HARD" ]]; then
    log "${RED}HARD gate failed in CI mode — aborting.${RST}"
    write_summary
    exit 1
  fi
}

write_summary() {
  local total=0 passed=0 hard_fail=0 soft_fail=0 vacuous=0 executed_total=0
  local stages_json="["
  local first=1

  for entry in "${GATE_RESULTS[@]+"${GATE_RESULTS[@]}"}"; do
    IFS=: read -r s_name s_level s_status s_elapsed s_executed <<< "${entry}"
    total=$((total + 1))

    if [[ "${s_status}" == "pass" ]]; then
      passed=$((passed + 1))
    elif [[ "${s_level}" == "HARD" ]]; then
      hard_fail=$((hard_fail + 1))
    else
      soft_fail=$((soft_fail + 1))
    fi
    if [[ "${s_status}" == "vacuous" ]]; then
      vacuous=$((vacuous + 1))
    fi
    if [[ "${s_executed}" -gt 0 ]]; then
      executed_total=$((executed_total + s_executed))
    fi

    if [[ ${first} -eq 1 ]]; then first=0; else stages_json+=","; fi
    local executed_json="${s_executed}"
    if [[ "${s_executed}" -lt 0 ]]; then executed_json="null"; fi
    stages_json+=$(printf '{"stage":"%s","level":"%s","status":"%s","elapsed_s":%s,"executed_tests":%s}' \
      "${s_name}" "${s_level}" "${s_status}" "${s_elapsed}" "${executed_json}")
  done
  stages_json+="]"

  local overall="pass"
  if [[ ${hard_fail} -gt 0 ]]; then
    overall="hard_fail"
  elif [[ ${soft_fail} -gt 0 ]]; then
    overall="soft_fail"
  fi

  cat > "${SUMMARY_JSON}" <<ENDJSON
{
  "trace_id": "${TRACE_ID}",
  "generated_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "log_dir": "${LOG_DIR}",
  "overall": "${overall}",
  "total": ${total},
  "passed": ${passed},
  "hard_failures": ${hard_fail},
  "soft_failures": ${soft_fail},
  "vacuous": ${vacuous},
  "executed_tests": ${executed_total},
  "stages": ${stages_json}
}
ENDJSON
}

# ── self-test ────────────────────────────────────────────────────────────────
# Exercises the accounting without cargo: fixture logs for the three kinds,
# then two fake stages through run_stage — one whose command "passes" while
# selecting zero tests (must be recorded as vacuous) and one that ran tests.

self_test() {
  local fixtures="${LOG_DIR}/self-test"
  mkdir -p "${fixtures}"
  local checks=0 failures=0

  check() {
    local what="$1" expected="$2" actual="$3"
    checks=$((checks + 1))
    if [[ "${expected}" == "${actual}" ]]; then
      echo "  ok    ${what}: ${actual}"
    else
      failures=$((failures + 1))
      echo "  FAIL  ${what}: expected ${expected}, got ${actual}"
    fi
  }

  printf 'running 3 tests\ntest a ... ok\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 12 filtered out; finished in 0.00s\n' \
    > "${fixtures}/zero.log"
  printf 'test result: ok. 12 passed; 1 failed; 3 ignored; 0 measured; 0 filtered out; finished in 0.10s\ntest result: FAILED. 7 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.20s\n' \
    > "${fixtures}/two-runs.log"
  printf '[2026-09-03T00:00:00Z] summary pass=134 fail=1 skip=1 total=136 elapsed=43s\n' \
    > "${fixtures}/e2e.log"
  printf 'warning: nothing\n' > "${fixtures}/check.log"

  check "test kind, zero selected" 0 "$(count_executed "${fixtures}/zero.log" test)"
  check "test kind, two runs (ignored not counted)" 22 "$(count_executed "${fixtures}/two-runs.log" test)"
  check "e2e kind, summary line" 135 "$(count_executed "${fixtures}/e2e.log" e2e)"
  check "check kind, not applicable" -1 "$(count_executed "${fixtures}/check.log" check)"

  # Fake stages: `command` is a shell snippet run locally (USE_RCH=0).
  local zero_cmd="printf 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s\\n'"
  local real_cmd="printf 'test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\\n'"
  local saved_ci="${CI_MODE}"
  CI_MODE=0
  GATE_RESULTS=()
  run_stage "self-vacuous|HARD|test|Self Test|accounting|${zero_cmd}|n/a" > /dev/null
  run_stage "self-real|SOFT|test|Self Test|accounting|${real_cmd}|n/a" > /dev/null
  run_stage "self-check|HARD|check|Self Test|accounting|true|n/a" > /dev/null
  # A native stage whose early command fails must fail even though its last
  # command passes. This stand-in replaces the real stage for the self-test only.
  local saved_native="${NATIVE}"
  NATIVE=1
  stage_native_systemd() {
    (
      set -euo pipefail
      false
      printf 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n'
    ) > "$1" 2>&1
  }
  run_stage "native-systemd|SOFT|test|Self Test|errexit|n/a|n/a" > /dev/null
  NATIVE="${saved_native}"
  CI_MODE="${saved_ci}"

  local vacuous_entry="${GATE_RESULTS[0]}" real_entry="${GATE_RESULTS[1]}" check_entry="${GATE_RESULTS[2]}"
  check "native stage fails on an early failing command" "native-systemd:SOFT:fail" "${GATE_RESULTS[3]%:*:*}"
  check "zero-test stage is recorded vacuous" "self-vacuous:HARD:vacuous" "${vacuous_entry%:*:*}"
  check "real stage passes with its count" "self-real:SOFT:pass" "${real_entry%:*:*}"
  check "real stage executed count" 5 "${real_entry##*:}"
  check "check stage passes without tests" "self-check:HARD:pass" "${check_entry%:*:*}"

  write_summary
  check "summary counts the vacuous stage as a hard failure" 1 "$(grep -o '"hard_failures": [0-9]*' "${SUMMARY_JSON}" | grep -o '[0-9]*$')"
  check "summary counts vacuous stages" 1 "$(grep -o '"vacuous": [0-9]*' "${SUMMARY_JSON}" | grep -o '[0-9]*$')"
  check "summary sums executed tests" 5 "$(grep -o '"executed_tests": [0-9]*' "${SUMMARY_JSON}" | head -1 | grep -o '[0-9]*$')"

  echo ""
  if [[ ${failures} -eq 0 ]]; then
    echo "self-test: ${checks} checks passed"
    return 0
  fi
  echo "self-test: ${failures} of ${checks} checks FAILED"
  return 3
}

if [[ "${SELF_TEST}" -eq 1 ]]; then
  echo "${BLD}sbh Quality Gate self-test${RST} (log_dir: ${LOG_DIR})"
  self_test
  exit $?
fi

# ── main ─────────────────────────────────────────────────────────────────────

echo ""
echo "${BLD}sbh Quality Gate Runbook${RST}"
echo "trace_id: ${TRACE_ID}"
echo "log_dir:  ${LOG_DIR}"
echo "mode:     $(if [[ ${USE_RCH} -eq 1 ]]; then echo "rch (remote)"; elif [[ ${CI_MODE} -eq 1 ]]; then echo "CI (local)"; else echo "local"; fi)"
echo "stages:   ${#STAGES[@]} (a test stage that executes zero tests fails as vacuous)"
echo ""

current_group=""
for record in "${STAGES[@]}"; do
  group="$(stage_field "${record}" 4)"
  if [[ "${group}" != "${current_group}" ]]; then
    if [[ -n "${current_group}" ]]; then echo ""; fi
    echo "${BLD}${group}${RST}"
    current_group="${group}"
  fi
  run_stage "${record}"
done
echo ""

# ─────────────────────────────────────────────────────────────────────────────
# Summary
# ─────────────────────────────────────────────────────────────────────────────

write_summary

echo "${BLD}═══ Summary ═══${RST}"

total=0; passed=0; hard_fail=0; soft_fail=0; vacuous=0; executed_total=0
for entry in "${GATE_RESULTS[@]+"${GATE_RESULTS[@]}"}"; do
  IFS=: read -r s_name s_level s_status s_elapsed s_executed <<< "${entry}"
  total=$((total + 1))
  if [[ "${s_status}" == "pass" ]]; then
    passed=$((passed + 1))
  elif [[ "${s_level}" == "HARD" ]]; then
    hard_fail=$((hard_fail + 1))
  else
    soft_fail=$((soft_fail + 1))
  fi
  if [[ "${s_status}" == "vacuous" ]]; then vacuous=$((vacuous + 1)); fi
  if [[ "${s_executed}" -gt 0 ]]; then executed_total=$((executed_total + s_executed)); fi
done

echo "Total: ${total}  Passed: ${GRN}${passed}${RST}  Hard fail: ${RED}${hard_fail}${RST}  Soft fail: ${YLW}${soft_fail}${RST}  Vacuous: ${vacuous}  Tests executed: ${executed_total}"
echo "Artifacts: ${LOG_DIR}"
echo "Summary:   ${SUMMARY_JSON}"

list_failed() {
  local wanted_level="$1"
  for entry in "${GATE_RESULTS[@]+"${GATE_RESULTS[@]}"}"; do
    IFS=: read -r s_name s_level s_status s_elapsed s_executed <<< "${entry}"
    if [[ "${s_status}" != "pass" && "${s_level}" == "${wanted_level}" ]]; then
      echo "  - ${s_name}  [${s_status}]  (log: ${LOG_DIR}/stages/${s_name}.log)"
    fi
  done
}

if [[ ${hard_fail} -gt 0 ]]; then
  echo ""
  echo "${RED}${BLD}BLOCKED — ${hard_fail} HARD gate(s) failed. Fix before merge/release.${RST}"
  echo ""
  echo "Failed HARD gates:"
  list_failed HARD
  exit 1
elif [[ ${soft_fail} -gt 0 ]]; then
  echo ""
  echo "${YLW}${BLD}WARNING — ${soft_fail} SOFT gate(s) failed. Waiver required for release.${RST}"
  echo ""
  echo "Failed SOFT gates:"
  list_failed SOFT
  exit 2
else
  echo ""
  echo "${GRN}${BLD}ALL GATES PASSED${RST}"
  exit 0
fi
