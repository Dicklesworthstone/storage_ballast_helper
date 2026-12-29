# Testing and Logging Guide

This document is the single source of truth for how to validate and debug
`storage_ballast_helper` behavior, including the new TUI dashboard.

## Quick Start

```bash
# Full quality gate (uses rch for remote compilation)
./scripts/quality-gate.sh

# Quick local check (no rch required)
cargo fmt --check
cargo test --lib --features tui
cargo test --bin sbh
```

## Status and Check JSON (schema_version 2)

`sbh status --json` and `sbh check --json` carry a top-level
`"schema_version": 2`. Version 2 keys each mount's `platform` block by
filesystem family and drops the APFS-only mount keys on every other family
instead of emitting them as null. Assert on the family you expect:

```json
{"path": "/data", "fs_type": "ext4", "free": 250, "free_pct": 25.0,
 "platform": {"linux": {"fs_type": "ext4", "is_ram_backed": false,
                        "is_readonly": false, "device_id": 66306}}}
```

```json
{"path": "/System/Volumes/Data", "fs_type": "apfs", "free": 250,
 "free_excludes_purgeable": true, "purgeable_bytes": 32,
 "platform": {"darwin": {"apfs": {"container_id": "/dev/disk3",
                                  "free_excludes_purgeable": true}}}}
```

Nothing in the repository parses these payloads except the tests and
`scripts/e2e_test.sh`; the dashboard reads `state.json`, whose own
`schema_version` is checked by `tui/adapters.rs`. Unit coverage:
`status_mount_json_keys_the_platform_block_by_filesystem_family` and
`status_mount_json_exposes_apfs_container_metadata` in `src/cli_app.rs`; the
macOS integration tests compare the APFS block against `diskutil`.

## Dashboard and Status Contract Baseline (bd-xzt.1.1)

Source of truth: `docs/dashboard-status-contract-baseline.md`

For TUI/dashboard overhaul work (`bd-xzt.*`):

- Implementation tasks must name the contract IDs they change.
- Test tasks must map each new assertion to at least one contract ID.
- Release/signoff tasks must report contract pass/fail status, not just aggregate test counts.

## TUI Acceptance Gates and Budgets (bd-xzt.1.5)

Source of truth: `docs/tui-acceptance-gates-and-budgets.md`

For TUI/dashboard rollout work:

- Treat `HARD` gates as release blockers.
- Keep performance and error budget reporting trace-linked to test artifacts.
- Use `scripts/quality-gate.sh` as the canonical gate sequence.

## Test Coverage Map

### Unit Tests (library)

**Command**: `rch exec "cargo test --lib --features tui"`

| Module | File(s) | Tests | Coverage |
| --- | --- | --- | --- |
| Config | `src/core/config.rs` | validation, TOML roundtrip, defaults, README example | Config schema, pressure thresholds |
| Errors | `src/core/errors.rs` | error types, display formatting, `ERROR_CODES` catalog | Error taxonomy |
| Platform | `src/platform/pal.rs`, `src/platform/types.rs` | detect_platform, PAL dispatch | Linux/macOS abstraction |
| Protection | `src/scanner/protection.rs` | marker files, config globs, dual-mode | .sbh-protect markers, glob exclusions |
| EWMA | `src/monitor/ewma.rs` | rate estimation, confidence, prediction | Disk rate trending |
| PID | `src/monitor/pid.rs` | level classification, response table, config reload, README formulas | Pressure response |
| Guardrails | `src/monitor/guardrails.rs` | e-process drift, calibration, alarms | Statistical safety bounds |
| Predictive | `src/monitor/predictive.rs` | horizon warnings, danger detection | Proactive action triggers |
| Scoring | `src/scanner/scoring.rs` | multi-factor, veto logic, evidence | Artifact classification |
| Walker | `src/scanner/walker.rs` | traversal, exclusion, parallelism | Directory scanning |
| Patterns | `src/scanner/patterns.rs` | artifact type classification | Build artifact detection |
| Deletion | `src/scanner/deletion.rs` | batch planning, circuit breaker | Safe cleanup execution |
| Merkle | `src/scanner/merkle.rs` | incremental index, checkpointing | Change detection |
| Ballast | `src/ballast/manager.rs`, `src/ballast/coordinator.rs` | provision, release, verify, replenish | Ballast file lifecycle |
| Policy | `src/daemon/policy.rs` | observe/canary/enforce/fallback, behavior matrix | Decision mode transitions |
| Notifications | `src/daemon/notifications.rs` | event dispatch, channel handling | Alert delivery |
| Self-monitor | `src/daemon/self_monitor.rs` | respawn, staleness, resource limits | Daemon health |
| Logger | `src/logger/dual.rs`, `src/logger/sqlite.rs`, `src/logger/jsonl.rs`, `src/logger/stats.rs` | SQLite, JSONL, stats, dual-write | Activity recording |
| Docs generator | `src/cli/docs.rs` | env-var registry, command/flag parity, file references, generated regions | README/AGENTS.md truth |
| CLI | `src/cli_app.rs` | argument parsing, routing, output, doc contract | Command interface |

### Dashboard / TUI Tests

**Command**: `rch exec "cargo test --lib --features tui tui::"`

All TUI tests require `--features tui`. Without it, these modules are excluded from compilation.

| Test Module | File | Tests | What It Validates |
| --- | --- | --- | --- |
| `test_unit_coverage` | `src/tui/test_unit_coverage.rs` | model/adapter/keymap/render helpers | C-08..C-18 contract compliance |
| `test_properties` | `src/tui/test_properties.rs` | reducer invariants, navigation, scheduler | No panics on random input, quit monotonicity |
| `test_replay` | `src/tui/test_replay.rs` | deterministic state replay regression | Same inputs produce same state (trace digest) |
| `test_scenario_drills` | `src/tui/test_scenario_drills.rs` | multi-phase operator workflows | Pressure escalation, ballast ops, explainability, incidents |
| `test_fault_injection` | `src/tui/test_fault_injection.rs` | adapter/state degradation and recovery | Safe degraded mode, recovery transitions |
| `test_snapshot_golden` | `src/tui/test_snapshot_golden.rs` | per-screen golden frame hashes | Visual output stability across changes |
| `test_operator_benchmark` | `src/tui/test_operator_benchmark.rs` | task-time, error-rate, keystroke count | Workflow efficiency vs legacy baseline |
| `test_stress` | `src/tui/test_stress.rs` | long-run stability, burst telemetry | Memory stability, frame-time consistency |
| `parity_harness` | `src/tui/parity_harness.rs` | legacy-vs-new frozen contract matrix | Zero behavior regression from old dashboard |
| `test_artifact` | `src/tui/test_artifact.rs` | e2e artifact schema validation | ArtifactCollector/CaseBuilder correctness |
| `replay` | `src/tui/replay.rs` | log timeline load/reconstruction, scrubber driver, replay adapter | `sbh dashboard --replay` |

**Running a single TUI test module:**
```bash
rch exec "cargo test --lib --features tui tui::test_replay -- --test-threads=4"
```

### Test Count Summary

Generated by `./scripts/test-census.sh` (`cargo test --tests -- --list` on
Linux; `--check` fails on drift, `--write` rewrites the table).
Counts are what libtest enumerates on this platform and feature set;
macOS-only tests are compiled out here, `#[ignore]` tests are listed.

<!-- sbh-census:begin -->
| Target | Tests |
| --- | --- |
| `cargo test --lib` (default features, with the TUI) | 6425 |
| `cargo test --lib --no-default-features --features cli,daemon,sqlite` (lean) | 5416 |
| `cargo test --bin sbh` | 412 |
| `cargo test --test agent_scratch_cli` | 2 |
| `cargo test --test build_reference_coverage` | 6 |
| `cargo test --test cargo_profile_reclaim` | 6 |
| `cargo test --test clean_cargo_git_checkouts` | 1 |
| `cargo test --test clean_workspace_artifacts` | 1 |
| `cargo test --test cli_exit_codes` | 63 |
| `cargo test --test compression_activity` | 4 |
| `cargo test --test compression_discovery` | 4 |
| `cargo test --test daemon_e2e` | 31 |
| `cargo test --test dashboard_integration_tests` | 31 |
| `cargo test --test dashboard_pty` | 6 |
| `cargo test --test decision_plane_e2e` | 7 |
| `cargo test --test deletion_boundary` | 60 |
| `cargo test --test exclusion_boundaries` | 14 |
| `cargo test --test explain_ledger` | 25 |
| `cargo test --test fallback_verification` | 42 |
| `cargo test --test fuzz_smoke` | 2 |
| `cargo test --test installer_e2e` | 62 |
| `cargo test --test integration_tests` | 101 |
| `cargo test --test macos_fsevents` | 0 |
| `cargo test --test macos_pid_inventory` | 13 |
| `cargo test --test mount_pressure_wake` | 16 |
| `cargo test --test proof_harness` | 26 |
| `cargo test --test ram_log_memory_constraints` | 9 |
| `cargo test --test ram_scratch_native` | 6 |
| `cargo test --test regression_issue_pid_slow_attack` | 1 |
| `cargo test --test regression_path_traversal` | 4 |
| `cargo test --test regression_risky_patterns` | 16 |
| `cargo test --test repro_ballast_restart_stability` | 1 |
| `cargo test --test repro_cachedir_tag_evidence` | 12 |
| `cargo test --test repro_dangerous_patterns` | 1 |
| `cargo test --test repro_glob` | 2 |
| `cargo test --test repro_inotify_lifecycle` | 10 |
| `cargo test --test repro_issue` | 2 |
| `cargo test --test repro_linux_executable_coverage` | 1 |
| `cargo test --test repro_linux_mmap_coverage` | 1 |
| `cargo test --test repro_merkle_index_integration` | 4 |
| `cargo test --test repro_pid_skew` | 1 |
| `cargo test --test repro_pressure_scan_scheduling` | 17 |
| `cargo test --test repro_risky_patterns` | 2 |
| `cargo test --test repro_symlink_loop` | 1 |
| `cargo test --test repro_tui_panic` | 2 |
| `cargo test --test reserve_status_readers` | 3 |
| `cargo test --test root_install_script` | 3 |
| `cargo test --test scanner_index_retirement` | 3 |
| `cargo test --test self_update_service_restart` | 17 |
| `cargo test --test source_root_cli` | 8 |
| `cargo test --test source_root_default_executor` | 16 |
| `cargo test --test stress_harness` | 9 |
| `cargo test --test stress_tests` | 12 |
| `cargo test --test swiftpm_reclaim` | 4 |
| `cargo test --test tmpfs_quota_status` | 5 |
| `cargo test --test update_transaction_lock` | 9 |
| `cargo test --test walker_result_batch` | 10 |
| Integration test files (sum of the `--test` rows) | 715 |
| E2E shell cases defined in `scripts/e2e_test.sh` | 130 |
| **Cargo tests on Linux, default features (lib + bin + integration)** | **7552** |
<!-- sbh-census:end -->

### Binary Tests (CLI)

**Command**: `rch exec "cargo test --bin sbh"`

Tests CLI argument parsing, subcommand routing, dashboard mode resolution,
and output formatting (33 tests).

### Integration Tests

**Command**: `rch exec "cargo test --test <name>"`

| File | Tests | Coverage |
| --- | --- | --- |
| `integration_tests.rs` | CLI smoke, full pipeline, walker, scoring, ballast lifecycle | C-01..C-06, C-13 |
| `dashboard_integration_tests.rs` | Command semantics, state-file contract, mode selection | C-08..C-13, feature gating |
| `fallback_verification.rs` | Config rollback, env overrides, degradation chains, schema drift | C-14..C-18 |
| `decision_plane_e2e.rs` | Shadow/canary/enforce/fallback mode transitions | Policy safety invariants |
| `proof_harness.rs` | Scoring determinism, veto hard constraints, state machine | Mathematical correctness proofs |
| `installer_e2e.rs` | Install/update/rollback/uninstall orchestration | Installer safety contracts |
| `stress_tests.rs` | Long-run daemon loops, SQLite throughput, channel deadlocks | Daemon stability |
| `stress_harness.rs` | Walker concurrency, multi-volume coordination, EWMA bursts | Agent swarm load behavior |
| `repro_issue.rs`, `repro_glob.rs` | Specific bug regression tests | Previously-fixed issues |
| `deletion_boundary.rs` | Planner and direct mutation checks, including a real local Cargo Git checkout | Protected data, open files, unlink and quarantine |

Run `rch exec --require-remote -- cargo test --test deletion_boundary -- --test-threads=1`
on a worker with Git available. On Linux the positive open-file control renews
the process scan even when the caller supplies an empty set. If it reports
`OpenScanIncomplete`, check whether the worker can inspect the processes in
its `/proc` view. To isolate that condition, rerun the same test executable
in a private PID namespace with a matching procfs, a writable temporary
filesystem and a separate PID 1 that reaps children. With Bubblewrap, keep
its default reaper. Verify both unlink and quarantine succeed with complete
evidence and both refuse a missing scan. The ignored compiler-lock helper
runs as a subprocess of its parent test.

### E2E Tests (Shell)

**Command**: `./scripts/e2e_test.sh [--verbose]`

33 sections covering: CLI smoke, exit codes, config, status, scan, clean,
ballast lifecycle, protection markers, check, blame, tune, stats, emergency,
scoring determinism, daemon stubs, dashboard modes, output formatting,
installer, offline update, performance, concurrent CLI, JSON coverage.

**Environment variables:**

| Variable | Default | Purpose |
| --- | --- | --- |
| `SBH_E2E_LOG_DIR` | `/tmp/sbh-e2e-TIMESTAMP/` | Artifact output directory |
| `SBH_E2E_CASE_TIMEOUT` | `60` | Per-case timeout (seconds) |
| `SBH_E2E_SUITE_BUDGET` | `600` | Total suite time budget (seconds) |
| `SBH_E2E_FLAKY_RETRIES` | `1` | Retry count for flaky tests |
| `SBH_E2E_BIN` | auto-detected | Override binary path |

**Artifacts produced:**
- `cases/<name>.log` — per-case stdout/stderr with timing
- `summary.json` — machine-readable pass/fail counts with case names
- `e2e.log` — timestamped suite-level log

## Verification Commands

**Authoritative runbook:** `scripts/quality-gate.sh` (bd-xzt.4.6)

```bash
./scripts/quality-gate.sh                 # Remote compilation via rch (default)
./scripts/quality-gate.sh --local         # Local compilation
./scripts/quality-gate.sh --ci            # CI mode (abort on first HARD failure)
./scripts/quality-gate.sh --stage NAME    # Run single named stage
./scripts/quality-gate.sh --verbose       # Full command output
./scripts/quality-gate.sh --print-stages  # The stage table, without running (--markdown for docs)
./scripts/quality-gate.sh --self-test     # The executed-test accounting and the vacuous path, without cargo
```

The runbook's stages are listed below in six groups (the count is the
table's last line). HARD failures block merge/release. SOFT failures
require waivers. A `test` stage must
execute at least one test: the script sums the `test result:` lines of the
stage log (passed + failed), and a command that exits 0 having selected no
test is recorded as **vacuous**, a failure of that gate. The `e2e` stage
counts the suite's `summary pass=N fail=M` line; `check` stages (fmt,
clippy) have no tests.

**Stage summary** (generated by `./scripts/quality-gate.sh --print-stages --markdown`; `--write-stages` rewrites it after editing the script, `--check-stages` fails on drift):

<!-- sbh-qg:stages:begin -->
| # | Stage | Gate | Kind | Group | Dimension | Command |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `fmt` | HARD | check | Code Quality | code-style | `cargo fmt --check` |
| 2 | `clippy` | HARD | check | Code Quality | correctness-warnings | `cargo clippy --all-targets -- -D warnings` |
| 3 | `docs-drift` | SOFT | check | Code Quality | generated-docs | `cargo run --quiet --bin sbh -- docs --check README.md AGENTS.md .claude/skills/sbh/references/ARCHITECTURE.md .claude/skills/sbh/references/COMMANDS.md .claude/skills/sbh/references/TROUBLESHOOTING.md` |
| 4 | `test-census` | SOFT | check | Code Quality | generated-test-counts | `./scripts/test-census.sh --check` |
| 5 | `stage-docs` | SOFT | check | Code Quality | generated-stage-table | `./scripts/quality-gate.sh --check-stages` |
| 6 | `unit-lib` | HARD | test | Unit Tests | core-logic | `cargo test --lib -- --test-threads=4` |
| 7 | `unit-bin` | HARD | test | Unit Tests | cli-routing | `cargo test --bin sbh -- --test-threads=4` |
| 8 | `cli-exit-codes` | HARD | test | Unit Tests | exit-code-contract | `cargo test --test cli_exit_codes -- --test-threads=4` |
| 9 | `integration` | HARD | test | Integration Tests | pipeline-correctness | `cargo test --test integration_tests -- --test-threads=4` |
| 10 | `decision-plane` | HARD | test | Integration Tests | policy-correctness | `cargo test --test proof_harness -- --test-threads=4` |
| 11 | `decision-e2e` | HARD | test | Integration Tests | policy-lifecycle | `cargo test --test decision_plane_e2e -- --test-threads=4` |
| 12 | `explain-ledger` | HARD | test | Integration Tests | explainability | `cargo test --test explain_ledger -- --test-threads=4` |
| 13 | `source-root` | HARD | test | Integration Tests | source-root-safety | `cargo test --locked --lib source_root -- --test-threads=4` |
| 14 | `fallback` | HARD | test | Integration Tests | fallback-safety | `cargo test --test fallback_verification --features tui -- --test-threads=4` |
| 15 | `tui-unit` | HARD | test | Dashboard / TUI Tests | dashboard-correctness | `cargo test --lib --features tui tui:: -- --test-threads=4` |
| 16 | `tui-replay` | HARD | test | Dashboard / TUI Tests | deterministic-replay | `cargo test --lib --features tui tui::test_replay -- --test-threads=4` |
| 17 | `tui-scenarios` | HARD | test | Dashboard / TUI Tests | operator-workflows | `cargo test --lib --features tui tui::test_scenario_drills -- --test-threads=4` |
| 18 | `tui-properties` | HARD | test | Dashboard / TUI Tests | invariant-safety | `cargo test --lib --features tui tui::test_properties -- --test-threads=4` |
| 19 | `tui-fault-injection` | HARD | test | Dashboard / TUI Tests | degraded-recovery | `cargo test --lib --features tui tui::test_fault_injection -- --test-threads=4` |
| 20 | `tui-snapshots` | SOFT | test | Dashboard / TUI Tests | visual-contract | `cargo test --lib --features tui tui::test_snapshot_golden -- --test-threads=4` |
| 21 | `tui-parity` | HARD | test | Dashboard / TUI Tests | legacy-parity | `cargo test --lib --features tui tui::parity_harness -- --test-threads=4` |
| 22 | `tui-benchmarks` | SOFT | test | Dashboard / TUI Tests | operator-efficiency | `cargo test --lib --features tui tui::test_operator_benchmark -- --test-threads=4` |
| 23 | `dashboard-integration` | HARD | test | Dashboard / TUI Tests | dashboard-e2e | `cargo test --test dashboard_integration_tests --features tui -- --test-threads=4` |
| 24 | `dashboard-pty` | HARD | test | Dashboard / TUI Tests | dashboard-pty-session | `cargo test --test dashboard_pty --features tui -- --test-threads=1` |
| 25 | `stress` | HARD | test | Stress & Performance | daemon-stability | `cargo test --test stress_tests -- --test-threads=2` |
| 26 | `fuzz` | SOFT | test | Stress & Performance | parser-robustness | `cargo test --test fuzz_smoke` |
| 27 | `stress-harness` | SOFT | test | Stress & Performance | concurrency-safety | `cargo test --test stress_harness -- --test-threads=2` |
| 28 | `tui-stress` | SOFT | test | Stress & Performance | dashboard-endurance | `cargo test --lib --features tui tui::test_stress -- --test-threads=4` |
| 29 | `daemon-e2e` | SOFT | test | E2E & Installer | daemon-lifecycle | `cargo test --release --test daemon_e2e -- --test-threads=1` |
| 30 | `installer` | HARD | test | E2E & Installer | install-safety | `cargo test --test installer_e2e -- --test-threads=4` |
| 31 | `e2e` | HARD | e2e | E2E & Installer | user-experience | `./scripts/e2e_test.sh` |
| 32 | `native-btrfs` | HARD | native | Native Linux (--native, dsr) | btrfs-compression | `./scripts/quality-gate.sh --stage native-btrfs` |
| 33 | `native-systemd` | HARD | native | Native Linux (--native, dsr) | systemd-namespace | `./scripts/quality-gate.sh --stage native-systemd` |
| 34 | `native-deletion` | HARD | native | Native Linux (--native, dsr) | root-deletion | `./scripts/quality-gate.sh --stage native-deletion` |
| 35 | `native-ram-scratch` | HARD | native | Native Linux (--native, dsr) | ram-scratch-mount-identity | `./scripts/quality-gate.sh --stage native-ram-scratch` |
| 36 | `native-macos` | HARD | native | Native macOS (by name, dsr) | macos-behavior | `./scripts/quality-gate.sh --stage native-macos` |

36 stages: 27 HARD, 9 SOFT.
<!-- sbh-qg:stages:end -->

**Output artifacts:**
- `stages/<name>.log` — per-stage stdout/stderr
- `summary.json` — machine-readable results with trace_id, timing, status (`pass`/`fail`/`vacuous`) and `executed_tests` per stage, plus the totals
- `e2e/` — nested e2e suite artifacts (when stage `e2e` runs)

**Remote compilation:** CPU-intensive stages use `rch exec` by default.
Use `--local` to skip rch.

**No hosted CI:** sbh does not use GitHub Actions or any other hosted CI, for
tests or for releases. The gates above, `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, and the test suites are run by
whoever changes the code, through rch, before pushing. Releases go through
`dsr build` and `scripts/dsr_release.sh` (see `docs/macos.md`).

**Native stages:** `native-btrfs` checks the C UAPI and compression tests,
then real zstd compression and reflink refusal on a loop-mounted 1 GiB Btrfs
image, and that a cold walk of 200,000 files there uses no more CPU with 8 or 32
walker threads than with one. `native-systemd` checks the systemd service contracts and, as root
through `systemd-run`, strict-namespace startup and catalog cleanup of a
read-only `/` through a writable mount of it. `native-deletion` runs, as root and
on a loop-mounted ext4 image of its own, every test program that calls
`common::sees_every_process()`, and the relocation tests. sbh deletes nothing
while a process is hidden from it, so for an ordinary user those tests skip and
count as passed; here a skip fails the stage. `native-ram-scratch` checks
visible tmpfs, a file bind alias, a covered child, stacked and replaced mounts,
and EACCES; covered mounts must retain `complete=false` and CLI exit 4.
Each RAM-scratch case first creates a disposable private mount namespace,
uses only fresh tiny fixture mounts, and verifies that no fixture mount
appeared in its parent's namespace. Namespace creation denied by the host is
a failed qualification, never a successful skip.

Those four need Linux with root or passwordless sudo and their native
dependencies. They run only with `--native` or by name (for example,
`--stage native-ram-scratch`).

`native-macos` runs `sbh_mach`, the library and the CLI tests on a Mac. rch's
workers are Linux, so no other stage compiles that code. It runs only by name,
and fails on any other host. It resolves `$TMPDIR` first: macOS puts it under
`/var`, a link to `/private/var`, and about 40 fixtures fail when their
temporary paths go through that link.

Every native stage builds with rustup's cargo in a scratch directory under
`target/` and never goes through rch. The RAM-scratch stage retains its scratch
directory for diagnostics after a failure; the others remove theirs.
`scripts/dsr_native_checks.sh [HOST] [MAC_HOST]` runs the Linux stages on a
server with sudo (default `vmi1149989`; never trj, a production host) and
`native-macos` on a Mac (default `mac-mini-max`) at the same time, both for
`git archive HEAD`, and removes its remote copies;
dsr runs it as a required check before every sbh build.

**Docs update lint:** `scripts/ci_docs_update_check.sh` compares a head
revision against a base and fails when user-facing source, installer,
packaging, cleanup-policy, or config-schema files change without a companion
update to README, `docs/`, CHANGELOG, CLI help text in `src/cli_app.rs`, or the
Homebrew formula. It also checks two high-risk cases directly:

- New `#[arg]` or `#[command]` annotations in `src/cli_app.rs` must add clap
  help/about text or a Rust doc comment in the same diff.
- New public config fields in `src/core/config.rs` must update config docs or
  sample configs.

Nothing runs the lint automatically, and without `DOCS_UPDATE_BASE` (or an
explicit `DOCS_UPDATE_CHANGED_FILES` list) it skips outside a pull-request
event. Run it before pushing user-facing changes:
```bash
DOCS_UPDATE_BASE=origin/main DOCS_UPDATE_HEAD=HEAD bash scripts/ci_docs_update_check.sh
```

**Homebrew formula rendering:** `scripts/dsr_release.sh tap` renders
`packaging/homebrew/Formula/sbh.rb` for each release in its `render_formula`
function: it substitutes the tag and both macOS SHA-256 checksums, fails if any
`REPLACE_WITH_` marker remains, and runs `ruby -c` on the result before pushing
the tap. The unit test
`dsr_release_render_formula_output_pins_version_and_checksums` runs that same
function against the checked-in skeleton, so a skeleton edit that breaks
rendering fails `cargo test` long before a release.

**macOS performance budgets:** On a Mac, `cargo bench --bench macos_performance`
runs the Criterion bench target `macos_performance`, which asserts these
budgets:

- `daemon_poll_tick_avg_ms` must stay at or below 200 ms for a representative
  synthetic monitoring tick.
- `pal_surface_avg_ms` must stay at or below 5 ms for the PAL filesystem and
  memory calls exercised by a tick.
- the `sbh status` cold-start p50 must stay at or below 250 ms (checked only
  when the bench finds an `sbh` binary and `SBH_BENCH_BUDGET_SCALE` is unset
  or 1).

`SBH_BENCH_BUDGET_SCALE` (at least 1) widens the first two budgets on slower
hardware.
The harness uses the native PAL when platform detection is available and falls
back to a deterministic synthetic PAL while a platform implementation is still
being wired in.

## Log Artifact Naming Conventions

### Test Artifacts

All test artifacts use this naming pattern:
```
<suite>-<timestamp>/<stage-or-case>.<ext>
```

Examples:
- `/tmp/sbh-qg-20260216-120000/stages/tui-replay.log`
- `/tmp/sbh-e2e-20260216-120000/cases/17a_dashboard_tui_feature_gate.log`
- `/tmp/sbh-qg-20260216-120000/summary.json`

### Dashboard E2E Artifact Schema

The `ArtifactCollector` (`tui/e2e_artifact.rs`) produces structured test bundles:

```
TestRunBundle {
  trace_id: String,          // Unique run identifier
  started_at: String,        // ISO-8601 timestamp
  finished_at: String,
  cases: Vec<TestCaseArtifact>,
  summary: { total, passed, failed },
  diagnostics: Vec<DiagnosticEntry>,
}
```

Each `TestCaseArtifact` contains:
- `name`, `section`, `tags` — identification and classification
- `frames: Vec<FrameCapture>` — dashboard state snapshots (tick, screen, overlay, degraded)
- `assertions: Vec<AssertionRecord>` — expected vs actual with pass/fail
- `diagnostics: Vec<DiagnosticEntry>` — debug context for failures
- `status` — Pass, Fail, or Skip

### Daemon Runtime Logs

Daemon structured logs follow this schema:
```json
{
  "ts": "2026-02-16T08:00:00Z",
  "level": "INFO",
  "component": "scanner",
  "event": "scan.start",
  "trace_id": "abc123",
  "message": "Starting artifact scan"
}
```

Stable component IDs: `scanner`, `ballast`, `monitor.pid`, `monitor.ewma`,
`daemon`, `logger`, `walker`, `protection`, `policy`, `notification`.

Stable event IDs follow `<component>.<action>` pattern:
- `scan.start`, `scan.complete`, `scan.error`
- `decision.selected`, `decision.vetoed`, `decision.explain`
- `ballast.release`, `ballast.provision`, `ballast.verify`
- `pressure.escalate`, `pressure.recover`
- `policy.transition`, `policy.fallback`

## Failure Triage Guide

### Common Failure Classes

| Symptom | Likely Cause | Action |
| --- | --- | --- |
| Single TUI test fails | Model field added/renamed | Update test fixture to match new struct |
| All replay tests fail | Update loop logic changed | Regenerate replay fixtures or verify new behavior is correct |
| Snapshot golden mismatch | Render output changed | Compare old/new frames; update golden if intentional |
| Property test fails | Random input found invariant violation | Check seed in output, reproduce with `-- --seed N` |
| Fault injection fails | Adapter degradation path changed | Verify DashboardStateAdapter still degrades safely |
| Parity harness fails | New dashboard lost legacy behavior | Map failure to C-xx contract, restore behavior |
| Scenario drill fails | Cross-screen workflow broke | Check which phase failed; isolate to specific screen/transition |
| Benchmark threshold exceeded | Workflow takes too many keystrokes | Review command palette or shortcut changes |
| E2E timeout | Hung process or slow binary | Check `SBH_E2E_CASE_TIMEOUT`, look for blocking I/O |
| Stress test OOM | Unbounded growth in model/adapter | Profile with sustained load, check Vec/HashMap bounds |
| macOS benchmark regression | Daemon tick or PAL surface cost exceeded budget/delta | Inspect `macos-benchmarks/benchmark-summary.json`, then profile the touched monitor or PAL path |
| Decision plane proof fails | Scoring/ranking invariant violated | Check scoring weights, RRF fusion, or veto logic |
| Clippy lint | New lint in toolchain update | Add targeted `#[allow]` with justification, or fix |
| Feature gate error | Missing `--features tui` | TUI tests require explicit feature flag |
| A `chmod`-based test fails only as root | Root bypasses permission bits, so the provoked `EACCES` never happens | Guard the test with `crate::platform::running_as_root()` and print `SKIP: running as root (<test>)` so a root run shows what it skipped |
| Quarantine, executor and fallback-log library tests fail on a host that runs sbh | Fixtures in `/tmp` share its mount with the host's own `/tmp/.sbh/quarantine`; a RAM-backed `/tmp` is refused for ballast and fallback logs; other users' processes cannot be read, so the open-file check is incomplete | Give the tests an empty `/tmp`, fixtures on disk and their own process list: `TMPDIR=$(mktemp -d /var/tmp/sbh-tests.XXXXXX) CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='bwrap --dev-bind / / --tmpfs /tmp --unshare-pid --proc /proc' cargo test --lib`. Without root, bwrap shows root-owned files as uid 65534, so the tests that check ownership (`rch_staging`, `revoke`, `staging_child`, `root_owned_repository`) fail there: run those by name without the runner. Tests that run at once can also hide a process from each other's open-file check; run such a failure again alone |
| A few ballast library tests end in `Timeout`, `did not finish` or an expired `deadline`, different ones on each run | They write real files and wait 5 to 10 s for the worker. On an overloaded disk that is too short: on hz4, at an I/O pressure of 30 %, one fsync took a second | Run the library suite on a host whose `/proc/pressure/io` is close to zero. A test that fails there too, or fails on every run, has another cause |
| `daemon_e2e` passes, but its output has `skipped: this user cannot see every process` | Seven of its tests need a deletion to happen. They return early, and count as passed, for a user who cannot read other users' processes | Give them their own process list: `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER='bwrap --dev-bind / / --unshare-pid --proc /proc' cargo test --test daemon_e2e -- --test-threads=1 --nocapture`, and check that no `skipped` line is left |
| `from_source` cargo/rustc probes fail under `sudo` | `sudo` reset `PATH`/`HOME`, so rustup cannot find a toolchain | Run as `sudo -E env "PATH=$PATH" cargo test --lib`; this is an environment problem, not a permission one |

### Isolating TUI Failures

When a TUI test fails, run the specific module in isolation:

```bash
# Run just the failing module with full output
rch exec "cargo test --lib --features tui tui::test_replay -- --nocapture --test-threads=1"

# Run a single test by name
rch exec "cargo test --lib --features tui tui::test_replay::scenario_name -- --nocapture"
```

For determinism failures, the test output includes a **trace digest** (SHA-256
of state transitions). Compare the digest from the failing run against the
expected value to identify where the state diverged.

For scenario drill failures, the **ArtifactCollector** output includes per-phase
assertions with expected vs actual values, making it straightforward to identify
which phase and which assertion failed.

### Failure Escalation

1. **HARD gate failure**: Merge/release blocked. Create a regression bead, link
   to the failing gate ID, fix, and re-run the full gate sequence.
2. **SOFT gate failure**: Record a waiver with mitigation, owner, and fix bead.
   Promotion proceeds but the waiver is visible in the signoff artifact.
3. **Intermittent failure**: Run the failing stage in isolation 3 times. If it
   passes consistently, flag as flaky. If it fails 2/3 times, treat as HARD.

## Structured Logging Registration

### Event Shape

Every new module should emit logs with these baseline fields:

- `ts`: RFC3339 timestamp
- `level`: `INFO|WARN|ERROR`
- `component`: stable component id (see list above)
- `event`: stable event id (`component.action` pattern)
- `trace_id`: correlation id when available
- `message`: concise human-readable summary

### Where to Wire

- Human-readable logs: stderr / console output for operators
- Machine-readable logs: JSONL and/or SQLite activity records
- Integration tests should assert on both behavioral outcomes and log artifacts when practical

### Installer/Updater Diagnostics (Required)

Installer/update flows should emit phase-level records that include:

- `command`: `install|update|bootstrap|uninstall`
- `phase`: deterministic step label (`resolve_contract`, `verify_integrity`, `backup_create`, `rollback_apply`, etc.)
- `decision`: `allow|deny|bypass|retry|rollback`
- `reason_codes`: stable reason list for failures/overrides
- `target_version` and `current_version` when applicable

## Test Registration

### 1. Unit and Property Tests

- Add module-level unit tests in the same file behind `#[cfg(test)]`.
- Keep tests deterministic: fixed inputs, explicit timestamps, no random nondeterminism unless seeded.
- For property tests, use `proptest` with explicit strategies and clear shrinking expectations.

### 2. Integration Tests

- Add cross-module tests in `tests/`.
- Reuse `tests/common/mod.rs` for:
  - command execution helpers
  - verbose test logging
  - per-case trace artifacts
- Name files by scope, e.g. `tests/integration_tests.rs`, `tests/dashboard_pty.rs`.

### 3. End-to-End Tests

- Add scenario-driven shell tests under `scripts/`.
- Use `scripts/e2e_test.sh` as the entrypoint pattern.
- Each scenario must:
  - emit a scenario id/name
  - capture stdout/stderr
  - append structured metadata to the shared log
  - fail with a non-zero exit code on assertion failure

### 4. Dashboard Tests

- Add TUI test modules in `src/tui/` behind `#[cfg(test)]`.
- Use `DashboardHarness` from `test_harness.rs` for headless testing.
- Use `ArtifactCollector` from `e2e_artifact.rs` for structured output.
- Every scenario drill should have a corresponding determinism test.
- Map assertions to contract IDs (C-01..C-18) where applicable.

**DashboardHarness example:**
```rust
use super::test_harness::*;

#[test]
fn my_dashboard_test() {
    let mut h = DashboardHarness::new();
    h.startup_with_state(sample_healthy_state());
    h.tick(); // must tick before first capture_frame

    // Navigate to a screen
    h.inject_char('e'); // switch to explainability
    h.tick();

    // Assert on model state
    assert_eq!(h.screen(), Screen::Explainability);
    assert!(!h.is_degraded());

    // Capture a frame for artifact collection
    let fc = capture_frame(&h);
    assert!(fc.text.contains("Explainability"));

    // Inject keycode (not char) for Enter
    h.inject_keycode(ftui_core::event::KeyCode::Enter);
    h.tick();

    // Feed degraded state
    h.feed_unavailable();
    h.tick();
    assert!(h.is_degraded());
}
```

**ArtifactCollector example:**
```rust
let mut collector = ArtifactCollector::new("my_drill");
let fc = capture_frame(&h);
collector.start_case("phase_1")
    .frame(fc)
    .assertion("screen is overview", h.screen() == Screen::Overview,
               "Overview", &format!("{:?}", h.screen()))
    .finish(CaseStatus::Pass);
let bundle = collector.finalize();
bundle.validate_minimum_payload(); // ensures failing cases have diagnostics
```

**Key patterns:**
- Always call `h.tick()` before the first `capture_frame(&h)`.
- Use `inject_keycode(KeyCode::Enter)` for Enter, not `inject_char('\n')`.
- Extract owned values from `capture_frame` before calling `h.model_mut()`
  to avoid borrow checker conflicts (`capture_frame` borrows `&h`
  immutably while `model_mut` needs `&mut`).

## FrankentUI Code Reuse Compliance (bd-xzt.1.6)

Source of truth: `docs/frankentui-compliance-plan.md`

For any PR importing FrankentUI-derived code:

- Follow the import review checklist in the compliance plan.
- Verify nightly toolchain compilation before merging.
- Add attribution comments to files with substantial copied code.
- Audit new transitive dependencies for permissive licensing.

## Contribution Checklist for New Modules

1. Add/update module tests (`#[cfg(test)]` and/or `tests/`).
2. Register at least one integration assertion for cross-module behavior.
3. Add/extend an e2e scenario if the change is user-facing.
4. Emit structured logs with stable `component` + `event` naming.
5. For dashboard changes: add TUI test assertions mapped to contract IDs.
6. Run `./scripts/quality-gate.sh --stage <relevant>` before pushing.
7. Update this document if you introduce a new test/logging pattern.
