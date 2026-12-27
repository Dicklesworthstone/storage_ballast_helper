# Command Reference

`sbh <command> --help` lists the flags. Every command takes `--config <PATH>`, `--json`, `--no-color`, `-v` and `-q`.

<!-- sbh-docs:begin commands -->
| Command | Purpose |
| --- | --- |
| `sbh daemon` | Run the monitoring daemon |
| `sbh daemon ping` | Liveness: pid, start time, version, uptime, policy mode |
| `sbh daemon scan-now` | Queue a scan of selected paths within the configured scanner roots |
| `sbh daemon reload` | Re-read the config file (the SIGHUP path) |
| `sbh daemon shutdown` | Ask the daemon to stop cleanly |
| `sbh policy` | Show or change the running daemon's policy mode over the control socket |
| `sbh policy status` | Show the active mode (observe, canary, enforce) |
| `sbh policy promote` | observe -> canary, canary -> enforce; persisted to `[policy] initial_mode` |
| `sbh policy demote` | enforce -> canary, canary -> observe; persisted to `[policy] initial_mode` |
| `sbh install` | Install sbh as a system service |
| `sbh uninstall` | Remove sbh system integration |
| `sbh status` | Show current health and pressure status |
| `sbh service` | Inspect and control the installed service |
| `sbh service status` | Show loaded/running state and service metadata |
| `sbh service restart` | Restart the service |
| `sbh service logs` | Print recent service log lines |
| `sbh service reinstall-unit` | Replace the installed systemd unit with the one sbh generates (timestamped backup beside it; drop-ins are kept unless purged) |
| `sbh stats` | Show aggregated historical statistics |
| `sbh scan` | Run a manual scan for reclaim candidates |
| `sbh clean` | Run a manual cleanup pass |
| `sbh undo` | Restore quarantined entries to their original paths |
| `sbh ballast` | Manage ballast pools and files |
| `sbh ballast status` | Show ballast inventory and reclaimable totals |
| `sbh ballast provision` | Create/rebuild ballast files |
| `sbh ballast release` | Release N ballast files |
| `sbh ballast replenish` | Replenish previously released ballast |
| `sbh ballast verify` | Verify ballast integrity |
| `sbh config` | View and update configuration state |
| `sbh config path` | Print resolved config file path |
| `sbh config show` | Print effective merged configuration |
| `sbh config validate` | Validate configuration and exit |
| `sbh config diff` | Show effective-vs-default config diff |
| `sbh config reset` | Reset to generated defaults |
| `sbh config set` | Set a specific config key |
| `sbh version` | Show version and optional build metadata |
| `sbh emergency` | Emergency recovery using built-in defaults |
| `sbh protect` | Protect a path subtree from sbh cleanup |
| `sbh unprotect` | Remove protection marker from a path |
| `sbh lease` | Run and renew bounded, process-scoped active-target leases |
| `sbh lease run` | Create a fresh target and replace sbh with the leased command |
| `sbh lease renew` | Extend the soft deadline of the current inherited lease |
| `sbh lease status` | Inspect whether a target or descendant is protected by a live lease |
| `sbh tune` | Show/apply tuning recommendations |
| `sbh check` | Pre-build disk pressure check |
| `sbh blame` | Attribute disk pressure by process/agent |
| `sbh explain` | Explain recorded cleanup decisions from the evidence ledger |
| `sbh dashboard` | Live TUI-style dashboard |
| `sbh docs` | Generated documentation: the document as JSON, or render/check the marked regions of a file (README tables come from here) |
| `sbh doctor` | Run diagnostics |
| `sbh metrics` | Print the daemon's Prometheus textfile export (`metrics.prom`) |
| `sbh completions` | Generate shell completions |
| `sbh update` | Check for and apply updates |
| `sbh setup` | Post-install setup: PATH, completions, and verification |
| `sbh bootstrap` | Scan the install footprint and repair stale PATH lines, unit paths, permissions, legacy paths, and missing state (backups first) |
| `sbh log` | View activity log entries |
| `sbh truncate-logs` | Truncate active append-only logs in place (e.g. agent codex-tui.log) |
<!-- sbh-docs:end -->

## Pressure Levels

<!-- sbh-docs:begin pressure-levels -->
| Level | Default free % | Scan interval | Ballast release | Max delete batch |
| --- | --- | --- | --- | --- |
| Green | > 20% | base interval | 0 files | 2, 5 above urgency 0.5, 10 above urgency 0.8 |
| Yellow | 14-20% | base/2 (at least 500 ms) | 0-1 files (urgency > 0.55) | 5 |
| Orange | 10-14% | base/4 (at least 250 ms) | 1-3 files (urgency > 0.75) | 10 |
| Red | 6-10% | base/8 (at least 125 ms) | 3-5 files (urgency > 0.85) | 20 + 60 x max(urgency - 0.5, 0) |
| Critical | < 6% | 100 ms | 10 files | 40 + 120 x max(urgency - 0.5, 0) |
<!-- sbh-docs:end -->

## Exit Codes

<!-- sbh-docs:begin exit-codes -->
| Code | Meaning | Examples |
| --- | --- | --- |
| 0 | ok | `clean`/`emergency` with nothing to reclaim, `check` above threshold |
| 1 | user error, or a pressure condition | bad arguments, `check` below threshold or `--need` unmet, predicted full |
| 2 | runtime or I/O failure | cannot stat a path, config unreadable |
| 3 | internal error | invariant violation, JSON encoding failure |
| 4 | partial success | `clean`/`emergency` with failed deletions, `ballast`/`setup` with failed steps |
<!-- sbh-docs:end -->

## Dashboard (7 Screens)

| Key | Screen | Content |
|-----|--------|---------|
| `1` | Overview | Pressure matrix, forecasts, hotlist, ballast, counters |
| `2` | Timeline | Event stream with severity filtering |
| `3` | Explainability | Decision evidence, factor contributions |
| `4` | Candidates | Ranked scan results, score breakdown |
| `5` | Ballast | Per-volume inventory and controls |
| `6` | LogSearch | Log viewer with search and filter |
| `7` | Diagnostics | Daemon health, thread status, RSS |

`?` shows the keys, `q` quits.

## Signal Handling

| Signal | Action |
|--------|--------|
| `SIGTERM` | Graceful shutdown (flush logs, release locks) |
| `SIGHUP` | Reload config without restart |
| `SIGUSR1` | Force immediate scan cycle |

## File Paths

| File | System service (Linux) | One user |
|------|------------------------|----------|
| Configuration | the file the service was installed with, usually `/etc/sbh/config.toml` | `~/.config/sbh/config.toml` |
| Runtime state | `/var/lib/sbh/state.json` | `~/.local/share/sbh/state.json` |
| Activity log | `/var/lib/sbh/activity.sqlite3` and `.jsonl` | `~/.local/share/sbh/activity.sqlite3` and `.jsonl` |
| Ballast pool | `/var/lib/sbh/ballast/` | `~/.local/share/sbh/ballast/` |

`sbh config path` and `sbh config show` print what is in use. On macOS the system service keeps its data in `/private/var/sbh`.
