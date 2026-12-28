---
name: sbh
description: >-
  Disk-pressure defense for AI coding workloads. Use when: disk full, low
  space, ballast, cleanup, scan artifacts, emergency, sbh daemon, sbh status.
---

# SBH — Storage Ballast Helper

Prevents disk-full disasters via ballast files, artifact scanning, and predictive pressure monitoring. Three-pronged: ballast (instant space), scanner (stale artifacts), special locations (/tmp, /dev/shm, swap).

## Quick Check

```bash
sbh status                     # Pressure level + free space
sbh status --json | jq '.pressure.overall'  # Machine-parseable
sbh check --need 5G            # "Do I have 5 GB free?"
sbh check --predict 30         # "Will I run out in 30 min?"
```

Exit codes: 0 = fine, 1 = pressure or a wrong argument, 2 = runtime or I/O failure, 3 = internal error, 4 = partly done.

---

## Daemon

```bash
sudo sbh install --auto        # Install + start as a system service (Linux and macOS)
sudo systemctl status sbh      # Is it running? (Linux)
sudo sbh daemon ping           # Does it answer?
sbh install --wizard           # Guided interactive setup
```

Run it as root. Without root sbh cannot see which folders other users' processes need, so it keeps nearly everything.

**Signals:** `SIGHUP` = reload config, `SIGUSR1` = force scan now, `SIGTERM` = graceful stop.

---

## Ballast

Pre-allocated sacrificial files — released in milliseconds, no scanning needed.

```bash
sbh ballast status             # Per-volume inventory
sbh ballast provision          # Create/rebuild pool
sbh ballast release 3          # Free 3 files NOW
sbh ballast replenish          # Rebuild after pressure passes
```

Defaults: 10 x 1 GiB = 10 GiB. Ensure ballast dir is on **same mount** as pressure source.

---

## Scanning & Cleanup

```bash
sbh scan /data/tmp --top 20            # Rank artifacts by score
sbh clean /data/tmp --dry-run          # Preview what would go
sbh clean --target-free 20 --no-quarantine --yes   # Delete for good until 20% is free
sbh explain --why-not /path            # Why does sbh keep this folder?
```

Never delete by name pattern (`/tmp/cargo-*`): a build may be using the folder. `sbh clean` checks that first.

---

## Protection

```bash
sbh protect /path              # .sbh-protect marker (subtree)
sbh unprotect /path            # Remove marker
sbh undo --list                # Quarantined folders; `sbh undo <ID>` puts one back
```

Config globs: `scanner.protected_paths`. Hard vetoes (always enforced): `.git/` dirs, folders in use, builds an installed program links into, files younger than `min_file_age_minutes` (builds in temp folders: 10 idle minutes from Orange, 2 at Critical), non-writable parents.

---

## Emergency Recovery

Zero-write mode for near-100% full disks. No config file needed.

```bash
sudo sbh emergency /data                         # Lists everything, then asks
sudo sbh emergency /data --target-free 5 --yes   # No question; stop at 5% free
```

Without root it keeps nearly everything: only root can see whether another
user's process needs a folder. The report then says so (`advice` in the JSON).

---

## Observability

```bash
sbh dashboard                  # TUI: 7 screens (1-7 to jump)
sbh stats --window 24h         # Activity over last 24 hours
sbh blame --top 10             # Top 10 pressure sources
sbh explain --path /path       # Why was this deleted?
sbh doctor --service           # Is the installed service what sbh would install?
```

---

## Configuration

`sbh config path` prints the file in use and why. The installed service has its own, usually `/etc/sbh/config.toml`; without a service it is `~/.config/sbh/config.toml`.

```bash
sbh config show                # Current values
sbh config validate            # Check constraints
sbh config set KEY VALUE       # Change a value
sbh tune                       # Suggestions for this system; --apply sets them
```

---

## Anti-Patterns

| Don't | Do Instead |
|-------|------------|
| Ballast on `/tmp` | `paths.ballast_dir` on same mount as pressure source |
| Daemon without root | `sudo sbh install --auto` |
| `rm -rf /tmp/cargo-*` on a full disk | `sbh ballast release 5`, then `sudo sbh emergency` |
| Skip pre-build check | `sbh check --need 10G` in CI/hook |
| Delete `.sbh-protect` by hand | `sbh unprotect /path` |
| Wait for Red to act | Act at Yellow — agent swarms escalate fast |
| `min_file_age_minutes` below 30 | Keep the default: shorter limits delete builds during a short break |

---

## Reference Index

| Topic | File |
|-------|------|
| All commands, pressure levels, exit codes, paths | [COMMANDS.md](references/COMMANDS.md) |
| Config keys with their defaults | [CONFIG.md](references/CONFIG.md) |
| Error codes, symptom-fix tables | [TROUBLESHOOTING.md](references/TROUBLESHOOTING.md) |
| Architecture, safety layers | [ARCHITECTURE.md](references/ARCHITECTURE.md) |
