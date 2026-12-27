# Troubleshooting

**First step:** `sbh status` (free space, pressure, is the daemon running), then `sbh doctor --service`.

## Emergency Recovery

The disk is full and even config or log files cannot be written:

```bash
# Give back the reserve first, if there is one. This takes milliseconds.
sbh ballast release 5

# Zero-write mode: no config needed. It takes more than `clean` does and heeds
# `.sbh-protect` markers, but no protection from the configuration.
# Without --yes it lists everything and asks.
sudo sbh emergency /data
```

**Do not clear folders by name** (`rm -rf /tmp/cargo-*`). Builds that are running keep their files there. `sbh emergency` needs no free space and checks every folder for a process that uses it.

If the sbh program itself is missing, copy it from another machine to a disk with room, or to `/dev/shm`, and start it from there.

---

## Daemon

| Symptom | Check | Fix |
|---------|-------|-----|
| Not running | `systemctl status sbh` | `sudo systemctl start sbh` |
| Stops at once | `sudo journalctl -u sbh -n 50` | `sudo sbh config validate` names a bad setting |
| No answer to `sudo sbh daemon ping` | `sudo journalctl -u sbh -n 200` | A line with "control socket" names the reason, such as a lock file of another user |
| Unit differs from what sbh installs | `sbh doctor --service` | `sudo sbh service --systemd reinstall-unit` (keeps a backup) |
| Much CPU | `sbh explain --last 20` | Narrow `scanner.root_paths`, add `scanner.excluded_paths` |

For a service installed for one user add `--user` to `systemctl` and `journalctl`. Such a service keeps nearly everything, because it cannot see other users' processes.

**Scan now:** `sudo sbh daemon scan-now`. **In the foreground:** `sudo sbh daemon --verbose`.

---

## It Deletes Too Little

```bash
sbh explain --why-not /path/to/folder       # The first rule that keeps it
sbh scan /data/tmp --top 20                 # What would be next
sudo journalctl -u sbh --since -1h          # "held back" lines: what the last scans kept, and why
```

| Reason | Meaning |
|--------|---------|
| Not under a scan root | Only `scanner.root_paths` are cleaned; `sbh config show` |
| Used by a process | Some process has a file open there or runs in it |
| Too young | Younger than `scanner.min_file_age_minutes`, or than the longer time some kinds of folders need |
| Protected | A `.sbh-protect` marker in or above it, or `scanner.protected_paths` |
| Contains `.git` | Never deleted |

## It Deleted Something Wanted

```bash
sbh explain --path /path/to/folder   # When and why
sbh undo --path /path/to/folder      # Works while it is in quarantine
sbh protect /path/to/folder          # For the next time
```

---

## Ballast

| Symptom | Cause | Fix |
|---------|-------|-----|
| Release does not help | The ballast lies on another volume | `sbh ballast status` shows the volume of each pool; set `paths.ballast_dir` |
| Provision does nothing | Too little free space | Free space first, then `sbh ballast provision` |
| Verify reports a damaged file | File cut short or overwritten | `sbh ballast provision` rebuilds it |
| Not rebuilt | Pressure is not over, or the cooldown is not | Wait, or `sbh ballast replenish` |

---

## Configuration

| Symptom | Fix |
|---------|-----|
| A setting has no effect | `sbh config path` names the file in use and why. After a change: `sudo sbh daemon reload` |
| "unknown key" | `sbh config validate` names each one |
| Start from scratch | `sbh config reset`, then `sbh config validate` |
| Two versions of sbh | `type -a sbh` lists them; `sbh --version` shows which one runs |

---

## Error Codes

<!-- sbh-docs:begin error-codes -->
| Code | Variant | Family | Retryable | Typical cause |
| --- | --- | --- | --- | --- |
| `SBH-1001` | `InvalidConfig` | Configuration | no | A config value or structure failed validation |
| `SBH-1002` | `MissingConfig` | Configuration | no | No config file at the expected path |
| `SBH-1003` | `ConfigParse` | Configuration | no | Invalid TOML syntax or types |
| `SBH-1101` | `UnsupportedPlatform` | Platform | no | The feature is unavailable on this OS |
| `SBH-1102` | `Pal` | Platform | no | A platform abstraction call is not implemented or failed |
| `SBH-2001` | `FsStats` | Runtime | yes | Cannot stat a watched path or special location |
| `SBH-2002` | `MountParse` | Runtime | no | The mount table could not be parsed |
| `SBH-2003` | `SafetyVeto` | Runtime | no | A hard veto stopped a deletion |
| `SBH-2101` | `Serialization` | Serialization | no | JSON or TOML encoding/decoding failed |
| `SBH-2102` | `Sql` | Serialization | yes | SQLite query, schema, or lock failure |
| `SBH-3001` | `PermissionDenied` | System | no | Insufficient filesystem permissions |
| `SBH-3002` | `Io` | System | yes | File read/write error |
| `SBH-3003` | `ChannelClosed` | System | yes | A daemon thread went away; its channel is closed |
| `SBH-3900` | `Runtime` | System | yes | Any other runtime failure |
<!-- sbh-docs:end -->

---

## Report for a Bug

```bash
sbh version --verbose
sbh status --json
sbh config show
sbh ballast status --json
sbh stats --json
```
