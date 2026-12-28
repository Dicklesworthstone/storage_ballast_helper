# Configuration Reference

The keys people change. `sbh config show` prints all of them with the values in use, `sbh config diff` what differs from the defaults.

**File:** `sbh config path` prints the one in use and why: `--config <PATH>`, `SBH_CONFIG`, the file of the installed service, your own (`~/.config/sbh/config.toml`, on macOS `~/Library/Application Support/sbh/config.toml`) or `/etc/sbh/config.toml`. Root uses `/etc/sbh/config.toml` if it exists. What a file leaves out has the defaults below. Environment variables are applied last.

After a change: `sbh config validate`, then `sudo sbh daemon reload`.

## [pressure]

| Key | Default | Description |
|-----|---------|-------------|
| `green_min_free_pct` | `20.0` | Free % above which everything is healthy |
| `yellow_min_free_pct` | `14.0` | Yellow at or above this free % |
| `orange_min_free_pct` | `10.0` | Orange at or above this free %: ballast release and cleanup |
| `red_min_free_pct` | `6.0` | Red at or above this free %, Critical below it |
| `poll_interval_ms` | `5000` | Milliseconds between pressure checks |

**Constraint:** Thresholds must strictly descend: green > yellow > orange > red.

## [pressure.prediction]

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `true` | Act on forecasts |
| `action_horizon_minutes` | `30.0` | Scan early when the disk is forecast to fill within this time |
| `warning_horizon_minutes` | `60.0` | Warn within this time |
| `min_confidence` | `0.7` | Confidence needed to act |
| `min_samples` | `5` | Samples needed before forecasting |
| `imminent_danger_minutes` | `5.0` | Treated as imminent |
| `critical_danger_minutes` | `2.0` | Treated as critical |

**Constraint:** critical < imminent < action < warning.

## [scanner]

| Key | Default | Description |
|-----|---------|-------------|
| `root_paths` | `["/tmp", "/data/tmp", "/var/tmp"]` | Folders to clean (macOS has its own defaults) |
| `protected_paths` | `[]` | Glob patterns that are never cleaned |
| `allow_source_tree_roots` | `false` | Accept a scan root that holds source trees |
| `min_file_age_minutes` | `30` | Younger folders stay; builds in temp folders wait 10 idle minutes from Orange, 2 at Critical |
| `max_depth` | `10` | Maximum directory depth |
| `cross_devices` | `false` | Cross filesystem boundaries |
| `dry_run` | `false` | Report only, delete nothing |
| `max_delete_batch` | `20` | Maximum folders per batch |
| `quarantine_enabled` | `true` | At Green, move folders aside first; `sbh undo` puts them back |
| `quarantine_ttl_hours` | `24` | Quarantined folders are deleted after this |

`excluded_paths` (folders not entered at all) and `parallelism` (scanner threads) depend on the system; see `sbh config show`.

## [scoring]

| Key | Default | Description |
|-----|---------|-------------|
| `min_score` | `0.35` | Lowest score that becomes a candidate |
| `calibration_floor` | `0.4` | Calibration needed for adaptive decisions |
| `false_positive_loss` | `50.0` | Cost of deleting something wanted |
| `false_negative_loss` | `30.0` | Cost of keeping an artifact |

**Constraint:** The five weights in ARCHITECTURE.md must sum to 1.0, and `min_score` <= `calibration_floor`.

## [ballast]

| Key | Default | Description |
|-----|---------|-------------|
| `file_count` | `10` | Ballast files per volume |
| `file_size_bytes` | `1073741824` | Size per file (1 GiB) |
| `replenish_cooldown_minutes` | `10` | Wait before released files are rebuilt |
| `auto_provision` | `true` | Create the files when the daemon starts |

Another size for one volume:

```toml
[ballast.overrides."/data"]
file_count = 20
file_size_bytes = 2147483648
```

## [notifications]

| Key | Default | Description |
|-----|---------|-------------|
| `enabled` | `true` | Send notifications |
| `channels` | `["journal", "file"]` | Where to: `journal`, `file`, `desktop`, `webhook` (macOS default: also `desktop`) |
| `forecasts` | `false` | Also send "disk full in N minutes" |
| `desktop.enabled` | `false` | Desktop notifications (notify-send / osascript; macOS default: `true`) |
| `desktop.min_level` | `"orange"` | Least severe level for the desktop (macOS default: `"critical"`) |
| `webhook.enabled` | `false` | HTTP webhook |
| `webhook.url` | `""` | Webhook address |
| `webhook.min_level` | `"red"` | Least severe level for the webhook |

## [policy]

| Key | Default | Description |
|-----|---------|-------------|
| `initial_mode` | `"enforce"` | `observe` deletes nothing, `canary` a few folders an hour, `enforce` cleans normally |

`sbh policy status|promote|demote` changes it in the running daemon.

## Environment Variables

Only the variables `sbh docs --section env-vars` lists are read, for example:

```bash
SBH_PRESSURE_POLL_INTERVAL_MS=2000
SBH_PREDICTION_ENABLED=false
SBH_SCANNER_DRY_RUN=true
SBH_SCORING_MIN_SCORE=0.38
```
