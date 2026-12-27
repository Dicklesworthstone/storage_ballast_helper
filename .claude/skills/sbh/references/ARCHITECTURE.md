# Architecture

## Data Flow

```
Pressure Inputs
  fs stats + special location probes
        |
        v
EWMA Forecaster --> PID Controller --> Action Planner
        |                                 |
        |                                 v
        |                         Scan Scheduler (VOI-aware)
        |                                 |
        v                                 v
                    Parallel Walker -> Pattern Registry
                                   -> Deterministic Scoring
                                   -> Policy Engine (observe/canary/enforce)
                                   -> Guardrails (conformal/e-process)
                                   -> Ranked Deletion + Ballast Release
                                                    |
                                                    v
                                  Dual Logging (SQLite + JSONL)
                                  Evidence Ledger + Explain API
```

The daemon runs these as threads: a monitor (disk state, forecast, controller), a scanner (walk and score), an executor (last checks and deletion) and a logger. A thread that dies is started again, a limited number of times.

`sbh docs --section constants` prints every limit and default of the installed version.

## What Keeps a Folder

1. **Protection:** `.sbh-protect` markers and `scanner.protected_paths`.
2. **Last checks before deletion:** the folder still exists and is the same one, no process uses it, its parent is writable, no `.git/` inside.
3. **Idle times:** a folder known only by a temporary name, a Next.js build or a cargo download store has to be unused for longer than the general minimum age.
4. **Circuit breaker:** repeated failures stop the batch for a while.
5. **Policy mode:** observe deletes nothing, canary only a few folders an hour, enforce cleans normally. `sbh policy status` shows the mode in use.
6. **Quarantine:** at Green, folders are moved aside first and can be restored with `sbh undo`.
7. **Regret check:** when deleted folders come back soon after, sbh stops deleting that kind for a while.

## Scoring

<!-- sbh-docs:begin scoring-weights -->
| Factor | Default weight | What it measures |
| --- | --- | --- |
| `location` | 0.25 | How safe the directory is (temp > build > source) |
| `name` | 0.25 | Pattern match against known artifact names (`target/`, `node_modules`, `.o`) |
| `age` | 0.2 | Time since last access or modification |
| `size` | 0.15 | Bytes reclaimable (larger scores higher) |
| `structure` | 0.15 | Directory structure signals (depth, siblings, markers) |
<!-- sbh-docs:end -->

A folder goes when keeping it is expected to cost more than deleting it. The two costs are `scoring.false_positive_loss` and `scoring.false_negative_loss`.

## Ballast

Released file by file as pressure rises (see the pressure levels in COMMANDS.md) and rebuilt after the pressure is gone and `ballast.replenish_cooldown_minutes` have passed.

## Logging

| Backend | Use |
|---------|-----|
| SQLite | `sbh stats`, `sbh explain`, questions over a time window |
| JSONL | One event per line, for `grep` and after a crash |

If SQLite fails, sbh goes on with JSONL alone.
