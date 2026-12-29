# Lossless Btrfs compression

`sbh compress` is an opt-in operator command for explicitly selected cold,
unshared regular files. It does not delete files, truncate logs or change daemon
policy. The daemon compresses on its own only when `[compress]` is enabled (see
[Daemon tier](#daemon-tier)). Preview is the default:

```sh
sudo sbh --json compress -- /data/old-debug-binary /data/old-session.jsonl
```

To select cold files beneath directories instead of naming them, use
`--discover`, and add `--apply` to compress that selection in the same pass
(`compression-discovery.md`).

The native backend supports Linux x86-64 and AArch64 on Btrfs. Other filesystems
are skipped and other operating systems report an unsupported no-op. Sufficient
privileges for Btrfs tree inspection are required; denied or incomplete inspection
fails closed. Pinned opens prefer `openat2` and use descriptor-relative,
no-symlink opens when the syscall is unavailable or blocked by the service
sandbox. Discovery also verifies mount identity to refuse descendant mount
crossings. Directories and symlink inputs are not recursively followed.

## Apply deliberately

Stop writers and disable concurrent snapshot/reflink creation for the pass.
Process inspection is not a filesystem-wide mutation lock. The command requires
both acknowledgements, even when the filesystem already uses zstd:

```sh
sudo sbh --json compress \
  --apply --allow-zstd-feature --quiescent \
  -- /data/old-debug-binary /data/old-session.jsonl
```

`--allow-zstd-feature` acknowledges that a first zstd write can enable the
filesystem-wide COMPRESS_ZSTD incompatibility feature, requiring Linux 4.14 or
later to read the filesystem. `--quiescent` acknowledges the operational
precondition; it does not stop processes or snapshot services for you. There is
no `--force` override. `--dry-run` explicitly requests preview and conflicts with
`--apply`.

The existing `--config` path is honored, including configured protected paths
and the associated sacred configuration. Protection markers, sacred catalog
matches, active/uncertain target leases, open references, executing files,
memory mappings, and active build directories veto compression. Shared/reflinked,
already encoded, preallocated, inline, hard-linked, NOCOW, NOCOMP, immutable,
append-only, and unknown extent layouts are excluded. An incomplete process
inspection is not treated as an empty result.

Whether anybody uses a file is a question for the kernel: it grants a write
lease only while nothing but the pass's own descriptor refers to the file. A
descriptor that can read or write, a mapping and a running program all refuse
the lease, also in another container or in a process that sbh may not inspect.
The pass gives the lease back at once, normally after some 20 microseconds. A
program that opens the file in between waits for that; one that asked not to
wait gets `EWOULDBLOCK` and has to retry.

Only when the lease is refused, or the kernel has no answer (a filesystem
without leases, a caller that neither owns the file nor has `CAP_LEASE`), does
the pass walk every process, to name the one that uses the file. After a refused
lease the file stays refused even if the walk finds nobody, unless a second
lease is granted. The walk's mmap check requires a new bounded process sweep and
never admits a rewrite using the scanner's cached absence evidence. Concurrent
refresh or incomplete coverage blocks admission. Recent failed observations
retain a 30-second retry backoff to avoid repeated expensive scans, while
continuing to refuse compression. Active build directories are looked up in the
process environments at most every 5 seconds, and one complete answer covers
every file, so a build that has just started can go unseen for up to 10 seconds.
The files it has open are still refused at every check.

Every apply pass holds a pinned, no-symlink descriptor. The exact inspection
file descriptor is exempt from these checks; other descriptors in the same
process, including redirected standard output, are not. Cooperating compression
processes are serialized with an advisory file lock. These measures do not make
concurrent uncooperative writers or snapshot creation safe.

## Work limits

Defaults are a 16 MiB minimum file size, 24-hour modification age, 128 files,
8 GiB of admitted logical input, a 300-second cooperative deadline, and a 1 GiB
available-space reserve plus two 16 MiB rewrite chunks. Apply uses the lowest
best-effort I/O priority (not the idle class, which mq-deadline makes wait up to
ten seconds per request on a busy disk) and fresh protection, process, identity,
and headroom checks between chunks. Logical input limits bound work, not
expected savings.

Use `--min-size-bytes`, `--min-age-secs`, `--max-files`, `--max-bytes`,
`--timeout-secs`, and `--min-free-bytes` to select limits. Safety floors refuse
ages below one hour, reserves below 256 MiB, zero limits, more than 4096 files,
or deadlines above one hour. Explicit-file execution skips any file larger than
its remaining byte budget.

Directory discovery preserves progress when its logical-byte allowance fills:
a file that fits a fresh pass but not the remaining allowance ends the current
page with a continuation before that file. Files larger than the whole allowance
are explicitly excluded, so they cannot stall the walk. Known NOCOMP/inode-flag
and shared-extent vetoes are filtered before selecting work. Other refused
candidates also cannot hide later files indefinitely: discovery remains
resumable even when the executor accepts none of an earlier page.

An in-flight kernel operation cannot be forcibly interrupted by this deadline.
Before each raw range's first mutating ioctl, apply renews cancellation and the
started file's allowance after process, identity and native extent inspection.
A stop or expiry while those checks block refuses the range before mutation.
An admitted range retains its bounded finish allowance; each later range needs
fresh permission, even within the same logical chunk. A refusal before any
rewrite leaves `mutation_attempted` false.

After any attempted rewrite, content verification has its own 120-second
cooperative budget and accounting its own 30-second budget. Exhaustion is
reported as incomplete, never as successful verification. Partial/unverified
mutations or measured allocation growth stop the pass before the next file.

## Durable audit and interrupted-run inspection

Before the first rewrite of each eligible file, apply synchronizes an intent
record containing its native pathname bytes, device/inode, length, timestamps,
preflight SHA-256 and measured physical allocation. Each file's final outcome is
synchronized immediately after postflight, not postponed until the final stdout
report. A journal error before mutation refuses the operation; an outcome-write
error after mutation stops the pass and leaves the intent for inspection.

Journals are created lazily under `compression-journal/` beside the configured
state file, for example `/var/lib/sbh/compression-journal/RUN.jsonl`. The state
file's parent directory must already exist. The journal directory is private
(mode 0700) and files are created exclusively (mode 0600); existing permissions
are never widened. The new file, its directory, and the parent directory are
synchronized before an intent can authorize a rewrite. Files are capped at
32 MiB and individual records at 128 KiB. Preview and no-eligible-input passes
create no journal files or directories.

A new run is admitted only when its full 32 MiB allowance fits within a 1 GiB
store budget and the new file fits within a 4,096-file limit. Each existing file
is charged by the larger of its logical length and allocated bytes; unfinished
and unrecognized history counts too. A directory lock holds that budget
reservation for the whole pass and serializes cooperating current-version
writers. An existing journal with a live writer also blocks admission.
Inspection uses descriptor-relative metadata without following symlinks, has a
two-second cooperative budget, and refuses non-regular, non-private, foreign,
multi-link or uninspectable entries. Filesystem operations themselves can take
longer than the cooperative budget.

At capacity, a new run first removes settled journals, oldest first and only as
many as it needs. Settled means the run ended, its journal is whole, and every
file it rewrote was read back unchanged. Journals of interrupted runs, torn or
unreadable ones, and those with a rewritten file whose contents were not verified
are never removed and stay available for recovery. If the settled ones do not
make enough room, none is removed: apply refuses before rewriting any input and
asks the operator to archive reviewed completed journals. Below capacity nothing
is rotated, deleted or pruned. The reservation is an application admission limit,
not disk-space preallocation or a filesystem quota against external writers
or older binaries that do not honor the directory lock.

The apply report includes `journal_path`, and each prepared file report includes
an `operation_id`. To inspect a recorded or interrupted pass, as the same effective
user that created the journal:

```sh
sudo sbh --json compress \
  --recover-journal /var/lib/sbh/compression-journal/RUN.jsonl \
  --max-bytes 8589934592 --timeout-secs 300
```

Recovery is **read-only** and does not load the current daemon config. It refuses
an actively locked journal, symlinked or multi-link journal files, foreign/non-private
ownership, oversized input, inconsistent sequences, mismatched run IDs, malformed
complete records, and false success footers. An unterminated last record is
reported as torn/uncertain; earlier complete records remain inspectable.

For an unfinished intent, recovery rechecks the original file identity, length,
mtime and SHA-256 within the selected byte/time budget. Native pathname bytes are
retained independently of lossy display strings. Replaced, renamed, missing,
changed or unverified files remain uncertain. Recovery never replays compression,
restores old bytes, or edits the journal. Completed outcomes are shown as
**historical records**, not newly verified current state.

An intent proves only that mutation was prepared, not that a kernel call happened.
Even successful post-interruption content verification does **not** establish
compression completion or physical reclaim. Interrupted/torn runs always return
exit 4; a fully recorded run retains its recorded exit code.

## Read the evidence, not just the exit code

The `sbh.compression.v1` JSON report records per-file eligibility/failure reasons,
attempted mutation, processed bytes, before/after SHA-256, content/size/mtime
verification, physical allocation measurements, and unvisited inputs. Display
paths use lossy UTF-8 for unusual filenames; they are not replay authority.

Physical accounting uses Btrfs EXTENT_DATA disk allocation lengths, deduplicated
by allocation. It does not infer disk savings from logical lengths, `st_blocks`,
or FIEMAP lengths. `referenced_bytes_saved` is the reduction in allocations
referenced by this file; growth is recorded separately. `old_data_bytes_pending`
means retired allocations still exist in the extent tree. Transaction and
relocation delays can prevent immediate reuse.

`confirmed_data_bytes_reclaimed` subtracts newly allocated data from retired
allocations observed absent from the extent tree. It excludes metadata overhead
and is **not** a measurement of immediately available mount space. A failed
accounting query yields unknown evidence, not a fabricated zero or an estimate.
Recheck actual filesystem headroom before any subsequent reclamation action.

Exit 0 means the pass completed, previewed, or was a no-op; inspect individual
outcomes because a skipped file is not compressed. Exit 1 indicates invalid
configuration or input. Exit 2 indicates a runtime/inspection failure before
mutation. Exit 4 indicates incomplete visitation, a partial mutation, or a later
failure after an earlier mutation; inspect `mutation_attempted`, `content_verified`,
the journal, and the accounting fields. Recovery emits `sbh.compression.recovery.v1`
and preserves uncertainty rather than converting verified contents into success.

## Validation and scope

The `native-btrfs` quality-gate stage (`scripts/quality-gate.sh --native`, or
`scripts/dsr_native_checks.sh`, which dsr runs before a release) contains
dependency-free backend tests, application policy/journal/CLI tests, Linux UAPI
assertions, and opt-in native tests on a disposable Btrfs loop mount. The native
tests check byte preservation, size/mtime stability, physical allocation
reduction, reflink refusal, and that a file with an incompressible range is
still compressed past it and keeps btrfs's no-compress mark. Journal tests
exercise interrupted and torn records, locking, identity/hash changes, ownership,
write/read budgets, failure poisoning, and native filename preservation. To run:

```sh
cargo test --locked --manifest-path crates/sbh_btrfs/Cargo.toml
cargo test --locked --no-default-features --features cli,daemon,sqlite --lib scanner::compression
cargo test --locked --no-default-features --features cli,daemon,sqlite --bin sbh cli_compress
# Root and an explicitly prepared disposable Btrfs filesystem are required:
SBH_BTRFS_TEST_ROOT=/path/to/disposable/btrfs \
  cargo test --locked --manifest-path crates/sbh_btrfs/Cargo.toml -- --ignored
```

The durable compression journal is not a fabricated deletion decision.

## Daemon tier

With `[compress] enabled = true`, the daemon runs the same discover-then-apply
pass on its own. A pass starts when a configured root sits on Btrfs whose mount
is at or above `start_level` (default `yellow`), no pass is running, and
`interval_minutes` (default 30) have passed since the last one started. Each
pass is bounded by `[compress.policy]`: by default files idle for 24 hours and at
least 16 MiB, at most 128 files and 8 GiB, and 300 seconds. Discovery resumes
where the previous pass stopped. Every file outcome reaches the activity log, as
for the CLI, and an `[SBH-COMPRESS]` line summarizes the pass and the referenced
bytes saved. The tier never deletes anything, and never touches a root on another
filesystem.

```toml
[compress]
enabled = true
roots = ["/data/tmp"]
allow_zstd_feature = true   # required: the first zstd write sets COMPRESS_ZSTD
start_level = "yellow"
interval_minutes = 30

[compress.policy]
min_age_secs = 86400
```

Enabling the tier stands in for the CLI's `--quiescent`, which no daemon can
promise on a shared host. Content stays protected by the checks every apply runs
anyway:

- the minimum idle age;
- the open-file, executable and mmap vetoes, rechecked before the first chunk
  and then at most every 5 seconds while a file is rewritten;
- the protection markers and rules, the build-target lease veto, the file stamp
  and the root scope, rechecked before every chunk;
- a SHA-256 re-read from disk after the rewrite, once the file's cached pages
  are dropped (hashing them would compare the cache with itself); the vetoes on
  use run once more just before it, since a mapped page is not dropped.

The file is held through a read-only descriptor, which is all the defrag ioctl
needs, so running it during the rewrite still works and closing it reports no
modification. The tier runs only when the policy may change the filesystem: not
in observe or fallback-safe mode, under the kill switch, or with
`scanner.dry_run`. When the daemon enters one of these during a pass, the pass
stops before its next file, or before the next raw range of the file it is
rewriting. Reloading compression settings, protected paths or control-file
locations, pressure policy or scanner coverage revokes old work before ballast
rediscovery can perform filesystem I/O. Dry-run and kill-switch reloads do so at
the same boundary. Restoring the previous settings cannot revive a worker that
already received cancellation.

For mounts covered by pressure monitoring, a running pass also stops when any
of its admitted mounts falls below `start_level` or loses its current pressure
observation. Pressure on another mount cannot keep that work authorized, and a
blocked probe's older reading cannot turn a monitored mount into an independent
compression-only volume. The background probe resolves configured scanner roots
and mount topology, including aliases and missing paths, so a failed first sample
or an unrelated scanner-root edit also requires current controller evidence.
Cancellation retains the occupied worker slot until it exits; it neither waits
for native I/O nor starts replacement workers. Roots on
independently configured compression-only volumes retain their native-probe
admission and do not borrow another mount's pressure.

A file is started only while the pass has time left, and once started it is
finished on its own allowance (a minute plus 4 MiB/s, at most an hour): a file
left part-compressed can use more space than before, because the raw remainder
of an extent keeps the whole original allocation. If a pass still stops inside
a file (a process opens it, the free-space reserve is reached, the policy
changes), a later pass finishes the raw remainder instead of skipping the file
as compressed, and discovery leaves out files with nothing raw left.

A pass works on one file at a time and can keep one core busy until it ends.
This CPU time is not charged to `telemetry.cpu_budget_pct`, which paces the
scanner, so scans start during and after a pass. Its own limits are the file and
byte counts, `timeout_secs` for starting files, and the allowance of the file it
has started. The service's `CPUQuota` (one core in the generated unit) still
covers pass and scans together. The daemon's CPU counters include the pass; the
share of the budget used, in `sbh status` and `metrics.prom`, does not.

The `[SBH-COMPRESS]` line of a pass counts the outcomes. It also names one file
that was not compressed, with the reason: the first partial one, else the first
failed one, else the first skipped one.

When part of a file does not compress, btrfs marks the inode no-compress (`m`
in lsattr). The rest of that file is still compressed in the same pass: only
a mark the file had before the pass started stops it. The mark is left in
place, so later passes skip the file (NOCOMP is excluded) instead of rewriting
its incompressible data every time. The cost: a file that got the mark and was
then stopped part-way is not finished later.

What you accept by enabling it is about space, not data: a snapshot or reflink
made during a pass keeps the old extents alive, so those bytes are freed only
when it goes away.

The scheduling is in `src/daemon/compress_tier.rs`. `sbh daemon reload` applies
config changes.
