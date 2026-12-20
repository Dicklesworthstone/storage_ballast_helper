# Quarantine recovery and integrity

Quarantine retains the only copy of an approved cleanup candidate until undo,
expiry, or a pressure drain. Moving it is now a write-ahead transaction:

1. Reserve a previously unused decision directory and write an owner-only
   `<decision-id>.pending` manifest. Sync the manifest, store directory, and its
   ancestor links before moving the candidate.
2. Move the candidate with an atomic no-replace rename on Linux and macOS.
3. Sync the source and holding directories, publish `<decision-id>.json`,
   and sync the store directory.

An interrupted move with a payload and a valid pending manifest remains visible
in quarantine inventory, `sbh undo`, and pressure drains after restarting. A
pending manifest with no held payload is **not** reclaimable space and never
authorizes deletion of its original path. Retrying quarantine can clear an
abandoned reservation only when the original path and device/inode still match,
no payload was moved, and the reserved directory is empty. Otherwise preserve
the record for investigation; never invent a replacement manifest or delete the
original. Filesystems that cannot supply atomic no-replace rename are refused;
there is no overwrite-capable fallback inside quarantine.

Once the payload has moved, a finalization failure is reported on stderr and the
recovery metadata is retained. It is not returned as a quarantine failure that
could cause the executor to delete a newly recreated original. A failed sync
means power-loss durability cannot be promised; it does not erase the available
recovery record.

Undo never overwrites a rebuilt original, an existing suffixed destination,
or a dangling symlink, even if the destination appears concurrently. The
`--force-suffix` option chooses an alternate name; it does not authorize
clobbering that name. File names are preserved without lossy UTF-8 conversion.
When undo moved the payload but stopped before removing its manifest, retrying
undo recognizes the exact inode at the original or suffixed destination and
finishes bookkeeping without moving it again, including pending-only manifests.
Explicit undo can also cancel an unmoved reservation by recognizing that the
original inode is still in place. A rebuilt file with a different identity is
not treated as a completed restore. Normal purge also syncs the payload removal
before discarding the manifest.

Purge and undo validate the manifest's id, containing directory, payload path,
and recorded inode against the opened store's current filesystem. Device
numbers can change across a reboot, including on ZFS. New manifests also
bind the store directory inode and the admitted payload type. Older manifests
still require a regular file or directory with the recorded inode on the store
filesystem. These checks also apply when recovering an interrupted transaction.
Purge and undo refuse substituted payloads and symlinked entry directories. A purge removes only the approved payload, not unrelated siblings
placed in its decision directory. An already missing payload contributes zero
reclaimed bytes. Malformed manifests are not silently treated as valid deletion
instructions; direct record/undo/purge requests fail, while a bulk inventory can
skip invalid records and continue processing healthy entries.

Mutating store operations use a non-blocking, process-scoped directory lock. No
lock file needs allocation on a full disk, and process exit releases the lock.
A concurrent operation is refused rather than waiting indefinitely.

## Live permission during maintenance

Automatic permanent purge requires Enforce mode. Canary retains quarantine
inventory because these purges have no scored admission or hourly quota;
explicit manual cleanup and undo keep their existing behavior.

Expiry and a store's size cap select entries for routine cleanup; they do not
retain permission to remove them after operator policy changes. The daemon
renews live mode, dry-run, shutdown and ordinary-cleanup holds after admitting
each manifest, after the durable recovery-state update, and at bounded payload
checkpoints. An Enforce-approved sweep stops if the operator moves to Canary,
Observe or fallback-safe mode. Pressure sweeps also honor shutdown and current
scanner dry-run settings at these boundaries.

Every automatic purge mode also renews the record's original-path protections,
exclusions, and recorded-category suspension. Adding a protected path or an
ancestor `.sbh-protect` marker after quarantine keeps that payload held.
Exclusions also hold entries except for the exact target-only root described
below. Exact protected descendants and literal glob prefixes below the original
path also protect the enclosing payload. Both lexical and freshly resolved
spellings are checked, so retargeting a configured alias takes effect without
waiting for the discovery cache. Missing literal paths still define protection;
unresolved or unreadable aliases cannot grant removal permission. These checks
do not walk a relocated payload to match arbitrary deeper globs such as
`**/keep/**` against its former pathname.

A record-specific protection or suspension skips that entry while permitting
eligible siblings to be reclaimed. A global hold during expiry stops the entire
sweep, so a following size-cap phase cannot restart removal under the old
selection. The next sweep needs fresh authority. A held or partially purged
entry retains its recovery metadata and remaining contents, receives no failure
cooldown, and contributes no completed removal credit until its payload and
manifest are finalized.

## Bounded background sweeps

Automatic inventory and purging run on one retained worker. The pressure
monitor schedules work and reads finished results without waiting for a live
thread or touching a quarantine store. A worker blocked in filesystem I/O
keeps its slot; repeated ticks, reloads and cancellation do not create more
workers.

An admitted sweep receives a brief first opportunity on its own filesystem.
Only that active filesystem can hold new cleanup; queued sweeps do not delay
other disks. The opportunity expires after `QUARANTINE_FIRST_CHANCE_SECS`
(reported by `sbh docs --section constants`). Expiry revokes the worker before
releasing the hold. Configuration reload, failed pressure sampling, shutdown,
policy revocation or recovery can revoke it sooner, and restoring earlier
settings cannot revive the old permission. A finished pressure sweep also
leaves a retry interval so new cleanup can proceed before another sweep
receives a turn.

Native filesystem operations already in progress cannot be interrupted
safely. When they return, the worker renews its permission before further
mutation. A blocked store can therefore defer other quarantine sweeps, but
cannot indefinitely hold the monitor or unrelated emergency cleanup. Held
inventory is updated from completed observations; an unavailable observation
does not replace the previous inventory with a fabricated zero.

## Policy holds and failed purges

When an ordinary sweep reaches an entry protected by a marker, a configured
path, an exclusion or a suspended category, the daemon records the reason in
its `.stuck` sidecar. It also keeps the entry if it cannot verify the original
path. `sbh status --json` shows the latest observed `policy_hold`, sets
`needs_operator` to true and leaves `next_retry_at` null. The human display,
`last_error` and `sbh doctor --system` explain the current hold. A hold
preserves any earlier failure count. For a legacy marker with no scheduled
delay or recorded hold, status and doctor check the original path against
current policy without changing the store, even before the first upgraded
sweep. The next eligible sweep checks policy again and writes only when the
hold changes.

New target-only moves record the physical root that admitted them. A definite
Cargo target or tagged cache admitted through this tier can drain when that
root is also excluded from general scanning. Only the exact root exclusion
is waived. The root must still be configured and both spellings of the
original path must remain below it. Markers, protected paths, nested or
ancestor exclusions and suspended categories still apply. Older records
without target-only provenance stay held under an exclusion. Use
`sbh undo --list --root <scan-root>` to inspect their original paths.

A failed purge records its error and attempt count in a `.stuck` sidecar. When
the store can persist that marker, automatic expiry, size-cap and pressure
sweeps wait 1, 2, 4 and 8 hours between attempts. The fifth failure places
the entry on hold for an operator. Eligible siblings can still drain. Entries
with markers from older versions receive a fresh attempt after upgrade.

`sbh status --json` lists these entries under `quarantine.stuck_entries`.
An entry with `needs_operator: true` has no scheduled retry. Run
`sbh doctor --system` to see the path and error, then correct the reported
condition. Use `sbh undo <decision-id>` to attempt restoration, or an explicit
`sbh emergency` to retry permanent removal when its pressure and confirmation
checks permit it. Status and doctor inspect failure markers without modifying
the store.

## Relief from inode or swap pressure

At Orange or worse, inode and tmpfs swap relief gives an admitted quarantine
sweep the bounded first opportunity before new cleanup on that filesystem.
A held artifact must retain a recorded definite category, the admitted device identity, and an
original path under a current configured root. Legacy or uncertain records,
suspended categories, newly excluded or protected original paths, and changed
root aliases remain held. Protection is checked in both the original and
resolved path spelling; the quarantine store's own `.sbh-protect` marker does
not prevent an otherwise authorized purge.

The pressure gate renews the actual inode or swap shortage before removal and
at bounded checkpoints within large payloads. Completed purges consume the same
finite allowance as the scan request that follows: an inode pass counts completed
artifact removals, while a swap pass charges their allocated-byte estimates.
The successor retains its freshly observed scope and shares the remaining
allowance only when the captured mount, device and root identities still match.
Inode relief also requires the same capacity, recovery goal and policy. A
tighter fresh allowance can reduce the shared balance; replacing a root never
replaces fresh scope with the completed sweep's old evidence.
Recovery, unavailable evidence, observe mode, and dry-run keep the remaining
payloads restorable. Compression holds do not postpone inode relief because
compression cannot release inodes. Resource-only Yellow pressure reports held
inventory without borrowing maintenance's broader TTL or size-cap authority.

## Executor failure and admission semantics

**Quarantine mode never falls back to permanent deletion.** A busy store,
duplicate recovery id, cross-device move, or failed recovery-metadata write
returns a failure while retaining the candidate. Batch reports count failed
quarantine attempts in `items_failed` and `quarantine_unavailable`, report no
freed bytes for them, and make them available to the existing retry/backoff
mechanism. Repeated failures still trip the circuit breaker. Healthy independent
stores can continue within that failure budget. An explicitly selected `Unlink`
plan remains available for pressure/emergency removal; a failure never selects
it on the caller's behalf.

The batch and checked per-item APIs revalidate scoring eligibility even when a
caller supplies a prebuilt public `DeletionPlan`. Scoring vetoes, veto reasons,
category suspension, Keep decisions, invalid numeric evidence, and scores below
the receiving executor's threshold are refused. Review is admitted only when
that executor explicitly enables `include_review`; this never overrides a hard
veto or a suspended category. Dry-run reports use the same eligibility checks.
Byte-estimate totals saturate rather than overflow.

When open-file checks are enabled, a mutating per-item call must provide a fresh,
complete open-file ancestor index. Missing evidence (`None`) is refused as
`open_scan_incomplete`; an empty completed scan is represented by `Some(empty)`.
The batch API continues to collect and check its own complete scan before
mutation. The non-mutating `explain_preflight` API can inspect the available
checks without collecting an open-file index; its success alone is not deletion
authorization.

Implementation: `src/scanner/quarantine.rs`,
`src/scanner/quarantine/safety.rs`, and `src/scanner/deletion.rs`.
Recovery tests cover interrupted moves, metadata-write refusal, duplicate ids,
path substitution, identity replacement, concurrent-operation refusal,
no-clobber undo, and pressure draining recovery records. Public execution tests
in `tests/deletion_boundary.rs` cover refusal bypasses, lock contention, retry,
independent stores, and explicit unlink consent. These checks do not claim
protection against every possible hostile concurrent filesystem namespace change.
