//! Native execution with fresh application-level admission at every chunk.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use nix::sys::statvfs::{FsFlags, fstatvfs};
use rustix::fs::OFlags;
use sbh_btrfs::{FileStamp, LowIoPriority, MAX_CHUNK_BYTES, ZstdConsent};

use super::discovery::Selection;
use super::journal::{AuditSession, digest};
use super::native_recovery::RecoverySurface;
use super::{
    CompressionControl, CompressionFileReport, CompressionMode, CompressionObservation,
    CompressionPolicy, CompressionReclaimReport, CompressionReport, already_compressed,
    cold_enough,
};
use crate::core::config::Config;
use crate::platform::linux::no_symlinks::open_without_symlinks;
use crate::platform::pal::Platform;
use crate::scanner::{active_lease, protection};

pub(super) mod repository;

/// The pass deadline and the daemon's stop flag, which it raises when its
/// policy no longer allows changes (observe, fallback-safe, the kill switch,
/// dry-run).
struct PassControl<'a> {
    deadline: Instant,
    stop: Option<&'a AtomicBool>,
}

impl PassControl<'_> {
    /// Before a new file: the stop flag and the pass deadline.
    fn admit(&self) -> io::Result<()> {
        self.check_stop()?;
        budget(self.deadline)
    }

    fn stop_requested(&self) -> bool {
        self.stop.is_some_and(|stop| stop.load(Ordering::Acquire))
    }

    /// Between chunks of a started file, which has its own allowance: only
    /// the stop flag. A file stopped here is finished by a later pass.
    fn check_stop(&self) -> io::Result<()> {
        if self.stop_requested() {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "stopped: the daemon's policy no longer allows changes",
            ))
        } else {
            Ok(())
        }
    }
}

/// Preparation can block while the monitor revokes a pass. Renew authority
/// after it returns and before each native range, including ranges within one
/// logical chunk. The clock is supplied so expiry during preparation or a
/// previous range can be exercised without timing-dependent tests.
fn apply_chunk(
    control: &PassControl<'_>,
    file_deadline: Instant,
    prepare: impl FnOnce() -> io::Result<Vec<(u64, u64)>>,
    mut compress: impl FnMut(u64, u64) -> io::Result<()>,
    mut now: impl FnMut() -> Instant,
) -> io::Result<()> {
    let mut authorize = || {
        control.check_stop()?;
        budget_at(file_deadline, now())
    };
    authorize()?;
    let ranges = prepare()?;
    authorize()?;
    for (start, length) in ranges {
        authorize()?;
        compress(start, length)?;
    }
    Ok(())
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)] // one bounded pass, in order
pub(super) fn run(
    paths: &[std::path::PathBuf],
    selection: Option<&Selection>,
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    authority: CompressionControl<'_>,
    observer: &mut dyn FnMut(CompressionObservation<'_>),
) -> io::Result<CompressionReport> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(policy.timeout_secs);
    let control = PassControl {
        deadline,
        stop: authority.stop,
    };
    let mut report = CompressionReport {
        schema: "sbh.compression.v1",
        dry_run: !mode.apply,
        supported: true,
        policy: policy.clone(),
        journal_path: None,
        files: Vec::new(),
        unvisited_files: paths.len(),
        stop_reason: None,
        elapsed_ms: 0,
        exit_code: 0,
    };
    let mut admitted_bytes = 0_u64;
    let mut identities = BTreeSet::new();
    let mut builds = BuildDirectories::default();
    let mut audit = AuditSession::new(
        config
            .paths
            .state_file
            .with_file_name("compression-journal"),
        paths.len(),
        policy,
    )
    .with_recovery_observer(if mode.apply {
        authority.recovery_observer
    } else {
        None
    })
    .with_journal_admission(authority.journal_admission);
    // Apply passes run all verification and rewrite I/O at low priority. A
    // failure to lower priority is an error, not permission to run at normal IO.
    let priority = if mode.apply {
        Some(LowIoPriority::enter()?)
    } else {
        None
    };
    for path in paths.iter().take(policy.max_files) {
        if let Err(error) = control.check_stop() {
            report.stop_reason = Some(error.to_string());
            break;
        }
        if Instant::now() >= deadline {
            report.stop_reason = Some("pass deadline exhausted".into());
            break;
        }
        let mut item = CompressionFileReport::new(path);
        let result = process_file(
            path,
            selection,
            &mut item,
            policy,
            mode,
            config,
            platform,
            &control,
            &mut admitted_bytes,
            &mut identities,
            &mut builds,
            &mut audit,
        );
        let mut stopped = false;
        if let Err(error) = result {
            // A stop before the first range leaves the file as it was.
            stopped = error.kind() == io::ErrorKind::Interrupted
                && control.stop_requested()
                && !item.mutation_attempted;
            item.outcome = if item.mutation_attempted {
                "partial"
            } else if stopped {
                "skipped"
            } else {
                "failed"
            }
            .into();
            item.detail = error.to_string();
        }
        // Complete the durable record even when an error escaped postflight.
        // A failed intent write poisons the journal and must not be followed by
        // a footer that makes an uncertain prefix look like a completed run.
        if !audit.failed()
            && let Err(error) = audit.complete(&item)
        {
            item.outcome = if item.mutation_attempted {
                "partial"
            } else {
                "failed"
            }
            .into();
            let _ = write!(item.detail, "; durable outcome recording failed: {error}");
        }
        let unsafe_to_continue = audit.failed()
            || audit.recovery().failed()
            || (item.mutation_attempted && item.outcome != "compressed");
        // Observability follows the durable outcome attempt, including failures.
        // The callback receives no mutable state or authority to bypass a stop.
        observer(CompressionObservation {
            file: &item,
            journal_path: audit.path(),
            journal_outcome_recorded: item.operation_id.is_some() && !audit.failed(),
        });
        if stopped {
            report.stop_reason = Some(item.detail.clone());
        }
        report.files.push(item);
        if stopped && !audit.failed() {
            break;
        }
        if unsafe_to_continue {
            report.stop_reason = Some(if audit.failed() {
                "stopped because durable compression auditing failed; inspect the journal and per-file report"
            } else if audit.recovery().failed() {
                "stopped because a native filesystem refusal requires recovery; inspect the per-file report"
            } else {
                "stopped after incomplete or unverified mutation; inspect the per-file report"
            }.into());
            break;
        }
    }
    report.unvisited_files = paths.len() - report.files.len();
    if report.unvisited_files != 0 && report.stop_reason.is_none() {
        report.stop_reason = Some("file-count budget exhausted".into());
    }
    let priority_failed = if let Some(priority) = priority
        && let Err(error) = priority.restore()
    {
        report.stop_reason = Some(format!("could not restore I/O priority: {error}"));
        true
    } else {
        false
    };
    let attempted = report.files.iter().any(|item| item.mutation_attempted);
    let failed = priority_failed
        || audit.failed()
        || report
            .files
            .iter()
            .any(|item| matches!(item.outcome.as_str(), "failed" | "partial"));
    report.exit_code = pass_exit_code(attempted, failed, report.unvisited_files);
    report.journal_path = audit.path().map(|path| path.to_string_lossy().into_owned());
    if !audit.failed()
        && let Err(error) = audit.finish(report.exit_code, report.unvisited_files)
    {
        report.exit_code = if attempted { 4 } else { 2 };
        report.stop_reason = Some(format!(
            "could not durably finish the compression journal: {error}"
        ));
    }
    report.elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(report)
}

fn pass_exit_code(mutation_attempted: bool, failed: bool, unvisited: usize) -> i32 {
    if unvisited != 0 || (mutation_attempted && failed) {
        4
    } else if failed {
        2
    } else {
        0
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_file(
    path: &Path,
    selection: Option<&Selection>,
    report: &mut CompressionFileReport,
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    control: &PassControl<'_>,
    admitted_bytes: &mut u64,
    identities: &mut BTreeSet<(u64, u64)>,
    builds: &mut BuildDirectories,
    audit: &mut AuditSession,
) -> io::Result<()> {
    let recovery = Arc::clone(audit.recovery());
    let unknown = RecoverySurface::unknown(path);
    let metadata = recovery.observe(&unknown, "input_metadata", || fs::symlink_metadata(path))?;
    if !metadata.file_type().is_file() {
        report.detail = "only explicitly selected regular files are accepted; symlinks and directories are not followed".into();
        return Ok(());
    }
    report.logical_bytes = metadata.len();
    if metadata.len() < policy.min_size_bytes {
        report.detail = "below minimum file size".into();
        return Ok(());
    }
    if !cold_enough(metadata.modified()?, SystemTime::now(), policy.min_age_secs) {
        report.detail = "file is too young or its modification time is in the future".into();
        return Ok(());
    }
    if already_compressed(path) {
        report.detail = "already-compressed file suffix".into();
        return Ok(());
    }
    if metadata.len() > policy.max_bytes.saturating_sub(*admitted_bytes) {
        report.detail =
            "file exceeds remaining logical-byte budget; no partial-file budget admission".into();
        return Ok(());
    }
    let canonical = recovery.observe(&unknown, "input_canonicalize", || path.canonicalize())?;
    report.path.clone_from(&canonical);
    // A discovered input is refused before any descriptor is opened for
    // writing once its root was replaced or it gained Git ancestry.
    if let Some(selection) = selection {
        selection.validate_scope(&canonical)?;
    }
    let stats = platform.fs_stats(&canonical).map_err(other)?;
    if stats.fs_type != "btrfs" {
        report.detail = format!(
            "unsupported filesystem {}; no compression attempted",
            stats.fs_type
        );
        return Ok(());
    }
    if stats.is_readonly {
        report.detail = "read-only filesystem".into();
        return Ok(());
    }
    check_protection(&canonical, config, platform)?;
    // Resolve every component without symlinks. When the service sandbox
    // blocks openat2, the shared helper walks pinned parent descriptors with
    // O_NOFOLLOW; it never falls back to a pathname-following open.
    // Read-only even to apply: BTRFS_IOC_DEFRAG_RANGE needs write permission
    // on the inode (or CAP_SYS_ADMIN), not a writable descriptor, on every
    // kernel with openat2. A writable one would make running the file fail
    // with ETXTBSY while it is compressed (cold debug binaries are what this
    // tier mostly rewrites) and would close with IN_CLOSE_WRITE, which
    // watchers and sync tools read as a modification.
    let flags =
        OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOATIME | OFlags::RDONLY;
    let unknown = RecoverySurface::unknown(&canonical);
    let file = recovery.observe(&unknown, "input_open", || {
        open_without_symlinks(&canonical, flags).map(File::from)
    })?;
    let stamp = recovery.observe(&unknown, "input_identity", || FileStamp::read(&file))?;
    if stamp.device != metadata.dev()
        || stamp.inode != metadata.ino()
        || stamp.size != metadata.len()
        || stamp.mtime != metadata.mtime()
        || stamp.mtime_nsec != metadata.mtime_nsec()
        || stamp.ctime != metadata.ctime()
        || stamp.ctime_nsec != metadata.ctime_nsec()
    {
        return Err(io::Error::other(
            "file changed while opening its pinned descriptor",
        ));
    }
    if let Some(selection) = selection {
        selection.validate_file(&canonical, stamp)?;
    }
    let surface = recovery.pinned(&canonical, &file, stamp.device);
    if !identities.insert((stamp.device, stamp.inode)) {
        report.detail = "duplicate inode in this pass".into();
        return Ok(());
    }
    if mode.apply {
        // Serializes cooperating compression processes. This is NOT a claim
        // that arbitrary writers or snapshot creators honor an advisory lock.
        recovery.observe(&surface, "input_lock", || {
            file.try_lock().map_err(io::Error::from)
        })?;
    }
    check_active(&canonical, &file, builds, platform)?;
    let before = recovery.observe(&surface, "input_inspect", || {
        sbh_btrfs::inspect(&file, control.deadline)
    })?;
    report.physical_data_bytes_before = Some(before.physical_data_bytes);
    if let Some(reason) = before.exclusion() {
        report.detail = reason.into();
        return Ok(());
    }
    recovery.observe(&surface, "input_headroom", || {
        check_headroom(&file, policy.min_free_bytes)
    })?;
    recovery.observe(&unknown, "input_verify_path", || {
        verify_path(&canonical, &file, before.stamp)
    })?;
    *admitted_bytes = admitted_bytes
        .checked_add(before.stamp.size)
        .ok_or_else(|| io::Error::other("compression work budget overflow"))?;
    if !mode.apply {
        report.outcome = "eligible".into();
        report.detail = "eligible at inspection time; preview changed no extents and promises no compression ratio".into();
        return Ok(());
    }
    // From here the file is finished on its own allowance, not the pass
    // deadline: a file left part-compressed can use more space than before
    // (see `ExtentMap::exclusion`). The pass deadline decided whether to
    // start it; the next file waits for the next pass. Only the daemon's stop
    // flag ends a started file early, between chunks; a later pass picks up
    // its raw remainder.
    control.admit()?;
    let file_deadline = Instant::now() + file_allowance(before.stamp.size);
    let hash_before = recovery.observe(&surface, "input_preflight_hash", || {
        digest(&file, before.stamp.size, file_deadline)
    })?;
    report.sha256_before = Some(hash_before.clone());
    if recovery.observe(&surface, "input_preflight_identity", || {
        FileStamp::read(&file)
    })? != before.stamp
    {
        return Err(io::Error::other("file changed during preflight hashing"));
    }
    // This fsync is an admission gate, not best-effort telemetry. The first
    // ioctl is unreachable until the intent and journal filename are durable.
    // The live safety checks below still run after journal I/O consumes time.
    control.check_stop()?;
    audit.prepare_controlled(report, &file, control.stop)?;
    let consent = ZstdConsent::acknowledge_filesystem_compatibility_change();
    let mut expected = before.stamp;
    let mut operation_error = None;
    // None: the first chunk always checks, since hashing a large file can take
    // minutes after the check before it.
    let mut last_active_check: Option<Instant> = None;
    while report.processed_bytes < before.stamp.size {
        let offset = report.processed_bytes;
        let length = (before.stamp.size - offset).min(MAX_CHUNK_BYTES);
        let result = apply_chunk(
            control,
            file_deadline,
            || {
                check_protection(&canonical, config, platform)?;
                if let Some(selection) = selection {
                    selection.validate_scope(&canonical)?;
                }
                // Where the kernel gives no answer this walks /proc three
                // times, so between chunks at most every few seconds. A writer
                // is caught by the stamp check on every chunk and by the final
                // hash; this keeps users' readers and executables from sharing
                // the file with a rewrite.
                if last_active_check.is_none_or(|at| at.elapsed() >= ACTIVE_RECHECK_INTERVAL) {
                    check_active(&canonical, &file, builds, platform)?;
                    last_active_check = Some(Instant::now());
                }
                recovery.observe(&surface, "input_headroom", || {
                    check_headroom(&file, policy.min_free_bytes)
                })?;
                recovery.observe(&unknown, "input_verify_path", || {
                    verify_path(&canonical, &file, expected)
                })?;
                budget(file_deadline)?;
                // Ranges an earlier pass compressed are left as they are: a
                // resumed file rewrites only its remaining raw ranges.
                recovery.observe(&surface, "input_raw_ranges", || {
                    sbh_btrfs::raw_ranges(&file, offset, length, file_deadline)
                })
            },
            |raw_start, raw_length| {
                recovery.observe(&surface, "compress_range", || {
                    sbh_btrfs::compress_range(
                        &file,
                        raw_start,
                        raw_length,
                        before.inode_flags,
                        consent,
                        file_deadline,
                        &mut || {
                            // The native range performs more inode/FIEMAP reads.
                            // Renew after those too, at its first actual ioctl.
                            control.check_stop()?;
                            budget(file_deadline)?;
                            report.mutation_attempted = true;
                            Ok(())
                        },
                    )
                })
            },
            Instant::now,
        )
        .and_then(|()| {
            expected =
                recovery.observe(&surface, "input_chunk_identity", || FileStamp::read(&file))?;
            Ok(())
        });
        match result {
            Ok(()) => report.processed_bytes += length,
            Err(error) => {
                operation_error = Some(error);
                break;
            }
        }
    }
    if !report.mutation_attempted {
        // Preserve Interrupted so a revoked pass remains a refusal rather
        // than being reported as an attempted or failed filesystem rewrite.
        return Err(operation_error
            .unwrap_or_else(|| io::Error::other("compression stopped before mutation")));
    }
    // Postflight has a separate, bounded budget. A rewrite timeout must not
    // suppress content verification or erase the fact that mutation happened.
    // The hash must read what the disk now holds: the rewrite leaves the
    // original bytes in the page cache, and hashing those compares the cache
    // with itself. Every range ended with a fsync, so the pages are clean and
    // the kernel drops them, except pages mapped elsewhere: the active check
    // runs between chunks at most every few seconds, so it runs once more
    // here, and a file mapped since is left unverified rather than hashed
    // from its cache.
    let verification_deadline = Instant::now() + file_allowance(before.stamp.size);
    let from_disk = check_active(&canonical, &file, builds, platform)
        .and_then(|()| recovery.observe(&surface, "input_postflight_sync", || file.sync_all()))
        .and_then(|()| {
            recovery.observe(&surface, "input_drop_cache", || {
                rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)
                    .map_err(io::Error::from)
            })
        });
    match from_disk.and_then(|()| {
        recovery.observe(&surface, "input_postflight_hash", || {
            digest(&file, before.stamp.size, verification_deadline)
        })
    }) {
        Ok(hash_after) => {
            let stable = before.stamp.same_contents_and_identity(recovery.observe(
                &surface,
                "input_postflight_identity",
                || FileStamp::read(&file),
            )?);
            report.content_verified = stable && hash_before == hash_after;
            report.sha256_after = Some(hash_after);
            if !report.content_verified {
                operation_error = Some(io::Error::other(
                    "content or file identity changed; stop and investigate concurrent writers",
                ));
            }
        }
        Err(error) => {
            operation_error = Some(io::Error::other(format!(
                "postflight content verification incomplete: {error}"
            )));
        }
    }
    let accounting_deadline = Instant::now() + Duration::from_secs(30);
    match recovery.observe(&surface, "input_postflight_inspect", || {
        sbh_btrfs::inspect(&file, accounting_deadline)
    }) {
        Ok(after) => {
            report.physical_data_bytes_after = Some(after.physical_data_bytes);
            if report.content_verified {
                match recovery.observe(&surface, "input_reclaim_evidence", || {
                    sbh_btrfs::reclaim_evidence(&file, &before, &after, accounting_deadline)
                }) {
                    Ok(evidence) => {
                        report.reclaim = Some(CompressionReclaimReport {
                            referenced_bytes_saved: evidence.referenced_bytes_saved,
                            referenced_bytes_added: evidence.referenced_bytes_added,
                            old_data_bytes_pending: evidence.old_data_bytes_pending,
                            old_data_bytes_released: evidence.old_data_bytes_released,
                            new_data_bytes_allocated: evidence.new_data_bytes_allocated,
                            confirmed_data_bytes_reclaimed: evidence.confirmed_data_bytes_reclaimed,
                        });
                    }
                    Err(error) => report.accounting_error = Some(error.to_string()),
                }
            } else {
                report.accounting_error =
                    Some("reclaim is not attributed to an unverified file".into());
            }
        }
        Err(error) => report.accounting_error = Some(error.to_string()),
    }
    if let Some(error) = operation_error {
        report.outcome = "partial".into();
        report.detail = error.to_string();
    } else if let Some(error) = &report.accounting_error {
        report.outcome = "partial".into();
        report.detail =
            format!("content verified, but physical reclaim accounting is incomplete: {error}");
    } else if report.physical_data_bytes_after > report.physical_data_bytes_before {
        report.outcome = "partial".into();
        report.detail = "content verified, but physical data allocation grew; stopping the pass rather than increasing pressure further".into();
    } else {
        report.outcome = "compressed".into();
        report.detail = "content, size and mtime verified; physical data accounting excludes metadata and delayed reuse".into();
    }
    Ok(())
}

fn check_protection(path: &Path, config: &Config, platform: &dyn Platform) -> io::Result<()> {
    repository::check_file(path)?;
    check_control_paths(path, config)?;
    // Construct a fresh registry: a negative ancestor-marker cache from
    // preflight must never hide a marker created before the next chunk.
    let mut registry = protection::ProtectionRegistry::new(Some(&config.scanner.protected_paths))
        .map_err(other)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("file has no parent"))?;
    registry.discover_ancestor_markers(parent).map_err(other)?;
    if registry.is_protected(path) {
        return Err(io::Error::other(
            "protected by marker or configured path rule",
        ));
    }
    if active_lease::path_is_actively_leased(path) {
        return Err(io::Error::other("active or uncertain target lease"));
    }
    let overlaps = protection::find_sacred_overlaps_with_config(
        path,
        &platform.sacred_paths(),
        protection::StowawayScanConfig {
            max_depth: 0,
            ..Default::default()
        },
    )
    .map_err(other)?;
    if !overlaps.is_empty() {
        return Err(io::Error::other("sacred-path catalog overlap"));
    }
    Ok(())
}

// A lazy activity logger can open its destinations only AFTER the first file's
// outcome. Do not rely on the open-fd veto to protect that first input from
// being sbh's own state, configuration, database, log, or recovery evidence.
fn check_control_paths(path: &Path, config: &Config) -> io::Result<()> {
    for protected in [
        &config.paths.config_file,
        &config.paths.state_file,
        &config.paths.sqlite_db,
        &config.paths.jsonl_log,
        &config.update.metadata_cache_file,
        &config.notifications.file.path,
    ] {
        check_control_overlap(path, protected, false)?;
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = config.paths.sqlite_db.as_os_str().to_os_string();
        name.push(suffix);
        check_control_overlap(path, Path::new(&name), false)?;
    }
    check_control_overlap(path, &crate::logger::jsonl::ram_fallback_path(), false)?;
    check_control_overlap(
        path,
        &config
            .paths
            .state_file
            .with_file_name("compression-journal"),
        true,
    )
}

fn check_control_overlap(path: &Path, protected: &Path, subtree: bool) -> io::Result<()> {
    let overlaps = |target: &Path| path == target || (subtree && path.starts_with(target));
    if overlaps(protected) {
        return Err(io::Error::other(
            "sbh control or activity path is not a compression input",
        ));
    }
    match protected.canonicalize() {
        Ok(target) if overlaps(&target) => Err(io::Error::other(
            "sbh control-path alias is not a compression input",
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!(
                "cannot resolve protected sbh control path {}: {error}",
                protected.display()
            ),
        )),
    }
}

/// Refuse a file that anything but `file`, the pass's own descriptor, uses, or
/// that lies in an active build directory.
///
/// The kernel answers the first question for one file at once. A walk over
/// every process took most of a pass on ts2: about 85 of 300 seconds were left
/// for the rewriting (bd-9jqe). It also misses users outside this process
/// namespace, and one process starting meanwhile leaves it incomplete.
fn check_active(
    path: &Path,
    file: &File,
    builds: &mut BuildDirectories,
    platform: &dyn Platform,
) -> io::Result<()> {
    let mut retries = INSPECTION_RETRIES;
    match sbh_btrfs::is_only_user(file) {
        Ok(true) => {}
        Ok(false) => {
            // The walk names the process. Whoever it does not find still
            // counts, unless the file has been closed since.
            check_processes(path, file.as_raw_fd(), &mut retries, platform)?;
            if !matches!(sbh_btrfs::is_only_user(file), Ok(true)) {
                return Err(io::Error::other(
                    "file is in use, but not by a process sbh can see",
                ));
            }
        }
        // No leases here, or not permitted: the walk decides alone.
        Err(_) => check_processes(path, file.as_raw_fd(), &mut retries, platform)?,
    }
    builds.check(path, &mut retries, platform)
}

/// The directories running builds write to, asked for at most once per
/// [`ACTIVE_RECHECK_INTERVAL`] in a pass: the answer covers every file. A
/// build that starts right after it goes unseen for up to two intervals, until
/// a file's next check asks again; what it opens shows at every check.
#[derive(Default)]
struct BuildDirectories(Option<(Instant, Vec<(i32, PathBuf)>)>);

impl BuildDirectories {
    fn check(&mut self, path: &Path, retries: &mut u32, platform: &dyn Platform) -> io::Result<()> {
        let inside =
            |builds: &[(i32, PathBuf)]| builds.iter().any(|(_, root)| path.starts_with(root));
        let in_use = || Inspection::InUse("file is inside an active build directory".into());
        inspect_until_complete(retries, || {
            if let Some((asked, builds)) = &self.0
                && asked.elapsed() < ACTIVE_RECHECK_INTERVAL
            {
                return if inside(builds) {
                    in_use()
                } else {
                    Inspection::Clear
                };
            }
            let asked = Instant::now();
            let (builds, complete) = platform.build_directories_in_use_checked();
            let in_build = inside(&builds);
            if complete {
                self.0 = Some((asked, builds));
            }
            if in_build {
                return in_use();
            }
            Inspection::clear_if(
                complete,
                "active build-directory inspection was incomplete",
                None,
            )
        })
    }
}

/// Walk every process for one that has the file open, executes it or maps it.
fn check_processes(
    path: &Path,
    own_fd: i32,
    retries: &mut u32,
    platform: &dyn Platform,
) -> io::Result<()> {
    inspect_until_complete(retries, || {
        let open = match platform.open_files_under(path) {
            Ok(open) => open,
            Err(error) => return Inspection::Incomplete(error.to_string()),
        };
        // Exempt ONLY this pinned descriptor, not every file owned by this
        // PID. stdout redirected into an input file must still veto
        // compression.
        if let Some(item) = open
            .files
            .iter()
            .find(|item| foreign_reference(item.pid, item.fd, own_fd))
        {
            return Inspection::InUse(format!(
                "file has active open references (pid {})",
                item.pid
            ));
        }
        Inspection::clear_if(
            open.complete,
            "open-file inspection was incomplete",
            open.incomplete_reason.as_deref(),
        )
    })?;
    inspect_until_complete(retries, || {
        let executables = match platform.executables_under(path) {
            Ok(executables) => executables,
            Err(error) => return Inspection::Incomplete(error.to_string()),
        };
        if let Some(process) = executables.processes.first() {
            return Inspection::InUse(format!(
                "file is executing (pid {} {})",
                process.pid, process.name
            ));
        }
        Inspection::clear_if(
            executables.complete,
            "executable inspection was incomplete",
            executables.incomplete_reason.as_deref(),
        )
    })?;
    // A scanner's cached absence verdict cannot admit a rewrite. A fresh
    // query shares only sweep serialization and conservative failure backoff.
    inspect_until_complete(retries, || match platform.mmap_regions_under_fresh(path) {
        Ok(mapped) if mapped.is_empty() => Inspection::Clear,
        Ok(_) => Inspection::InUse("file has active memory mappings".into()),
        Err(error) => Inspection::Incomplete(error.to_string()),
    })
}

/// What one whole-host process query showed about the file.
enum Inspection {
    /// Every process was accounted for and none uses the file.
    Clear,
    /// A process uses the file, whatever else the query missed.
    InUse(String),
    /// Some process could not be accounted for.
    Incomplete(String),
    /// As `Incomplete`, with the process named.
    Unproven(String),
}

impl Inspection {
    fn clear_if(complete: bool, incomplete: &str, reason: Option<&str>) -> Self {
        match (complete, reason) {
            (true, _) => Self::Clear,
            (false, None) => Self::Incomplete(incomplete.into()),
            (false, Some(reason)) => Self::Unproven(format!("{incomplete}: {reason}")),
        }
    }
}

/// Repeat a whole-host process query until it accounts for every process.
///
/// One process starting or exiting mid-query leaves it incomplete: 1 of 30
/// previews of an idle file on ts2 (2026-12-22). A rewrite repeats these
/// queries every few seconds, so at that rate one lasting minutes usually
/// stopped part-way. The queries of one check share `retries`, which bounds
/// its wait. A query that never completes still refuses the file, and one
/// that misses the same named process twice running (another user's, for a
/// caller without root) refuses it at once.
fn inspect_until_complete(
    retries: &mut u32,
    mut query: impl FnMut() -> Inspection,
) -> io::Result<()> {
    let mut last_unproven = None;
    loop {
        let (reason, unproven) = match query() {
            Inspection::Clear => return Ok(()),
            Inspection::InUse(reason) => return Err(io::Error::other(reason)),
            Inspection::Incomplete(reason) => (reason, None),
            Inspection::Unproven(reason) => (reason.clone(), Some(reason)),
        };
        if *retries == 0 || (unproven.is_some() && unproven == last_unproven) {
            return Err(io::Error::other(reason));
        }
        last_unproven = unproven;
        *retries -= 1;
        std::thread::sleep(INSPECTION_RETRY_WAIT);
    }
}

fn foreign_reference(pid: i32, fd: Option<i32>, own_fd: i32) -> bool {
    u32::try_from(pid).ok() != Some(std::process::id()) || fd != Some(own_fd)
}

fn check_headroom(file: &File, reserve: u64) -> io::Result<()> {
    // Query the pinned descriptor, never a path that could now name a different
    // mount. Keep two chunk allocations beyond the operator's minimum reserve.
    let stats = fstatvfs(file).map_err(io::Error::from)?;
    if stats.flags().contains(FsFlags::ST_RDONLY) {
        return Err(io::Error::from_raw_os_error(libc::EROFS));
    }
    let available = stats
        .blocks_available()
        .checked_mul(stats.fragment_size())
        .ok_or_else(|| io::Error::other("filesystem available-byte overflow"))?;
    let needed = reserve
        .checked_add(2 * MAX_CHUNK_BYTES)
        .ok_or_else(|| io::Error::other("rewrite reserve overflow"))?;
    if available < needed {
        return Err(io::Error::other(
            "insufficient free-space reserve for bounded copy-on-write compression",
        ));
    }
    Ok(())
}

fn verify_path(path: &Path, file: &File, expected: FileStamp) -> io::Result<()> {
    if FileStamp::read(file)? != expected {
        return Err(io::Error::other(
            "pinned file changed since its last verified state",
        ));
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.dev() != expected.device
        || metadata.ino() != expected.inode
        || path.canonicalize()? != path
        || fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))? != path
    {
        return Err(io::Error::other(
            "path or ancestor was replaced, renamed, or unlinked",
        ));
    }
    Ok(())
}

/// Shortest gap between two open-file, executable and mapping checks of the
/// file being rewritten.
const ACTIVE_RECHECK_INTERVAL: Duration = Duration::from_secs(5);
/// Repeats one activity check may spend on incomplete process queries, and the
/// wait before each.
const INSPECTION_RETRIES: u32 = 10;
const INSPECTION_RETRY_WAIT: Duration = Duration::from_millis(if cfg!(test) { 1 } else { 500 });

/// Time a started file gets to be hashed, rewritten and hashed again: a minute
/// plus 4 MiB/s (low I/O priority on a loaded disk), at most an hour.
fn file_allowance(size: u64) -> Duration {
    Duration::from_secs(60 + size / (4 * 1024 * 1024)).min(Duration::from_hours(1))
}

fn budget(deadline: Instant) -> io::Result<()> {
    budget_at(deadline, Instant::now())
}

fn budget_at(deadline: Instant, now: Instant) -> io::Result<()> {
    if now >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "compression work budget exhausted",
        ))
    } else {
        Ok(())
    }
}

fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod audit_exit_tests {
    use super::pass_exit_code;

    #[test]
    fn a_later_failure_cannot_hide_an_earlier_successful_mutation() {
        assert_eq!(pass_exit_code(true, true, 0), 4);
        assert_eq!(pass_exit_code(false, true, 0), 2);
        assert_eq!(pass_exit_code(true, false, 0), 0);
        assert_eq!(pass_exit_code(false, false, 0), 0);
        assert_eq!(pass_exit_code(false, false, 1), 4);
    }
}

#[cfg(test)]
mod control_path_tests {
    use super::{Config, Path, check_control_paths, fs};

    fn config(root: &Path) -> Config {
        let mut config = Config::default();
        config.paths.config_file = root.join("config.toml");
        config.paths.state_file = root.join("state.json");
        config.paths.sqlite_db = root.join("activity.sqlite3");
        config.paths.jsonl_log = root.join("activity.jsonl");
        config.update.metadata_cache_file = root.join("update.json");
        config.notifications.file.path = root.join("notifications.jsonl");
        config
    }

    #[test]
    fn control_files_and_database_sidecars_are_protected_before_logging_starts() {
        let temp = tempfile::tempdir().unwrap();
        let config = config(temp.path());
        for name in [
            "config.toml",
            "state.json",
            "activity.sqlite3",
            "activity.jsonl",
            "activity.sqlite3-wal",
            "activity.sqlite3-shm",
            "activity.sqlite3-journal",
            "update.json",
            "notifications.jsonl",
        ] {
            let path = temp.path().join(name);
            fs::write(&path, b"untouched").unwrap();
            assert!(check_control_paths(&path, &config).is_err(), "{name}");
            assert_eq!(fs::read(&path).unwrap(), b"untouched");
        }
        let cold = temp.path().join("ordinary-cold.jsonl");
        fs::write(&cold, b"eligible for other checks").unwrap();
        assert!(check_control_paths(&cold, &config).is_ok());
    }

    #[test]
    fn journal_subtrees_and_configured_aliases_cannot_be_compressed() {
        let temp = tempfile::tempdir().unwrap();
        let mut config = config(temp.path());
        let journal = temp.path().join("compression-journal");
        fs::create_dir(&journal).unwrap();
        let old_run = journal.join("old-run.jsonl");
        fs::write(&old_run, b"durable history").unwrap();
        assert!(check_control_paths(&old_run, &config).is_err());
        let unrelated = temp.path().join("compression-journal-other.jsonl");
        fs::write(&unrelated, b"not inside the journal").unwrap();
        assert!(check_control_paths(&unrelated, &config).is_ok());
        let alias = temp.path().join("log-alias");
        std::os::unix::fs::symlink(&unrelated, &alias).unwrap();
        config.paths.jsonl_log = alias;
        assert!(check_control_paths(&unrelated, &config).is_err());
        assert_eq!(fs::read(&old_run).unwrap(), b"durable history");
    }
}

#[cfg(test)]
mod sandbox_tests {
    use super::*;
    use crate::platform::linux::no_symlinks::{denied_openat2_calls, with_openat2_denied};
    use crate::platform::pal::{FsStats, MockPlatform, MountPoint, PlatformPaths};
    use rustix::io::Errno;
    use std::collections::HashMap;

    #[test]
    fn unavailable_openat2_still_requires_complete_fresh_process_evidence() {
        let temp = crate::tempdir_outside_git();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("cold.bin");
        fs::write(&path, b"preserve this cold file").unwrap();
        filetime::set_file_mtime(&path, filetime::FileTime::from_unix_time(1, 0)).unwrap();
        let stats = FsStats {
            total_bytes: 16 * 1024 * 1024 * 1024,
            free_bytes: 8 * 1024 * 1024 * 1024,
            available_bytes: 8 * 1024 * 1024 * 1024,
            fs_type: "btrfs".into(),
            mount_point: root.clone(),
            is_readonly: false,
        };
        // Reach descriptor admission on any test filesystem. Fresh process
        // evidence must stop execution before the first Btrfs ioctl.
        let platform = MockPlatform::new(
            vec![MountPoint {
                path: root.clone(),
                device: "fixture".into(),
                fs_type: "btrfs".into(),
                is_ram_backed: false,
            }],
            HashMap::from([(root.clone(), stats)]),
            MockPlatform::healthy().memory_info().unwrap(),
            PlatformPaths::default(),
        )
        .with_open_files_complete(false);
        // Somebody has it open, so the kernel does not clear it.
        let _reader = File::open(&path).unwrap();
        let policy = CompressionPolicy {
            min_size_bytes: 1,
            min_age_secs: 3600,
            max_bytes: 1024,
            ..Default::default()
        };
        for denied in [Errno::NOSYS, Errno::PERM] {
            for apply in [false, true] {
                let mut item = CompressionFileReport::new(&path);
                let mut audit = AuditSession::new(root.join("journal"), 1, &policy);
                let mut bytes = 0;
                let mut identities = BTreeSet::new();
                let mut builds = BuildDirectories::default();
                let error = with_openat2_denied(denied, || {
                    let result = process_file(
                        &path,
                        None,
                        &mut item,
                        &policy,
                        CompressionMode {
                            apply,
                            allow_zstd_feature: true,
                            acknowledgement:
                                crate::scanner::compression::ConcurrencyAcknowledgement::Quiescent,
                        },
                        &Config::default(),
                        &platform,
                        &PassControl {
                            deadline: Instant::now() + Duration::from_secs(30),
                            stop: None,
                        },
                        &mut bytes,
                        &mut identities,
                        &mut builds,
                        &mut audit,
                    );
                    assert!(
                        denied_openat2_calls()[0] > 0,
                        "execution must exercise the denied absolute open"
                    );
                    result
                })
                .unwrap_err();
                assert_eq!(
                    error.to_string(),
                    "open-file inspection was incomplete",
                    "{denied:?}, apply={apply}"
                );
                assert!(!item.mutation_attempted);
                assert!(item.sha256_before.is_none());
                assert!(item.operation_id.is_none());
                assert!(audit.path().is_none());
                assert_eq!(bytes, 0);
                assert!(!root.join("journal").exists());
                assert_eq!(fs::read(&path).unwrap(), b"preserve this cold file");
            }
        }
    }
}
