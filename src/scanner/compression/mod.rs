//! Opt-in, lossless compression of explicitly selected cold files (bd-rxq5).
//!
//! This is a separate reclamation action, never a deletion admission override.
//! The operator command is preview-only by default. The daemon runs it only
//! when `[compress] enabled` is set (see `daemon::compress_tier`). Existing
//! marker/config/catalog protection and active-target leases apply even when
//! an operator names a file directly.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::core::config::Config;
use crate::platform::pal::Platform;

pub mod discovery;
pub mod journal;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;

/// Limits for a serial compression pass. Logical input bytes bound rewrite and
/// verification work; they are never reported as physical bytes reclaimed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompressionPolicy {
    /// Smallest admitted logical file length.
    pub min_size_bytes: u64,
    /// Required time since last modification; at least one hour.
    pub min_age_secs: u64,
    /// Maximum number of explicitly supplied files in one pass.
    pub max_files: usize,
    /// Maximum logical input bytes admitted in one pass.
    pub max_bytes: u64,
    /// Cooperative pass deadline, checked between I/O operations.
    pub timeout_secs: u64,
    /// Unprivileged available space retained in addition to rewrite headroom.
    pub min_free_bytes: u64,
}

impl Default for CompressionPolicy {
    fn default() -> Self {
        Self {
            min_size_bytes: 16 * 1024 * 1024,
            min_age_secs: 86_400,
            max_files: 128,
            max_bytes: 8 * 1024 * 1024 * 1024,
            timeout_secs: 300,
            min_free_bytes: 1024 * 1024 * 1024,
        }
    }
}

impl CompressionPolicy {
    /// Reject unbounded or dangerously weak policies before opening any file.
    pub fn validate(&self) -> io::Result<()> {
        if self.min_size_bytes == 0
            || self.min_age_secs < 3600
            || !(1..=4096).contains(&self.max_files)
            || self.max_bytes < self.min_size_bytes
            || !(1..=3600).contains(&self.timeout_secs)
            || self.min_free_bytes < 256 * 1024 * 1024
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "compression requires nonzero size/byte limits, age >= 3600s, 1..4096 files, 1..3600s, and free reserve >= 256 MiB",
            ));
        }
        Ok(())
    }
}

/// Applying requires two explicit acknowledgements, never an implicit default.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompressionMode {
    /// Mutate extents instead of producing a preview.
    pub apply: bool,
    /// Consent to COMPRESS_ZSTD's filesystem-wide compatibility consequence.
    pub allow_zstd_feature: bool,
    /// Who vouches that a rewrite may run while the filesystem is in use.
    pub acknowledgement: ConcurrencyAcknowledgement,
}

/// The second acknowledgement an apply needs, besides the zstd consent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConcurrencyAcknowledgement {
    /// Nobody did: an apply is refused.
    #[default]
    None,
    /// The operator stopped concurrent writers, snapshot and reflink creation
    /// (`--quiescent`). Process scans are observations, not a filesystem-wide
    /// mutation lock.
    Quiescent,
    /// The daemon's `[compress] enabled` opt-in, standing in for quiescence
    /// on a host nobody can quiesce. Content stays protected by the per-file
    /// checks every apply runs anyway: minimum idle age, open/mmap/lease
    /// vetoes, the stamp and scope rechecked between chunks, and a SHA-256
    /// re-read from disk. What the operator accepts by enabling it: a
    /// snapshot or reflink made during a pass keeps the old extents alive,
    /// so those bytes are not freed until it goes.
    Unattended,
}

/// A per-file result. `mutation_attempted` stays true after an ioctl failure:
/// the kernel may have completed some work before returning an error.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionFileReport {
    /// Requested path, resolved to its canonical location after admission.
    /// Lossy UTF-8 is used for display only; execution retains the original
    /// OS pathname. An unusual filename must not prevent a post-mutation report.
    #[serde(serialize_with = "serialize_display_path")]
    pub path: PathBuf,
    /// Stable identifier for the durable pre-mutation intent, if one was prepared.
    #[serde(default)]
    pub operation_id: Option<String>,
    /// eligible, skipped, compressed, partial, or failed.
    pub outcome: String,
    /// Human-readable exclusion, failure, or completion explanation.
    pub detail: String,
    /// Logical length, used only for work budgeting.
    pub logical_bytes: u64,
    /// Unique physical data allocation bytes before mutation.
    pub physical_data_bytes_before: Option<u64>,
    /// Unique physical data allocation bytes after mutation, when measurable.
    pub physical_data_bytes_after: Option<u64>,
    /// Requested logical bytes for successfully completed chunk calls.
    pub processed_bytes: u64,
    /// Whether any mutating ioctl was entered, including a failed call.
    pub mutation_attempted: bool,
    /// SHA-256 before apply; absent in preview.
    pub sha256_before: Option<String>,
    /// SHA-256 after apply; absent if verification could not finish.
    pub sha256_after: Option<String>,
    /// Both hashes and stable device/inode/length/mtime were verified.
    pub content_verified: bool,
    /// Physical allocation evidence, never a prediction based on logical size.
    pub reclaim: Option<CompressionReclaimReport>,
    /// An accounting query failed or ran out of its separate postflight budget.
    pub accounting_error: Option<String>,
}

fn serialize_display_path<S: serde::Serializer>(
    path: &Path,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

impl CompressionFileReport {
    // Only the Linux backend builds reports.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        allow(dead_code)
    )]
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            operation_id: None,
            outcome: "skipped".into(),
            detail: String::new(),
            logical_bytes: 0,
            physical_data_bytes_before: None,
            physical_data_bytes_after: None,
            processed_bytes: 0,
            mutation_attempted: false,
            sha256_before: None,
            sha256_after: None,
            content_verified: false,
            reclaim: None,
            accounting_error: None,
        }
    }
}

/// Referenced savings are not proof that a mount can reuse those bytes yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionReclaimReport {
    /// Reduction in the file's referenced physical data allocation.
    pub referenced_bytes_saved: u64,
    /// Growth, reported separately rather than hidden by a zero savings value.
    pub referenced_bytes_added: u64,
    /// Retired allocations still present in the extent tree.
    pub old_data_bytes_pending: u64,
    /// Retired allocations observed absent from the extent tree.
    pub old_data_bytes_released: u64,
    /// Newly referenced allocations, subtracted from confirmed reclaim.
    pub new_data_bytes_allocated: u64,
    /// Net data-only reclaim confirmed by allocation-tree inspection. Excludes
    /// metadata overhead and is NOT the mount's free-space change.
    pub confirmed_data_bytes_reclaimed: u64,
}

/// Machine-readable pass result, including incomplete work and no-op platforms.
#[derive(Debug, Clone, Serialize)]
pub struct CompressionReport {
    /// Stable schema identifier.
    pub schema: &'static str,
    /// True unless explicit apply was requested.
    pub dry_run: bool,
    /// Native backend availability on this OS/architecture.
    pub supported: bool,
    /// Selected work limits, recorded for reproducibility.
    pub policy: CompressionPolicy,
    /// Private intent/outcome journal for this apply pass; absent for previews
    /// and passes without an eligible file. This path is display-only.
    pub journal_path: Option<String>,
    /// Results for files actually considered; unvisited inputs are counted.
    pub files: Vec<CompressionFileReport>,
    /// Explicit input paths not visited because a budget or safety stop fired.
    pub unvisited_files: usize,
    /// Pass-level stop reason, if any.
    pub stop_reason: Option<String>,
    /// Elapsed time including mandatory postflight verification.
    pub elapsed_ms: u64,
    /// 0: completed/preview/no-op; 2: failure before mutation; 4: partial pass.
    pub exit_code: i32,
}

/// One completed file visit, emitted before considering the next input.
/// References are valid only during the callback; retain owned copies as needed.
#[derive(Debug, Clone, Copy)]
pub struct CompressionObservation<'a> {
    /// The outcome, including skips and failures before mutation.
    pub file: &'a CompressionFileReport,
    /// Pinned journal's display location, if a journal was created.
    pub journal_path: Option<&'a Path>,
    /// True only after this file's outcome append and fsync succeeded.
    /// A prepared intent alone, a skip, or failed auditing never sets this flag.
    pub journal_outcome_recorded: bool,
}

/// A native filesystem refusal, captured before postflight or audit I/O can
/// delay revocation. This is never authority to rewrite or delete more data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompressionRecoveryIncident {
    /// The operation's original path, retained even if its name is replaced.
    pub path: PathBuf,
    /// Device verified before the failed operation; absent before a descriptor
    /// establishes identity. Journal failures name the journal's own device.
    pub device_id: Option<u64>,
    /// Native ENOSPC or EROFS. Namespace-only read-only binds are excluded.
    pub errno: i32,
    /// The native failure's monotonic time, before any observer is invoked.
    pub failed_at: Instant,
}

/// Immediate filesystem-failure observer. It must not perform native I/O:
/// input descriptors and advisory audit locks can still be held when it runs.
pub type CompressionRecoveryObserver = Arc<dyn Fn(&CompressionRecoveryIncident) + Send + Sync>;

/// Native directory identities admitted with a daemon pass's recovery holds.
///
/// The journal writer checks its pinned descriptors before creating entries;
/// a pathname rebound during input hashing cannot substitute another device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionJournalAdmission {
    /// The already-existing state parent, before journal-directory creation.
    pub parent: crate::scanner::walker::FsIdentity,
    /// The existing journal directory, or absence at admission. An absent
    /// directory must be created by this writer on the admitted parent device.
    pub directory: Option<crate::scanner::walker::FsIdentity>,
}

/// Live revocation and native failure publication for an admitted pass.
#[derive(Default)]
pub struct CompressionControl<'a> {
    /// A raised flag prevents the next file or raw range from starting.
    pub stop: Option<&'a AtomicBool>,
    /// Called synchronously before content verification or durable outcome
    /// recording after a native filesystem refusal. Previews never invoke it.
    pub recovery_observer: Option<CompressionRecoveryObserver>,
    /// Optional daemon dependency evidence, checked at the native journal
    /// mutation boundary. Explicit CLI passes retain their existing checks.
    pub journal_admission: Option<CompressionJournalAdmission>,
}

/// Run on explicitly selected regular files.
///
/// No recursive scan, deletion, truncation, service changes, or persistent
/// policy changes are performed.
/// Each input needs a fresh admission; a preview is never execution authority.
/// Apply requires an fsynced intent journal beside the configured state file;
/// failure to record intent refuses mutation, and failed outcome recording
/// stops further work. The state file's parent must already exist.
pub fn run(
    paths: &[PathBuf],
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
) -> io::Result<CompressionReport> {
    run_observed(paths, policy, mode, config, platform, &mut |_| {})
}

/// Execute the same pass with per-file observations for activity logging.
///
/// Observers run after postflight and the outcome-journal write attempt, never
/// in place of a safety check or durable intent. They receive immutable evidence
/// and cannot authorize further mutations. Keep callbacks nonblocking; their
/// time counts against the cooperative pass deadline. Invalid requests and
/// unsupported platforms do not invoke the observer.
pub fn run_observed(
    paths: &[PathBuf],
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    observer: &mut dyn FnMut(CompressionObservation<'_>),
) -> io::Result<CompressionReport> {
    run_checked(
        paths,
        None,
        policy,
        mode,
        config,
        platform,
        CompressionControl::default(),
        observer,
    )
}

/// Execute the same pass on the files a [`discovery::discover`] walk selected.
///
/// Every executor check still runs. In addition, each file must be unchanged
/// since discovery and still lie beneath its pinned, unreplaced root without
/// new Git ancestry; this is rechecked before the rewrite and between chunks.
/// The selection narrows what may be rewritten and never authorizes more.
///
/// `stop`, once raised, ends the pass before the next file and a started
/// file before its next chunk (the daemon raises it when its policy no longer
/// allows changes); a later pass picks up the raw remainder of a file it
/// left part-compressed.
pub fn run_discovered(
    selection: &discovery::Selection,
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    stop: Option<&AtomicBool>,
    observer: &mut dyn FnMut(CompressionObservation<'_>),
) -> io::Result<CompressionReport> {
    run_discovered_controlled(
        selection,
        policy,
        mode,
        config,
        platform,
        CompressionControl {
            stop,
            recovery_observer: None,
            journal_admission: None,
        },
        observer,
    )
}

/// Execute discovered work with immediate native filesystem-failure reporting.
///
/// All discovery, admission, and durable-intent rules of [`run_discovered`]
/// still apply. The recovery observer may withdraw concurrent workers' live
/// permission; mandatory content verification and truthful outcome recording
/// still run for a file whose rewrite has already started.
pub fn run_discovered_controlled(
    selection: &discovery::Selection,
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    control: CompressionControl<'_>,
    observer: &mut dyn FnMut(CompressionObservation<'_>),
) -> io::Result<CompressionReport> {
    let paths = selection.paths();
    run_checked(
        &paths,
        Some(selection),
        policy,
        mode,
        config,
        platform,
        control,
        observer,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_checked(
    paths: &[PathBuf],
    selection: Option<&discovery::Selection>,
    policy: &CompressionPolicy,
    mode: CompressionMode,
    config: &Config,
    platform: &dyn Platform,
    control: CompressionControl<'_>,
    observer: &mut dyn FnMut(CompressionObservation<'_>),
) -> io::Result<CompressionReport> {
    policy.validate()?;
    if paths.is_empty() || paths.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "supply 1..4096 explicit file paths",
        ));
    }
    if mode.apply
        && (!mode.allow_zstd_feature || mode.acknowledgement == ConcurrencyAcknowledgement::None)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "apply requires --allow-zstd-feature and --quiescent (or the daemon's [compress] opt-in); stop concurrent writers, snapshots and reflinks first",
        ));
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        linux::run(
            paths, selection, policy, mode, config, platform, control, observer,
        )
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (selection, config, platform, control, observer);
        Ok(CompressionReport {
            schema: "sbh.compression.v1",
            dry_run: !mode.apply,
            supported: false,
            policy: policy.clone(),
            journal_path: None,
            files: Vec::new(),
            unvisited_files: paths.len(),
            stop_reason: Some("compression is supported only on Linux x86-64/AArch64 Btrfs".into()),
            elapsed_ms: 0,
            exit_code: 0,
        })
    }
}

#[cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn already_compressed(path: &Path) -> bool {
    let Some(suffix) = path.extension().and_then(|value| value.to_str()) else {
        return false;
    };
    [
        "gz", "zst", "xz", "bz2", "zip", "7z", "rar", "br", "lz4", "lzma", "png", "jpg", "jpeg",
        "webp", "avif", "heic", "mp3", "mp4", "mkv", "ogg", "flac", "woff", "woff2", "pdf",
    ]
    .iter()
    .any(|excluded| suffix.eq_ignore_ascii_case(excluded))
}

#[cfg_attr(
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )),
    allow(dead_code)
)]
fn cold_enough(modified: std::time::SystemTime, now: std::time::SystemTime, minimum: u64) -> bool {
    now.duration_since(modified)
        .is_ok_and(|age| age >= Duration::from_secs(minimum))
}

#[cfg(any(
    test,
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod native_recovery {
    use std::fs::File;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use super::{CompressionRecoveryIncident, CompressionRecoveryObserver};

    /// Identity belongs to the descriptor used by the failing operation, not
    /// a pathname resolved after failure or the artifact being audited.
    pub(super) struct RecoverySurface {
        path: PathBuf,
        device_id: Option<u64>,
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        mount_id: Option<u64>,
    }

    impl RecoverySurface {
        pub(super) fn unknown(path: &Path) -> Self {
            Self {
                path: path.to_path_buf(),
                device_id: None,
                mount_id: None,
            }
        }

        pub(super) fn child(&self, path: &Path) -> Self {
            Self {
                path: path.to_path_buf(),
                device_id: self.device_id,
                mount_id: self.mount_id,
            }
        }

        pub(super) fn path(&self) -> &Path {
            &self.path
        }

        fn namespace_read_only(&self) -> bool {
            #[cfg(target_os = "linux")]
            if let Some(mount_id) = self.mount_id {
                return std::fs::read_to_string("/proc/thread-self/mountinfo")
                    .ok()
                    .and_then(|table| namespace_read_only_in(&table, mount_id))
                    .unwrap_or(false);
            }
            // The path may have moved to another mount since descriptor
            // admission. Missing pinned mount identity is uncertainty, not a
            // reason to borrow the replacement's namespace exemption.
            if self.device_id.is_some() {
                return false;
            }
            crate::scanner::deletion::read_only_is_mount_local(&self.path)
        }
    }

    #[derive(Default)]
    pub(super) struct NativeRecovery {
        observer: Option<CompressionRecoveryObserver>,
        failed: AtomicBool,
    }

    impl NativeRecovery {
        pub(super) fn new(observer: Option<CompressionRecoveryObserver>) -> Self {
            Self {
                observer,
                failed: AtomicBool::new(false),
            }
        }

        pub(super) fn failed(&self) -> bool {
            self.failed.load(Ordering::Acquire)
        }

        /// The device was read before mutation. Mount identity is needed only
        /// for live observers; capturing it now avoids following a replacement
        /// path while deciding whether a later EROFS is namespace-only.
        pub(super) fn pinned(&self, path: &Path, file: &File, device_id: u64) -> RecoverySurface {
            #[cfg(target_os = "linux")]
            let mount_id = self.observer.as_ref().and_then(|_| {
                use std::os::fd::AsFd;
                crate::platform::linux::no_symlinks::mount_id(file.as_fd()).ok()
            });
            #[cfg(not(target_os = "linux"))]
            let mount_id = {
                let _ = (self, file);
                None
            };
            RecoverySurface {
                path: path.to_path_buf(),
                device_id: Some(device_id),
                mount_id,
            }
        }

        /// Observe each native boundary once. Callers propagate the original
        /// error afterward, without publishing it again at a later timestamp.
        pub(super) fn observe<T>(
            &self,
            surface: &RecoverySurface,
            operation: &'static str,
            execute: impl FnOnce() -> io::Result<T>,
        ) -> io::Result<T> {
            #[cfg(test)]
            let result = faults::before(operation, &surface.path).and_then(|()| execute());
            #[cfg(not(test))]
            let result = {
                let _ = operation;
                execute()
            };
            if let Err(error) = &result {
                let failed_at = Instant::now();
                if let Some(errno) = error.raw_os_error()
                    && matches!(errno, libc::ENOSPC | libc::EROFS)
                    && !(errno == libc::EROFS && surface.namespace_read_only())
                {
                    self.failed.store(true, Ordering::Release);
                    if let Some(observer) = &self.observer {
                        observer(&CompressionRecoveryIncident {
                            path: surface.path.clone(),
                            device_id: surface.device_id,
                            errno,
                            failed_at,
                        });
                    }
                }
            }
            result
        }
    }

    /// Match the pinned mount, including covered aliases. A path lookup after
    /// mutation cannot establish which namespace view the descriptor used.
    #[cfg(any(test, target_os = "linux"))]
    fn namespace_read_only_in(mountinfo: &str, wanted_id: u64) -> Option<bool> {
        let read_only = |options: &str| {
            let ro = options.split(',').any(|option| option == "ro");
            let rw = options.split(',').any(|option| option == "rw");
            (ro != rw).then_some(ro)
        };
        let mut found = None;
        for line in mountinfo.lines().filter(|line| !line.trim().is_empty()) {
            let (mount, filesystem) = line.split_once(" - ")?;
            let mut fields = mount.split_whitespace();
            let id = fields.next()?.parse::<u64>().ok()?;
            let mount_ro = read_only(fields.nth(4)?)?;
            let filesystem_ro = read_only(filesystem.split_whitespace().nth(2)?)?;
            if id == wanted_id && found.replace(mount_ro && !filesystem_ro).is_some() {
                return None;
            }
        }
        found
    }

    #[cfg(test)]
    pub(super) mod faults {
        use std::cell::RefCell;

        use super::*;

        struct Fault {
            operation: &'static str,
            path: PathBuf,
            action: Action,
        }

        enum Action {
            Error(i32),
            Before(Box<dyn FnOnce()>),
        }

        thread_local! {
            static NEXT: RefCell<Option<Fault>> = const { RefCell::new(None) };
        }

        pub(in crate::scanner::compression) fn with_error<T>(
            operation: &'static str,
            path: &Path,
            errno: i32,
            run: impl FnOnce() -> T,
        ) -> T {
            with_action(operation, path, Action::Error(errno), run)
        }

        pub(in crate::scanner::compression) fn with_before<T>(
            operation: &'static str,
            path: &Path,
            before: impl FnOnce() + 'static,
            run: impl FnOnce() -> T,
        ) -> T {
            with_action(operation, path, Action::Before(Box::new(before)), run)
        }

        fn with_action<T>(
            operation: &'static str,
            path: &Path,
            action: Action,
            run: impl FnOnce() -> T,
        ) -> T {
            struct Restore(Option<Fault>);
            impl Drop for Restore {
                fn drop(&mut self) {
                    NEXT.with(|next| *next.borrow_mut() = self.0.take());
                }
            }
            let _restore = Restore(NEXT.with(|next| {
                next.replace(Some(Fault {
                    operation,
                    path: path.to_path_buf(),
                    action,
                }))
            }));
            run()
        }

        pub(super) fn before(operation: &str, path: &Path) -> io::Result<()> {
            let action = NEXT.with(|next| {
                let mut next = next.borrow_mut();
                if next
                    .as_ref()
                    .is_some_and(|fault| fault.operation == operation && fault.path == path)
                {
                    return next.take().map(|fault| fault.action);
                }
                None
            });
            match action {
                Some(Action::Error(errno)) => Err(io::Error::from_raw_os_error(errno)),
                Some(Action::Before(before)) => {
                    before();
                    Ok(())
                }
                None => Ok(()),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        #[cfg(target_os = "linux")]
        use std::sync::{Arc, Mutex};

        use super::*;

        #[test]
        fn namespace_exemption_follows_the_exact_pinned_mount() {
            let table = "10 0 8:1 / / rw - ext4 /dev/root rw\n\
                         11 10 8:1 / /alias ro - ext4 /dev/root rw\n\
                         12 10 8:2 / /failed ro - btrfs /dev/data ro\n\
                         13 10 8:3 / /alias rw - btrfs /dev/other rw\n";
            assert_eq!(namespace_read_only_in(table, 10), Some(false));
            assert_eq!(namespace_read_only_in(table, 11), Some(true));
            assert_eq!(namespace_read_only_in(table, 12), Some(false));
            assert_eq!(namespace_read_only_in(table, 13), Some(false));
            assert_eq!(namespace_read_only_in(table, 99), None);
            assert_eq!(
                namespace_read_only_in(&(table.to_owned() + table), 11),
                None
            );
            assert_eq!(
                namespace_read_only_in("11 10 8:1 / /alias ro,rw - ext4 /dev/root rw\n", 11),
                None
            );
        }

        #[cfg(target_os = "linux")]
        fn namespace_read_only_path() -> Option<PathBuf> {
            let table = std::fs::read_to_string("/proc/thread-self/mountinfo").ok()?;
            table.lines().find_map(|line| {
                let mut fields = line.split_whitespace();
                let mount_id = fields.next()?.parse().ok()?;
                let path =
                    PathBuf::from(crate::relocate::survey::unescape_mountinfo(fields.nth(3)?));
                (namespace_read_only_in(&table, mount_id) == Some(true)
                    && crate::scanner::deletion::read_only_is_mount_local(&path))
                .then_some(path)
            })
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn pinned_failures_keep_their_device_and_time_when_an_observer_rebinds_the_name() {
            use std::os::unix::fs::{MetadataExt, symlink};

            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join("input");
            let retained = temp.path().join("retained");
            std::fs::write(&path, b"original bytes").unwrap();
            let file = File::open(&path).unwrap();
            let device = file.metadata().unwrap().dev();
            let replacement = namespace_read_only_path().unwrap_or_else(|| PathBuf::from("/proc"));
            let incidents = Arc::new(Mutex::new(Vec::new()));
            let published = Arc::clone(&incidents);
            let moved_path = path.clone();
            let retained_path = retained.clone();
            let recovery = NativeRecovery::new(Some(Arc::new(move |incident| {
                let mut events = published.lock().unwrap();
                events.push((incident.clone(), Instant::now()));
                if events.len() == 1 {
                    // Deliberately replace the display name from the callback
                    // to test that later descriptor failures cannot borrow
                    // the replacement's device or namespace-only RO flags.
                    std::fs::rename(&moved_path, &retained_path).unwrap();
                    symlink(&replacement, &moved_path).unwrap();
                }
            })));
            let surface = recovery.pinned(&path, &file, device);
            let before = Instant::now();
            for errno in [libc::ENOSPC, libc::EROFS] {
                let result: io::Result<()> = recovery.observe(&surface, "range", || {
                    Err(io::Error::from_raw_os_error(errno))
                });
                assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
            }
            let events = incidents.lock().unwrap();
            assert_eq!(events.len(), 2);
            for (event, observed_at) in events.iter() {
                assert_eq!(event.path, path);
                assert_eq!(event.device_id, Some(device));
                assert!(event.failed_at >= before && event.failed_at <= *observed_at);
            }
            assert_eq!(events[0].0.errno, libc::ENOSPC);
            assert_eq!(events[1].0.errno, libc::EROFS);
            assert!(events[0].0.failed_at <= events[1].0.failed_at);
            drop(events);
            assert!(recovery.failed());
            assert_eq!(std::fs::read(retained).unwrap(), b"original bytes");
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn missing_pinned_mount_identity_never_borrows_a_pathname_exemption() {
            let path = namespace_read_only_path().unwrap_or_else(|| PathBuf::from("/sys"));
            let surface = RecoverySurface {
                path,
                device_id: Some(71),
                mount_id: None,
            };
            assert!(!surface.namespace_read_only());
            let published = Arc::new(AtomicBool::new(false));
            let observed = Arc::clone(&published);
            let recovery = NativeRecovery::new(Some(Arc::new(move |incident| {
                assert_eq!(incident.device_id, Some(71));
                assert_eq!(incident.errno, libc::EROFS);
                observed.store(true, Ordering::Release);
            })));
            let result: io::Result<()> = recovery.observe(&surface, "range", || {
                Err(io::Error::from_raw_os_error(libc::EROFS))
            });
            assert_eq!(result.unwrap_err().raw_os_error(), Some(libc::EROFS));
            assert!(published.load(Ordering::Acquire));
        }
    }
}

#[cfg(test)]
mod tests;
