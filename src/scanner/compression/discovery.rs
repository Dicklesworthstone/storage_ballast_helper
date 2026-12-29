//! Bounded, descriptor-relative discovery of cold compression candidates.
//!
//! A selection is an observation, not mutation authority. It retains native
//! paths, file stamps and pinned root descriptors for execution revalidation.
//! Discovery never follows directory symlinks or crosses descendant mounts.

use std::io;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use super::CompressionPolicy;
use crate::core::config::Config;
use crate::platform::pal::Platform;

/// Traversal limits, independent of the compression rewrite budget.
#[derive(Debug, Clone)]
pub struct DiscoveryLimits {
    /// Maximum directory depth below an explicit root (0 scans its files only).
    pub max_depth: usize,
    /// Maximum directory entries enumerated, including excluded entries.
    pub max_entries: usize,
    /// Maximum directories enumerated.
    pub max_directories: usize,
    /// Cooperative discovery deadline; a blocking filesystem call can exceed it.
    pub timeout_secs: u64,
    /// Resume strictly after this native absolute pathname in sorted traversal.
    /// This is a skip hint, never permission to bypass fresh admission.
    pub after: Option<PathBuf>,
}

impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_entries: 100_000,
            max_directories: 4096,
            timeout_secs: 30,
            after: None,
        }
    }
}

impl DiscoveryLimits {
    /// Reject unbounded input before opening any root.
    pub fn validate(&self) -> io::Result<()> {
        if self.max_depth > 64
            || !(1..=1_000_000).contains(&self.max_entries)
            || !(1..=8192).contains(&self.max_directories)
            || !(1..=60).contains(&self.timeout_secs)
        {
            return Err(invalid(
                "discovery requires depth <= 64, 1..1000000 entries, 1..8192 directories and 1..60 seconds",
            ));
        }
        if let Some(path) = &self.after {
            validate_absolute(path)?;
        }
        Ok(())
    }
}

/// Bounded discovery diagnostics. Paths are display-only; the continuation
/// token separately preserves their exact native bytes.
#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryReport {
    /// Native discovery is available only with the Linux compression backend.
    pub supported: bool,
    /// Canonical explicit roots, sorted and with overlapping subroots removed.
    pub roots: Vec<String>,
    /// Directory entries actually enumerated, including filtered entries.
    pub entries_examined: usize,
    /// Directories actually enumerated.
    pub directories_opened: usize,
    /// Files selected by metadata; live backend checks still apply to each one.
    pub selected_files: usize,
    /// Selected logical input bytes, not a reclaim estimate.
    pub selected_bytes: u64,
    /// Cheap exclusions, grouped by reason without retaining every filename.
    pub skipped: std::collections::BTreeMap<String, usize>,
    /// False on any budget stop or incomplete read. Never a snapshot guarantee.
    pub complete: bool,
    /// Why discovery did not examine all requested work. An unreadable entry
    /// leaves the report incomplete while independent siblings are still visited.
    pub stop_reason: Option<String>,
    /// Native bytes, as lowercase hex, of the path a stopped walk resumes
    /// after: the last selected file when the file limit stopped it, else the
    /// last path visited to completion when a byte, directory, entry or time
    /// budget stopped it. Unreadable entries are excluded for this traversal
    /// and retried when the next full traversal starts.
    /// Absent when the walk completed or stopped before visiting anything.
    /// Pass to `--after-hex` to resume.
    pub resume_after_hex: Option<String>,
}

/// Private selection evidence, retained until execution finishes.
#[derive(Debug)]
pub struct Selection {
    report: DiscoveryReport,
    /// All scheduled paths were visited or conservatively excluded. This can
    /// be true despite observation failures, unlike `report.complete`.
    traversal_exhausted: bool,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    native: native::Evidence,
}

impl Selection {
    /// Traversal accounting, including incomplete discovery.
    #[must_use]
    pub fn report(&self) -> &DiscoveryReport {
        &self.report
    }

    /// Whether a continuation has reached the end of this traversal. An
    /// unreadable entry must not prevent the next cycle from revisiting an
    /// earlier subtree, while a budget stop must retain its current position.
    pub(crate) fn traversal_exhausted(&self) -> bool {
        self.traversal_exhausted
    }

    /// Native paths in deterministic order. These are not an authorization token.
    #[must_use]
    pub fn paths(&self) -> Vec<PathBuf> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            self.native.files.keys().cloned().collect()
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            Vec::new()
        }
    }

    /// Bind a daemon selection to the directory whose filesystem pressure
    /// admitted the pass. Discovery pins its own root after the admission
    /// probe; a replacement or remount between them must not inherit that
    /// earlier filesystem's authority. Explicit CLI selection needs no such
    /// background-pressure authorization.
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        allow(clippy::unused_self)
    )]
    pub(crate) fn validate_root_identity(
        &self,
        path: &Path,
        expected: crate::scanner::walker::FsIdentity,
    ) -> io::Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use std::os::unix::fs::MetadataExt as _;

            let root = self
                .native
                .roots
                .iter()
                .find(|root| root.path == path)
                .ok_or_else(|| invalid("admitted root is absent from compression discovery"))?;
            let pinned = root.file.file().metadata()?;
            let current = native::open_root(path)?.metadata()?;
            if expected.kind != crate::scanner::walker::FsEntryKind::Directory
                || !pinned.is_dir()
                || pinned.dev() != expected.device_id
                || pinned.ino() != expected.inode
                || current.dev() != expected.device_id
                || current.ino() != expected.inode
            {
                return Err(io::Error::other(
                    "compression root changed after pressure admission",
                ));
            }
            Ok(())
        }
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            let _ = (path, expected);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native compression discovery is unavailable on this target",
            ))
        }
    }

    /// Recheck both the discovered file and its original root. An old selection
    /// cannot silently admit a replacement or a renamed root.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn validate_file(&self, path: &Path, stamp: sbh_btrfs::FileStamp) -> io::Result<()> {
        let candidate = self
            .native
            .files
            .get(path)
            .ok_or_else(|| invalid("file was not observed in this selection"))?;
        if candidate.stamp != stamp {
            return Err(io::Error::other("file changed after compression discovery"));
        }
        self.validate_scope(path)
    }

    /// Recheck root confinement and Git exclusion between chunks without comparing
    /// the original ctime: completed defrag can legitimately change file ctime.
    /// This does not replace the executor's other live protection checks.
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub fn validate_scope(&self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        let candidate = self
            .native
            .files
            .get(path)
            .ok_or_else(|| invalid("file was not observed in this selection"))?;
        let root = &self.native.roots[candidate.root];
        if !path.starts_with(&root.path) || path.canonicalize()? != path {
            return Err(io::Error::other(
                "discovered path escaped its original root",
            ));
        }
        let current = native::open_root(&root.path)?;
        let current = current.metadata()?;
        let pinned = root.file.file().metadata()?;
        if current.dev() != pinned.dev() || current.ino() != pinned.ino() {
            return Err(io::Error::other("compression discovery root was replaced"));
        }
        super::linux::repository::check_file(path)?;
        Ok(())
    }
}

/// Decode a continuation token without converting native filenames to UTF-8.
/// Tokens select no files by themselves and must still lie below an explicit root.
pub fn continuation_path(hex: &str) -> io::Result<PathBuf> {
    if hex.is_empty() || hex.len() > 32_768 || !hex.len().is_multiple_of(2) {
        return Err(invalid("invalid discovery continuation length"));
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let digit = |byte: u8| -> io::Result<u8> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                b'A'..=b'F' => Ok(byte - b'A' + 10),
                _ => Err(invalid("non-hex discovery continuation")),
            }
        };
        bytes.push(digit(pair[0])? * 16 + digit(pair[1])?);
    }
    if bytes.contains(&0) {
        return Err(invalid("NUL in discovery continuation"));
    }
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStringExt as _;
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    };
    #[cfg(not(unix))]
    let path = PathBuf::from(String::from_utf8(bytes).map_err(|_| invalid("invalid path bytes"))?);
    validate_absolute(&path)?;
    Ok(path)
}

fn validate_absolute(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(invalid(
            "discovery continuation must be an absolute path without traversal",
        ));
    }
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Discover beneath 1..32 explicit directories without writing files.
///
/// File count and logical-byte admission use `policy`; directory work has its
/// own limits. A partial enumeration is reported as partial, not empty/success.
/// Application protection is checked while walking and must be checked again
/// by the existing compression executor immediately before mutation.
pub fn discover(
    roots: &[PathBuf],
    policy: &CompressionPolicy,
    limits: &DiscoveryLimits,
    config: &Config,
    platform: &dyn Platform,
) -> io::Result<Selection> {
    discover_with_budget(roots, policy, limits, config, platform, policy.max_bytes)
}

/// Limit this selection's share of a larger pass without changing which files
/// can fit a fresh pass. A file above this allowance remains unvisited work.
pub(crate) fn discover_with_budget(
    roots: &[PathBuf],
    policy: &CompressionPolicy,
    limits: &DiscoveryLimits,
    config: &Config,
    platform: &dyn Platform,
    selection_bytes: u64,
) -> io::Result<Selection> {
    policy.validate()?;
    limits.validate()?;
    if roots.is_empty() || roots.len() > 32 {
        return Err(invalid("supply 1..32 explicit compression discovery roots"));
    }
    if selection_bytes == 0 || selection_bytes > policy.max_bytes {
        return Err(invalid(
            "selection byte allowance must fit the full pass budget",
        ));
    }
    let report = DiscoveryReport {
        supported: cfg!(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        roots: Vec::new(),
        entries_examined: 0,
        directories_opened: 0,
        selected_files: 0,
        selected_bytes: 0,
        skipped: std::collections::BTreeMap::new(),
        complete: true,
        stop_reason: None,
        resume_after_hex: None,
    };
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        native::discover(
            roots,
            policy,
            limits,
            config,
            platform,
            report,
            selection_bytes,
        )
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        let _ = (config, platform);
        let mut report = report;
        report.stop_reason =
            Some("native compression discovery is unavailable on this target".into());
        Ok(Selection {
            report,
            traversal_exhausted: false,
        })
    }
}

/// Use the same canonical, non-overlapping roots for continuation ownership
/// and native discovery. Native discovery still pins and rechecks each root.
pub(crate) fn canonical_roots(roots: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut canonical = std::collections::BTreeSet::new();
    for path in roots {
        let metadata = std::fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(invalid(
                "discovery roots must be real directories, not symlinks or files",
            ));
        }
        let resolved = path.canonicalize()?;
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            use std::os::unix::fs::MetadataExt as _;
            let pinned = native::open_root(&resolved)?.metadata()?;
            if pinned.dev() != metadata.dev() || pinned.ino() != metadata.ino() {
                return Err(io::Error::other("discovery root changed during resolution"));
            }
        }
        canonical.insert(resolved);
    }
    let mut result: Vec<PathBuf> = Vec::new();
    for path in canonical {
        if !result.iter().any(|root| path.starts_with(root)) {
            result.push(path);
        }
    }
    Ok(result)
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod native {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::{self, File};
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant, SystemTime};

    use rustix::fs::OFlags;
    use sbh_btrfs::FileStamp;

    #[allow(clippy::wildcard_imports)] // the parent module's discovery types
    use super::*;
    use crate::platform::linux::no_symlinks::{BeneathDirectory, open_without_symlinks};
    use crate::scanner::compression::linux::repository;
    use crate::scanner::{active_lease, protection};

    #[derive(Debug)]
    pub(super) struct Root {
        pub path: PathBuf,
        pub file: BeneathDirectory,
    }

    #[derive(Debug)]
    pub(super) struct Candidate {
        pub stamp: FileStamp,
        pub root: usize,
    }

    #[derive(Debug, Default)]
    pub(super) struct Evidence {
        pub roots: Vec<Root>,
        pub files: BTreeMap<PathBuf, Candidate>,
    }

    pub(super) fn open_root(path: &Path) -> io::Result<File> {
        Ok(File::from(open_without_symlinks(
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        )?))
    }

    struct Task {
        root: usize,
        relative: PathBuf,
        depth: usize,
    }

    /// A work limit pauses the ordered traversal; an observation failure only
    /// excludes the affected entry. Treating both as a pause would retry one
    /// inaccessible directory forever and starve every later sibling.
    enum VisitError {
        Budget(io::Error),
        Observation(io::Error),
    }

    impl From<io::Error> for VisitError {
        fn from(error: io::Error) -> Self {
            Self::Observation(error)
        }
    }

    fn check_deadline(deadline: Instant) -> io::Result<()> {
        if Instant::now() >= deadline {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "discovery deadline exhausted",
            ))
        } else {
            Ok(())
        }
    }

    struct Walker<'a> {
        policy: &'a CompressionPolicy,
        selection_bytes: u64,
        limits: &'a DiscoveryLimits,
        deadline: Instant,
        now: SystemTime,
        registry: protection::ProtectionRegistry,
        sacred: Vec<crate::platform::types::SacredPath>,
        selection: Selection,
        pending: Vec<Task>,
        identities: BTreeSet<(u64, u64)>,
        /// The last path visited to completion. The walk is depth-first in
        /// sorted order, so everything sorted before it is done, and a
        /// stopped run resumes after it.
        last_visited: Option<PathBuf>,
    }

    impl Walker<'_> {
        fn skip(&mut self, reason: &str) {
            *self
                .selection
                .report
                .skipped
                .entry(reason.into())
                .or_default() += 1;
        }

        fn budget(&self) -> Result<(), VisitError> {
            check_deadline(self.deadline).map_err(VisitError::Budget)
        }

        fn protected(&mut self, path: &Path, directory: bool) -> io::Result<bool> {
            let parent = if directory {
                path
            } else {
                path.parent()
                    .ok_or_else(|| invalid("candidate has no parent"))?
            };
            self.registry
                .discover_ancestor_markers(parent)
                .map_err(other)?;
            if self.registry.is_protected(path) || active_lease::path_is_actively_leased(path) {
                return Ok(true);
            }
            Ok(!protection::find_sacred_overlaps_with_config(
                path,
                &self.sacred,
                protection::StowawayScanConfig {
                    max_depth: 0,
                    ..Default::default()
                },
            )
            .map_err(other)?
            .is_empty())
        }

        /// What a file's own metadata rules out. `None` admits nothing: the Git,
        /// protection, lease and extent checks follow.
        fn metadata_exclusion(
            &self,
            path: &Path,
            file: &File,
            metadata: &fs::Metadata,
        ) -> io::Result<Option<&'static str>> {
            if self
                .limits
                .after
                .as_deref()
                .is_some_and(|after| path <= after)
            {
                return Ok(Some("before_cursor"));
            }
            let stamp = FileStamp::read(file)?;
            Ok(if stamp.links != 1 {
                Some("hard_linked_or_unlinked")
            } else if stamp.size < self.policy.min_size_bytes {
                Some("below_minimum_size")
            } else if !super::super::cold_enough(
                metadata.modified()?,
                self.now,
                self.policy.min_age_secs,
            ) {
                Some("young_or_future_timestamp")
            } else if super::super::already_compressed(path) {
                Some("compressed_suffix")
            } else if stamp.size > self.policy.max_bytes {
                // This file cannot fit even an empty pass. Skipping it is
                // necessary for a continuation to reach its smaller siblings.
                Some("exceeds_full_byte_budget")
            } else {
                None
            })
        }

        #[allow(clippy::too_many_lines)] // one directory step, in order
        fn visit(&mut self, task: &Task) -> Result<(), VisitError> {
            self.budget()?;
            let root = &self.selection.native.roots[task.root];
            let path = root.path.join(&task.relative);
            // Skip whole earlier subtrees, but descend into ancestors of the
            // cursor. No filesystem query or mutation is authorized by it.
            if self
                .limits
                .after
                .as_ref()
                .is_some_and(|after| path <= *after && !after.starts_with(&path))
            {
                self.skip("before_cursor");
                return Ok(());
            }
            let relative = if task.relative.as_os_str().is_empty() {
                Path::new(".")
            } else {
                &task.relative
            };
            let opened = root.file.open_checked(
                relative,
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                || check_deadline(self.deadline),
            );
            // A resolver deadline is a work-budget pause, not an unreadable
            // entry. Keep this path unvisited so a continuation retries it.
            self.budget()?;
            let file = match opened {
                Ok(fd) => File::from(fd),
                Err(error) if matches!(error.raw_os_error(), Some(libc::ELOOP | libc::EXDEV)) => {
                    self.skip("symlink_or_mount_boundary");
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            };
            let metadata = file.metadata()?;
            if metadata.file_type().is_symlink() || (!metadata.is_dir() && !metadata.is_file()) {
                self.skip("symlink_or_special_file");
                return Ok(());
            }
            // The checks below look at every folder above the entry. Most files
            // are too small, too young or already behind the cursor, which
            // their own metadata shows for nothing.
            if metadata.is_file()
                && let Some(reason) = self.metadata_exclusion(&path, &file, &metadata)?
            {
                self.skip(reason);
                return Ok(());
            }
            // Use the same fresh Git ancestry veto as explicit-file execution.
            // Prune repositories before enumeration, even with a shallow budget
            // or an explicit root that starts inside the worktree/admin tree.
            let directory = if metadata.is_dir() {
                path.as_path()
            } else {
                path.parent()
                    .ok_or_else(|| invalid("candidate has no parent"))?
            };
            if path.file_name().is_some_and(|name| name == ".git")
                || repository::directory_exclusion(directory)?.is_some()
            {
                self.skip("git_repository");
                return Ok(());
            }
            self.budget()?;
            if self.protected(&path, metadata.is_dir())? {
                self.skip("protected_or_leased");
                return Ok(());
            }
            if metadata.is_dir() {
                // Skipped, not a stop: a stop here would recur at the same
                // directory on every resumed run and wedge the walk.
                if task.depth > self.limits.max_depth {
                    self.selection.report.complete = false;
                    self.skip("depth_limit");
                    return Ok(());
                }
                if self.selection.report.directories_opened >= self.limits.max_directories {
                    return Err(VisitError::Budget(io::Error::other(
                        "discovery directory budget exhausted",
                    )));
                }
                self.selection.report.directories_opened += 1;
                // Enumerate the pinned inode, not a pathname that could now
                // name a symlink. Children are reopened beneath the pinned root.
                let entries = fs::read_dir(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
                let mut names = Vec::new();
                for entry in entries {
                    self.budget()?;
                    if self.selection.report.entries_examined >= self.limits.max_entries {
                        return Err(VisitError::Budget(io::Error::other(
                            "discovery entry budget exhausted",
                        )));
                    }
                    self.selection.report.entries_examined += 1;
                    names.push(entry?.file_name());
                }
                names.sort();
                // Only enqueue after the WHOLE directory was read and sorted.
                // A truncated read cannot invent a complete ordered prefix.
                for name in names.into_iter().rev() {
                    self.pending.push(Task {
                        root: task.root,
                        relative: task.relative.join(name),
                        depth: task.depth + 1,
                    });
                }
                return Ok(());
            }
            let stamp = FileStamp::read(&file)?;
            if let Some(reason) = native_exclusion(
                &self.selection.native.roots[task.root].file,
                relative,
                stamp,
                self.deadline,
            )? {
                self.skip(reason);
            } else if stamp.size
                > self
                    .selection_bytes
                    .saturating_sub(self.selection.report.selected_bytes)
            {
                // The file fits a fresh pass, so it is unvisited work rather
                // than an exclusion. A "complete" scan here would repeatedly
                // select an earlier prefix even when execution refuses every
                // file in that prefix. Stop BEFORE advancing last_visited.
                return Err(VisitError::Budget(io::Error::other(
                    "discovery logical-byte budget exhausted",
                )));
            } else if !self.identities.insert((stamp.device, stamp.inode)) {
                self.skip("duplicate_inode");
            } else {
                self.selection.report.selected_files += 1;
                self.selection.report.selected_bytes += stamp.size;
                self.selection.native.files.insert(
                    path,
                    Candidate {
                        stamp,
                        root: task.root,
                    },
                );
            }
            Ok(())
        }
    }

    /// Keep known native vetoes out of the selection budget. Probe failure is
    /// not eligibility: the executor still performs full fresh inspection.
    /// Discovery's own deadline, including time spent probing, still stops the
    /// page rather than admitting more work after an uncertain late result.
    fn native_exclusion(
        root: &BeneathDirectory,
        relative: &Path,
        expected: FileStamp,
        deadline: Instant,
    ) -> Result<Option<&'static str>, VisitError> {
        let exclusion = root
            .open_checked(
                relative,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                || check_deadline(deadline),
            )
            .map(File::from)
            .and_then(|file| {
                if FileStamp::read(&file)? != expected {
                    return Err(io::Error::other("file changed before discovery probing"));
                }
                sbh_btrfs::discovery_exclusion(&file, deadline)
            });
        check_deadline(deadline).map_err(VisitError::Budget)?;
        Ok(exclusion.ok().flatten())
    }

    pub(super) fn discover(
        roots: &[PathBuf],
        policy: &CompressionPolicy,
        limits: &DiscoveryLimits,
        config: &Config,
        platform: &dyn Platform,
        mut report: DiscoveryReport,
        selection_bytes: u64,
    ) -> io::Result<Selection> {
        let deadline = Instant::now() + Duration::from_secs(limits.timeout_secs);
        let mut evidence = Evidence::default();
        for path in canonical_roots(roots)? {
            let file = open_root(&path)?;
            report.roots.push(path.to_string_lossy().into_owned());
            evidence.roots.push(Root {
                path,
                file: BeneathDirectory::new(file),
            });
        }
        if limits.after.as_ref().is_some_and(|after| {
            !evidence
                .roots
                .iter()
                .any(|root| after.starts_with(&root.path))
        }) {
            return Err(invalid(
                "continuation is outside the explicitly selected roots",
            ));
        }
        let pending = (0..evidence.roots.len())
            .rev()
            .map(|root| Task {
                root,
                relative: PathBuf::new(),
                depth: 0,
            })
            .collect();
        let mut walker = Walker {
            policy,
            selection_bytes,
            limits,
            deadline,
            now: SystemTime::now(),
            registry: protection::ProtectionRegistry::new(Some(&config.scanner.protected_paths))
                .map_err(other)?,
            sacred: platform.sacred_paths(),
            selection: Selection {
                report,
                traversal_exhausted: true,
                native: evidence,
            },
            pending,
            identities: BTreeSet::new(),
            last_visited: None,
        };
        while let Some(task) = walker.pending.pop() {
            if walker.selection.report.selected_files >= policy.max_files {
                walker.selection.traversal_exhausted = false;
                walker.selection.report.complete = false;
                walker.selection.report.stop_reason =
                    Some("discovery file-count budget exhausted".into());
                walker.selection.report.resume_after_hex = walker
                    .selection
                    .native
                    .files
                    .last_key_value()
                    .map(|(path, _)| crate::core::hex_lower(path.as_os_str().as_encoded_bytes()));
                break;
            }
            let path = walker.selection.native.roots[task.root]
                .path
                .join(&task.relative);
            match walker.visit(&task) {
                Ok(()) => walker.last_visited = Some(path),
                Err(VisitError::Observation(error)) => {
                    // The failed task admits no files and enqueues no children.
                    // Keep the failure visible without making its unchanging
                    // pathname a permanent barrier to independent siblings.
                    walker.selection.report.complete = false;
                    walker
                        .selection
                        .report
                        .stop_reason
                        .get_or_insert_with(|| error.to_string());
                    walker.skip("unreadable_entry");
                }
                Err(VisitError::Budget(error)) => {
                    walker.selection.traversal_exhausted = false;
                    walker.selection.report.complete = false;
                    walker.selection.report.stop_reason = Some(error.to_string());
                    // A work limit resumes after the last path visited to
                    // completion: a budget-truncated directory read is never
                    // claimed. Observation failures are retried next cycle.
                    walker.selection.report.resume_after_hex = walker
                        .last_visited
                        .as_ref()
                        .map(|path| crate::core::hex_lower(path.as_os_str().as_encoded_bytes()));
                    break;
                }
            }
        }
        Ok(walker.selection)
    }

    fn other(error: impl std::fmt::Display) -> io::Error {
        io::Error::other(error.to_string())
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod sandbox_tests {
    use super::*;
    use crate::platform::linux::no_symlinks::{denied_openat2_calls, with_openat2_denied};
    use crate::platform::pal::MockPlatform;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn cold(path: &Path) {
        fs::write(path, b"cold contents").unwrap();
        filetime::set_file_mtime(path, filetime::FileTime::from_unix_time(1, 0)).unwrap();
    }

    #[test]
    fn discovery_survives_syscall_filters_without_admitting_excluded_paths() {
        let temp = crate::tempdir_outside_git();
        let root = temp.path().canonicalize().unwrap();
        let outside = crate::tempdir_outside_git();
        let outside_file = outside.path().join("outside.bin");
        cold(&outside_file);
        fs::create_dir_all(root.join("nested/deeper")).unwrap();
        let eligible = root.join("nested/deeper/cold.bin");
        cold(&eligible);
        fs::create_dir(root.join("protected")).unwrap();
        fs::write(root.join("protected/.sbh-protect"), b"").unwrap();
        let protected = root.join("protected/precious.bin");
        cold(&protected);
        fs::write(root.join("recent.bin"), b"new contents").unwrap();
        symlink(outside.path(), root.join("linked-directory")).unwrap();
        symlink(&outside_file, root.join("linked-file.bin")).unwrap();
        let policy = CompressionPolicy {
            min_size_bytes: 1,
            min_age_secs: 3600,
            ..Default::default()
        };

        for denial in [rustix::io::Errno::NOSYS, rustix::io::Errno::PERM] {
            let selection = with_openat2_denied(denial, || {
                let selection = discover(
                    std::slice::from_ref(&root),
                    &policy,
                    &DiscoveryLimits::default(),
                    &Config::default(),
                    &MockPlatform::healthy(),
                )
                .unwrap();
                // Root pinning exercises the denied absolute syscall. One
                // metadata denial teaches the retained root to use the
                // fallback for later metadata and candidate-data probes.
                let denied = denied_openat2_calls();
                assert!(denied[0] > 0);
                assert_eq!(&denied[1..], &[1, 0]);
                selection
            });
            assert!(selection.report().complete, "{:?}", selection.report());
            assert_eq!(selection.paths(), vec![eligible.clone()]);
            assert_eq!(selection.report().selected_bytes, 13);
            for path in [&eligible, &protected, &outside_file] {
                assert_eq!(fs::read(path).unwrap(), b"cold contents");
            }
            for name in ["linked-directory", "linked-file.bin"] {
                assert!(
                    fs::symlink_metadata(root.join(name))
                        .unwrap()
                        .file_type()
                        .is_symlink(),
                );
            }
        }
    }
}
