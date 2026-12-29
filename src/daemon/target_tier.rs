//! Daemon tier: target-only reclaim inside protected roots (bd-232u).
//!
//! An agent's session scratch (`/private/tmp/claude-<uid>` on macOS) holds
//! temp clones with unpushed commits and evidence, so operators exclude and
//! protect it as a whole. Agents also build there with `CARGO_TARGET_DIR`,
//! and those target dirs are pure build output: on one 3.6 TB Mac, about
//! 151 GB of them sat untouched for over a day while the volume reached 99%,
//! and sbh, which could see none of them, released nothing.
//!
//! Under each `scanner.target_only_roots` root whose mount is at Yellow or
//! above, a pass on its own `sbh-targets` thread nominates a directory only if
//! it passes every check:
//!
//! 1. cargo structure at its top: `CACHEDIR.TAG` or `.rustc_info.json`, or
//!    an independently proven profile inside a pure Cargo root;
//! 2. pure: its top level holds only what cargo writes there (`debug`,
//!    `release`, `release-*` profiles holding a build, `doc`, an empty
//!    `tmp`, `package`, a target triple such as `wasm32-wasip1`, the two
//!    marker files and cargo's lock and report files) plus the macOS
//!    `.DS_Store` and `.metadata_never_index`; anything else, benchmark
//!    baselines included, makes it work, not output;
//!    a shared root is traversed so each profile has its own idle and
//!    reference checks, including older profiles beside Cargo 1.100 output;
//! 3. no `.sbh-protect` marker in it, inside it or in a directory between it
//!    and the root, no `.git` inside it, and not at or below one of
//!    `scanner.excluded_paths` other than the root itself (operators exclude
//!    the scratch root to keep the main scanner out of it);
//! 4. within `scanner.target_only_idle_hours`, the directory was neither
//!    created nor modified (the walker's age rule) and nothing inside it was
//!    modified;
//! 5. no process holds a file open in it or works inside it, and no link in a
//!    program folder and no service leads to a program in it
//!    (`scanner::installed_programs`).
//!
//! The survivors share the ordinary scanner's regret calibration, category
//! suspensions and repeated-cache-deletion idle floors, then reach the executor
//! as a target-only batch pinned to the inodes surveyed: the policy mode, the
//! decision ledger, dampening, the certainty gate, the planner and every
//! executor check still apply, and the executor drops any candidate outside
//! the root. Only the `protected_paths` patterns that protect the root as a
//! whole are not applied; one naming something inside it still is.
//! Everything else under the root stays untouchable, and with no roots
//! configured the tier never reads the disk.
//!
//! Surveys share finite time and entry allowances per root. Each root keeps
//! a position in the target order as a scheduling hint, so an oversized target
//! cannot repeatedly consume the turns of all targets discovered after it.
//! Discovery retains bounded directory-reader positions across passes, so a
//! wide or slow prefix cannot hide every later target forever. Retained paths
//! are scheduling hints: ancestry, structure and every safety observation are
//! renewed before a target is surveyed.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::{Receiver, Sender};
use parking_lot::{Mutex, RwLock};

use crate::core::config::{Config, ScannerConfig};
use crate::core::paths::resolve_absolute_path;
use crate::daemon::loop_main::{DeletionBatch, SharedRegret};
use crate::daemon::root_access::LostWorkers;
use crate::logger::dual::{ActivityEvent, ActivityLoggerHandle};
use crate::monitor::pid::PressureLevel;
use crate::platform::pal::Platform;
use crate::scanner::cargo_profile::{
    BuildRootKind, build_root_kind, is_cargo_entry, is_release_profile, is_shared_target_container,
    is_target_triple, owned_profile_root,
};
use crate::scanner::patterns::{ArtifactCategory, ArtifactPatternRegistry};
use crate::scanner::protection::MARKER_FILENAME;
use crate::scanner::scoring::{CandidacyScore, CandidateInput, DecisionAction, ScoringEngine};
use crate::scanner::walker::{
    FsEntryKind, FsIdentity, collect_active_reference_index, structural_signals_for_path,
};
use crate::tuning::writeback::human_bytes;

/// The lowest pressure a pass runs at. Below it the executor would only
/// quarantine, and nothing needs the space.
const START_LEVEL: PressureLevel = PressureLevel::Yellow;
/// Shortest gap between two passes when the previous pass completed.
pub const PASS_INTERVAL: Duration = Duration::from_mins(10);
/// Shortest gap before continuing an incomplete discovery/survey slice while
/// a target-only root's mount is at Orange or above.
const CONTINUATION_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded shallow-first subdirectory queue per frame / level before falling
/// back to immediate descent so no directory is ever dropped.
const MAX_DEFERRED_SUBDIRS: usize = 4_096;
/// Deepest candidate below a root. Agent scratch nests a target at
/// `<root>/<project>/<session>/scratchpad/<target>`, depth 4.
const MAX_DEPTH: usize = 6;
/// A root at the discovery limit may hold a profile one target triple below
/// it. These extra levels require the bound Cargo ancestry proof.
const MAX_PROFILE_DEPTH: usize = MAX_DEPTH + 2;
/// Directories one discovery may read.
const MAX_DIRECTORIES: usize = 50_000;
/// Entries a target's top-level purity check may read before failing closed.
const MAX_LISTING_ENTRIES: usize = 65_536;
/// Directory entries one discovery slice may read, across all directories.
const DISCOVERY_MAX_ENTRIES: usize = 65_536;
/// Candidate names retained while a discovery page receives its survey turns.
const DISCOVERY_MAX_CANDIDATES: usize = 256;
/// Roots retaining reader positions or pending names between passes. A root
/// waiting for a slot still receives one bounded temporary discovery pass.
const MAX_LIVE_DISCOVERIES: usize = 4;
/// Wall time of one discovery.
const DISCOVERY_BUDGET: Duration = Duration::from_secs(30);
/// Entries one candidate's survey may visit before it fails closed.
const SURVEY_MAX_ENTRIES: u64 = 2_000_000;
/// Aggregate entry allowance for surveying one root in a pass. A large
/// incomplete target spends its turn, rather than every later target's next
/// turn too: the next pass resumes with the next target awaiting a full turn.
const SURVEY_PASS_MAX_ENTRIES: u64 = SURVEY_MAX_ENTRIES;
/// Wall time for surveying all of one root's candidates.
const SURVEY_BUDGET: Duration = Duration::from_secs(120);
/// Shortest gap between two checks of whether any root is due.
const PROBE_INTERVAL: Duration = Duration::from_mins(1);
/// An admission observation must finish inside this window and use a monitor
/// sample no older than it. A blocked native probe cannot refresh old evidence
/// merely by eventually returning.
pub const PRESSURE_MAX_AGE: Duration = Duration::from_mins(1);

/// What one pass found under one root.
#[derive(Debug, Default)]
pub struct Selection {
    /// Scored, unvetoed candidates, largest first.
    pub candidates: Vec<CandidacyScore>,
    /// Target dirs found by discovery.
    pub discovered: usize,
    /// Why the others were left alone, by reason; `folder_unreadable` counts
    /// folders that could not be searched at all.
    pub left: BTreeMap<&'static str, usize>,
    /// False when a budget stopped discovery or left a candidate unsurveyed.
    pub complete: bool,
}

impl Selection {
    fn leave(&mut self, reason: &'static str) {
        *self.left.entry(reason).or_default() += 1;
    }

    /// One log line: what was found, what goes to the executor, what stays.
    #[must_use]
    pub fn summary(&self, root: &Path) -> String {
        let bytes = self
            .candidates
            .iter()
            .map(|candidate| candidate.size_bytes)
            .fold(0u64, u64::saturating_add);
        let left = self
            .left
            .iter()
            .map(|(reason, count)| format!("{reason}={count}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "root={} target dirs={}{} nominated={} ({}) left: {}",
            root.display(),
            self.discovered,
            if self.complete {
                ""
            } else {
                " (walk budget hit)"
            },
            self.candidates.len(),
            human_bytes(bytes),
            if left.is_empty() { "none" } else { &left },
        )
    }
}

/// The directories a root pattern names now (`*` inside a segment matches
/// direct children, as in `log_truncation.paths`); symlinks are not roots.
#[must_use]
pub fn expand_roots(patterns: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for pattern in patterns {
        let mut matched = Vec::new();
        if let Err(error) = crate::scanner::log_truncator::expand_pattern(pattern, &mut matched) {
            eprintln!(
                "[SBH-TARGETS] root pattern {} not expanded: {error}",
                pattern.display()
            );
            continue;
        }
        roots.extend(
            matched
                .into_iter()
                .filter(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())),
        );
    }
    roots.sort();
    roots.dedup();
    roots
}

/// Whether a top-level directory cargo's name allows also holds what cargo
/// puts there. `tmp` is `CARGO_TARGET_TMPDIR`, where integration tests may
/// leave output someone wants, so it counts only while empty; a `release-*`
/// name must hold a build (`deps`, `build`, `.fingerprint` or `incremental`),
/// so `release-notes` does not pass for a profile.
fn holds_what_cargo_writes(dir: &Path, name: &str) -> std::io::Result<bool> {
    if name == "tmp" {
        return Ok(fs::read_dir(dir)?.next().is_none());
    }
    if is_release_profile(name) {
        return Ok(["deps", "build", ".fingerprint", "incremental"]
            .iter()
            .any(|inner| fs::symlink_metadata(dir.join(inner)).is_ok_and(|meta| meta.is_dir())));
    }
    Ok(true)
}

/// Whether `dir` is still pure Cargo output, either a complete root or an
/// independently proven profile bound to its pure root.
///
/// The executor asks when accepting a batch and immediately before each
/// mutation: the survey or batch may be minutes old, and a trace dir or log
/// written into the target since then makes it work, not output. An
/// unreadable or budget-truncated listing is not pure.
pub fn still_pure(dir: &Path) -> bool {
    owned_profile_root(dir).is_some()
        || (markers_in(dir).is_ok_and(|markers| markers.cargo)
            && build_root_kind(dir) != Some(BuildRootKind::SharedProfiles)
            && matches!(first_impurity(dir, MAX_LISTING_ENTRIES), Ok(None)))
}

/// Renew the recursive age evidence immediately before a queued target is
/// removed. A completed build can change deep files without replacing the
/// target inode, changing its top-level structure or leaving a process open.
pub(super) fn still_idle(
    dir: &Path,
    expected: FsIdentity,
    scanner: &ScannerConfig,
    now: SystemTime,
) -> bool {
    let cutoff = now.checked_sub(idle_window(scanner));
    let Some(cutoff) = cutoff else {
        return false;
    };
    let facts = survey(dir, cutoff, Instant::now() + SURVEY_BUDGET);
    facts.kept.is_none()
        && facts.identity == Some(expected)
        && current_identity(dir) == Some(expected)
}

fn idle_window(scanner: &ScannerConfig) -> Duration {
    Duration::from_secs(
        scanner
            .target_only_idle_hours
            .saturating_mul(3600)
            .max(scanner.min_file_age_minutes.saturating_mul(60)),
    )
}

/// Configured exclusions, resolved once for a pass over many directories.
/// Deletion resolves them again for each candidate.
pub(super) struct ResolvedExclusions(Vec<PathBuf>);

#[cfg(test)]
thread_local! {
    /// How often this test's thread resolved a list of exclusions.
    static EXCLUSION_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl ResolvedExclusions {
    pub(super) fn new(excluded: &[PathBuf]) -> Self {
        #[cfg(test)]
        EXCLUSION_RESOLUTIONS.with(|count| count.set(count.get() + 1));
        Self(
            excluded
                .iter()
                .map(|path| resolve_absolute_path(path))
                .collect(),
        )
    }

    /// Excluding a parent also excludes a configured root nested beneath it.
    /// The filesystem root excludes only itself: the default list names `/` so
    /// the walker never walks the whole filesystem, and as a parent it would
    /// exclude everything.
    pub(super) fn excludes(&self, dir: &Path) -> bool {
        let resolved = resolve_absolute_path(dir);
        self.0.iter().any(|path| {
            resolved == *path || (path.parent().is_some() && resolved.starts_with(path))
        })
    }
}

pub(super) fn is_excluded(dir: &Path, excluded: &[PathBuf]) -> bool {
    ResolvedExclusions::new(excluded).excludes(dir)
}

/// `excluded_paths` as the tier applies them under `root`: every entry except
/// one naming the root itself. Operators exclude an agent scratch root so the
/// main scanner never walks it. The deployed macOS config lists
/// `/private/tmp/claude-501` in `excluded_paths`, and with that entry applied
/// the tier found no targets on that Mac (2026-11-03). `target_only_roots` exists to
/// look inside exactly such a root. An excluded ancestor of the root, and an
/// entry inside it, still exclude. Renew aliases on every admission: a cached
/// root-wide exception must not hide an exclusion that now names a child.
pub(super) fn exclusions_under(root: &Path, excluded: &[PathBuf]) -> Vec<PathBuf> {
    let Ok([_, root]) = crate::scanner::protection::exclusion_path_spellings(root) else {
        return excluded.to_vec();
    };
    excluded
        .iter()
        .filter(|path| {
            !crate::scanner::protection::exclusion_path_spellings(path)
                .is_ok_and(|[_, resolved]| resolved == root)
        })
        .cloned()
        .collect()
}

/// The first top-level entry of `dir` that cargo did not write, or an error
/// when the listing cannot be completed within its entry budget (which
/// keeps the directory). A live mutation guard must not walk an unbounded
/// number of top-level entries just to renew a protection exception.
fn first_impurity(dir: &Path, max_entries: usize) -> std::io::Result<Option<String>> {
    for (index, entry) in fs::read_dir(dir)?.enumerate() {
        if index >= max_entries {
            return Err(std::io::Error::other(
                "target purity listing exceeded its entry budget",
            ));
        }
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let file_type = entry.file_type()?;
        let pure = !file_type.is_symlink()
            && is_cargo_entry(&name, file_type.is_dir())
            && (!file_type.is_dir() || holds_what_cargo_writes(&entry.path(), &name)?);
        if !pure {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

/// Why a survey keeps its directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// A `.sbh-protect` marker inside.
    Marker,
    /// A `.git` entry inside.
    Git,
    /// The directory or an entry changed after the idle cutoff, or is dated
    /// in the future.
    Recent,
    /// A budget, another device or an unreadable entry ended the walk.
    Unsurveyed,
}

impl Kept {
    const fn reason(self) -> &'static str {
        match self {
            Self::Marker => "protect_marker",
            Self::Git => "git",
            Self::Recent => "recent",
            Self::Unsurveyed => "unsurveyed",
        }
    }
}

/// What a walk of one candidate found.
#[derive(Debug)]
struct Survey {
    /// The directory the walk started from, as the executor must find it.
    identity: Option<FsIdentity>,
    newest: Option<SystemTime>,
    bytes: u64,
    /// Entries examined, including the entry which exhausted the allowance.
    examined: u64,
    /// `None` only when the walk covered the whole directory and found
    /// nothing that keeps it.
    kept: Option<Kept>,
}

/// When the candidate itself arrived or last changed: the later of its
/// modification and birth times, the walker's age rule, so a target copied
/// in with preserved mtimes (`cp -a`, `rsync -a`, `tar x`) is not idle at
/// once. Entries inside count by modification time.
fn touched_at(meta: &fs::Metadata) -> Option<SystemTime> {
    let modified = meta.modified().ok()?;
    Some(
        meta.created()
            .map_or(modified, |created| modified.max(created)),
    )
}

/// Walk `dir` without following symlinks or leaving its device. Stops at the
/// first marker, `.git` or entry touched after `idle_cutoff`; a budget,
/// another device or an unreadable entry leaves the survey incomplete, which
/// keeps the directory.
fn survey(dir: &Path, idle_cutoff: SystemTime, deadline: Instant) -> Survey {
    survey_with_limits(dir, idle_cutoff, deadline, SURVEY_MAX_ENTRIES)
}

fn survey_with_limits(
    dir: &Path,
    idle_cutoff: SystemTime,
    deadline: Instant,
    max_entries: u64,
) -> Survey {
    let mut found = Survey {
        identity: None,
        newest: None,
        bytes: 0,
        examined: 0,
        kept: Some(Kept::Unsurveyed),
    };
    if Instant::now() >= deadline {
        return found;
    }
    let Ok(top) = fs::symlink_metadata(dir) else {
        return found;
    };
    if !top.is_dir() {
        return found;
    }
    found.identity = identity_of(&top);
    let device = device_of(&top);
    found.newest = touched_at(&top);
    if found.newest.is_none() {
        return found;
    }
    if found.newest.is_some_and(|touched| touched > idle_cutoff) {
        found.kept = Some(Kept::Recent);
        return found;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        if Instant::now() >= deadline {
            return found;
        }
        let Ok(listing) = fs::read_dir(&current) else {
            return found;
        };
        for entry in listing {
            found.examined += 1;
            if found.examined > max_entries || Instant::now() >= deadline {
                return found;
            }
            let Ok(entry) = entry else {
                return found;
            };
            let name = entry.file_name();
            if name == MARKER_FILENAME {
                found.kept = Some(Kept::Marker);
                return found;
            }
            if name == ".git" {
                found.kept = Some(Kept::Git);
                return found;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                return found;
            };
            let Ok(touched) = meta.modified() else {
                return found;
            };
            if touched > idle_cutoff {
                found.kept = Some(Kept::Recent);
                return found;
            }
            found.newest = Some(found.newest.map_or(touched, |newest| newest.max(touched)));
            found.bytes = found.bytes.saturating_add(allocated_bytes(&meta));
            if meta.is_dir() {
                if device_of(&meta) != device {
                    return found;
                }
                stack.push(path);
            }
        }
    }
    if Instant::now() < deadline {
        found.kept = None;
    }
    found
}

/// The device holding an entry; `None` off Unix, where no device crossing is
/// detected.
#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
fn device_of(meta: &fs::Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(meta.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn allocated_bytes(meta: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        meta.len()
    }
}

/// A directory's identity for the executor's check before removal; `None`
/// off Unix, which keeps the candidate.
#[cfg_attr(unix, allow(clippy::unnecessary_wraps))]
fn identity_of(meta: &fs::Metadata) -> Option<FsIdentity> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FsIdentity {
            device_id: meta.dev(),
            inode: meta.ino(),
            kind: FsEntryKind::Directory,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

/// The identity of the directory at `path` now, without following a final
/// symlink; `None` when it is gone, not a directory, or off Unix.
fn current_identity(path: &Path) -> Option<FsIdentity> {
    fs::symlink_metadata(path)
        .ok()
        .filter(fs::Metadata::is_dir)
        .as_ref()
        .and_then(identity_of)
}

/// Names a listing holds that steer discovery.
#[derive(Debug, Default)]
struct Markers {
    protect: bool,
    git: bool,
    cargo: bool,
}

/// Inspect the fixed marker names without reading an entire wide directory.
/// Any entry at a protection/Git name, including a dangling symlink, keeps
/// the subtree; an error other than absence cannot establish safe traversal.
fn markers_in(dir: &Path) -> std::io::Result<Markers> {
    let present = |name| match fs::symlink_metadata(dir.join(name)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    };
    Ok(Markers {
        protect: present(MARKER_FILENAME)?,
        git: present(".git")?,
        cargo: present("CACHEDIR.TAG")? || present(".rustc_info.json")?,
    })
}

/// Fresh traversal permission for a directory, never a retained verdict.
fn discovery_directory(
    dir: &Path,
    root: &Path,
    root_identity: FsIdentity,
    excluded: &ResolvedExclusions,
) -> Option<(FsIdentity, Markers)> {
    if excluded.excludes(dir) {
        return None;
    }
    let identity = current_identity(dir)?;
    if identity.device_id != root_identity.device_id || (dir == root && identity != root_identity) {
        return None;
    }
    let markers = markers_in(dir).ok()?;
    (!markers.protect && !markers.git).then_some((identity, markers))
}

/// The only Cargo-marked ancestor permitted during discovery is the exact
/// root established by a fresh profile or target-triple container proof.
fn discovery_cargo_root(dir: &Path) -> Option<PathBuf> {
    owned_profile_root(dir).or_else(|| {
        dir.parent()
            .filter(|_| is_shared_target_container(dir))
            .map(Path::to_path_buf)
    })
}

/// A name from a prior slice is usable only under current, same-device,
/// nonsymlink ancestry. Profiles renew their complete owning-root proof;
/// ordinary target roots may not have a Cargo ancestor below the root.
/// Exclusions are resolved anew: discovery's list can be a whole turn old.
fn discoverable_target(
    dir: &Path,
    root: &Path,
    root_identity: FsIdentity,
    excluded: &[PathBuf],
) -> bool {
    let excluded = &ResolvedExclusions::new(excluded);
    let Some((_, markers)) = discovery_directory(dir, root, root_identity, excluded) else {
        return false;
    };
    let cargo_root = owned_profile_root(dir);
    if cargo_root.is_none()
        && (!markers.cargo || build_root_kind(dir) == Some(BuildRootKind::SharedProfiles))
    {
        return false;
    }
    verify_ancestors(dir, root, root_identity, excluded, cargo_root.as_deref()).is_some()
}

#[derive(Debug)]
struct DiscoveryFrame {
    path: PathBuf,
    identity: FsIdentity,
    listing: fs::ReadDir,
    listing_done: bool,
    subdirs: VecDeque<PathBuf>,
}

/// Verify every ancestor strictly between `root` (inclusive) and `dir`
/// (exclusive): same device, non-symlink, no `.sbh-protect`, no `.git`, and
/// no cargo target marker below `root` except the exact admitted Cargo root.
/// This is a namespace check: recursive removal consumes structural proof,
/// so callers renew it separately before mutation, never during unlink.
fn verify_ancestors(
    dir: &Path,
    root: &Path,
    root_identity: FsIdentity,
    excluded: &ResolvedExclusions,
    cargo_root: Option<&Path>,
) -> Option<Vec<(PathBuf, FsIdentity)>> {
    let relative = dir.strip_prefix(root).ok()?;
    let components: Vec<_> = relative.components().collect();
    if components.is_empty() || components.len() > MAX_PROFILE_DEPTH {
        return None;
    }
    if let Some(cargo_root) = cargo_root {
        if cargo_root == dir
            || !dir.starts_with(cargo_root)
            || cargo_root.strip_prefix(root).ok()?.components().count() > MAX_DEPTH
        {
            return None;
        }
    } else if components.len() > MAX_DEPTH {
        return None;
    }
    let mut path = root.to_path_buf();
    let (root_id, _) = discovery_directory(&path, root, root_identity, excluded)?;
    let mut ancestors = Vec::with_capacity(components.len());
    ancestors.push((path.clone(), root_id));
    for component in &components[..components.len() - 1] {
        if !matches!(component, std::path::Component::Normal(_)) {
            return None;
        }
        path.push(component);
        let (id, markers) = discovery_directory(&path, root, root_identity, excluded)?;
        if markers.cargo && cargo_root != Some(path.as_path()) {
            return None;
        }
        ancestors.push((path.clone(), id));
    }
    Some(ancestors)
}

/// Identity witnesses only, never retained purity or idleness evidence. A
/// pending name cannot be replayed through a replacement ancestor, even when
/// the new subtree has the same names and also contains pure Cargo output.
#[derive(Debug, Clone)]
struct DiscoveryWitness {
    target: FsIdentity,
    ancestors: Vec<(PathBuf, FsIdentity)>,
    /// The sole Cargo marker exception, with its identity in `ancestors`.
    /// Its contents must be re-proven before mutation, not during unlink.
    cargo_root: Option<PathBuf>,
}

impl DiscoveryWitness {
    fn is_current(&self, path: &Path) -> bool {
        current_identity(path) == Some(self.target)
            && self
                .ancestors
                .iter()
                .all(|(path, identity)| current_identity(path) == Some(*identity))
    }
}

/// Bounded-depth shallow-first discovery: visits depth-1 entries of the root
/// first, then depth-2 entries across all depth-1 siblings, before descending
/// into depths 3..=MAX_DEPTH, plus the proven profiles of those Cargo roots.
/// This keeps giant deep non-target trees from starving shallow Cargo target
/// directories while retaining at most MAX_PROFILE_DEPTH live directory
/// readers and strictly bounded queue memory.
#[derive(Debug, Default)]
struct DiscoveryProgress {
    stack: Vec<DiscoveryFrame>,
    next: Option<PathBuf>,
    deeper_queue: VecDeque<PathBuf>,
    started: bool,
    /// Folders of this turn the system would not list; the survey takes the
    /// count.
    unreadable: usize,
    /// At most the current candidate page; the survey takes these witnesses
    /// with its names and retains only the unfinished tail.
    page_witnesses: HashMap<PathBuf, DiscoveryWitness>,
}

#[derive(Debug, Clone, Copy)]
struct DiscoveryLimits {
    directories: usize,
    entries: usize,
    candidates: usize,
    duration: Duration,
}

impl Default for DiscoveryLimits {
    fn default() -> Self {
        Self {
            directories: MAX_DIRECTORIES,
            entries: DISCOVERY_MAX_ENTRIES,
            candidates: DISCOVERY_MAX_CANDIDATES,
            duration: DISCOVERY_BUDGET,
        }
    }
}

impl DiscoveryProgress {
    /// A replaced, newly protected or newly opaque ancestor invalidates
    /// every retained reader below it. Do not replay its old names through
    /// the replacement path, even if the replacement is also a directory.
    fn renew(&mut self, root: &Path, identity: FsIdentity, excluded: &ResolvedExclusions) {
        if discovery_directory(root, root, identity, excluded).is_none() {
            self.stack.clear();
            self.deeper_queue.clear();
            self.next = None;
            return;
        }
        if let Some(first) = self.stack.first()
            && first.path != root
            && verify_ancestors(
                &first.path,
                root,
                identity,
                excluded,
                discovery_cargo_root(&first.path).as_deref(),
            )
            .is_none()
        {
            // Only the folder being read is lost. The waiting ones are
            // verified when their turn comes. Dropping them ended the cycle
            // early, each time at the cost of the same folders at its end.
            self.stack.clear();
            self.next = None;
            return;
        }
        let invalid = self.stack.iter().position(|frame| {
            discovery_directory(&frame.path, root, identity, excluded).is_none_or(
                |(current, markers)| {
                    current != frame.identity
                        || (frame.path != root
                            && markers.cargo
                            && build_root_kind(&frame.path) != Some(BuildRootKind::SharedProfiles))
                },
            )
        });
        if let Some(index) = invalid {
            let invalidated_path = self.stack[index].path.clone();
            self.stack.truncate(index);
            self.deeper_queue
                .retain(|queued| !queued.starts_with(&invalidated_path));
            self.next = None;
        }
        if let Some(next) = self.next.as_deref()
            && next != root
            && verify_ancestors(
                next,
                root,
                identity,
                excluded,
                discovery_cargo_root(next).as_deref(),
            )
            .is_none()
        {
            self.next = None;
        }
    }

    /// Return whether this discovery cycle reached its end. Budget stops
    /// retain the next position, not an ever-growing queue or cached facts.
    ///
    /// Exclusions are resolved once per turn. Resolving them for each folder
    /// and again for each of its parents took 73% of the file system calls of
    /// a turn on a Mac with 13 of them, where no cycle over the agent scratch
    /// root ended in three hours. Every target found here is checked again
    /// against a newly resolved list, and so is every deletion.
    #[allow(clippy::too_many_lines)]
    fn discover(
        &mut self,
        root: &Path,
        identity: FsIdentity,
        excluded: &[PathBuf],
        found: &mut Vec<PathBuf>,
        limits: DiscoveryLimits,
    ) -> bool {
        let deadline = Instant::now() + limits.duration;
        let excluded = &ResolvedExclusions::new(excluded);
        self.page_witnesses.clear();
        if !self.started {
            self.started = true;
            self.next = Some(root.to_path_buf());
            self.deeper_queue.clear();
        }
        self.renew(root, identity, excluded);
        let (mut directories, mut entries) = (0usize, 0usize);
        loop {
            if Instant::now() >= deadline
                || directories >= limits.directories
                || entries >= limits.entries
                || found.len() >= limits.candidates
            {
                return false;
            }
            if let Some(dir) = self.next.take() {
                let Some(depth) = dir
                    .strip_prefix(root)
                    .ok()
                    .map(|relative| relative.components().count())
                else {
                    continue;
                };
                if depth > MAX_PROFILE_DEPTH {
                    continue;
                }
                let Some((current, markers)) = discovery_directory(&dir, root, identity, excluded)
                else {
                    continue;
                };
                directories += 1;
                let cargo_root = owned_profile_root(&dir);
                let shared_root =
                    markers.cargo && build_root_kind(&dir) == Some(BuildRootKind::SharedProfiles);
                let shared_target = is_shared_target_container(&dir);
                let cargo_ancestor = cargo_root
                    .as_deref()
                    .or_else(|| dir.parent().filter(|_| shared_target));
                let ancestors = if depth == 0 {
                    Vec::new()
                } else {
                    let Some(ancestors) =
                        verify_ancestors(&dir, root, identity, excluded, cargo_ancestor)
                    else {
                        continue;
                    };
                    ancestors
                };
                // Fresh proof cannot rebind names from a live reader to an
                // ancestor replaced while its native observations ran.
                if self.stack.iter().any(|frame| {
                    ancestors
                        .iter()
                        .any(|(path, identity)| path == &frame.path && *identity != frame.identity)
                }) {
                    continue;
                }
                if depth > 0 && (cargo_root.is_some() || (markers.cargo && !shared_root)) {
                    self.page_witnesses.insert(
                        dir.clone(),
                        DiscoveryWitness {
                            target: current,
                            ancestors,
                            cargo_root,
                        },
                    );
                    found.push(dir);
                } else if depth < MAX_DEPTH || shared_root || shared_target {
                    // Depth 1 while root's immediate listing is still open: finish
                    // scanning all depth-1 entries before descending into depth 2.
                    if depth == 1
                        && let Some(root_frame) = self.stack.first_mut()
                        && root_frame.path == root
                        && !root_frame.listing_done
                        && root_frame.subdirs.len() < MAX_DEFERRED_SUBDIRS
                    {
                        root_frame.subdirs.push_back(dir);
                        continue;
                    }
                    // Depth 2 while root or any depth-1 frame still has unvisited
                    // shallow entries: defer depth-3..MAX_DEPTH subtrees until
                    // all depth-1 & depth-2 Cargo target candidates are checked.
                    if depth == 2
                        && self
                            .stack
                            .iter()
                            .any(|frame| !frame.listing_done || !frame.subdirs.is_empty())
                        && self.deeper_queue.len() < MAX_DEFERRED_SUBDIRS
                    {
                        self.deeper_queue.push_back(dir);
                        continue;
                    }
                    match fs::read_dir(&dir) {
                        Ok(listing) => self.stack.push(DiscoveryFrame {
                            path: dir,
                            identity: current,
                            listing,
                            listing_done: false,
                            subdirs: VecDeque::new(),
                        }),
                        // Nothing found below it is not nothing there.
                        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                            self.unreadable += 1;
                        }
                        Err(_) => {}
                    }
                }
                continue;
            }
            if let Some(frame) = self.stack.last_mut() {
                if !frame.listing_done {
                    match frame.listing.next() {
                        Some(Ok(entry)) => {
                            entries += 1;
                            // Keep the consumed name if the native read used the
                            // remaining wall time. Admission runs on the next turn
                            // and rechecks metadata; d_type only avoids probing files.
                            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                                self.next = Some(entry.path());
                            }
                            continue;
                        }
                        Some(Err(_)) | None => {
                            frame.listing_done = true;
                        }
                    }
                }
                if let Some(child) = frame.subdirs.pop_front() {
                    self.next = Some(child);
                } else {
                    self.stack.pop();
                }
                continue;
            }
            if let Some(deeper_dir) = self.deeper_queue.pop_front() {
                if verify_ancestors(
                    &deeper_dir,
                    root,
                    identity,
                    excluded,
                    discovery_cargo_root(&deeper_dir).as_deref(),
                )
                .is_some()
                {
                    self.next = Some(deeper_dir);
                }
                continue;
            }
            self.started = false;
            return true;
        }
    }
}

/// Scheduling hints only. Every target repeats its complete safety checks;
/// no survey or nomination survives a pass.
#[derive(Debug, Default)]
struct SurveyProgress {
    root_identity: Option<FsIdentity>,
    after: Option<PathBuf>,
    discovery: DiscoveryProgress,
    /// Unexamined names from a partial discovery page. A target too large
    /// for one full survey turn yields, allowing discovery to advance.
    pending: Vec<PathBuf>,
    pending_witnesses: HashMap<PathBuf, DiscoveryWitness>,
    /// A full survey turn failed in this cycle. Finishing a later discovery
    /// page must not advertise complete coverage of that earlier target.
    unsurveyed: bool,
    last_discovery_completed: Option<Instant>,
}

impl SurveyProgress {
    fn prepare(&mut self, root: &Path) {
        let identity = current_identity(root);
        if self.root_identity != identity {
            *self = Self {
                root_identity: identity,
                ..Self::default()
            };
        }
    }

    fn order(&mut self, root: &Path, found: &mut [PathBuf]) {
        self.prepare(root);
        found.sort();
        if let Some(after) = &self.after {
            // The last target may have disappeared or become protected.
            // Its lexical successor still gets the next opportunity.
            let next = found.partition_point(|path| path <= after);
            found.rotate_left(next);
        }
    }

    fn has_discovery(&self) -> bool {
        self.discovery.started || !self.pending.is_empty()
    }

    /// Call only on the retained worker: retiring a reader can perform native
    /// filesystem work. The lexical survey-order hint remains reusable.
    fn discard_discovery(&mut self) {
        self.discovery = DiscoveryProgress::default();
        self.pending.clear();
        self.pending_witnesses.clear();
        self.unsurveyed = false;
    }
}

fn discovery_admitted(progress: &HashMap<PathBuf, SurveyProgress>, root: &Path) -> bool {
    progress
        .get(root)
        .is_some_and(SurveyProgress::has_discovery)
        || progress
            .values()
            .filter(|progress| progress.has_discovery())
            .count()
            < MAX_LIVE_DISCOVERIES
}

/// Waiting roots get the next free retained slot before a completed root
/// starts over. Until then they still receive a bounded fresh opportunity.
/// Deep tails need a retained slot; infinite growth has no completion bound.
fn order_discovery_roots(roots: &mut [PathBuf], progress: &HashMap<PathBuf, SurveyProgress>) {
    roots.sort_by(|left, right| {
        let completed = |root: &Path| {
            progress
                .get(root)
                .and_then(|progress| progress.last_discovery_completed)
        };
        completed(left)
            .cmp(&completed(right))
            .then_with(|| left.cmp(right))
    });
}

#[derive(Debug, Clone, Copy)]
struct SurveyLimits {
    entries: u64,
    duration: Duration,
}

impl Default for SurveyLimits {
    fn default() -> Self {
        Self {
            entries: SURVEY_PASS_MAX_ENTRIES,
            duration: SURVEY_BUDGET,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct SelectionLimits {
    discovery: DiscoveryLimits,
    survey: SurveyLimits,
}

struct SurveyBudget {
    remaining_entries: u64,
    deadline: Instant,
}

impl SurveyBudget {
    fn new(limits: SurveyLimits) -> Self {
        Self {
            remaining_entries: limits.entries,
            deadline: Instant::now() + limits.duration,
        }
    }

    fn exhausted(&self) -> bool {
        self.remaining_entries == 0 || Instant::now() >= self.deadline
    }
}

/// A discovered directory that passed the purity check and its survey.
struct Checked {
    /// Resolved: the reference index keys resolved paths, so a parent symlink
    /// must not hide a process working inside the candidate.
    path: PathBuf,
    bytes: u64,
    age: Duration,
    identity: FsIdentity,
}

/// Completed surveys retain the ancestry that admitted them. A leaf's identity
/// alone cannot distinguish a target moved outside the root and reached through
/// a replacement parent symlink while it waits in the executor queue.
struct SurveyedTarget {
    facts: Checked,
    discovery_path: PathBuf,
    witness: DiscoveryWitness,
}

/// Purity, survey and identity checks for one discovered directory: the
/// directory, or why it stays.
fn check(
    dir: &Path,
    idle_cutoff: SystemTime,
    now: SystemTime,
    budget: &mut SurveyBudget,
) -> std::result::Result<Checked, &'static str> {
    if owned_profile_root(dir).is_none() {
        match markers_in(dir) {
            Ok(markers) if markers.cargo => {}
            Ok(_) => return Err("impure"),
            Err(_) => return Err("unreadable"),
        }
        if build_root_kind(dir) == Some(BuildRootKind::SharedProfiles) {
            return Err("not_build_output");
        }
        match first_impurity(dir, MAX_LISTING_ENTRIES) {
            Ok(None) => {}
            Ok(Some(_)) => return Err("impure"),
            Err(_) => return Err("unreadable"),
        }
    }
    let facts = survey_with_limits(
        dir,
        idle_cutoff,
        budget.deadline,
        budget.remaining_entries.min(SURVEY_MAX_ENTRIES),
    );
    budget.remaining_entries = budget.remaining_entries.saturating_sub(facts.examined);
    if let Some(kept) = facts.kept {
        return Err(kept.reason());
    }
    if facts.bytes == 0 {
        return Err("empty");
    }
    let (Some(identity), Some(age)) = (
        facts.identity,
        facts
            .newest
            .and_then(|newest| now.duration_since(newest).ok()),
    ) else {
        return Err("unreadable");
    };
    // The resolved path must still be the directory surveyed.
    let path = resolve_absolute_path(dir);
    if current_identity(&path) != Some(identity) {
        return Err("changed");
    }
    Ok(Checked {
        path,
        bytes: facts.bytes,
        age,
        identity,
    })
}

/// An oversized target spends a full turn, but one interrupted after earlier
/// targets used the allowance must receive a fresh turn next time. Advancing
/// past both would starve every second target when each fits a full pass but
/// two do not fit together.
fn check_with_progress(
    dir: &Path,
    idle_cutoff: SystemTime,
    now: SystemTime,
    budget: &mut SurveyBudget,
    progress: &mut SurveyProgress,
    first_attempt: bool,
) -> std::result::Result<Checked, &'static str> {
    let result = check(dir, idle_cutoff, now, budget);
    let needs_full_turn =
        matches!(&result, Err("unsurveyed")) && budget.exhausted() && !first_attempt;
    if !needs_full_turn {
        progress.after = Some(dir.to_path_buf());
    }
    result
}

/// Find, check and score target-only candidates under one root.
#[must_use]
pub fn select(
    root: &Path,
    config: &Config,
    platform: &dyn Platform,
    urgency: f64,
    now: SystemTime,
) -> Selection {
    select_with_progress(
        root,
        config,
        platform,
        urgency,
        now,
        &mut SurveyProgress::default(),
        SurveyLimits::default(),
    )
}

fn select_with_progress(
    root: &Path,
    config: &Config,
    platform: &dyn Platform,
    urgency: f64,
    now: SystemTime,
    progress: &mut SurveyProgress,
    limits: SurveyLimits,
) -> Selection {
    select_with_limits(
        root,
        config,
        platform,
        urgency,
        now,
        progress,
        SelectionLimits {
            survey: limits,
            ..SelectionLimits::default()
        },
    )
}

fn survey_page(
    root: &Path,
    scanner: &ScannerConfig,
    now: SystemTime,
    progress: &mut SurveyProgress,
    limits: SelectionLimits,
    selection: &mut Selection,
) -> Vec<SurveyedTarget> {
    progress.prepare(root);
    let Some(identity) = progress.root_identity else {
        return Vec::new();
    };
    let excluded = exclusions_under(root, &scanner.excluded_paths);
    let mut found = std::mem::take(&mut progress.pending);
    let mut witnesses = std::mem::take(&mut progress.pending_witnesses);
    let incremental = if found.is_empty() {
        let resuming = progress.discovery.started;
        if !resuming {
            progress.unsurveyed = false;
        }
        selection.complete =
            progress
                .discovery
                .discover(root, identity, &excluded, &mut found, limits.discovery);
        witnesses = std::mem::take(&mut progress.discovery.page_witnesses);
        for _ in 0..std::mem::take(&mut progress.discovery.unreadable) {
            selection.leave("folder_unreadable");
        }
        resuming || !selection.complete
    } else {
        selection.complete = !progress.discovery.started;
        true
    };
    // Retained readers and names are never current protection or structure
    // evidence. This also catches changes made during discovery itself.
    found.retain(|dir| {
        witnesses
            .get(dir)
            .is_some_and(|witness| witness.is_current(dir))
            && discoverable_target(dir, root, identity, &excluded)
    });
    selection.discovered = found.len();
    progress.order(root, &mut found);

    let idle = idle_window(scanner);
    let idle_cutoff = now.checked_sub(idle).unwrap_or(SystemTime::UNIX_EPOCH);
    let mut budget = SurveyBudget::new(limits.survey);
    let mut checked = Vec::new();
    for (index, dir) in found.iter().enumerate() {
        if budget.exhausted() {
            selection.complete = false;
            *selection.left.entry("unsurveyed").or_default() += selection.discovered - index;
            if incremental {
                progress.pending.extend_from_slice(&found[index..]);
            }
            break;
        }
        if !witnesses
            .get(dir)
            .is_some_and(|witness| witness.is_current(dir))
            || !discoverable_target(dir, root, identity, &excluded)
        {
            selection.leave("changed");
            progress.after = Some(dir.clone());
            continue;
        }
        match check_with_progress(dir, idle_cutoff, now, &mut budget, progress, index == 0) {
            Ok(facts) => {
                let Some(witness) = witnesses
                    .get(dir)
                    .filter(|witness| witness.target == facts.identity && witness.is_current(dir))
                else {
                    selection.leave("changed");
                    continue;
                };
                checked.push(SurveyedTarget {
                    facts,
                    discovery_path: dir.clone(),
                    witness: witness.clone(),
                });
            }
            Err(reason) => {
                selection.complete &= reason != "unsurveyed";
                selection.leave(reason);
                let needs_full_turn = reason == "unsurveyed" && budget.exhausted() && index > 0;
                progress.unsurveyed |= reason == "unsurveyed" && !needs_full_turn;
                if incremental && needs_full_turn {
                    // This target used only what earlier surveys left. Give
                    // it one whole turn before advancing the discovery page.
                    progress.pending.extend_from_slice(&found[index..]);
                    *selection.left.entry("unsurveyed").or_default() +=
                        selection.discovered - index - 1;
                    break;
                }
            }
        }
    }
    progress.pending_witnesses = progress
        .pending
        .iter()
        .filter_map(|path| {
            witnesses
                .remove(path)
                .map(|witness| (path.clone(), witness))
        })
        .collect();
    if !progress.has_discovery() {
        progress.last_discovery_completed = Some(Instant::now());
    }
    selection.complete &= !progress.unsurveyed;
    checked
}

fn select_with_limits(
    root: &Path,
    config: &Config,
    platform: &dyn Platform,
    urgency: f64,
    now: SystemTime,
    progress: &mut SurveyProgress,
    limits: SelectionLimits,
) -> Selection {
    let mut selection = Selection::default();
    let checked = survey_page(root, &config.scanner, now, progress, limits, &mut selection);
    score_checked(
        &checked,
        platform,
        urgency,
        || ScoringEngine::from_config(&config.scoring, config.scanner.min_file_age_minutes),
        &mut selection,
    );
    selection
}

/// Probe direct Cargo profile subdirectories (`debug/`, `release/`, `release-*`,
/// and `<target-triple>/{debug,release,release-*}`) of a purity-verified target
/// directory so targets carrying `.rustc_info.json` without `CACHEDIR.TAG`
/// expose their real Cargo structural markers (`.fingerprint`, `deps`,
/// `incremental`, `build`) to the classifier and certainty gate. Cargo's unit
/// layout has its own physical whole-root proof in the registry; never invent
/// legacy marker flags for it here.
fn enrich_cargo_profile_signals(
    dir: &Path,
    signals: &mut crate::scanner::patterns::StructuralSignals,
) {
    if signals.has_cachedir_tag
        || (signals.has_fingerprint && signals.has_deps && signals.has_incremental)
    {
        return;
    }
    let inspect_profile =
        |profile_dir: &Path, signals: &mut crate::scanner::patterns::StructuralSignals| {
            if fs::symlink_metadata(profile_dir.join(".fingerprint"))
                .is_ok_and(|meta| meta.is_dir())
            {
                signals.has_fingerprint = true;
            }
            if fs::symlink_metadata(profile_dir.join("deps")).is_ok_and(|meta| meta.is_dir()) {
                signals.has_deps = true;
            }
            if fs::symlink_metadata(profile_dir.join("incremental")).is_ok_and(|meta| meta.is_dir())
            {
                signals.has_incremental = true;
            }
            if fs::symlink_metadata(profile_dir.join("build")).is_ok_and(|meta| meta.is_dir()) {
                signals.has_build = true;
            }
        };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(64).flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if matches!(name, "debug" | "release") || is_release_profile(name) {
            inspect_profile(&entry.path(), signals);
        } else if is_target_triple(name)
            && let Ok(sub_entries) = fs::read_dir(entry.path())
        {
            for sub in sub_entries.take(16).flatten() {
                if !sub.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let sub_name = sub.file_name();
                if let Some(sub_name) = sub_name.to_str()
                    && (matches!(sub_name, "debug" | "release") || is_release_profile(sub_name))
                {
                    inspect_profile(&sub.path(), signals);
                }
            }
        }
    }
}

/// Build the learned scoring view after potentially slow filesystem and
/// process-reference inspection. A target-only protection exception does not
/// grant an exception to the scanner's deletion-feedback rules.
fn score_checked(
    checked: &[SurveyedTarget],
    platform: &dyn Platform,
    urgency: f64,
    make_engine: impl FnOnce() -> ScoringEngine,
    selection: &mut Selection,
) {
    if checked.is_empty() {
        return;
    }

    let paths: Vec<PathBuf> = checked
        .iter()
        .map(|candidate| candidate.facts.path.clone())
        .collect();
    let references = collect_active_reference_index(platform, &paths);
    score_checked_with_references(checked, &references, urgency, make_engine, selection);
}

fn score_checked_with_references(
    checked: &[SurveyedTarget],
    references: &crate::scanner::walker::ActiveReferenceIndex,
    urgency: f64,
    make_engine: impl FnOnce() -> ScoringEngine,
    selection: &mut Selection,
) {
    if checked.is_empty() {
        return;
    }

    let registry = ArtifactPatternRegistry::default();
    let engine = make_engine();
    for candidate in checked {
        let Checked {
            path: dir,
            bytes,
            age,
            identity,
        } = &candidate.facts;
        // The batch pins the surveyed inode, which the executor checks again
        // before removal; a directory swapped since the survey is left.
        if current_identity(dir) != Some(*identity)
            || !candidate.witness.is_current(&candidate.discovery_path)
        {
            selection.leave("changed");
            continue;
        }
        // An agent's target dir has any name (`target-wasm`, `cargo-target`):
        // with a valid CACHEDIR.TAG the classifier calls it a tagged cache, and
        // tagless targets use either legacy profile markers or the registry's
        // current completed-unit root proof.
        let mut signals = structural_signals_for_path(dir);
        enrich_cargo_profile_signals(dir, &mut signals);
        let classification = registry.classify(dir, signals);
        if !matches!(
            classification.category,
            ArtifactCategory::RustTarget | ArtifactCategory::CacheDir
        ) {
            selection.leave("not_build_output");
            continue;
        }
        let input = CandidateInput {
            active_references: references.summary_for(dir),
            path: dir.clone(),
            size_bytes: *bytes,
            age: *age,
            classification,
            signals,
            is_open: false,
            excluded: false,
        };
        let mut score = engine.score_candidate(&input, urgency);
        if score.vetoed {
            selection.leave("vetoed");
            continue;
        }
        // The executor plans Delete verdicts only.
        if score.decision.action != DecisionAction::Delete {
            selection.leave("scored_keep");
            continue;
        }
        score.identity = Some(*identity);
        selection.candidates.push(score);
    }
    selection.candidates.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
}

/// A root due for a pass, with its mount's pressure.
#[derive(Debug, Clone, PartialEq)]
pub struct DueRoot {
    /// A directory a `scanner.target_only_roots` pattern names.
    pub root: PathBuf,
    /// Pressure of the mount holding it; the batch carries it.
    pub level: PressureLevel,
    /// That mount's urgency, for scoring and the executor's dampening.
    pub urgency: f64,
    /// The probe binds pressure to this mount and this root incarnation.
    mount: PathBuf,
    identity: FsIdentity,
}

/// The monitor publishes already-computed controller output without touching
/// the filesystem. Workers consult it after I/O, never while holding its lock.
#[derive(Debug, Default)]
struct MountPressure {
    observed_at: Option<Instant>,
    mounts: HashMap<PathBuf, (PressureLevel, f64)>,
}

impl MountPressure {
    fn current(&self, mount: &Path, now: Instant) -> Option<(PressureLevel, f64)> {
        if self
            .observed_at
            .is_none_or(|at| now.saturating_duration_since(at) >= PRESSURE_MAX_AGE)
        {
            return None;
        }
        self.mounts
            .get(mount)
            .copied()
            .filter(|(level, urgency)| *level >= START_LEVEL && urgency.is_finite())
    }
}

/// Filesystem work belongs exclusively to the retained tier worker. Repeating
/// this after a survey renews pressure and refuses a changed root or mount.
fn probe_root(
    root: &Path,
    platform: &dyn Platform,
    pressure: &RwLock<MountPressure>,
) -> Option<DueRoot> {
    let started = Instant::now();
    let stats = platform.fs_stats(root).ok()?;
    if stats.is_readonly
        || stats.total_bytes == 0
        || stats.free_bytes > stats.total_bytes
        || stats.available_bytes > stats.free_bytes
    {
        return None;
    }
    let identity = current_identity(root)?;
    let completed = Instant::now();
    if completed.saturating_duration_since(started) >= PRESSURE_MAX_AGE {
        return None;
    }
    let (level, urgency) = pressure.read().current(&stats.mount_point, completed)?;
    Some(DueRoot {
        root: root.to_path_buf(),
        level,
        urgency,
        mount: stats.mount_point,
        identity,
    })
}

#[derive(Debug, Clone)]
struct AdmittedTarget {
    discovery_path: PathBuf,
    physical_path: PathBuf,
    witness: DiscoveryWitness,
}

/// Revocable authority for the protection exception carried by a target-only
/// batch.
///
/// The root and scanner settings are those that admitted its survey;
/// an old worker cannot acquire new authority from a later configuration.
#[derive(Debug, Clone)]
pub struct TargetOnlyConsent {
    root: PathBuf,
    scanner: ScannerConfig,
    revoked: Arc<AtomicBool>,
    physical_root: Option<PathBuf>,
    /// Discovery witnesses, never a namespace reconstructed after queueing.
    targets: HashMap<PathBuf, AdmittedTarget>,
}

impl TargetOnlyConsent {
    pub(super) fn new(root: &Path, scanner: &ScannerConfig, revoked: Arc<AtomicBool>) -> Self {
        Self {
            root: root.to_path_buf(),
            scanner: scanner.clone(),
            revoked,
            physical_root: None,
            targets: HashMap::new(),
        }
    }

    fn with_survey(mut self, surveyed: &[SurveyedTarget]) -> Self {
        // run_root resolves the admitted root before constructing this token.
        // The candidate paths and identities come from its original survey.
        self.physical_root = Some(self.root.clone());
        self.targets = surveyed
            .iter()
            .map(|candidate| {
                (
                    candidate.facts.path.clone(),
                    AdmittedTarget {
                        discovery_path: candidate.discovery_path.clone(),
                        physical_path: candidate.facts.path.clone(),
                        witness: candidate.witness.clone(),
                    },
                )
            })
            .collect();
        self
    }

    pub(super) fn permits(&self, root: &Path, scanner: &ScannerConfig) -> bool {
        !self.revoked.load(Ordering::Acquire)
            && self.root == root
            && !scanner.target_only_roots.is_empty()
            && crate::daemon::loop_main::scanner_mutation_scope_matches(
                &self.scanner,
                scanner,
                true,
            )
    }

    /// Renew the exact cleanup unit admitted by discovery before mutation.
    /// A queued profile cannot acquire whole-root authority by replacing its
    /// output with a newly marked nested target. Namespace validation binds
    /// this original spelling and its owning root to the surveyed identities.
    pub(super) fn permits_candidate_structure(
        &self,
        root: &Path,
        candidate: &CandidacyScore,
    ) -> bool {
        if self.root != root || self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let Some(admitted) = self.targets.get(&candidate.path) else {
            return false;
        };
        if candidate.identity != Some(admitted.witness.target) {
            return false;
        }
        let pure = admitted.witness.cargo_root.as_ref().map_or_else(
            || still_pure(&admitted.discovery_path),
            |cargo_root| owned_profile_root(&admitted.discovery_path).as_ref() == Some(cargo_root),
        );
        pure && !self.revoked.load(Ordering::Acquire)
    }

    /// Renew namespace authority without requiring markers or idle mtimes that
    /// successful recursive removal itself consumes. No shared policy lock may
    /// be held while these native observations run.
    pub(super) fn permits_candidate(&self, root: &Path, candidate: &CandidacyScore) -> bool {
        if self.root != root || self.revoked.load(Ordering::Acquire) {
            return false;
        }
        let Some(admitted) = self.targets.get(&candidate.path) else {
            return false;
        };
        let Some(physical_root) = &self.physical_root else {
            return false;
        };
        let Some((discovery_root, root_identity)) = admitted.witness.ancestors.first() else {
            return false;
        };
        if candidate.identity != Some(admitted.witness.target)
            || admitted.physical_path == *physical_root
            || !admitted.physical_path.starts_with(physical_root)
            || !admitted.witness.is_current(&admitted.discovery_path)
        {
            return false;
        }
        let excluded = ResolvedExclusions::new(&exclusions_under(
            discovery_root,
            &self.scanner.excluded_paths,
        ));
        if verify_ancestors(
            &admitted.discovery_path,
            discovery_root,
            *root_identity,
            &excluded,
            admitted.witness.cargo_root.as_deref(),
        )
        .as_ref()
            != Some(&admitted.witness.ancestors)
        {
            return false;
        }
        // Aliases above the configured root remain supported, but moving the
        // admitted tree elsewhere cannot create new authority.
        fs::canonicalize(discovery_root).as_ref().ok() == Some(physical_root)
            && fs::canonicalize(&admitted.discovery_path).as_ref().ok()
                == Some(&admitted.physical_path)
            && fs::canonicalize(&candidate.path).as_ref().ok() == Some(&admitted.physical_path)
            && admitted.witness.is_current(&admitted.discovery_path)
            && !self.revoked.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn with_test_paths(mut self, paths: &[&Path]) -> Self {
        self.physical_root = fs::canonicalize(&self.root).ok();
        let Some(root_identity) = current_identity(&self.root) else {
            return self;
        };
        for path in paths {
            let Some(target) = current_identity(path) else {
                continue;
            };
            let cargo_root = owned_profile_root(path);
            let Some(ancestors) = verify_ancestors(
                path,
                &self.root,
                root_identity,
                &ResolvedExclusions::new(&[]),
                cargo_root.as_deref(),
            ) else {
                continue;
            };
            let Ok(physical_path) = fs::canonicalize(path) else {
                continue;
            };
            self.targets.insert(
                (*path).to_path_buf(),
                AdmittedTarget {
                    discovery_path: (*path).to_path_buf(),
                    physical_path,
                    witness: DiscoveryWitness {
                        target,
                        ancestors,
                        cargo_root,
                    },
                },
            );
        }
        self
    }
}

/// Scheduling state of the tier: at most one pass in flight.
#[derive(Debug, Default)]
pub struct TargetTier {
    /// Shared with the scanner and executor. The worker obtains its current
    /// scoring view only after the candidate surveys and process checks.
    regret: Option<Arc<SharedRegret>>,
    running: Arc<AtomicBool>,
    /// A submission worker may queue cleanup before another native sample.
    forecast_intervention_started: bool,
    /// Cover a native sample collected just before the worker finishes.
    forecast_intervention_was_running: bool,
    /// Retain even a cancelled, blocked worker until it actually exits. Never
    /// create replacement threads to work around uninterruptible native I/O,
    /// unless the folder it hangs in is left out ([`Self::give_up_revoked`]).
    worker: Option<std::thread::JoinHandle<()>>,
    /// The generation `worker` belongs to.
    worker_revoked: Arc<AtomicBool>,
    /// A probe which finds no due roots must not spend the pass cooldown.
    started: Option<Receiver<Instant>>,
    pressure: Arc<RwLock<MountPressure>>,
    /// Expanded roots are observation hints for the monitor. Each scanner
    /// generation owns its publication slot so a retired expansion cannot
    /// restore paths removed by a reload.
    expanded_roots: Arc<Mutex<Vec<PathBuf>>>,
    last_start: Option<Instant>,
    /// When the roots were last expanded to see whether one is due.
    last_probe: Option<Instant>,
    /// A configuration change permanently revokes this generation, including
    /// batches already queued for the executor. Re-enabling cannot revive it.
    revoked: Arc<AtomicBool>,
    scanner: Option<ScannerConfig>,
    /// Independent fair turns and bounded discovery read-ahead. The worker
    /// takes the map before traversal or reader retirement; neither native
    /// operation runs while this mutex is held.
    survey_progress: Arc<Mutex<HashMap<PathBuf, SurveyProgress>>>,
    /// At most one retired generation waits for the retained worker. Until
    /// it starts, repeated revocations only replace empty live maps.
    retired_progress: Option<Arc<Mutex<HashMap<PathBuf, SurveyProgress>>>>,
    /// Set when the latest worker pass left an incomplete discovery/survey
    /// slice under Orange/Red/Critical pressure so the next slice resumes on
    /// `CONTINUATION_INTERVAL` instead of waiting a full `PASS_INTERVAL`.
    continuation_due: Arc<AtomicBool>,
}

impl TargetTier {
    /// A submission started, or a worker is active or just finished.
    /// The shared slot also covers read-only reader retirement, conservatively
    /// censoring learning until it clears without stopping predictive actions.
    /// This is uncertainty, not proof that a queued deletion succeeded.
    pub(super) fn take_forecast_intervention(&mut self) -> bool {
        let started = std::mem::take(&mut self.forecast_intervention_started);
        let running = self.running.load(Ordering::Acquire);
        let was_running = std::mem::replace(&mut self.forecast_intervention_was_running, running);
        started || running || was_running
    }

    pub(super) fn with_regret(regret: Arc<SharedRegret>) -> Self {
        // `TargetTier` implements `Drop`, so struct-update syntax cannot move
        // the remaining fields out of a default value (E0509).
        let mut tier = Self::default();
        tier.regret = Some(regret);
        tier
    }

    /// Paths discovered by the tier worker that need normal filesystem
    /// pressure observations, including volumes outside ordinary scan roots.
    /// A hint grants no cleanup authority and performs no native I/O here.
    pub(super) fn observation_paths(&self) -> Vec<PathBuf> {
        self.expanded_roots.lock().clone()
    }

    /// Withdraw all previously granted target-only authority when the monitor
    /// cannot establish current pressure. A later healthy sample starts a new
    /// generation; it cannot revive a blocked worker or an already queued batch.
    /// Retain the occupied worker slot without waiting for native I/O.
    pub fn withdraw_pressure(&mut self) {
        *self.pressure.write() = MountPressure::default();
        self.revoked.store(true, Ordering::Release);
        self.revoked = Arc::new(AtomicBool::new(false));
        self.started = None;
        self.last_probe = None;
        self.last_start = None;
        // The old worker owns its old map and cannot publish late scheduling
        // hints into the next generation after the pressure evidence returns.
        self.retire_discovery_progress();
        self.start_retirement_worker();
    }

    /// Called at reload, even when the target-only roots become empty. No
    /// filesystem I/O or waiting: a blocked old worker keeps its slot but loses
    /// authority to submit or execute work under its previous configuration.
    pub fn update_config(&mut self, scanner: &ScannerConfig) {
        if self.scanner.as_ref().is_some_and(|previous| {
            !crate::daemon::loop_main::scanner_mutation_scope_matches(previous, scanner, true)
        }) {
            self.revoked.store(true, Ordering::Release);
            self.revoked = Arc::new(AtomicBool::new(false));
            self.started = None;
            self.last_probe = None;
            self.last_start = None;
            self.expanded_roots = Arc::default();
            // A blocked old worker can finish later. Its hints belong to its
            // old scope and must not overwrite the replacement's progress.
            self.retire_discovery_progress();
            self.start_retirement_worker();
        }
        self.scanner = Some(scanner.clone());
    }

    /// Free the slot of a revoked worker that still runs: it hangs in a folder
    /// that has been left out since.
    pub(super) fn give_up_revoked(&mut self, lost: &mut LostWorkers) {
        let Some(worker) = self
            .worker
            .take_if(|worker| self.worker_revoked.load(Ordering::Acquire) && !worker.is_finished())
        else {
            return;
        };
        match lost.give_up("target folders", worker) {
            // Its guard clears the old flag whenever it ends.
            Ok(()) => self.running = Arc::default(),
            Err(worker) => self.worker = Some(worker),
        }
    }

    fn retire_discovery_progress(&mut self) {
        self.continuation_due.store(false, Ordering::Release);
        self.continuation_due = Arc::new(AtomicBool::new(false));
        let previous = std::mem::take(&mut self.survey_progress);
        if self.retired_progress.is_some() {
            // Worker admission drains retirement first, so no new generation
            // can acquire readers while an earlier one awaits that slot.
            debug_assert!(previous.lock().is_empty());
        } else if !previous.lock().is_empty() {
            self.retired_progress = Some(previous);
        }
    }

    /// A native directory close belongs to the same retained worker as a
    /// traversal. Disabling the tier still drains its retired readers, and a
    /// blocked close never permits a replacement worker to accumulate.
    fn start_retirement_worker(&mut self) {
        self.poll_worker();
        if self.running.load(Ordering::Acquire) || self.worker.is_some() {
            return;
        }
        let Some(retired) = self.retired_progress.as_ref().map(Arc::clone) else {
            return;
        };
        self.running.store(true, Ordering::Release);
        let guard = RunningGuard(Arc::clone(&self.running));
        let spawned = std::thread::Builder::new()
            .name("sbh-targets-retire".to_string())
            .spawn(move || {
                let _guard = guard;
                // Leave the shared map empty before closing native handles.
                // The monitor may retain its Arc until spawn returns.
                let progress = std::mem::take(&mut *retired.lock());
                drop(progress);
            });
        match spawned {
            Ok(worker) => {
                self.worker = Some(worker);
                self.worker_revoked = Arc::clone(&self.revoked);
                self.retired_progress = None;
            }
            Err(error) => {
                // Retaining the parent's Arc prevents a failed spawn from
                // closing the readers while dropping its closure here.
                eprintln!("[SBH-TARGETS] reader retirement thread failed to start: {error}");
            }
        }
    }

    /// Reap only an already-finished worker and consume its one start notice.
    /// No filesystem I/O, blocking receive or join on a running thread.
    fn poll_worker(&mut self) {
        if self
            .worker
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
            && let Some(worker) = self.worker.take()
            && worker.join().is_err()
        {
            eprintln!("[SBH-TARGETS] pass thread failed");
        }
        if let Some(started) = self
            .started
            .as_ref()
            .and_then(|receive| receive.try_recv().ok())
        {
            self.last_start = Some(started);
            self.started = None;
        }
    }

    /// Publish live pressure and start one worker when a probe is due. Root
    /// pattern expansion, filesystem probes and target surveys all happen on
    /// that worker; a stuck filesystem never blocks the monitor's next tick.
    #[allow(clippy::too_many_lines)]
    pub fn tick(
        &mut self,
        now: Instant,
        config: &Config,
        platform: &Arc<dyn Platform>,
        mounts: &HashMap<PathBuf, (PressureLevel, f64)>,
        del_tx: &Sender<DeletionBatch>,
        logger: &ActivityLoggerHandle,
    ) {
        self.update_config(&config.scanner);
        *self.pressure.write() = MountPressure {
            observed_at: Some(now),
            mounts: mounts.clone(),
        };
        self.poll_worker();
        self.start_retirement_worker();
        let required_interval = if self.continuation_due.load(Ordering::Acquire) {
            CONTINUATION_INTERVAL
        } else {
            PASS_INTERVAL
        };
        if config.scanner.target_only_roots.is_empty()
            || self.running.load(Ordering::Acquire)
            || self.worker.is_some()
            || self.retired_progress.is_some()
            || self
                .last_start
                .is_some_and(|last| now.saturating_duration_since(last) < required_interval)
            || self
                .last_probe
                .is_some_and(|last| now.saturating_duration_since(last) < PROBE_INTERVAL)
        {
            return;
        }
        self.last_probe = Some(now);
        self.continuation_due.store(false, Ordering::Release);
        self.forecast_intervention_started = true;
        self.running.store(true, Ordering::Release);
        let guard = RunningGuard(Arc::clone(&self.running));
        let config = config.clone();
        let platform = Arc::clone(platform);
        let del_tx = del_tx.clone();
        let logger = logger.clone();
        let revoked = Arc::clone(&self.revoked);
        let pressure = Arc::clone(&self.pressure);
        let expanded_roots = Arc::clone(&self.expanded_roots);
        let survey_progress = Arc::clone(&self.survey_progress);
        let continuation_due = Arc::clone(&self.continuation_due);
        let regret = self.regret.clone();
        let (started_tx, started_rx) = crossbeam_channel::bounded(1);
        let spawned = std::thread::Builder::new()
            .name("sbh-targets".to_string())
            .spawn(move || {
                let _guard = guard;
                if revoked.load(Ordering::Acquire) {
                    return;
                }
                let mut roots = expand_roots(&config.scanner.target_only_roots);
                // Publish before requiring pressure: a dedicated target root
                // may be the only configured path on its filesystem. The
                // monitor obtains fresh samples through its normal collector.
                expanded_roots.lock().clone_from(&roots);
                let mut progress_by_root = std::mem::take(&mut *survey_progress.lock());
                progress_by_root.retain(|root, _| roots.binary_search(root).is_ok());
                order_discovery_roots(&mut roots, &progress_by_root);
                let mut pass_started = false;
                let mut any_incomplete_under_pressure = false;
                for root in roots {
                    if revoked.load(Ordering::Acquire) {
                        break;
                    }
                    let Some(due) = probe_root(&root, platform.as_ref(), &pressure) else {
                        if let Some(progress) = progress_by_root.get_mut(&root) {
                            progress.discard_discovery();
                        }
                        continue;
                    };
                    if revoked.load(Ordering::Acquire) {
                        break;
                    }
                    let retain_discovery = discovery_admitted(&progress_by_root, &root);
                    if !pass_started {
                        let _ = started_tx.try_send(Instant::now());
                        pass_started = true;
                    }
                    let progress = progress_by_root.entry(root.clone()).or_default();
                    let (message, incomplete_under_pressure) = run_root_with_continuation(
                        &due,
                        &config,
                        platform.as_ref(),
                        &del_tx,
                        SystemTime::now(),
                        &revoked,
                        &pressure,
                        progress,
                        regret.as_deref(),
                    );
                    any_incomplete_under_pressure |= incomplete_under_pressure;
                    if !retain_discovery {
                        // A small waiting root keeps its immediate fresh
                        // opportunity. Only four roots retain readers/pages;
                        // discarded continuation never claims full coverage.
                        progress.discard_discovery();
                    }
                    eprintln!("[SBH-TARGETS] {message}");
                    logger.send(ActivityEvent::Info { message });
                }
                if !revoked.load(Ordering::Acquire) {
                    continuation_due.store(any_incomplete_under_pressure, Ordering::Release);
                    *survey_progress.lock() = progress_by_root;
                }
            });
        match spawned {
            Ok(worker) => {
                self.worker = Some(worker);
                self.worker_revoked = Arc::clone(&self.revoked);
                self.started = Some(started_rx);
            }
            Err(error) => {
                // The closure, and with it the guard, was dropped: running is clear.
                eprintln!("[SBH-TARGETS] pass thread failed to start: {error}");
            }
        }
    }
}

impl Drop for TargetTier {
    fn drop(&mut self) {
        self.revoked.store(true, Ordering::Release);
        // Hand idle readers to the same retained worker during shutdown too.
        // Never join or replace an occupied worker. A worker still finishing
        // publication, or an OS refusal to create one at final destruction,
        // can leave this caller releasing the final handles. Shutdown cannot
        // promise a nonblocking close as normal live revocation does.
        self.retire_discovery_progress();
        self.start_retirement_worker();
    }
}

/// One root: select, then hand the candidates to the executor as a
/// target-only batch. Returns the summary line.
#[allow(clippy::too_many_arguments, dead_code)]
fn run_root(
    due: &DueRoot,
    config: &Config,
    platform: &dyn Platform,
    del_tx: &Sender<DeletionBatch>,
    now: SystemTime,
    revoked: &Arc<AtomicBool>,
    pressure: &RwLock<MountPressure>,
    progress: &mut SurveyProgress,
    regret: Option<&SharedRegret>,
) -> String {
    run_root_with_continuation(
        due, config, platform, del_tx, now, revoked, pressure, progress, regret,
    )
    .0
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn run_root_with_continuation(
    due: &DueRoot,
    config: &Config,
    platform: &dyn Platform,
    del_tx: &Sender<DeletionBatch>,
    now: SystemTime,
    revoked: &Arc<AtomicBool>,
    pressure: &RwLock<MountPressure>,
    progress: &mut SurveyProgress,
    regret: Option<&SharedRegret>,
) -> (String, bool) {
    if revoked.load(Ordering::Acquire) {
        return (
            format!("root={} target-only consent revoked", due.root.display()),
            false,
        );
    }
    let mut selection = Selection::default();
    let checked = survey_page(
        &due.root,
        &config.scanner,
        now,
        progress,
        SelectionLimits::default(),
        &mut selection,
    );
    let incomplete_under_pressure = !selection.complete && due.level >= PressureLevel::Orange;
    let left_after_survey = selection.left.clone();
    let make_engine = || {
        regret.map_or_else(
            || ScoringEngine::from_config(&config.scoring, config.scanner.min_file_age_minutes),
            |regret| regret.target_scoring_engine(config),
        )
    };
    let references = if checked.is_empty() {
        None
    } else {
        let paths: Vec<PathBuf> = checked
            .iter()
            .map(|candidate| candidate.facts.path.clone())
            .collect();
        Some(collect_active_reference_index(platform, &paths))
    };
    if let Some(references) = references.as_ref() {
        score_checked_with_references(
            &checked,
            references,
            due.urgency,
            make_engine,
            &mut selection,
        );
    }
    let mut summary = selection.summary(&due.root);
    if revoked.load(Ordering::Acquire) {
        return (
            format!("{summary}; target-only consent revoked; no batch submitted"),
            false,
        );
    }
    if selection.candidates.is_empty() {
        return (summary, incomplete_under_pressure);
    }
    let root = resolve_absolute_path(&due.root);
    let Some(current) = probe_root(&due.root, platform, pressure) else {
        return (
            format!("{summary}; current pressure unavailable; no batch submitted"),
            incomplete_under_pressure,
        );
    };
    if current.mount != due.mount
        || current.identity != due.identity
        || current.level < START_LEVEL
        || current.level < due.level
    {
        return (
            format!("{summary}; root or pressure changed; no batch submitted"),
            false,
        );
    }
    // PID urgency is a continuous float that can jitter in the last digits while
    // pressure stays Red/Critical. Re-score against the current urgency instead
    // of discarding a valid surveyed batch when pressure remains at or above
    // `due.level`, reusing the active-reference index and survey skip counts.
    if current.urgency < due.urgency {
        let preserved_discovered = selection.discovered;
        let preserved_complete = selection.complete;
        selection = Selection {
            discovered: preserved_discovered,
            complete: preserved_complete,
            left: left_after_survey,
            candidates: Vec::new(),
        };
        if let Some(references) = references.as_ref() {
            score_checked_with_references(
                &checked,
                references,
                current.urgency,
                make_engine,
                &mut selection,
            );
        }
        summary = selection.summary(&due.root);
        if selection.candidates.is_empty() {
            return (
                format!("{summary}; root or pressure changed; no batch submitted"),
                incomplete_under_pressure,
            );
        }
    }
    if revoked.load(Ordering::Acquire) {
        return (
            format!("{summary}; target-only consent revoked; no batch submitted"),
            false,
        );
    }
    let batch = DeletionBatch {
        candidates: selection.candidates,
        reclaim_progress: None,
        admitted_scanner: Arc::new(config.scanner.clone()),
        admitted_scoring: Arc::new(config.scoring.clone()),
        filesystem_reclaim: None,
        predictive_reclaim: None,
        pressure_level: current.level,
        urgency: current.urgency,
        target_bytes: None,
        ram_reclaim: None,
        inode_reclaim: None,
        scan_now: None,
        // Resolved like the candidates' paths, so the executor's containment
        // check compares like with like.
        target_only_root: Some(root.clone()),
        target_only_consent: Some(
            TargetOnlyConsent::new(&root, &config.scanner, Arc::clone(revoked))
                .with_survey(&checked),
        ),
    };
    let message = match del_tx.try_send(batch) {
        Ok(()) => format!(
            "{summary}; sent to the executor (level={:?})",
            current.level
        ),
        Err(_) => format!("{summary}; executor queue full, a later pass retries"),
    };
    (message, incomplete_under_pressure)
}

/// Clears `running` when the pass ends, however it ends.
struct RunningGuard(Arc<AtomicBool>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use filetime::{FileTime, set_symlink_file_times};

    use super::*;
    use crate::platform::pal::MockPlatform;
    use crate::platform::types::{OpenFile, OpenFileKind, OpenFileMode, ProcessInfo};

    const TAG: &str = "Signature: 8a477f597d28d172789f06886806bc55\n\
                       # This file is a cache directory tag created by cargo.\n";

    /// A cargo target dir as cargo leaves it: the tag, rustc's cache file and
    /// a debug build holding a 1 MiB rlib.
    fn cargo_target(dir: &Path) {
        fs::create_dir_all(dir.join("debug/deps")).unwrap();
        fs::write(dir.join("CACHEDIR.TAG"), TAG).unwrap();
        fs::write(dir.join(".rustc_info.json"), "{}").unwrap();
        fs::write(dir.join("debug/deps/libdemo.rlib"), vec![7u8; 1 << 20]).unwrap();
    }

    fn cargo_unit_profile(dir: &Path) {
        let unit = dir.join("build/example/0123456789abcdef");
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::create_dir(unit.join("fingerprint")).unwrap();
        fs::write(dir.join(".cargo-build-lock"), b"").unwrap();
        fs::write(unit.join("fingerprint/lib-example"), b"0123456789abcdef").unwrap();
        fs::write(unit.join("fingerprint/lib-example.json"), b"{}").unwrap();
        fs::write(unit.join("out/libexample.rlib"), vec![0xAA_u8; 8192]).unwrap();
    }

    fn cargo_legacy_profile(dir: &Path) {
        fs::create_dir_all(dir.join("deps")).unwrap();
        fs::create_dir(dir.join(".fingerprint")).unwrap();
        fs::create_dir(dir.join("build")).unwrap();
        fs::write(dir.join("deps/libexample.rlib"), vec![0xAA_u8; 8192]).unwrap();
    }

    /// Set `dir` and everything under it to `hours` ago.
    fn age(dir: &Path, hours: u64) {
        let then =
            FileTime::from_system_time(SystemTime::now() - Duration::from_secs(hours * 3600));
        let mut stack = vec![dir.to_path_buf()];
        while let Some(current) = stack.pop() {
            let meta = fs::symlink_metadata(&current).unwrap();
            if meta.is_dir() {
                for entry in fs::read_dir(&current).unwrap() {
                    stack.push(entry.unwrap().path());
                }
            }
            set_symlink_file_times(&current, then, then).unwrap();
        }
    }

    /// A scratch root under /tmp: on rch workers the default temp dir sits
    /// inside the synced /data/projects tree, which the scorer treats as
    /// source (bd-c47s).
    fn scratch_root() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = temp.path().join("claude-501");
        fs::create_dir(&root).unwrap();
        (temp, root)
    }

    /// The clock the tests select at. A directory's birth time cannot be set
    /// back, and the tier counts a candidate's own birth time, so the tests
    /// move the clock forward past the 24 h idle window instead: what `age`
    /// set back 48 h, and anything created during the test, is idle then.
    fn later() -> SystemTime {
        SystemTime::now() + Duration::from_hours(25)
    }

    /// Set `path`'s times to `hours` after now (inside the window as seen
    /// from [`later`]).
    fn touch_ahead(path: &Path, hours: u64) {
        let ahead = FileTime::from_system_time(SystemTime::now() + Duration::from_hours(hours));
        set_symlink_file_times(path, ahead, ahead).unwrap();
    }

    fn select_in(root: &Path, platform: &MockPlatform) -> Selection {
        select(root, &Config::default(), platform, 0.5, later())
    }

    fn red_mounts() -> HashMap<PathBuf, (PressureLevel, f64)> {
        HashMap::from([(PathBuf::from("/"), (PressureLevel::Red, 0.8))])
    }

    fn red_pressure() -> RwLock<MountPressure> {
        RwLock::new(MountPressure {
            observed_at: Some(Instant::now()),
            mounts: red_mounts(),
        })
    }

    fn target_only_batch(root: &Path) -> DeletionBatch {
        let mut config = Config::default();
        config.scanner.target_only_roots = vec![root.to_path_buf()];
        let platform = MockPlatform::healthy();
        let pressure = red_pressure();
        let due = probe_root(root, &platform, &pressure).unwrap();
        let (send, receive) = crossbeam_channel::bounded(1);
        let summary = run_root(
            &due,
            &config,
            &platform,
            &send,
            later(),
            &Arc::new(AtomicBool::new(false)),
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        receive.try_recv().unwrap_or_else(|_| panic!("{summary}"))
    }

    fn names(selection: &Selection) -> Vec<String> {
        let mut names: Vec<String> = selection
            .candidates
            .iter()
            .map(|candidate| {
                candidate
                    .path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    pub(in crate::daemon) fn feedback_root(names: &[&str]) -> (tempfile::TempDir, PathBuf) {
        let (temp, root) = scratch_root();
        for name in names {
            cargo_target(&root.join(name));
        }
        age(&root, 48);
        (temp, root)
    }

    /// Exercise the production root-to-batch path with the daemon's actual
    /// feedback attachment while moving only the survey clock past birth time.
    pub(in crate::daemon) fn feedback_batch(
        tier: &TargetTier,
        root: &Path,
        config: &Config,
    ) -> Option<DeletionBatch> {
        let (send, receive) = crossbeam_channel::bounded(1);
        let platform = MockPlatform::healthy();
        let pressure = red_pressure();
        let due = probe_root(root, &platform, &pressure).unwrap();
        let summary = run_root(
            &due,
            config,
            &platform,
            &send,
            later(),
            &Arc::new(AtomicBool::new(false)),
            &pressure,
            &mut SurveyProgress::default(),
            Some(
                tier.regret
                    .as_deref()
                    .expect("daemon feedback must be wired"),
            ),
        );
        assert!(
            !summary.contains("current pressure unavailable"),
            "{summary}"
        );
        assert!(!summary.contains("consent revoked"), "{summary}");
        receive.try_recv().ok()
    }

    #[test]
    fn purity_requires_a_complete_readable_listing() {
        let (_temp, root) = scratch_root();
        let target = root.join("target");
        cargo_target(&target);
        assert!(still_pure(&target));
        // Even when every entry observed so far is cargo output, an unseen
        // suffix cannot authorize the root-wide protection exception.
        assert!(first_impurity(&target, 1).is_err());
        assert!(!still_pure(&root.join("missing-target")));
        fs::write(target.join("session-notes.txt"), b"keep this evidence").unwrap();
        assert!(!still_pure(&target));
    }

    #[test]
    fn pure_idle_targets_are_nominated_with_macos_files_and_a_wasm_triple() {
        let (_temp, root) = scratch_root();
        let plain = root.join("-proj/session-1/scratchpad/target-plain");
        let mac = root.join("-proj/session-2/scratchpad/target-mac");
        let wasm = root.join("-proj/session-3/cargo-target");
        for dir in [&plain, &mac, &wasm] {
            cargo_target(dir);
        }
        fs::write(mac.join(".DS_Store"), b"x").unwrap();
        fs::write(mac.join(".metadata_never_index"), b"").unwrap();
        fs::create_dir_all(plain.join("release-lto/deps")).unwrap();
        fs::write(plain.join(".cargo-lock"), b"").unwrap();
        fs::create_dir_all(wasm.join("wasm32-wasip1/debug")).unwrap();
        fs::write(wasm.join("wasm32-wasip1/debug/demo.wasm"), vec![1u8; 4096]).unwrap();
        age(&root, 48);

        let selection = select_in(&root, &MockPlatform::healthy());
        assert_eq!(
            names(&selection),
            ["cargo-target", "target-mac", "target-plain"],
            "{}",
            selection.summary(&root)
        );
        assert!(selection.complete);
        assert_eq!(selection.discovered, 3);
        for candidate in &selection.candidates {
            assert!(candidate.identity.is_some());
            assert!(candidate.size_bytes >= 1 << 20);
            assert!(!candidate.vetoed);
            assert_eq!(candidate.decision.action, DecisionAction::Delete);
        }
    }

    /// bd-m5gu: nothing runs or opens the program between two uses.
    #[cfg(unix)]
    #[test]
    fn a_target_an_installed_program_runs_from_stays() {
        use crate::scanner::installed_programs::TEST_HOME;

        let (_temp, root) = scratch_root();
        for name in ["target-idle", "target-installed"] {
            cargo_target(&root.join(name));
        }
        age(&root, 48);
        let home = tempfile::tempdir().unwrap();
        let programs = home.path().join(".local/bin");
        fs::create_dir_all(&programs).unwrap();
        let link = programs.join("demo");
        let program = root.join("target-installed/debug/deps/libdemo.rlib");
        std::os::unix::fs::symlink(program, &link).unwrap();

        TEST_HOME.set(Some(home.path().to_path_buf()));
        let linked = select_in(&root, &MockPlatform::healthy());
        fs::remove_file(&link).unwrap();
        let unlinked = select_in(&root, &MockPlatform::healthy());
        TEST_HOME.set(Some("/sbh-silent/home".into()));
        let unanswered = select_in(&root, &MockPlatform::healthy());
        TEST_HOME.set(None);
        assert_eq!(names(&unanswered), [""; 0]);
        assert_eq!(names(&linked), ["target-idle"]);
        assert_eq!(linked.left.get("vetoed"), Some(&1));
        assert_eq!(names(&unlinked), ["target-idle", "target-installed"]);
    }

    #[test]
    fn impure_recent_and_marked_targets_and_other_dirs_are_left_alone() {
        let (_temp, root) = scratch_root();
        let impure = [
            root.join("s1/target-trace"),
            root.join("s2/target-e2e"),
            root.join("s3/target-replay"),
            root.join("s4/target-bench"),
        ];
        for dir in &impure {
            cargo_target(dir);
        }
        fs::create_dir(impure[0].join("trace")).unwrap();
        fs::create_dir(impure[1].join("e2e-logs")).unwrap();
        fs::write(impure[2].join("replay.jsonl"), b"{}\n").unwrap();
        // Benchmark baselines are evidence, not build output.
        fs::create_dir(impure[3].join("criterion")).unwrap();
        let marked_inside = root.join("s5/target-marked-inside");
        cargo_target(&marked_inside);
        fs::write(marked_inside.join("debug/.sbh-protect"), b"").unwrap();
        let marked_self = root.join("s6/target-marked-self");
        cargo_target(&marked_self);
        fs::write(marked_self.join(".sbh-protect"), b"").unwrap();
        cargo_target(&root.join("s7/keep/target-under-marker"));
        fs::write(root.join("s7/.sbh-protect"), b"").unwrap();
        // Not targets of their own: a clone with its target, notes.
        fs::create_dir_all(root.join("s8/clone/.git")).unwrap();
        cargo_target(&root.join("s8/clone/target"));
        fs::create_dir_all(root.join("s9/notes")).unwrap();
        fs::write(root.join("s9/notes/plan.md"), b"# plan\n").unwrap();
        age(&root, 48);
        // Touched within the idle window: one file deep inside.
        let recent = root.join("s10/target-recent");
        cargo_target(&recent);
        age(&recent, 48);
        fs::write(recent.join("debug/deps/fresh.d"), b"x").unwrap();
        touch_ahead(&recent.join("debug/deps/fresh.d"), 2);

        let selection = select_in(&root, &MockPlatform::healthy());
        assert!(
            selection.candidates.is_empty(),
            "{}",
            selection.summary(&root)
        );
        assert_eq!(selection.left.get("impure"), Some(&4));
        // A marker in the dir itself, or between it and the root, hides it
        // from discovery; one deeper inside is found by the survey.
        assert_eq!(selection.left.get("protect_marker"), Some(&1));
        assert_eq!(selection.left.get("recent"), Some(&1));
        // The four impure ones, the one marked inside and the recent one.
        assert_eq!(selection.discovered, 6);
    }

    #[cfg(unix)]
    #[test]
    fn git_symlinks_future_times_and_non_cargo_contents_keep_a_target() {
        let (_temp, root) = scratch_root();
        for name in [
            "target-git",
            "target-symlink",
            "target-future",
            "target-release-notes",
            "target-tmp-output",
            "target-empty-tmp",
        ] {
            cargo_target(&root.join("s").join(name));
        }
        let dir = |name: &str| root.join("s").join(name);
        fs::create_dir_all(dir("target-git").join("debug/vendored/.git")).unwrap();
        std::os::unix::fs::symlink("debug", dir("target-symlink").join("debug-link")).unwrap();
        fs::create_dir(dir("target-release-notes").join("release-notes")).unwrap();
        fs::write(
            dir("target-release-notes").join("release-notes/0.2.md"),
            b"# notes\n",
        )
        .unwrap();
        fs::create_dir(dir("target-tmp-output").join("tmp")).unwrap();
        fs::write(dir("target-tmp-output").join("tmp/report.json"), b"{}").unwrap();
        fs::create_dir(dir("target-empty-tmp").join("tmp")).unwrap();
        age(&root, 48);
        // In the future even as seen from `later`: fails closed.
        touch_ahead(&dir("target-future").join("debug/deps/libdemo.rlib"), 48);

        let selection = select_in(&root, &MockPlatform::healthy());
        assert_eq!(
            names(&selection),
            ["target-empty-tmp"],
            "{}",
            selection.summary(&root)
        );
        assert_eq!(selection.left.get("impure"), Some(&3));
        assert_eq!(selection.left.get("git"), Some(&1));
        assert_eq!(selection.left.get("recent"), Some(&1));
    }

    #[test]
    fn excluded_paths_are_not_walked() {
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("s1/target"));
        cargo_target(&root.join("s2/target"));
        age(&root, 48);
        let mut config = Config::default();
        config.scanner.excluded_paths.push(root.join("s1"));

        let selection = select(&root, &config, &MockPlatform::healthy(), 0.5, later());
        assert_eq!(selection.discovered, 1);
        assert_eq!(selection.candidates.len(), 1);
        assert!(selection.candidates[0].path.ends_with("s2/target"));
    }

    #[test]
    fn a_root_beneath_an_excluded_ancestor_is_not_walked() {
        let (_temp, root) = scratch_root();
        let nested_root = root.join("sessions/active");
        cargo_target(&nested_root.join("build/target"));
        age(&root, 48);
        let mut config = Config::default();
        let select_now =
            |config: &Config| select(&nested_root, config, &MockPlatform::healthy(), 0.5, later());
        // The default exclusions, `/` among them, leave the root walkable.
        assert_eq!(select_now(&config).discovered, 1);

        config.scanner.excluded_paths.push(root.join("sessions"));
        let selection = select_now(&config);
        assert!(selection.complete);
        assert_eq!(selection.discovered, 0);
        assert!(selection.candidates.is_empty());
    }

    #[test]
    fn an_excluded_root_is_still_searched_but_exclusions_inside_it_apply() {
        // The deployed macOS config excludes the scratch root itself so the
        // main scanner never walks it. With that entry applied, the tier
        // reported `target dirs=0` on a Mac with cargo targets in session
        // scratchpads (2026-11-03).
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("session/scratchpad/target"));
        age(&root, 48);
        let mut config = Config::default();
        config.scanner.excluded_paths.push(root.clone());
        let selection = select(&root, &config, &MockPlatform::healthy(), 0.5, later());
        assert!(selection.complete);
        assert_eq!(selection.discovered, 1);
        assert_eq!(selection.candidates.len(), 1);

        config.scanner.excluded_paths.push(root.join("session"));
        let selection = select(&root, &config, &MockPlatform::healthy(), 0.5, later());
        assert!(selection.complete);
        assert_eq!(selection.discovered, 0);
        assert!(selection.candidates.is_empty());
    }

    #[test]
    fn an_excluded_path_covers_what_is_below_it_but_the_filesystem_root_only_itself() {
        let defaults = Config::default().scanner.excluded_paths;
        assert!(defaults.contains(&PathBuf::from("/")));
        assert!(is_excluded(Path::new("/"), &defaults));
        assert!(is_excluded(Path::new("/usr/local/lib"), &defaults));
        assert!(is_excluded(Path::new("/var/log/syslog"), &defaults));
        for kept in [
            "/tmp/claude-501",
            "/data/tmp/rch",
            "/var/tmp",
            "/home/u/.cache",
        ] {
            assert!(!is_excluded(Path::new(kept), &defaults), "{kept}");
        }
        let excluded = [PathBuf::from("/data/tmp/rch/keep")];
        assert!(is_excluded(Path::new("/data/tmp/rch/keep"), &excluded));
        assert!(is_excluded(Path::new("/data/tmp/rch/keep/tree"), &excluded));
        assert!(!is_excluded(Path::new("/data/tmp/rch/keeper"), &excluded));
        assert!(!is_excluded(Path::new("/data/tmp/rch"), &excluded));
    }

    #[cfg(unix)]
    #[test]
    fn root_exclusion_exemption_rechecks_parent_aliases_and_unknown_targets() {
        use std::os::unix::fs::symlink;

        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path().join("original/deps");
        let target = root.join("session/target");
        fs::create_dir_all(target.join("debug/deps")).unwrap();
        let alias = scratch.path().join("exclusion-parent");
        symlink(root.parent().unwrap(), &alias).unwrap();
        let excluded = alias.join("deps");
        assert_eq!(
            resolve_absolute_path(&excluded),
            fs::canonicalize(&root).unwrap()
        );
        assert!(exclusions_under(&root, std::slice::from_ref(&excluded)).is_empty());

        fs::rename(&alias, scratch.path().join("previous-alias")).unwrap();
        symlink(target.join("debug"), &alias).unwrap();
        let retained = exclusions_under(&root, std::slice::from_ref(&excluded));
        assert_eq!(retained, vec![excluded]);
        assert!(crate::scanner::protection::path_overlaps_exclusion(
            &target, &retained
        ));

        // An unresolvable alias cannot obtain the narrow root-only exception.
        let dangling = scratch.path().join("dangling-alias");
        symlink(scratch.path().join("missing"), &dangling).unwrap();
        assert_eq!(
            exclusions_under(&root, std::slice::from_ref(&dangling)),
            vec![dangling]
        );
    }

    #[test]
    fn a_queued_target_rebuilt_in_place_is_no_longer_idle() {
        let (_temp, root) = scratch_root();
        let target = root.join("session/target");
        cargo_target(&target);
        age(&root, 48);
        let config = Config::default();
        let now = later();
        let selection = select(&root, &config, &MockPlatform::healthy(), 0.5, now);
        assert_eq!(selection.candidates.len(), 1);
        let candidate = &selection.candidates[0];
        let identity = candidate.identity.unwrap();
        assert!(still_idle(&target, identity, &config.scanner, now));

        let mut stricter = config.scanner.clone();
        stricter.min_file_age_minutes = 96 * 60;
        assert!(!still_idle(&target, identity, &stricter, now));

        // The rebuild completes and closes its files while the batch waits.
        // Neither top-level purity nor the original inode proves idleness.
        let artifact = target.join("debug/deps/libdemo.rlib");
        fs::write(&artifact, b"newly compiled output").unwrap();
        touch_ahead(&artifact, 2);
        assert!(still_pure(&target));
        assert_eq!(current_identity(&target), Some(identity));
        assert!(!still_idle(&target, identity, &config.scanner, now));
    }

    #[test]
    fn incomplete_live_surveys_never_establish_idleness() {
        let (_temp, root) = scratch_root();
        let target = root.join("target");
        cargo_target(&target);
        age(&root, 48);
        let cutoff = later() - Duration::from_hours(24);
        assert_eq!(
            survey_with_limits(&target, cutoff, Instant::now(), SURVEY_MAX_ENTRIES).kept,
            Some(Kept::Unsurveyed),
        );
        assert_eq!(
            survey_with_limits(&target, cutoff, Instant::now() + DISCOVERY_BUDGET, 1).kept,
            Some(Kept::Unsurveyed),
        );
        assert_eq!(
            survey(
                &root.join("missing"),
                cutoff,
                Instant::now() + DISCOVERY_BUDGET,
            )
            .kept,
            Some(Kept::Unsurveyed),
        );

        let identity = current_identity(&target).unwrap();
        fs::rename(&target, root.join("old-target")).unwrap();
        cargo_target(&target);
        age(&target, 48);
        assert!(!still_idle(
            &target,
            identity,
            &Config::default().scanner,
            later(),
        ));
    }

    fn five_entry_slice() -> SurveyLimits {
        // cargo_target has five entries below its root. This is the same
        // finite entry allowance as production, reduced to make exhaustion
        // deterministic without waiting for the wall-clock guard.
        SurveyLimits {
            entries: 5,
            duration: SURVEY_BUDGET,
        }
    }

    #[test]
    fn discovery_resumes_wide_listings_and_deep_frontiers_for_each_root() {
        let (_temp, root) = scratch_root();
        let roots = [root.join("first"), root.join("second")];
        let mut expected = std::collections::BTreeSet::new();
        for root in &roots {
            for index in 0..9 {
                let target = root.join(format!("session-{index}/scratch/target"));
                cargo_target(&target);
                expected.insert(resolve_absolute_path(&target));
                fs::write(root.join(format!("note-{index}")), b"session notes").unwrap();
            }
        }
        age(&root, 48);
        let mut progress = HashMap::<PathBuf, SurveyProgress>::new();
        let mut finished = std::collections::BTreeSet::new();
        let mut nominated = std::collections::BTreeSet::new();
        let limits = SelectionLimits {
            discovery: DiscoveryLimits {
                directories: 2,
                entries: 3,
                candidates: 2,
                ..DiscoveryLimits::default()
            },
            ..SelectionLimits::default()
        };
        for round in 0..100 {
            for root in roots.iter().cycle().skip(round % 2).take(2) {
                if finished.contains(root) {
                    continue;
                }
                let state = progress.entry(root.clone()).or_default();
                let selection = select_with_limits(
                    root,
                    &Config::default(),
                    &MockPlatform::healthy(),
                    0.5,
                    later(),
                    state,
                    limits,
                );
                assert!(state.discovery.stack.len() <= MAX_DEPTH);
                assert!(state.pending.len() <= limits.discovery.candidates);
                for candidate in selection.candidates {
                    assert!(
                        nominated.insert(candidate.path),
                        "a slice repeated its prefix"
                    );
                }
                if selection.complete {
                    finished.insert(root.clone());
                }
            }
            if finished.len() == roots.len() {
                assert!(round > 1, "the fixture must require multiple slices");
                break;
            }
        }
        assert_eq!(finished.len(), roots.len(), "both traversals must finish");
        assert_eq!(nominated, expected);
    }

    #[test]
    fn incomplete_discovery_pages_give_partial_surveys_a_full_turn_then_advance() {
        let (_temp, root) = scratch_root();
        let mut expected = std::collections::BTreeSet::new();
        for index in 0..7 {
            let target = root.join(format!("target-{index}"));
            cargo_target(&target);
            let extras = if index % 3 == 0 { 20 } else { 1 };
            for extra in 0..extras {
                fs::write(target.join(format!("debug/deps/extra-{extra}")), b"x").unwrap();
            }
            if extras == 1 {
                expected.insert(resolve_absolute_path(&target));
            }
        }
        age(&root, 48);
        let mut progress = SurveyProgress::default();
        let mut nominated = std::collections::BTreeSet::new();
        let mut complete = false;
        for _ in 0..30 {
            let selection = select_with_limits(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.5,
                later(),
                &mut progress,
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        candidates: 2,
                        ..DiscoveryLimits::default()
                    },
                    survey: SurveyLimits {
                        entries: 10,
                        duration: SURVEY_BUDGET,
                    },
                },
            );
            assert!(progress.pending.len() <= 2);
            for candidate in selection.candidates {
                assert!(nominated.insert(candidate.path));
            }
            if !progress.discovery.started && progress.pending.is_empty() {
                complete = true;
                break;
            }
        }
        assert!(
            complete,
            "oversized targets must not pin the discovery page"
        );
        assert_eq!(
            nominated, expected,
            "partially allotted targets need a full turn"
        );
    }

    fn retained_session_reader(root: &Path) -> DiscoveryProgress {
        let session = root.join("session");
        for index in 0..4 {
            cargo_target(&session.join(format!("target-{index}")));
        }
        let mut progress = DiscoveryProgress::default();
        let mut found = Vec::new();
        assert!(!progress.discover(
            root,
            current_identity(root).unwrap(),
            &[],
            &mut found,
            DiscoveryLimits {
                entries: 2,
                ..DiscoveryLimits::default()
            },
        ));
        assert_eq!(progress.stack.len(), 2);
        assert_eq!(progress.stack[1].path, session);
        assert!(progress.next.is_some());
        assert!(found.is_empty());
        progress
    }

    #[test]
    fn resumed_readers_reject_new_protection_git_and_cargo_ancestors() {
        for marker in [MARKER_FILENAME, ".git", ".rustc_info.json"] {
            let (_temp, root) = scratch_root();
            let mut progress = retained_session_reader(&root);
            let session = root.join("session");
            fs::write(session.join(marker), b"hold this subtree").unwrap();
            let identity = current_identity(&root).unwrap();
            progress.renew(&root, identity, &ResolvedExclusions::new(&[]));
            assert_eq!(progress.stack.len(), 1, "{marker}");
            assert!(progress.next.is_none(), "{marker}");
            assert!(!discoverable_target(
                &session.join("target-0"),
                &root,
                identity,
                &[],
            ));
            let mut found = Vec::new();
            assert!(progress.discover(
                &root,
                identity,
                &[],
                &mut found,
                DiscoveryLimits::default(),
            ));
            assert!(found.is_empty(), "old reader crossed the new {marker}");
        }
    }

    #[test]
    fn a_folder_lost_while_it_is_read_leaves_the_waiting_ones_in_the_cycle() {
        for protect in [false, true] {
            let (_temp, root) = scratch_root();
            let sessions: Vec<_> = (0..6)
                .map(|index| root.join(format!("project/session-{index}")))
                .collect();
            for session in &sessions {
                cargo_target(&session.join("scratchpad/target"));
            }
            let identity = current_identity(&root).unwrap();
            let one_entry = DiscoveryLimits {
                entries: 1,
                ..DiscoveryLimits::default()
            };
            let mut progress = DiscoveryProgress::default();
            let mut found = Vec::new();
            let mut lost: Option<PathBuf> = None;
            let mut complete = false;
            for _ in 0..200 {
                complete = progress.discover(&root, identity, &[], &mut found, one_entry);
                if complete {
                    break;
                }
                // The first session that is read with the others waiting.
                if lost.is_none()
                    && let Some(first) = progress.stack.first()
                    && first.path != root
                {
                    let session = first.path.clone();
                    assert_eq!(progress.deeper_queue.len(), sessions.len() - 1);
                    if protect {
                        fs::write(session.join(MARKER_FILENAME), b"keep").unwrap();
                    } else {
                        fs::rename(&session, root.with_file_name("moved-session")).unwrap();
                    }
                    lost = Some(session);
                }
            }
            assert!(complete, "protect={protect}");
            let lost = lost.expect("a session must be read across two turns");
            let expected: std::collections::BTreeSet<_> = sessions
                .iter()
                .filter(|session| **session != lost)
                .map(|session| session.join("scratchpad/target"))
                .collect();
            let found: std::collections::BTreeSet<_> = found.into_iter().collect();
            assert_eq!(found, expected, "protect={protect}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn retained_readers_and_candidate_names_cannot_cross_replaced_or_symlink_ancestors() {
        for symlink in [false, true] {
            let (_temp, root) = scratch_root();
            let mut progress = retained_session_reader(&root);
            let session = root.join("session");
            let previous = root.with_file_name("previous-session");
            let old_identity = progress.stack[1].identity;
            fs::rename(&session, &previous).unwrap();
            if symlink {
                std::os::unix::fs::symlink(&previous, &session).unwrap();
            } else {
                cargo_target(&session.join("target-0"));
            }
            let root_identity = current_identity(&root).unwrap();
            progress.renew(&root, root_identity, &ResolvedExclusions::new(&[]));
            assert_eq!(progress.stack.len(), 1);
            assert!(progress.next.is_none());
            assert!(
                progress
                    .stack
                    .iter()
                    .all(|frame| frame.identity != old_identity)
            );
            if symlink {
                // The actual target inode is unchanged through the alias;
                // checking the target alone would miss this substitution.
                assert_eq!(
                    current_identity(&session.join("target-0")),
                    current_identity(&previous.join("target-0")),
                );
                assert!(!discoverable_target(
                    &session.join("target-0"),
                    &root,
                    root_identity,
                    &[],
                ));
            }
        }
    }

    #[test]
    fn expired_discovery_turns_preserve_positions_and_root_replacement_discards_them() {
        let (_temp, root) = scratch_root();
        let mut progress = SurveyProgress::default();
        progress.prepare(&root);
        progress.discovery = retained_session_reader(&root);
        progress.pending.push(root.join("session/target-0"));
        let next = progress.discovery.next.clone();
        let mut found = Vec::new();
        assert!(!progress.discovery.discover(
            &root,
            current_identity(&root).unwrap(),
            &[],
            &mut found,
            DiscoveryLimits {
                duration: Duration::ZERO,
                ..DiscoveryLimits::default()
            },
        ));
        assert!(found.is_empty());
        assert_eq!(progress.discovery.next, next);
        assert_eq!(progress.discovery.stack.len(), 2);

        let old_identity = progress.root_identity;
        fs::rename(&root, root.with_file_name("previous-root")).unwrap();
        cargo_target(&root.join("new-target"));
        age(&root, 48);
        let selection = select_with_progress(
            &root,
            &Config::default(),
            &MockPlatform::healthy(),
            0.5,
            later(),
            &mut progress,
            SurveyLimits::default(),
        );
        assert_ne!(progress.root_identity, old_identity);
        assert_eq!(names(&selection), ["new-target"]);
        assert!(progress.pending.is_empty());
        assert!(progress.discovery.stack.is_empty());
    }

    #[test]
    fn discovery_continuation_preserves_depth_device_and_exclusion_rails() {
        let (_temp, root) = scratch_root();
        let allowed = root.join("one/two/three/four/five/target");
        cargo_target(&allowed);
        cargo_target(&root.join("deep/one/two/three/four/five/target-too-deep"));
        cargo_target(&root.join("excluded/target-hidden"));
        age(&root, 48);
        let mut config = Config::default();
        config.scanner.excluded_paths.push(root.join("excluded"));
        let mut progress = SurveyProgress::default();
        let mut nominated = Vec::new();
        for _ in 0..50 {
            let selection = select_with_limits(
                &root,
                &config,
                &MockPlatform::healthy(),
                0.5,
                later(),
                &mut progress,
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        directories: 2,
                        entries: 2,
                        ..DiscoveryLimits::default()
                    },
                    ..SelectionLimits::default()
                },
            );
            assert!(progress.discovery.stack.len() <= MAX_DEPTH);
            nominated.extend(
                selection
                    .candidates
                    .into_iter()
                    .map(|candidate| candidate.path),
            );
            if selection.complete {
                break;
            }
        }
        assert_eq!(nominated, [resolve_absolute_path(&allowed)]);
        let mut other_device = current_identity(&root).unwrap();
        other_device.device_id = other_device.device_id.wrapping_add(1);
        assert!(
            discovery_directory(&allowed, &root, other_device, &ResolvedExclusions::new(&[]))
                .is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_discovery_turn_resolves_exclusions_once_and_the_next_one_sees_a_moved_alias() {
        let resolutions = || EXCLUSION_RESOLUTIONS.with(std::cell::Cell::get);
        let (_temp, root) = scratch_root();
        let mut targets: Vec<_> = (0..12)
            .map(|index| root.join(format!("session-{index:02}/scratchpad/target")))
            .collect();
        for target in &targets {
            cargo_target(target);
        }
        let identity = current_identity(&root).unwrap();
        let alias = root.with_file_name("kept-session");
        let excluded = [PathBuf::from("/boot"), PathBuf::from("/etc"), alias.clone()];
        let mut progress = DiscoveryProgress::default();
        for kept in [3, 7] {
            // The exclusion names another session in the second cycle.
            if alias.is_symlink() {
                fs::rename(&alias, root.with_file_name("previous-alias")).unwrap();
            }
            std::os::unix::fs::symlink(root.join(format!("session-{kept:02}")), &alias).unwrap();
            let before = resolutions();
            let mut found = Vec::new();
            let mut turns = 1;
            while !progress.discover(
                &root,
                identity,
                &excluded,
                &mut found,
                DiscoveryLimits {
                    entries: 5,
                    ..DiscoveryLimits::default()
                },
            ) {
                turns += 1;
                assert!(turns < 100, "discovery must end");
            }
            assert!(turns > 1, "the cycle must take several turns");
            assert_eq!(resolutions() - before, turns);
            found.sort();
            let mut expected = targets.clone();
            expected.remove(kept);
            assert_eq!(found, expected);
        }

        // Admission of a found target does not reuse the list of the turn.
        let target = targets.swap_remove(3);
        assert!(discoverable_target(&target, &root, identity, &excluded));
        fs::rename(&alias, root.with_file_name("last-alias")).unwrap();
        std::os::unix::fs::symlink(root.join("session-03"), &alias).unwrap();
        assert!(!discoverable_target(&target, &root, identity, &excluded));
    }

    #[test]
    fn a_page_ending_at_the_last_name_finishes_and_later_cycles_see_new_entries() {
        let (_temp, root) = scratch_root();
        let first = root.join("target-first");
        cargo_target(&first);
        let identity = current_identity(&root).unwrap();
        let mut progress = DiscoveryProgress::default();
        let mut found = Vec::new();
        assert!(!progress.discover(
            &root,
            identity,
            &[],
            &mut found,
            DiscoveryLimits {
                candidates: 1,
                ..DiscoveryLimits::default()
            },
        ));
        assert_eq!(found, std::slice::from_ref(&first));
        found.clear();
        assert!(progress.discover(&root, identity, &[], &mut found, DiscoveryLimits::default(),));
        assert!(found.is_empty(), "EOF must not replay the final candidate");
        assert!(progress.stack.is_empty());
        assert!(!progress.started);

        // Open another partial cycle, then change a directory whose reader
        // is retained. Native readdir may or may not expose the new entry
        // in this cycle; the next cycle must rediscover the live contents.
        assert!(!progress.discover(
            &root,
            identity,
            &[],
            &mut found,
            DiscoveryLimits {
                candidates: 1,
                ..DiscoveryLimits::default()
            },
        ));
        let late = root.join("target-late");
        cargo_target(&late);
        found.clear();
        assert!(progress.discover(&root, identity, &[], &mut found, DiscoveryLimits::default(),));
        found.clear();
        assert!(progress.discover(&root, identity, &[], &mut found, DiscoveryLimits::default(),));
        found.sort();
        assert_eq!(found, [first, late]);
        assert!(progress.stack.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn pending_discovery_names_require_live_ancestry_purity_and_idleness() {
        for change in [
            "marker",
            "git",
            "cargo",
            "symlink",
            "replacement",
            "impure",
            "recent",
        ] {
            let (_temp, root) = scratch_root();
            for session in ["one", "two"] {
                cargo_target(&root.join(session).join("target"));
            }
            age(&root, 48);
            let mut progress = SurveyProgress::default();
            let first = select_with_limits(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.5,
                later(),
                &mut progress,
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        candidates: 2,
                        ..DiscoveryLimits::default()
                    },
                    survey: SurveyLimits {
                        duration: Duration::ZERO,
                        ..SurveyLimits::default()
                    },
                },
            );
            assert!(first.candidates.is_empty());
            assert_eq!(progress.pending.len(), 2);
            let changed = progress.pending[0].clone();
            let unaffected = progress.pending[1].clone();
            let parent = changed.parent().unwrap();
            match change {
                "marker" => fs::write(parent.join(MARKER_FILENAME), b"keep").unwrap(),
                "git" => fs::write(parent.join(".git"), b"gitdir: somewhere").unwrap(),
                "cargo" => fs::write(parent.join(".rustc_info.json"), b"{}").unwrap(),
                "symlink" => {
                    let held = root.with_file_name("held-session");
                    fs::rename(parent, &held).unwrap();
                    std::os::unix::fs::symlink(&held, parent).unwrap();
                }
                "replacement" => {
                    let target_identity = current_identity(&changed).unwrap();
                    let held = root.with_file_name("held-session");
                    fs::rename(parent, &held).unwrap();
                    fs::create_dir(parent).unwrap();
                    fs::rename(held.join("target"), &changed).unwrap();
                    assert_eq!(current_identity(&changed), Some(target_identity));
                    assert!(discoverable_target(
                        &changed,
                        &root,
                        current_identity(&root).unwrap(),
                        &[],
                    ));
                }
                "impure" => fs::create_dir(changed.join("trace")).unwrap(),
                "recent" => touch_ahead(&changed.join("debug/deps/libdemo.rlib"), 2),
                _ => unreachable!(),
            }
            let selection = select_with_progress(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.5,
                later(),
                &mut progress,
                SurveyLimits::default(),
            );
            let paths: Vec<_> = selection
                .candidates
                .into_iter()
                .map(|candidate| candidate.path)
                .collect();
            assert_eq!(
                paths,
                [resolve_absolute_path(&unaffected)],
                "{change} did not revoke the retained name"
            );
            assert!(progress.pending.is_empty());
            assert!(progress.pending_witnesses.is_empty());
        }
    }

    #[test]
    fn bounded_reader_slots_eventually_reach_every_finite_root() {
        let (_temp, root) = scratch_root();
        let roots: Vec<_> = (0..MAX_LIVE_DISCOVERIES + 2)
            .map(|index| root.join(format!("root-{index}")))
            .collect();
        for root in &roots {
            for index in 0..3 {
                cargo_target(&root.join(format!("target-{index}")));
            }
        }
        age(&root, 48);
        let mut progress = HashMap::new();
        let mut nominated = std::collections::BTreeSet::new();
        for _ in 0..30 {
            let mut order = roots.clone();
            order_discovery_roots(&mut order, &progress);
            for root in order {
                let retained = discovery_admitted(&progress, &root);
                let selection = select_with_limits(
                    &root,
                    &Config::default(),
                    &MockPlatform::healthy(),
                    0.5,
                    later(),
                    progress.entry(root.clone()).or_default(),
                    SelectionLimits {
                        discovery: DiscoveryLimits {
                            directories: 2,
                            entries: 3,
                            candidates: 1,
                            ..DiscoveryLimits::default()
                        },
                        ..SelectionLimits::default()
                    },
                );
                if !retained {
                    progress.get_mut(&root).unwrap().discard_discovery();
                }
                nominated.extend(
                    selection
                        .candidates
                        .into_iter()
                        .map(|candidate| candidate.path),
                );
                assert!(
                    progress
                        .values()
                        .filter(|state| state.has_discovery())
                        .count()
                        <= MAX_LIVE_DISCOVERIES
                );
                assert!(progress.values().all(|state| {
                    state.discovery.stack.len() <= MAX_DEPTH
                        && state.pending.len() <= DISCOVERY_MAX_CANDIDATES
                        && state.pending_witnesses.len() <= state.pending.len()
                }));
            }
            if nominated.len() == roots.len() * 3 {
                break;
            }
        }
        assert_eq!(nominated.len(), roots.len() * 3, "waiting roots get a slot");
    }

    #[test]
    fn a_small_waiting_root_keeps_its_fresh_opportunity_while_four_large_roots_resume() {
        let (_temp, root) = scratch_root();
        let mut roots = Vec::new();
        for index in 0..MAX_LIVE_DISCOVERIES {
            let broad = root.join(format!("a-broad-{index}"));
            fs::create_dir(&broad).unwrap();
            for name in 0..20 {
                fs::write(broad.join(format!("notes-{name}.txt")), b"user work").unwrap();
            }
            roots.push(broad);
        }
        let small = root.join("z-small");
        cargo_target(&small.join("target"));
        roots.push(small.clone());
        age(&root, 48);
        let mut progress = HashMap::new();
        order_discovery_roots(&mut roots, &progress);
        let mut small_selected = false;
        for root in roots {
            let retained = discovery_admitted(&progress, &root);
            let selection = select_with_limits(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.5,
                later(),
                progress.entry(root.clone()).or_default(),
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        directories: 2,
                        entries: 3,
                        candidates: 2,
                        ..DiscoveryLimits::default()
                    },
                    ..SelectionLimits::default()
                },
            );
            if root == small {
                assert!(!retained, "all retained reader slots are occupied");
                assert_eq!(names(&selection), ["target"]);
                small_selected = true;
            } else {
                assert!(retained);
                assert!(!selection.complete);
                assert!(progress[&root].has_discovery());
            }
            if !retained {
                progress.get_mut(&root).unwrap().discard_discovery();
            }
        }
        assert!(small_selected, "the fifth root is examined in this cycle");
        assert_eq!(
            progress
                .values()
                .filter(|state| state.has_discovery())
                .count(),
            MAX_LIVE_DISCOVERIES,
        );
    }

    #[test]
    fn an_oversized_first_target_cannot_starve_later_targets_or_other_roots() {
        let (_temp, root) = scratch_root();
        let roots = [root.join("first-root"), root.join("second-root")];
        for root in &roots {
            for name in ["target-a-large", "target-b", "target-c"] {
                cargo_target(&root.join(name));
            }
            for index in 0..8 {
                fs::write(
                    root.join(format!("target-a-large/debug/deps/extra-{index}.rlib")),
                    b"old build output",
                )
                .unwrap();
            }
        }
        age(&root, 48);
        let config = Config::default();
        let platform = MockPlatform::healthy();
        let mut progress = HashMap::<PathBuf, SurveyProgress>::new();
        // Interleave the roots in different orders: their cursors must not
        // borrow one another's position or lose the unfinished large target.
        for (round, expected) in [None, Some("target-b"), Some("target-c"), None]
            .into_iter()
            .enumerate()
        {
            for root in roots.iter().cycle().skip(round % 2).take(2) {
                let selection = select_with_progress(
                    root,
                    &config,
                    &platform,
                    0.5,
                    later(),
                    progress.entry(root.clone()).or_default(),
                    five_entry_slice(),
                );
                assert_eq!(
                    names(&selection),
                    expected.into_iter().collect::<Vec<_>>(),
                    "round {round}: {}",
                    selection.summary(root),
                );
                assert!(!selection.complete, "a finite slice is not full coverage");
                assert!(selection.left.contains_key("unsurveyed"));
                assert_eq!(selection.discovered, 3);
            }
        }
    }

    #[test]
    fn targets_that_fit_a_full_slice_are_retried_after_a_partial_slice() {
        let (_temp, root) = scratch_root();
        let targets = ["target-a", "target-b", "target-c", "target-d"];
        for name in targets {
            cargo_target(&root.join(name));
            // Six entries per target: one fits in a ten-entry pass, two do
            // not. Advancing past the partial second target starves B/D.
            fs::write(root.join(name).join("debug/deps/extra.rlib"), b"x").unwrap();
        }
        age(&root, 48);
        let mut progress = SurveyProgress::default();
        for expected in targets {
            let selection = select_with_progress(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.5,
                later(),
                &mut progress,
                SurveyLimits {
                    entries: 10,
                    duration: SURVEY_BUDGET,
                },
            );
            assert_eq!(
                names(&selection),
                [expected],
                "{}",
                selection.summary(&root)
            );
            assert_eq!(progress.after, Some(root.join(expected)));
            assert!(!selection.complete);
        }
    }

    #[test]
    fn a_deadline_reached_during_a_later_attempt_preserves_its_full_turn() {
        let (_temp, root) = scratch_root();
        let first = root.join("target-a");
        let next = root.join("target-b");
        cargo_target(&first);
        cargo_target(&next);
        age(&root, 48);
        let now = later();
        let cutoff = now - Duration::from_hours(24);
        let mut progress = SurveyProgress::default();
        progress.order(&root, &mut [first.clone(), next.clone()]);
        let mut budget = SurveyBudget::new(SurveyLimits::default());
        assert!(check_with_progress(&first, cutoff, now, &mut budget, &mut progress, true).is_ok());
        // Model time expiring after the outer admission check, while a
        // later target's native purity lookup uses the remaining time.
        // The real survey observes that deadline and returns Unsurveyed.
        budget.deadline = Instant::now();
        assert!(matches!(
            check_with_progress(&next, cutoff, now, &mut budget, &mut progress, false),
            Err("unsurveyed"),
        ));
        assert_eq!(progress.after, Some(first));
        let selection = select_with_progress(
            &root,
            &Config::default(),
            &MockPlatform::healthy(),
            0.5,
            now,
            &mut progress,
            five_entry_slice(),
        );
        assert_eq!(names(&selection), ["target-b"]);
    }

    #[test]
    fn resumed_surveys_repeat_discovery_purity_and_idle_checks() {
        let (_temp, root) = scratch_root();
        for name in [
            "target-a-large",
            "target-b-marked",
            "target-c-recent",
            "target-d-impure",
            "target-e-idle",
        ] {
            cargo_target(&root.join(name));
        }
        fs::write(root.join("target-a-large/debug/deps/extra.rlib"), b"x").unwrap();
        age(&root, 48);
        let config = Config::default();
        let platform = MockPlatform::healthy();
        let mut progress = SurveyProgress::default();
        let first = select_with_progress(
            &root,
            &config,
            &platform,
            0.5,
            later(),
            &mut progress,
            five_entry_slice(),
        );
        assert!(first.candidates.is_empty());
        assert_eq!(progress.after, Some(root.join("target-a-large")));

        // These targets were discovered but not inspected in the first
        // slice. Their new state, not that old discovery, decides the next.
        fs::write(root.join("target-b-marked/.sbh-protect"), b"").unwrap();
        touch_ahead(&root.join("target-c-recent/debug/deps/libdemo.rlib"), 2);
        fs::create_dir(root.join("target-d-impure/trace")).unwrap();
        let mut nominated = Vec::new();
        let mut refusals = BTreeMap::new();
        for _ in 0..3 {
            let selection = select_with_progress(
                &root,
                &config,
                &platform,
                0.5,
                later(),
                &mut progress,
                five_entry_slice(),
            );
            assert_eq!(selection.discovered, 4, "the new marker hides its target");
            nominated.extend(names(&selection));
            for (reason, count) in selection.left {
                *refusals.entry(reason).or_insert(0) += count;
            }
        }
        assert_eq!(nominated, ["target-e-idle"]);
        assert!(refusals.contains_key("recent"));
        assert!(refusals.contains_key("impure"));
    }

    #[test]
    fn replaced_roots_start_fresh_and_expired_slices_spend_no_turn() {
        let (_temp, root) = scratch_root();
        for name in ["target-a", "target-b"] {
            cargo_target(&root.join(name));
        }
        age(&root, 48);
        let config = Config::default();
        let platform = MockPlatform::healthy();
        let mut progress = SurveyProgress::default();
        let first = select_with_progress(
            &root,
            &config,
            &platform,
            0.5,
            later(),
            &mut progress,
            five_entry_slice(),
        );
        assert_eq!(names(&first), ["target-a"]);
        fs::write(root.join("target-a/.sbh-protect"), b"").unwrap();
        let successor = select_with_progress(
            &root,
            &config,
            &platform,
            0.5,
            later(),
            &mut progress,
            five_entry_slice(),
        );
        assert_eq!(names(&successor), ["target-b"]);
        assert_eq!(successor.discovered, 1, "the cursor target is now hidden");
        let identity = progress.root_identity;
        let before = progress.after.clone();
        let expired = select_with_progress(
            &root,
            &config,
            &platform,
            0.5,
            later(),
            &mut progress,
            SurveyLimits {
                duration: Duration::ZERO,
                ..five_entry_slice()
            },
        );
        assert!(expired.candidates.is_empty());
        assert!(!expired.complete);
        assert_eq!(progress.after, before);

        fs::rename(&root, root.with_file_name("previous-scratch-root")).unwrap();
        for name in ["target-a", "target-b"] {
            cargo_target(&root.join(name));
        }
        age(&root, 48);
        let replacement = select_with_progress(
            &root,
            &config,
            &platform,
            0.5,
            later(),
            &mut progress,
            five_entry_slice(),
        );
        assert_ne!(progress.root_identity, identity);
        assert_eq!(names(&replacement), ["target-a"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_replaced_after_its_survey_no_longer_matches_its_identity() {
        let (_temp, root) = scratch_root();
        let target = root.join("s1/target");
        cargo_target(&target);
        age(&root, 48);
        let idle_cutoff = later() - Duration::from_hours(24);
        let surveyed = survey(&target, idle_cutoff, Instant::now() + SURVEY_BUDGET);
        assert_eq!(surveyed.kept, None);
        assert_eq!(current_identity(&target), surveyed.identity);

        // Swapped for another directory, or for a symlink to one.
        fs::rename(&target, root.join("s1/moved")).unwrap();
        cargo_target(&target);
        assert!(surveyed.identity.is_some());
        assert_ne!(current_identity(&target), surveyed.identity);
        fs::remove_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(root.join("s1/moved"), &target).unwrap();
        assert_eq!(current_identity(&target), None, "a symlink is not the dir");
    }

    #[test]
    fn a_due_root_sends_one_target_only_batch_pinned_to_its_root() {
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("s1/target"));
        age(&root, 48);
        let (del_tx, del_rx) = crossbeam_channel::bounded(1);
        let platform = MockPlatform::healthy();
        let pressure = red_pressure();
        let due = probe_root(&root, &platform, &pressure).unwrap();
        let mut config = Config::default();
        config.scanner.target_only_roots = vec![root.clone()];

        let summary = run_root(
            &due,
            &config,
            &platform,
            &del_tx,
            later(),
            &Arc::new(AtomicBool::new(false)),
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        let batch = del_rx
            .try_recv()
            .unwrap_or_else(|_| panic!("no batch: {summary}"));
        assert_eq!(batch.target_only_root, Some(resolve_absolute_path(&root)));
        assert_eq!(batch.pressure_level, PressureLevel::Red);
        assert_eq!(batch.candidates.len(), 1);
        let candidate = &batch.candidates[0];
        assert!(candidate.path.starts_with(resolve_absolute_path(&root)));
        assert!(candidate.identity.is_some());
        assert!(
            batch
                .target_only_consent
                .as_ref()
                .unwrap()
                .permits(batch.target_only_root.as_ref().unwrap(), &config.scanner,)
        );
    }

    #[test]
    fn material_reloads_permanently_revoke_old_target_only_consent() {
        type ScopeChange = fn(&mut ScannerConfig);
        let cases: [(&str, ScopeChange); 10] = [
            ("disabled", |scanner| scanner.target_only_roots.clear()),
            ("different roots", |scanner| {
                scanner.target_only_roots = vec!["/different".into()];
            }),
            ("idle window", |scanner| scanner.target_only_idle_hours += 1),
            ("minimum age", |scanner| scanner.min_file_age_minutes += 1),
            ("excluded path", |scanner| {
                scanner.excluded_paths.push("/scratch/new-work".into());
            }),
            ("protected path", |scanner| {
                scanner.protected_paths.push("/scratch/new-work/**".into());
            }),
            ("scanner roots", |scanner| {
                scanner.root_paths.push("/new-scan-root".into());
            }),
            ("source permission", |scanner| {
                scanner.allow_source_tree_roots = !scanner.allow_source_tree_roots;
            }),
            ("symlinks", |scanner| {
                scanner.follow_symlinks = !scanner.follow_symlinks;
            }),
            ("devices", |scanner| {
                scanner.cross_devices = !scanner.cross_devices;
            }),
        ];
        let root = Path::new("/scratch");
        let scanner = ScannerConfig {
            target_only_roots: vec![root.into()],
            ..Default::default()
        };
        for (label, change) in cases {
            let mut tier = TargetTier::default();
            tier.update_config(&scanner);
            let old = TargetOnlyConsent::new(root, &scanner, Arc::clone(&tier.revoked));
            assert!(old.permits(root, &scanner), "{label}");
            tier.running.store(true, Ordering::Release);
            let guard = RunningGuard(Arc::clone(&tier.running));
            tier.last_start = Some(Instant::now());
            tier.last_probe = Some(Instant::now());
            let old_progress = Arc::clone(&tier.survey_progress);
            let old_roots = Arc::clone(&tier.expanded_roots);
            *old_roots.lock() = vec![root.to_path_buf()];
            old_progress.lock().insert(
                root.to_path_buf(),
                SurveyProgress {
                    root_identity: None,
                    after: Some(root.join("target-before-reload")),
                    ..SurveyProgress::default()
                },
            );

            let mut replacement = scanner.clone();
            change(&mut replacement);
            tier.update_config(&replacement);
            assert!(!old.permits(root, &replacement), "{label}");
            assert!(
                !old.permits(root, &scanner),
                "{label}: old authority is revoked"
            );
            assert!(
                tier.running.load(Ordering::Acquire),
                "{label}: worker keeps its slot"
            );
            assert!(tier.last_start.is_none(), "{label}");
            assert!(tier.last_probe.is_none(), "{label}");
            assert!(tier.observation_paths().is_empty(), "{label}");
            *old_roots.lock() = vec![root.join("late-old-expansion")];
            assert!(tier.observation_paths().is_empty(), "{label}");
            assert!(
                !Arc::ptr_eq(&old_progress, &tier.survey_progress),
                "{label}"
            );
            old_progress.lock().insert(
                root.to_path_buf(),
                SurveyProgress {
                    root_identity: None,
                    after: Some(root.join("late-old-worker")),
                    ..SurveyProgress::default()
                },
            );
            assert!(tier.survey_progress.lock().is_empty(), "{label}");

            tier.update_config(&scanner);
            assert!(
                !old.permits(root, &scanner),
                "{label}: re-enabling cannot revive old work"
            );
            let current = TargetOnlyConsent::new(root, &scanner, Arc::clone(&tier.revoked));
            assert!(
                current.permits(root, &scanner),
                "{label}: future work has fresh consent"
            );
            assert!(
                !current.permits(Path::new("/other-root"), &scanner),
                "{label}"
            );
            drop(guard);
        }
    }

    #[test]
    fn a_revoked_worker_that_hangs_gives_its_slot_back() {
        let mut tier = TargetTier::default();
        let mut lost = LostWorkers::default();
        let (answer, silence) = crossbeam_channel::bounded::<()>(0);
        tier.running.store(true, Ordering::Release);
        let guard = RunningGuard(Arc::clone(&tier.running));
        tier.worker_revoked = Arc::clone(&tier.revoked);
        tier.worker = Some(std::thread::spawn(move || {
            let _guard = guard;
            let _ = silence.recv();
        }));
        tier.give_up_revoked(&mut lost);
        assert!(
            tier.worker.is_some(),
            "it still works for the current scope"
        );

        tier.withdraw_pressure();
        tier.give_up_revoked(&mut lost);
        assert!(tier.worker.is_none() && !tier.running.load(Ordering::Acquire));
        drop(answer);
    }

    #[test]
    fn event_and_worker_tuning_preserve_target_only_consent() {
        let root = Path::new("/scratch");
        let mut scanner = ScannerConfig {
            target_only_roots: vec![root.into()],
            ..Default::default()
        };
        let mut tier = TargetTier::default();
        tier.update_config(&scanner);
        let consent = TargetOnlyConsent::new(root, &scanner, Arc::clone(&tier.revoked));
        let progress = Arc::clone(&tier.survey_progress);
        scanner.parallelism += 1;
        scanner.event_watch_budget += 1;
        scanner.event_source = crate::core::config::ScannerEventSourceMode::ReconciliationOnly;
        tier.update_config(&scanner);
        assert!(consent.permits(root, &scanner));
        assert!(Arc::ptr_eq(&progress, &tier.survey_progress));
    }

    #[test]
    fn queued_target_only_batch_stays_revoked_after_disable_and_reenable() {
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("s1/target"));
        age(&root, 48);
        let mut config = Config::default();
        config.scanner.target_only_roots = vec![root.clone()];
        let mut tier = TargetTier::default();
        tier.update_config(&config.scanner);
        let old_token = Arc::clone(&tier.revoked);
        let platform = MockPlatform::healthy();
        let pressure = red_pressure();
        let due = probe_root(&root, &platform, &pressure).unwrap();
        let (send, receive) = crossbeam_channel::bounded(1);
        let summary = run_root(
            &due,
            &config,
            &platform,
            &send,
            later(),
            &old_token,
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        let batch = receive.try_recv().unwrap_or_else(|_| panic!("{summary}"));
        let witness = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(witness.permits(bound_root, &config.scanner));

        let mut disabled = config.scanner.clone();
        disabled.target_only_roots.clear();
        tier.update_config(&disabled);
        tier.update_config(&config.scanner);
        assert!(!witness.permits(bound_root, &config.scanner));
        let summary = run_root(
            &due,
            &config,
            &platform,
            &send,
            later(),
            &old_token,
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        assert!(summary.contains("consent revoked"));
        assert!(
            receive.try_recv().is_err(),
            "old worker cannot submit another root"
        );
    }

    #[test]
    fn an_open_file_or_a_working_directory_inside_keeps_the_target() {
        let (_temp, root) = scratch_root();
        let open = root.join("s1/target-open");
        let cwd = root.join("s2/target-cwd");
        let idle = root.join("s3/target-idle");
        for dir in [&open, &cwd, &idle] {
            cargo_target(dir);
        }
        age(&root, 48);
        let platform = MockPlatform::healthy()
            .with_open_file(OpenFile {
                pid: 4242,
                path: open.join("debug/deps/libdemo.rlib"),
                fd: Some(3),
                kind: OpenFileKind::Regular,
                mode: OpenFileMode::Read,
            })
            .with_process(ProcessInfo {
                pid: 4343,
                parent_pid: None,
                name: "cargo".to_string(),
                command_line: Vec::new(),
                executable: None,
                cwd: Some(cwd.join("debug")),
                start_time_unix_ms: None,
                virtual_memory_bytes: None,
                resident_memory_bytes: None,
                cpu_user_micros: None,
                cpu_system_micros: None,
            });

        let selection = select_in(&root, &platform);
        assert_eq!(
            names(&selection),
            ["target-idle"],
            "{}",
            selection.summary(&root)
        );
        assert_eq!(selection.left.get("vetoed"), Some(&2));
    }

    #[test]
    fn the_root_itself_is_never_a_candidate_and_a_marked_root_is_not_walked() {
        let (_temp, root) = scratch_root();
        cargo_target(&root);
        cargo_target(&root.join("s1/target-inner"));
        age(&root, 48);
        // The root's own cargo files do not make it a candidate, and
        // discovery still walks below it.
        let selection = select_in(&root, &MockPlatform::healthy());
        assert_eq!(names(&selection), ["target-inner"]);

        fs::write(root.join(".sbh-protect"), b"").unwrap();
        let selection = select_in(&root, &MockPlatform::healthy());
        assert!(selection.candidates.is_empty());
        assert_eq!(selection.discovered, 0);
    }

    #[test]
    fn root_patterns_expand_to_matching_directories_only() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for name in ["claude-501", "claude-502", "other"] {
            fs::create_dir(temp.path().join(name)).unwrap();
        }
        fs::write(temp.path().join("claude-file"), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(temp.path().join("other"), temp.path().join("claude-link"))
            .unwrap();

        let roots = expand_roots(&[temp.path().join("claude-*")]);
        assert_eq!(
            roots,
            [
                temp.path().join("claude-501"),
                temp.path().join("claude-502")
            ]
        );
        assert!(expand_roots(&[temp.path().join("absent-*")]).is_empty());
    }

    /// A folder that cannot be listed is not an empty one (bd-2ehh). Root is
    /// let in by every mode, so this proves something only as another user.
    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_listed_is_counted() {
        use std::os::unix::fs::PermissionsExt;

        if crate::platform::running_as_root() {
            return;
        }
        let (_temp, root) = scratch_root();
        let closed = root.join("closed");
        fs::create_dir(&closed).unwrap();
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o100)).unwrap();
        let selection = select_in(&root, &MockPlatform::healthy());
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(selection.left.get("folder_unreadable"), Some(&1));
        assert!(
            selection
                .summary(&root)
                .contains("target dirs=0 nominated=0 (0 B) left: folder_unreadable=1"),
            "{}",
            selection.summary(&root)
        );
    }

    #[test]
    fn release_profiles_and_target_triples_are_cargo_output() {
        for profile in ["release-lto", "release-with-debug", "release-2"] {
            assert!(is_cargo_entry(profile, true), "{profile}");
        }
        for other in [
            "release-",
            "release_lto",
            "Release-LTO",
            "criterion",
            "nextest",
        ] {
            assert!(!is_cargo_entry(other, true), "{other}");
        }
        // Names cargo uses for files are not cargo's when they are directories.
        assert!(is_cargo_entry(".cargo-lock", false));
        assert!(!is_cargo_entry(".cargo-lock", true));
        assert!(!is_cargo_entry("debug", false));
    }

    #[test]
    fn target_triples_are_recognized_and_custom_profiles_are_not() {
        for triple in [
            "x86_64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "wasm32-wasip1",
            "wasm32-unknown-unknown",
            "armv7-unknown-linux-gnueabihf",
            "thumbv7em-none-eabihf",
            "riscv64gc-unknown-linux-gnu",
            "wasm32v1-none",
            "aarch64-linux-android",
        ] {
            assert!(is_target_triple(triple), "{triple}");
        }
        for other in [
            "release-lto",
            "debug",
            "trace",
            "e2e-logs",
            "x86_64",
            "wasm32-",
            "notes",
            // An architecture and an agent's own word are not a triple.
            "x86_64-trace",
            "arm-e2e",
            "wasm32-replay",
        ] {
            assert!(!is_target_triple(other), "{other}");
        }
    }

    pub(in crate::daemon) mod scheduling {
        use super::*;
        use crate::core::errors::Result;
        use crate::platform::pal::{
            FsStats, MemoryInfo, MountPoint, PlatformPaths, ServiceManager,
        };
        use crate::platform::types::{ExecutablesResult, MappedRegion, OpenFilesResult};

        struct ProbePlatform {
            inner: MockPlatform,
            requests: Sender<PathBuf>,
            permits: Receiver<()>,
        }

        impl Platform for ProbePlatform {
            fn fs_stats(&self, path: &Path) -> Result<FsStats> {
                let _ = self.requests.send(path.to_path_buf());
                let _ = self.permits.recv();
                self.inner.fs_stats(path)
            }

            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                self.inner.mount_points()
            }

            fn is_ram_backed(&self, path: &Path) -> Result<bool> {
                self.inner.is_ram_backed(path)
            }

            fn default_paths(&self) -> PlatformPaths {
                self.inner.default_paths()
            }

            fn memory_info(&self) -> Result<MemoryInfo> {
                self.inner.memory_info()
            }

            fn service_manager(&self) -> Box<dyn ServiceManager> {
                self.inner.service_manager()
            }

            fn process_list(&self) -> Result<Vec<ProcessInfo>> {
                self.inner.process_list()
            }

            fn open_files_under(&self, path: &Path) -> Result<OpenFilesResult> {
                self.inner.open_files_under(path)
            }

            fn executables_under(&self, path: &Path) -> Result<ExecutablesResult> {
                self.inner.executables_under(path)
            }

            fn mmap_regions_under(&self, path: &Path) -> Result<Vec<MappedRegion>> {
                self.inner.mmap_regions_under(path)
            }
        }

        struct ProbeFixture {
            platform: Arc<dyn Platform>,
            requests: Receiver<PathBuf>,
            permits: parking_lot::Mutex<Option<Sender<()>>>,
        }

        impl ProbeFixture {
            fn new() -> Self {
                let (requests_tx, requests) = crossbeam_channel::unbounded();
                let (permits_tx, permits) = crossbeam_channel::unbounded();
                Self {
                    platform: Arc::new(ProbePlatform {
                        inner: MockPlatform::healthy(),
                        requests: requests_tx,
                        permits,
                    }),
                    requests,
                    permits: parking_lot::Mutex::new(Some(permits_tx)),
                }
            }

            fn requested(&self, root: &Path) {
                assert_eq!(
                    self.requests.recv_timeout(Duration::from_secs(5)).unwrap(),
                    root
                );
            }

            fn release_next(&self) {
                self.permits.lock().as_ref().unwrap().send(()).unwrap();
            }

            fn release_all(&self) {
                // Disconnecting wakes both the current probe and any later
                // probe, including during failure cleanup.
                self.permits.lock().take();
            }

            fn monitor(
                &self,
                mut tier: TargetTier,
                work: impl FnOnce(&mut TargetTier) + Send + 'static,
            ) -> TargetTier {
                let (send, receive) = crossbeam_channel::bounded(1);
                let caller = std::thread::spawn(move || {
                    work(&mut tier);
                    let _ = send.send(tier);
                });
                let result = receive.recv_timeout(Duration::from_secs(5));
                if result.is_err() {
                    self.release_all();
                }
                caller.join().unwrap();
                result.expect("monitor tick waited for a blocked target-only filesystem probe")
            }
        }

        impl Drop for ProbeFixture {
            fn drop(&mut self) {
                self.release_all();
            }
        }

        struct ProbeLogger {
            handle: ActivityLoggerHandle,
            join: Option<std::thread::JoinHandle<()>>,
            _directory: tempfile::TempDir,
        }

        impl ProbeLogger {
            fn new() -> Self {
                let directory = tempfile::tempdir().unwrap();
                let (handle, join) =
                    crate::logger::dual::spawn_logger(crate::logger::dual::DualLoggerConfig {
                        sqlite_path: None,
                        jsonl_config: crate::logger::jsonl::JsonlConfig {
                            path: directory.path().join("activity.jsonl"),
                            fallback_path: None,
                            max_size_bytes: 1_048_576,
                            max_rotated_files: 0,
                            fsync_interval_secs: 0,
                        },
                        channel_capacity: 32,
                        run_id: None,
                    })
                    .unwrap();
                Self {
                    handle,
                    join: Some(join),
                    _directory: directory,
                }
            }
        }

        impl Drop for ProbeLogger {
            fn drop(&mut self) {
                self.handle.shutdown();
                if let Some(join) = self.join.take() {
                    join.join().unwrap();
                }
            }
        }

        fn config(root: &Path) -> Config {
            let mut config = Config::default();
            config.scanner.target_only_roots = vec![root.to_path_buf()];
            // The test's files have just been born. Exercise the scheduler
            // without waiting for their configured idle window to elapse.
            config.scanner.target_only_idle_hours = 0;
            config.scanner.min_file_age_minutes = 0;
            config
        }

        pub(in crate::daemon) fn finish(tier: &mut TargetTier) {
            let deadline = Instant::now() + Duration::from_secs(5);
            while tier.worker.is_some() {
                tier.poll_worker();
                assert!(Instant::now() < deadline, "released worker did not finish");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(!tier.running.load(Ordering::Acquire));
        }

        #[test]
        fn blocked_target_probe_leaves_monitor_responsive_and_keeps_one_worker() {
            let (_temp, root) = scratch_root();
            let fixture = ProbeFixture::new();
            let logger = ProbeLogger::new();
            let config = config(&root);
            let (del_tx, del_rx) = crossbeam_channel::bounded(1);
            let first_config = config.clone();
            let first_platform = Arc::clone(&fixture.platform);
            let first_logger = logger.handle.clone();
            let first_tx = del_tx.clone();
            let tier = fixture.monitor(TargetTier::default(), move |tier| {
                tier.tick(
                    Instant::now(),
                    &first_config,
                    &first_platform,
                    &red_mounts(),
                    &first_tx,
                    &first_logger,
                );
            });
            fixture.requested(&root);
            assert_eq!(tier.observation_paths(), vec![root]);
            assert!(tier.running.load(Ordering::Acquire));
            let platform = Arc::clone(&fixture.platform);
            let handle = logger.handle.clone();
            let mut tier = fixture.monitor(tier, move |tier| {
                assert!(tier.take_forecast_intervention(), "new worker is retained");
                for multiplier in 1..=4 {
                    assert!(tier.take_forecast_intervention(), "worker is still active");
                    tier.tick(
                        Instant::now() + PASS_INTERVAL * multiplier,
                        &config,
                        &platform,
                        &red_mounts(),
                        &del_tx,
                        &handle,
                    );
                }
            });
            assert!(
                fixture.requests.try_recv().is_err(),
                "one native worker only"
            );
            assert!(del_rx.try_recv().is_err());
            fixture.release_all();
            finish(&mut tier);
            assert!(
                tier.last_start.is_some(),
                "the released, due root was surveyed"
            );
            assert!(
                tier.take_forecast_intervention(),
                "completion covers one observation"
            );
            assert!(!tier.take_forecast_intervention());
        }

        #[test]
        fn revoked_blocked_target_probe_never_revives_after_reenable() {
            let (_temp, root) = scratch_root();
            cargo_target(&root.join("session/target"));
            let fixture = ProbeFixture::new();
            let logger = ProbeLogger::new();
            let config = config(&root);
            let (del_tx, del_rx) = crossbeam_channel::bounded(1);
            let first_config = config.clone();
            let first_platform = Arc::clone(&fixture.platform);
            let first_logger = logger.handle.clone();
            let first_tx = del_tx.clone();
            let mut tier = fixture.monitor(TargetTier::default(), move |tier| {
                tier.tick(
                    Instant::now(),
                    &first_config,
                    &first_platform,
                    &red_mounts(),
                    &first_tx,
                    &first_logger,
                );
            });
            fixture.requested(&root);
            let mut disabled = config.clone();
            disabled.scanner.target_only_roots.clear();
            for next in [&disabled, &config] {
                tier.tick(
                    Instant::now(),
                    next,
                    &fixture.platform,
                    &red_mounts(),
                    &del_tx,
                    &logger.handle,
                );
            }
            assert!(fixture.requests.try_recv().is_err());
            fixture.release_all();
            finish(&mut tier);
            assert!(
                del_rx.try_recv().is_err(),
                "old scope cannot submit a batch"
            );
            assert!(
                tier.last_start.is_none(),
                "old work cannot spend the new cooldown"
            );
            assert!(
                tier.take_forecast_intervention(),
                "completion before observation must retain the start",
            );
            assert!(!tier.take_forecast_intervention());

            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &red_mounts(),
                &del_tx,
                &logger.handle,
            );
            finish(&mut tier);
            let batch = del_rx
                .try_recv()
                .expect("a fresh generation still nominates the target");
            assert_eq!(batch.candidates.len(), 1);
            assert_eq!(batch.target_only_root, Some(resolve_absolute_path(&root)));
        }

        #[test]
        fn withdrawn_pressure_revokes_blocked_and_queued_work_after_recovery() {
            assert_monitor_withdraws_pressure(&mut TargetTier::withdraw_pressure);
        }

        #[test]
        fn retired_readers_are_bounded_and_drained_even_after_disabling_the_tier() {
            let (_temp, root) = scratch_root();
            let fixture = ProbeFixture::new();
            let logger = ProbeLogger::new();
            let config = config(&root);
            let mut tier = TargetTier::default();
            tier.update_config(&config.scanner);
            let mut progress = SurveyProgress::default();
            progress.prepare(&root);
            progress.discovery = retained_session_reader(&root);
            assert_eq!(progress.discovery.stack.len(), 2);
            tier.survey_progress.lock().insert(root.clone(), progress);
            let retired = Arc::downgrade(&tier.survey_progress);

            // Hold the existing slot so the ownership handoff can be observed
            // before its asynchronous retirement finishes. Readers are real
            // native directory descriptors, not cached permission tokens.
            tier.running.store(true, Ordering::Release);
            let guard = RunningGuard(Arc::clone(&tier.running));
            for _ in 0..4 {
                tier.withdraw_pressure();
                let held = retired.upgrade().expect("revocation must retain readers");
                assert!(Arc::ptr_eq(tier.retired_progress.as_ref().unwrap(), &held));
                assert!(held.lock()[&root].has_discovery());
                assert!(tier.survey_progress.lock().is_empty());
                assert!(tier.worker.is_none(), "occupied slots are never replaced");
            }
            let mut disabled = config;
            disabled.scanner.target_only_roots.clear();
            tier.update_config(&disabled.scanner);
            assert!(retired.upgrade().is_some());
            drop(guard);

            let (del_tx, del_rx) = crossbeam_channel::bounded(1);
            tier.tick(
                Instant::now(),
                &disabled,
                &fixture.platform,
                &red_mounts(),
                &del_tx,
                &logger.handle,
            );
            finish(&mut tier);
            assert!(tier.retired_progress.is_none());
            assert!(
                retired.upgrade().is_none(),
                "the worker retired the readers"
            );
            assert!(
                fixture.requests.try_recv().is_err(),
                "disabled roots are not probed"
            );
            assert!(del_rx.try_recv().is_err());
            assert!(
                root.join("session/target-0/debug/deps/libdemo.rlib")
                    .is_file()
            );
        }

        pub(in crate::daemon) fn assert_monitor_withdraws_pressure(
            withdraw: &mut impl FnMut(&mut TargetTier),
        ) {
            let (_temp, root) = scratch_root();
            cargo_target(&root.join("session/target"));
            let fixture = ProbeFixture::new();
            let logger = ProbeLogger::new();
            let config = config(&root);
            let (del_tx, del_rx) = crossbeam_channel::bounded(2);
            let first_config = config.clone();
            let first_platform = Arc::clone(&fixture.platform);
            let first_logger = logger.handle.clone();
            let first_tx = del_tx.clone();
            let mut tier = fixture.monitor(TargetTier::default(), move |tier| {
                tier.tick(
                    Instant::now(),
                    &first_config,
                    &first_platform,
                    &red_mounts(),
                    &first_tx,
                    &first_logger,
                );
            });
            fixture.requested(&root);
            let old_token = Arc::clone(&tier.revoked);
            let bound_root = resolve_absolute_path(&root);
            let queued =
                TargetOnlyConsent::new(&bound_root, &config.scanner, Arc::clone(&old_token));
            let old_progress = Arc::clone(&tier.survey_progress);
            let withdrawal_started = Instant::now();
            withdraw(&mut tier);
            withdraw(&mut tier);
            assert!(
                withdrawal_started.elapsed() < Duration::from_secs(1),
                "pressure withdrawal waited for the blocked worker"
            );
            assert!(old_token.load(Ordering::Acquire));
            assert!(!queued.permits(&bound_root, &config.scanner));
            assert!(tier.pressure.read().observed_at.is_none());
            assert!(tier.pressure.read().mounts.is_empty());
            assert_eq!(tier.observation_paths(), vec![root]);
            assert!(tier.running.load(Ordering::Acquire));
            assert!(!Arc::ptr_eq(&old_progress, &tier.survey_progress));

            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &red_mounts(),
                &del_tx,
                &logger.handle,
            );
            assert!(
                fixture.requests.try_recv().is_err(),
                "blocked slot is retained"
            );
            assert!(!queued.permits(&bound_root, &config.scanner));
            fixture.release_all();
            finish(&mut tier);
            assert!(
                del_rx.try_recv().is_err(),
                "old worker cannot publish after recovery"
            );
            assert!(tier.last_start.is_none());

            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &red_mounts(),
                &del_tx,
                &logger.handle,
            );
            finish(&mut tier);
            let batch = del_rx.try_recv().expect("fresh pressure admits new work");
            assert_eq!(batch.candidates.len(), 1);
            assert!(
                batch
                    .target_only_consent
                    .as_ref()
                    .unwrap()
                    .permits(batch.target_only_root.as_ref().unwrap(), &config.scanner,)
            );
            assert!(!queued.permits(&bound_root, &config.scanner));
        }

        #[test]
        fn pressure_recovery_while_final_probe_waits_prevents_dispatch() {
            let (_temp, root) = scratch_root();
            cargo_target(&root.join("session/target"));
            let fixture = ProbeFixture::new();
            let logger = ProbeLogger::new();
            let config = config(&root);
            let (del_tx, del_rx) = crossbeam_channel::bounded(1);
            let first_config = config.clone();
            let first_platform = Arc::clone(&fixture.platform);
            let first_logger = logger.handle.clone();
            let first_tx = del_tx.clone();
            let mut tier = fixture.monitor(TargetTier::default(), move |tier| {
                tier.tick(
                    Instant::now(),
                    &first_config,
                    &first_platform,
                    &red_mounts(),
                    &first_tx,
                    &first_logger,
                );
            });
            fixture.requested(&root);
            fixture.release_next();
            // Selection completed. The second probe, immediately before
            // publication, must use the new controller sample after it wakes.
            fixture.requested(&root);
            tier.tick(
                Instant::now(),
                &config,
                &fixture.platform,
                &HashMap::from([(PathBuf::from("/"), (PressureLevel::Green, 0.0))]),
                &del_tx,
                &logger.handle,
            );
            assert!(del_rx.try_recv().is_err());
            fixture.release_all();
            finish(&mut tier);
            assert!(
                del_rx.try_recv().is_err(),
                "recovered pressure revokes dispatch"
            );

            tier.tick(
                Instant::now() + PASS_INTERVAL,
                &config,
                &fixture.platform,
                &red_mounts(),
                &del_tx,
                &logger.handle,
            );
            finish(&mut tier);
            assert_eq!(del_rx.try_recv().unwrap().candidates.len(), 1);
        }

        #[test]
        fn expired_monitor_evidence_cannot_publish_a_surveyed_target() {
            let (_temp, root) = scratch_root();
            cargo_target(&root.join("session/target"));
            age(&root, 48);
            let platform = MockPlatform::healthy();
            let pressure = red_pressure();
            let due = probe_root(&root, &platform, &pressure).unwrap();
            pressure.write().observed_at = Some(
                Instant::now()
                    .checked_sub(PRESSURE_MAX_AGE)
                    .expect("test clock supports expired pressure evidence"),
            );
            let (del_tx, del_rx) = crossbeam_channel::bounded(1);
            let summary = run_root(
                &due,
                &config(&root),
                &platform,
                &del_tx,
                later(),
                &Arc::new(AtomicBool::new(false)),
                &pressure,
                &mut SurveyProgress::default(),
                None,
            );
            assert!(summary.contains("nominated=1"), "{summary}");
            assert!(
                summary.contains("current pressure unavailable"),
                "{summary}"
            );
            assert!(del_rx.try_recv().is_err());
        }
    }

    #[test]
    fn a_tier_with_no_roots_never_starts_a_pass() {
        let mut tier = TargetTier::default();
        let mut config = Config::default();
        config.scanner.target_only_roots.clear();
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::healthy());
        let (del_tx, del_rx) = crossbeam_channel::bounded(1);
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let (logger, join) =
            crate::logger::dual::spawn_logger(crate::logger::dual::DualLoggerConfig {
                sqlite_path: None,
                jsonl_config: crate::logger::jsonl::JsonlConfig {
                    path: temp.path().join("activity.jsonl"),
                    fallback_path: None,
                    max_size_bytes: 1_048_576,
                    max_rotated_files: 0,
                    fsync_interval_secs: 0,
                },
                channel_capacity: 64,
                run_id: None,
            })
            .unwrap();
        tier.tick(
            Instant::now(),
            &config,
            &platform,
            &HashMap::new(),
            &del_tx,
            &logger,
        );
        assert!(tier.last_start.is_none());
        assert!(del_rx.try_recv().is_err());
        logger.shutdown();
        join.join().unwrap();
    }

    #[test]
    fn shallow_first_discovery_finds_depth_1_and_2_targets_ahead_of_deep_non_target_subtrees() {
        let (_temp, root) = scratch_root();
        // Create a deep non-target tree with many regular files at depth 3..4.
        let deep_noise = root.join("aaa-huge-films/layer1/frames");
        fs::create_dir_all(&deep_noise).unwrap();
        for idx in 0..300 {
            fs::write(deep_noise.join(format!("frame-{idx:04}.bin")), b"x").unwrap();
        }
        // Place real Cargo targets at depth 1 and depth 2 after the noise prefix.
        let depth1_target = root.join("zzz-depth1-target");
        let depth2_target = root.join("zzz-group/depth2-target");
        cargo_target(&depth1_target);
        cargo_target(&depth2_target);

        let mut progress = DiscoveryProgress::default();
        let mut found = Vec::new();
        // Tight entry budget (50 entries << 300 noise files): DFS diving into
        // `aaa-huge-films/layer1/frames` would exhaust 50 entries with 0 targets;
        // shallow-first discovery must find both depth-1 and depth-2 targets first.
        let _ = progress.discover(
            &root,
            current_identity(&root).unwrap(),
            &[],
            &mut found,
            DiscoveryLimits {
                entries: 50,
                ..DiscoveryLimits::default()
            },
        );
        assert!(
            found.contains(&depth1_target),
            "depth-1 target must be discovered ahead of deep non-target noise: {found:?}"
        );
        assert!(
            found.contains(&depth2_target),
            "depth-2 target must be discovered ahead of deep non-target noise: {found:?}"
        );
    }

    #[test]
    fn rustc_info_cargo_target_without_cachedir_tag_is_classified_definite_and_nominated() {
        for (unit_layout, profile) in [
            (false, "release"),
            (true, "debug"),
            (true, "release"),
            (true, "release-lto"),
            (true, "x86_64-unknown-linux-gnu/release"),
        ] {
            for target_name in ["target", "darwin-arm64"] {
                let (_temp, root) = scratch_root();
                let target = root.join("dsr-dcg-v0170").join(target_name);
                let output = target.join(profile);
                if unit_layout {
                    let unit = output.join("build/example/0123456789abcdef");
                    fs::create_dir_all(unit.join("out")).unwrap();
                    fs::create_dir(unit.join("fingerprint")).unwrap();
                    fs::write(output.join(".cargo-build-lock"), b"").unwrap();
                    fs::write(unit.join("fingerprint/lib-example"), b"0123456789abcdef").unwrap();
                    fs::write(unit.join("fingerprint/lib-example.json"), b"{}").unwrap();
                    fs::write(unit.join("out/libexample.rlib"), vec![0xAA_u8; 8192]).unwrap();
                } else {
                    fs::create_dir_all(output.join("deps")).unwrap();
                    fs::create_dir(output.join(".fingerprint")).unwrap();
                    fs::create_dir(output.join("build")).unwrap();
                    fs::write(output.join("deps/libexample.rlib"), vec![0xAA_u8; 8192]).unwrap();
                }
                fs::write(target.join(".rustc_info.json"), r#"{"outputs":{}}"#).unwrap();
                age(&root, 48);

                let mut progress = SurveyProgress::default();
                let selection = select_with_progress(
                    &root,
                    &Config::default(),
                    &MockPlatform::healthy(),
                    0.9,
                    later(),
                    &mut progress,
                    SurveyLimits::default(),
                );
                assert_eq!(selection.discovered, 1);
                assert_eq!(
                    selection.candidates.len(),
                    1,
                    "{target_name}/{profile}, units={unit_layout}: left={:?}",
                    selection.left
                );
                let candidate = &selection.candidates[0];
                assert_eq!(candidate.path, resolve_absolute_path(&target));
                assert_eq!(
                    candidate.classification.category,
                    ArtifactCategory::RustTarget
                );
                assert_eq!(
                    candidate.decision.certainty,
                    crate::scanner::scoring::ArtifactCertainty::Definite
                );
                assert_eq!(candidate.decision.action, DecisionAction::Delete);
                if unit_layout {
                    assert_eq!(
                        candidate.classification.pattern_name,
                        crate::scanner::cargo_profile::ROOT_PATTERN_NAME
                    );
                    let mut signals = structural_signals_for_path(&target);
                    enrich_cargo_profile_signals(&target, &mut signals);
                    assert!(!signals.has_cachedir_tag);
                    assert!(!signals.has_fingerprint);
                    assert!(!signals.has_deps);
                    assert!(!signals.has_incremental);
                }
            }
        }
    }

    #[test]
    fn shared_unit_roots_nominate_each_profile_without_nominating_containers() {
        for profiles in [
            ["debug", "release"],
            [
                "x86_64-unknown-linux-gnu/debug",
                "x86_64-unknown-linux-gnu/release",
            ],
            [
                "x86_64-unknown-linux-gnu/debug",
                "wasm32-wasip1/release-lto",
            ],
        ] {
            for tagged in [false, true] {
                let (_temp, root) = scratch_root();
                let target = root.join("session/darwin-arm64");
                let outputs = profiles.map(|profile| target.join(profile));
                for output in &outputs {
                    cargo_unit_profile(output);
                }
                fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
                if tagged {
                    fs::write(target.join("CACHEDIR.TAG"), TAG).unwrap();
                }
                age(&root, 48);
                assert!(!still_pure(&target), "a shared root remains a container");

                let selection = select(
                    &root,
                    &Config::default(),
                    &MockPlatform::healthy(),
                    0.9,
                    later(),
                );
                assert!(selection.complete, "{}", selection.summary(&root));
                assert_eq!(selection.discovered, 2);
                assert_eq!(selection.candidates.len(), 2, "{:?}", selection.left);
                for output in &outputs {
                    let candidate = selection
                        .candidates
                        .iter()
                        .find(|candidate| candidate.path == resolve_absolute_path(output))
                        .expect("each profile is an independent cleanup unit");
                    assert_eq!(
                        candidate.classification.pattern_name,
                        crate::scanner::cargo_profile::PATTERN_NAME
                    );
                    assert_eq!(
                        candidate.decision.certainty,
                        crate::scanner::scoring::ArtifactCertainty::Definite
                    );
                    assert_eq!(candidate.decision.action, DecisionAction::Delete);
                }
            }
        }
    }

    #[test]
    fn fresh_or_open_shared_debug_does_not_hide_idle_release() {
        for open in [false, true] {
            let (_temp, root) = scratch_root();
            let target = root.join("session/darwin-arm64");
            let debug = target.join("debug");
            let release = target.join("release");
            cargo_unit_profile(&debug);
            cargo_unit_profile(&release);
            fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
            age(&root, 48);
            let artifact = debug.join("build/example/0123456789abcdef/out/libexample.rlib");
            let platform = if open {
                MockPlatform::healthy().with_open_file(OpenFile {
                    pid: 4242,
                    path: artifact,
                    fd: Some(3),
                    kind: OpenFileKind::Regular,
                    mode: OpenFileMode::Read,
                })
            } else {
                touch_ahead(&artifact, 2);
                MockPlatform::healthy()
            };

            let selection = select(&root, &Config::default(), &platform, 0.9, later());
            assert_eq!(selection.discovered, 2);
            assert_eq!(names(&selection), ["release"], "{:?}", selection.left);
            assert_eq!(
                selection.candidates[0].path,
                resolve_absolute_path(&release)
            );
            assert_eq!(
                selection.left.get(if open { "vetoed" } else { "recent" }),
                Some(&1)
            );
        }
    }

    #[test]
    fn shared_profile_discovery_resumes_at_the_existing_root_depth_limit() {
        let (_temp, root) = scratch_root();
        let target = root.join("a/b/c/d/e/darwin-arm64");
        let outputs = [
            target.join("x86_64-unknown-linux-gnu/debug"),
            target.join("x86_64-unknown-linux-gnu/release"),
        ];
        for output in &outputs {
            cargo_unit_profile(output);
        }
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let mut progress = SurveyProgress::default();
        let mut nominated = std::collections::BTreeSet::new();
        let mut complete = false;
        for _ in 0..100 {
            let selection = select_with_limits(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.9,
                later(),
                &mut progress,
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        directories: 2,
                        entries: 2,
                        candidates: 1,
                        ..DiscoveryLimits::default()
                    },
                    ..SelectionLimits::default()
                },
            );
            assert!(progress.discovery.stack.len() <= MAX_PROFILE_DEPTH);
            for candidate in selection.candidates {
                assert!(
                    nominated.insert(candidate.path),
                    "a slice repeated a profile"
                );
            }
            if selection.complete {
                complete = true;
                break;
            }
        }
        assert!(complete, "bounded shared-root discovery must finish");
        assert_eq!(
            nominated,
            outputs
                .iter()
                .map(|path| resolve_absolute_path(path))
                .collect::<std::collections::BTreeSet<_>>()
        );
    }

    #[test]
    fn mixed_legacy_profile_stays_eligible_after_its_unit_sibling_is_removed() {
        let (temp, root) = scratch_root();
        let target = root.join("session/darwin-arm64");
        let debug = target.join("debug");
        let release = target.join("wasm32-wasip1/release");
        cargo_unit_profile(&debug);
        cargo_legacy_profile(&release);
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let batch = target_only_batch(&root);
        assert_eq!(batch.candidates.len(), 2);
        let candidate = batch
            .candidates
            .iter()
            .find(|candidate| candidate.path == resolve_absolute_path(&release))
            .unwrap();
        assert_eq!(
            candidate.classification.pattern_name,
            "structural-rust-target"
        );
        assert_eq!(
            candidate.decision.certainty,
            crate::scanner::scoring::ArtifactCertainty::Definite
        );
        let consent = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(consent.permits_candidate_structure(bound_root, candidate));

        // Move the completed sibling away to model its prior removal without
        // relying on directory iteration or deletion order in the executor.
        fs::rename(&debug, temp.path().join("removed-unit-profile")).unwrap();
        assert_eq!(build_root_kind(&target), None);
        assert_eq!(owned_profile_root(&release), Some(target));
        assert!(still_pure(&release));
        assert!(discoverable_target(
            &release,
            &root,
            current_identity(&root).unwrap(),
            &[],
        ));
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(consent.permits_candidate_structure(bound_root, candidate));

        let config = Config::default();
        let now = later();
        assert!(still_idle(
            &release,
            candidate.identity.unwrap(),
            &config.scanner,
            now
        ));
        touch_ahead(&release.join("deps/libexample.rlib"), 2);
        assert!(still_pure(&release));
        assert!(!still_idle(
            &release,
            candidate.identity.unwrap(),
            &config.scanner,
            now
        ));
    }

    #[test]
    fn profile_namespace_consent_survives_consumed_proof_but_not_protection() {
        let (temp, root) = scratch_root();
        let target = root.join("session/darwin-arm64");
        let debug = target.join("debug");
        cargo_unit_profile(&debug);
        cargo_legacy_profile(&target.join("release"));
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let batch = target_only_batch(&root);
        assert_eq!(batch.candidates.len(), 2);
        let candidate = batch
            .candidates
            .iter()
            .find(|candidate| candidate.path == resolve_absolute_path(&debug))
            .unwrap();
        let consent = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(still_pure(&debug));
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(consent.permits_candidate_structure(bound_root, candidate));

        fs::rename(
            debug.join(".cargo-build-lock"),
            temp.path().join("consumed-lock"),
        )
        .unwrap();
        assert!(owned_profile_root(&debug).is_none());
        assert_eq!(build_root_kind(&target), None);
        assert!(!still_pure(&debug));
        assert!(!consent.permits_candidate_structure(bound_root, candidate));
        assert!(consent.permits_candidate(bound_root, candidate));

        fs::rename(debug.join("build"), temp.path().join("consumed-build")).unwrap();
        assert!(!still_pure(&debug), "an empty profile is not a Cargo root");
        assert!(consent.permits_candidate(bound_root, candidate));
        fs::write(target.join(MARKER_FILENAME), b"keep this root").unwrap();
        assert!(!consent.permits_candidate(bound_root, candidate));
    }

    #[cfg(unix)]
    #[test]
    fn queued_profiles_renew_parent_purity_and_reject_replacement_aliases() {
        let (temp, root) = scratch_root();
        let target = root.join("session/darwin-arm64");
        let debug = target.join("debug");
        cargo_unit_profile(&debug);
        cargo_unit_profile(&target.join("release"));
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let batch = target_only_batch(&root);
        assert_eq!(batch.candidates.len(), 2);
        let candidate = batch
            .candidates
            .iter()
            .find(|candidate| candidate.path == resolve_absolute_path(&debug))
            .unwrap();
        let consent = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(still_pure(&debug));
        assert!(consent.permits_candidate(bound_root, candidate));

        fs::write(target.join("session-notes.txt"), b"retain these notes").unwrap();
        assert!(!still_pure(&debug));
        assert!(!consent.permits_candidate_structure(bound_root, candidate));
        assert!(!discoverable_target(
            &debug,
            &root,
            current_identity(&root).unwrap(),
            &[],
        ));
        let moved = temp.path().join("previous-cargo-root");
        fs::rename(&target, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &target).unwrap();
        assert!(!consent.permits_candidate(bound_root, candidate));
    }

    #[test]
    fn retained_profile_pages_renew_the_owning_root_after_the_first_cleanup() {
        for impure in [false, true] {
            let (temp, root) = scratch_root();
            let target = root.join("session/darwin-arm64");
            let debug = target.join("debug");
            let release = target.join("release");
            cargo_unit_profile(&debug);
            cargo_legacy_profile(&release);
            fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
            age(&root, 48);
            let now = later();
            let first_entries = survey(
                &debug,
                now - Duration::from_hours(24),
                Instant::now() + SURVEY_BUDGET,
            )
            .examined;
            let mut progress = SurveyProgress::default();
            let first = select_with_limits(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.9,
                now,
                &mut progress,
                SelectionLimits {
                    discovery: DiscoveryLimits {
                        candidates: 2,
                        ..DiscoveryLimits::default()
                    },
                    survey: SurveyLimits {
                        entries: first_entries,
                        duration: SURVEY_BUDGET,
                    },
                },
            );
            assert_eq!(names(&first), ["debug"], "{:?}", first.left);
            assert_eq!(progress.pending, std::slice::from_ref(&release));
            fs::rename(&debug, temp.path().join("removed-unit-profile")).unwrap();
            if impure {
                fs::write(target.join("session-notes.txt"), b"new evidence").unwrap();
            }
            let second = select_with_progress(
                &root,
                &Config::default(),
                &MockPlatform::healthy(),
                0.9,
                now,
                &mut progress,
                SurveyLimits::default(),
            );
            if impure {
                assert_eq!(second.discovered, 0);
                assert!(second.candidates.is_empty());
            } else {
                assert_eq!(names(&second), ["release"], "{:?}", second.left);
            }
            assert!(progress.pending.is_empty());
        }
    }

    #[test]
    fn admitted_profile_cannot_be_reinterpreted_as_a_new_nested_root() {
        let (temp, root) = scratch_root();
        let target = root.join("session/darwin-arm64");
        let release = target.join("release");
        cargo_unit_profile(&target.join("debug"));
        cargo_legacy_profile(&release);
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let batch = target_only_batch(&root);
        let candidate = batch
            .candidates
            .iter()
            .find(|candidate| candidate.path == resolve_absolute_path(&release))
            .unwrap();
        let consent = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(consent.permits_candidate_structure(bound_root, candidate));

        for name in [".fingerprint", "deps", "build"] {
            fs::rename(release.join(name), temp.path().join(name)).unwrap();
        }
        cargo_target(&release);
        fs::write(target.join("session-notes.txt"), b"new evidence").unwrap();
        assert!(
            still_pure(&release),
            "the new contents describe a different unit"
        );
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(!consent.permits_candidate_structure(bound_root, candidate));
    }

    #[test]
    fn queued_legacy_whole_root_loses_authority_when_it_becomes_shared() {
        let (_temp, root) = scratch_root();
        let target = root.join("session/darwin-arm64");
        cargo_legacy_profile(&target.join("debug"));
        fs::write(target.join(".rustc_info.json"), b"{}").unwrap();
        age(&root, 48);
        let batch = target_only_batch(&root);
        assert_eq!(batch.candidates.len(), 1);
        let candidate = &batch.candidates[0];
        assert_eq!(candidate.path, resolve_absolute_path(&target));
        assert_eq!(
            candidate.classification.pattern_name,
            "structural-rust-target"
        );
        let consent = batch.target_only_consent.as_ref().unwrap();
        let bound_root = batch.target_only_root.as_ref().unwrap();
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(consent.permits_candidate_structure(bound_root, candidate));

        cargo_unit_profile(&target.join("release"));
        assert_eq!(
            build_root_kind(&target),
            Some(BuildRootKind::SharedProfiles)
        );
        assert!(consent.permits_candidate(bound_root, candidate));
        assert!(!still_pure(&target));
        assert!(!consent.permits_candidate_structure(bound_root, candidate));
    }

    #[test]
    fn minor_pid_urgency_jitter_at_same_pressure_level_still_submits_batch() {
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("session/target"));
        age(&root, 48);
        let platform = MockPlatform::healthy();
        let pressure = Arc::new(RwLock::new(MountPressure {
            observed_at: Some(Instant::now()),
            mounts: HashMap::from([(PathBuf::from("/"), (PressureLevel::Critical, 0.999_999_0))]),
        }));
        let due = probe_root(&root, &platform, &pressure).unwrap();
        // Simulate floating-point PID jitter while mount stays Critical.
        pressure
            .write()
            .mounts
            .insert(PathBuf::from("/"), (PressureLevel::Critical, 0.999_998_5));
        let (del_tx, del_rx) = crossbeam_channel::bounded(1);
        let mut cfg = Config::default();
        cfg.scanner.target_only_roots = vec![root];
        let summary = run_root(
            &due,
            &cfg,
            &platform,
            &del_tx,
            later(),
            &Arc::new(AtomicBool::new(false)),
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        assert!(
            summary.contains("sent to the executor"),
            "minor PID jitter at Critical must not drop surveyed batch: {summary}"
        );
        let batch = del_rx.try_recv().expect("batch must be submitted");
        assert_eq!(batch.candidates.len(), 1);
        assert_eq!(batch.pressure_level, PressureLevel::Critical);
    }

    #[test]
    fn last_depth1_sibling_still_defers_deep_subtrees_behind_sibling_depth2_targets() {
        let (_temp, root) = scratch_root();
        // Single depth-1 directory (so root_frame.subdirs is empty as soon as
        // it is popped) containing both deep non-target noise and a depth-2 target.
        let deep_noise = root.join("only-group/aaa-deep-noise/layer3/layer4");
        fs::create_dir_all(&deep_noise).unwrap();
        for idx in 0..300 {
            fs::write(deep_noise.join(format!("item-{idx:04}.bin")), b"x").unwrap();
        }
        let depth2_target = root.join("only-group/zzz-target");
        cargo_target(&depth2_target);

        let mut progress = DiscoveryProgress::default();
        let mut found = Vec::new();
        let _ = progress.discover(
            &root,
            current_identity(&root).unwrap(),
            &[],
            &mut found,
            DiscoveryLimits {
                entries: 50,
                ..DiscoveryLimits::default()
            },
        );
        assert!(
            found.contains(&depth2_target),
            "depth-2 target under the last depth-1 sibling must be discovered before diving into depth-3 noise: {found:?}"
        );
    }

    #[test]
    fn renew_prunes_deferred_subtrees_when_ancestor_is_invalidated() {
        let (_temp, root) = scratch_root();
        // Give both depth-1 groups a depth-2/3 subtree so regardless of
        // filesystem readdir order, the first depth-1 group queues a depth-2
        // path into `deeper_queue` before the second depth-1 group is visited.
        fs::create_dir_all(root.join("group-a/sub/deeper")).unwrap();
        fs::create_dir_all(root.join("group-b/sub/deeper")).unwrap();

        let mut progress = DiscoveryProgress::default();
        let mut found = Vec::new();
        // Dir 1: root; Dir 2-3: depth-1 deferral of group-a & group-b;
        // Dir 4: first depth-1 group opened; Dir 5: its `sub` queued into `deeper_queue`.
        let done = progress.discover(
            &root,
            current_identity(&root).unwrap(),
            &[],
            &mut found,
            DiscoveryLimits {
                directories: 5,
                ..DiscoveryLimits::default()
            },
        );
        assert!(!done);
        assert!(
            !progress.deeper_queue.is_empty(),
            "precondition: discovery must have deferred at least one depth-2 subtree"
        );
        // Protect root itself so index 0 is invalidated on renew.
        fs::write(root.join(MARKER_FILENAME), "").unwrap();
        progress.renew(
            &root,
            current_identity(&root).unwrap(),
            &ResolvedExclusions::new(&[]),
        );
        assert!(
            progress.deeper_queue.is_empty(),
            "invalidating root must also clear deferred deeper_queue entries"
        );
    }

    #[test]
    fn minor_pid_jitter_rescoring_preserves_survey_left_reasons() {
        let (_temp, root) = scratch_root();
        cargo_target(&root.join("session/good-target"));
        let impure = root.join("session/impure-target");
        cargo_target(&impure);
        fs::write(impure.join("user-notes.txt"), b"keep").unwrap();
        age(&root, 48);

        let platform = MockPlatform::healthy();
        let pressure = Arc::new(RwLock::new(MountPressure {
            observed_at: Some(Instant::now()),
            mounts: HashMap::from([(PathBuf::from("/"), (PressureLevel::Critical, 0.999_999_0))]),
        }));
        let due = probe_root(&root, &platform, &pressure).unwrap();
        pressure
            .write()
            .mounts
            .insert(PathBuf::from("/"), (PressureLevel::Critical, 0.999_998_5));
        let (del_tx, _del_rx) = crossbeam_channel::bounded(1);
        let mut cfg = Config::default();
        cfg.scanner.target_only_roots = vec![root];
        let summary = run_root(
            &due,
            &cfg,
            &platform,
            &del_tx,
            later(),
            &Arc::new(AtomicBool::new(false)),
            &pressure,
            &mut SurveyProgress::default(),
            None,
        );
        assert!(
            summary.contains("impure=1"),
            "rescoring after minor PID jitter must preserve survey skip reasons: {summary}"
        );
    }
}
