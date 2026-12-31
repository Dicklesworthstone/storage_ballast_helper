//! Final traversal receipts used to admit recursive cleanup scopes.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::core::errors::Result;
use crate::platform::pal::{MountedDirectory, Platform, detect_platform};
use crate::scanner::planner::{SafetyObservation, hard_veto, rejected_with_evidence};
use crate::scanner::protection::ProtectionRegistry;
use crate::scanner::scoring::{CandidacyScore, WalkScore};
use crate::scanner::walker::{
    Below, DirectoryWalker, FsIdentity, WalkEntry, WalkGaps, WalkStream, WalkerConfig,
    identity_for_path, other_disks_below, other_disks_to_skip,
};

/// A scan root, its resolved path and its directory's identity.
type RootBinding<'a> = (&'a PathBuf, PathBuf, FsIdentity);

/// Which scan roots show ground that no other spelling in the same walk can
/// reach. Elsewhere an unfinished branch might hide an alias of a candidate:
/// the same folder under a path that policy treats differently.
#[derive(Default)]
pub(crate) struct RootCoverage {
    pub(crate) isolated_roots: Vec<PathBuf>,
    pub(crate) root_devices: HashMap<PathBuf, u64>,
}

/// Why a folder the pass would delete has to stay for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hold<'a> {
    /// The folder contains this place, which the walk did not see.
    Contains(&'a Path),
    /// The folder lies in this one, about which the walk knows too little.
    Inside(&'a Path),
    /// The folder may also be reachable under another path, and some ground
    /// was left unseen.
    Alias,
}

/// [`RootCoverage`] applied to the gaps of one walk.
pub(crate) struct CoverageCheck<'a> {
    gaps: BTreeMap<&'a Path, Below>,
    /// Each scan root, and whether its ground is isolated.
    roots: HashMap<&'a Path, bool>,
    /// Devices the gaps can lie on; `None` when one of them is unknown.
    gap_devices: Option<HashSet<u64>>,
}

impl CoverageCheck<'_> {
    /// Why the folder at `path` may not go, if anything speaks against it.
    pub(crate) fn hold<'r>(
        &'r self,
        path: &'r Path,
        identity: Option<FsIdentity>,
    ) -> Option<Hold<'r>> {
        if self.gaps.is_empty() {
            return None;
        }
        if let Some((gap, _)) = self.gaps.range(path..).next()
            && gap.starts_with(path)
        {
            return Some(Hold::Contains(gap));
        }
        if let Some(folder) = path
            .ancestors()
            .skip(1)
            .find(|folder| self.gaps.get(folder) == Some(&Below::Unknown))
        {
            return Some(Hold::Inside(folder));
        }
        // Where roots nest, the innermost one describes the ground.
        let distinct = path
            .ancestors()
            .find_map(|folder| self.roots.get(folder).copied())
            .unwrap_or(false)
            || self
                .gap_devices
                .as_ref()
                .zip(identity)
                .is_some_and(|(devices, id)| !devices.contains(&id.device_id));
        (!distinct).then_some(Hold::Alias)
    }
}

/// Roots through which one walk can meet the same directory under two paths,
/// worked out from the directories the mounts show. `None` if a root lies on
/// no listed mount.
///
/// A mount of the same filesystem below a root is harmless when it shows what
/// lay there anyway: systemd's `ProtectSystem=strict` binds every writable
/// path onto itself, which made each root of such a host look aliased, and
/// with a single gap anywhere the daemon released nothing (vmi1227854,
/// bd-brq6). Two mounts of a filesystem that does not say which directory each
/// one shows may show the same.
///
/// No mounted filesystem is touched: a FUSE mount of another user below `/tmp`
/// answers root with EACCES, and its own number in the table already tells it
/// apart (hz2, yto).
fn aliased_by_mounts<'a>(
    bindings: &[RootBinding<'a>],
    mounts: &[MountedDirectory],
    cross_devices: bool,
) -> Option<HashSet<&'a PathBuf>> {
    /// Paths below `seen` lead to the same names below `shown`, which lies in
    /// the mount's directory, or in the mount itself where that is unknown.
    struct Route<'r, 'a> {
        root: &'a PathBuf,
        seen: PathBuf,
        mount: &'r MountedDirectory,
        shown: PathBuf,
    }
    impl Route<'_, '_> {
        fn aliases(&self, other: &Self) -> bool {
            if self.mount.filesystem != other.mount.filesystem {
                return false;
            }
            let comparable = self.mount.path == other.mount.path
                || (self.mount.directory.is_some() && other.mount.directory.is_some());
            let (outer, inner) = if other.shown.starts_with(&self.shown) {
                (self, other)
            } else {
                (other, self)
            };
            !comparable
                || inner
                    .shown
                    .strip_prefix(&outer.shown)
                    .is_ok_and(|rest| inner.seen != outer.seen.join(rest))
        }
    }

    let shown_by = |mount: &MountedDirectory| {
        mount
            .directory
            .clone()
            .unwrap_or_else(|| mount.path.clone())
    };
    let mut aliased = HashSet::new();
    let mut routes: Vec<Route<'_, 'a>> = Vec::new();
    for (root, real, _) in bindings {
        let home = mounts
            .iter()
            .filter(|mount| real.starts_with(&mount.path))
            .max_by_key(|mount| mount.path.components().count())?;
        routes.push(Route {
            root,
            seen: (*root).clone(),
            mount: home,
            shown: shown_by(home).join(real.strip_prefix(&home.path).ok()?),
        });
        // The walk enters a nested mount of its own filesystem, and any other
        // one only when it may cross devices.
        for nested in mounts.iter().filter(|mount| {
            mount.path != *real
                && mount.path.starts_with(real)
                && (cross_devices || mount.filesystem == home.filesystem)
        }) {
            routes.push(Route {
                root,
                seen: root.join(nested.path.strip_prefix(real).ok()?),
                mount: nested,
                shown: shown_by(nested),
            });
        }
        // Case-insensitive directories give one folder several spellings
        // without any mount. Compare identities where the paths differ.
        for folder in real.ancestors() {
            let Ok(here) = identity_for_path(folder, true) else {
                aliased.insert(*root);
                break;
            };
            for (other, other_real, id) in bindings {
                if *id == here && other_real != folder {
                    aliased.extend([*root, *other]);
                }
            }
        }
    }
    for (index, route) in routes.iter().enumerate() {
        for other in &routes[index + 1..] {
            if route.aliases(other) {
                aliased.extend([route.root, other.root]);
            }
        }
    }
    Some(aliased)
}

impl RootCoverage {
    pub(crate) fn new(
        roots: &[PathBuf],
        follow_links: bool,
        cross_devices: bool,
        platform: &dyn Platform,
    ) -> Self {
        let mut result = Self::default();
        if follow_links {
            return result;
        }
        let mut bindings: Vec<RootBinding<'_>> = Vec::new();
        for root in roots {
            let (Ok(real), Ok(id)) = (std::fs::canonicalize(root), identity_for_path(root, true))
            else {
                // An unresolved scan root might be another route to any device.
                return result;
            };
            result.root_devices.insert(root.clone(), id.device_id);
            bindings.push((root, real, id));
        }
        if let Some(aliased) = platform
            .mounted_directories()
            .and_then(|mounts| aliased_by_mounts(&bindings, &mounts, cross_devices))
        {
            result.isolated_roots = roots
                .iter()
                .filter(|root| !aliased.contains(root))
                .cloned()
                .collect();
            return result;
        }
        let Ok(mounts) = platform.mount_points() else {
            return result;
        };
        // Which directory a mount shows is not known here (macOS, or an
        // incomplete mount table). Any two mounts of one device may then
        // expose the same directory: mark both the mounted and enclosing
        // devices ambiguous; independent volumes retain their early dispatch
        // and partial coverage receipts.
        let mut ambiguous = HashSet::new();
        let mut owners = HashMap::new();
        // A different-device nested mount (e.g. a tmpfs or loopback mount
        // inside /tmp or /data/tmp) is never entered when `cross_devices ==
        // false` and cannot share (dev, ino) with the entries around it. Do
        // not ask it for its identity either: a dead one never answers.
        let never_entered = if cross_devices {
            HashSet::new()
        } else {
            let around: Vec<PathBuf> = bindings.iter().map(|(_, real, _)| real.clone()).collect();
            other_disks_below(&around, &mounts)
        };
        for (_, real, id) in &bindings {
            if let Some(mount) = mounts
                .iter()
                .filter(|mount| real.starts_with(&mount.path))
                .max_by_key(|mount| mount.path.components().count())
            {
                if (cfg!(target_os = "macos") && !mount.fs_type.eq_ignore_ascii_case("apfs"))
                    || owners
                        .insert(id.device_id, mount.path.as_path())
                        .is_some_and(|previous| previous != mount.path)
                {
                    ambiguous.insert(id.device_id);
                }
            } else {
                ambiguous.insert(id.device_id);
            }
            for mount in &mounts {
                if mount.path != *real
                    && mount.path.starts_with(real)
                    && !never_entered.contains(&mount.path)
                {
                    let Ok(nested) = identity_for_path(&mount.path, true) else {
                        // An unreadable nested mount makes this enclosing device
                        // ambiguous, without invalidating unrelated volumes.
                        ambiguous.insert(id.device_id);
                        continue;
                    };
                    if nested.device_id == id.device_id {
                        // Same-device bind mount nested under this root can alias
                        // paths on the enclosing filesystem.
                        ambiguous.insert(id.device_id);
                    } else if cross_devices {
                        // A cross-device walk may descend into the nested mount,
                        // creating an additional route to its filesystem.
                        ambiguous.insert(id.device_id);
                        ambiguous.insert(nested.device_id);
                    }
                }
            }
        }
        for (root, real, id) in &bindings {
            // Two APFS case or Unicode spellings can coincide without sharing a
            // lexical prefix. Compare the physical identities of the ancestors.
            let mut ancestry = HashSet::new();
            for ancestor in real.ancestors().skip(1) {
                let Ok(parent) = identity_for_path(ancestor, true) else {
                    ambiguous.insert(id.device_id);
                    break;
                };
                ancestry.insert(parent);
            }
            if bindings
                .iter()
                .any(|(other, _, oid)| other != root && (oid == id || ancestry.contains(oid)))
            {
                ambiguous.insert(id.device_id);
            }
        }
        result.isolated_roots = bindings
            .into_iter()
            .filter(|(_, _, id)| !ambiguous.contains(&id.device_id))
            .map(|(root, _, _)| root.clone())
            .collect();
        result
    }

    /// Every known scan root, and whether its ground is isolated.
    fn roots(&self) -> HashMap<&Path, bool> {
        let known = self.root_devices.keys().map(|root| (root.as_path(), false));
        let isolated = self
            .isolated_roots
            .iter()
            .map(|root| (root.as_path(), true));
        known.chain(isolated).collect()
    }

    /// The outermost scan root around `path`, if the ground of every scan
    /// root around it is isolated and there is none in it: that one has a walk
    /// of its own to wait for.
    pub(crate) fn isolated_scope(&self, path: &Path) -> Option<&Path> {
        let around = || {
            self.isolated_roots
                .iter()
                .filter(|root| path.starts_with(root))
        };
        let shared = self.root_devices.keys().any(|root| {
            root.starts_with(path)
                || (path.starts_with(root) && !around().any(|isolated| isolated == root))
        });
        around()
            .filter(|_| !shared)
            .min_by_key(|root| root.components().count())
            .map(PathBuf::as_path)
    }

    /// Index the gaps once: a full scan may rank hundreds of thousands of rows
    /// alongside thousands of independent depth or protection boundaries.
    pub(crate) fn check<'a>(&'a self, walk: &'a WalkGaps) -> CoverageCheck<'a> {
        let mut gaps = BTreeMap::new();
        for (gap, below) in walk.iter() {
            let known = gaps.entry(gap).or_insert(below);
            *known = below.max(*known);
        }
        let roots = self.roots();
        // A gap lies on the device of the innermost root around it. Only an
        // isolated root says which ground that is.
        let gap_devices = gaps
            .keys()
            .map(|gap| {
                gap.ancestors()
                    .find(|folder| roots.contains_key(folder))
                    .filter(|root| roots[root])
                    .and_then(|root| self.root_devices.get(root).copied())
            })
            .collect();
        CoverageCheck {
            gaps,
            roots,
            gap_devices,
        }
    }
}

/// The disposition of an observation from a manual cleanup or its preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkRejection {
    /// The scope has complete traversal evidence and passed the supplied vetoes.
    Admitted,
    /// A hard veto or a category suspension covers this scope or an observed alias.
    Veto,
    /// Unseen or deliberately omitted ground prevents proving the scope complete.
    Uncovered,
}

/// Cooperative discovery and scoring limits for a manual recovery walk.
///
/// These bound received observations and waiting for discovery. Streaming also
/// charges scoring callbacks to the wall-time allowance; a blocking kernel call
/// or synchronous callback may outlast it. Cancellation waits up to two seconds
/// for worker receipts; unavailable coverage retains every candidate.
#[derive(Debug, Clone, Copy)]
pub struct CleanupWalkLimits {
    /// Maximum directory observations received, including unclassified entries.
    pub max_entries: usize,
    /// Wall time allowed for discovery and streamed scoring, including root preparation.
    pub time_budget: Duration,
}

/// Why discovery ended before it had seen everything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupWalkStop {
    /// The retained observation limit was reached.
    EntryLimit,
    /// Discovery or streamed scoring used its wall-time allowance.
    TimeBudget,
    /// This folder lists more entries than a bounded walk takes from one
    /// folder. The walk itself ran to its end.
    LongListing(PathBuf),
}

/// A completed CLI walk, including evidence that a subtree could not be
/// inspected. Collecting entries alone discards that evidence at end-of-stream.
pub struct CleanupWalk {
    /// All observations, including rows below any eventual scoring threshold.
    pub entries: Vec<WalkEntry>,
    /// The walker retains the protection registry for reporting discovered markers.
    pub walker: DirectoryWalker,
    /// A bounded walk reports its stop even when independent completed
    /// subtrees retain enough coverage to remain reclaimable.
    pub budget_stop: Option<CleanupWalkStop>,
    gaps: Option<WalkGaps>,
    roots: Vec<(PathBuf, Option<FsIdentity>)>,
    // When links are followed, traversal can observe data outside the request.
    // Retain its veto evidence, but never nominate it for cleanup.
    link_destinations: Option<Vec<PathBuf>>,
    coverage: RootCoverage,
}

/// A preview scored during discovery. Full walk entries are discarded after
/// scoring; every path/identity witness still participates in final admission.
pub struct CleanupPreview<I> {
    /// The completed walk's protection registry remains available for reporting.
    pub walker: DirectoryWalker,
    /// All received observations, including unclassified and omitted display rows.
    pub scanned_entries: usize,
    /// Opaque candidate roots observed by this pass.
    pub opaque_pruned_dirs: usize,
    /// A limit left some scope unfinished: of discovery and scoring, or of the
    /// entries taken from one folder.
    pub budget_stop: Option<CleanupWalkStop>,
    /// Scored rows in walk order, with final traversal and veto dispositions.
    pub rows: I,
}

/// The complete safety contribution of an entry after its score is computed.
/// Metadata, classification and structural probes are no longer needed here.
struct PreviewWitness {
    path: Box<Path>,
    identity: FsIdentity,
    vetoed: bool,
}

impl PreviewWitness {
    fn observation(&self) -> SafetyObservation<'_> {
        SafetyObservation {
            path: &self.path,
            identity: Some(self.identity),
            vetoed: self.vetoed,
        }
    }
}

/// Retain every potential admission for complete batch planning. Only direct
/// veto display details may be bounded before the full safety graph is known.
struct PreviewScores<T> {
    rows: Vec<(usize, WalkScore, Option<T>)>,
    reports: BTreeMap<(Reverse<u64>, usize), (WalkScore, T)>,
    rejected: BTreeMap<(PathBuf, usize), (WalkScore, T)>,
}

impl<T> PreviewScores<T> {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            reports: BTreeMap::new(),
            rejected: BTreeMap::new(),
        }
    }

    fn observe(
        &mut self,
        index: usize,
        entry: &WalkEntry,
        scored: Option<(WalkScore, T)>,
        retain: &impl Fn(&CandidacyScore, bool) -> bool,
        top: usize,
        report_only: &impl Fn(&CandidacyScore) -> bool,
    ) -> bool {
        fn keep_best<K: Ord, V>(group: &mut BTreeMap<K, V>, top: usize, key: K, value: V) {
            if group.len() == top {
                if group
                    .last_key_value()
                    .is_none_or(|(worst, _)| worst <= &key)
                {
                    return;
                }
                group.pop_last();
            }
            group.insert(key, value);
        }

        let Some((observation, detail)) = scored else {
            return false;
        };
        let score = observation.score();
        let held = hard_veto(score);
        let selected = retain(score, held);
        if observation.source_markers.is_empty()
            && score.path == entry.path
            && score.identity == Some(entry.metadata.identity())
        {
            // An omitted score still contributes its exact hard veto. Keeping
            // its walk identity also preserves bridges through unscored aliases.
            if !selected {
                return held;
            }
            if held {
                if report_only(score) {
                    let key = (Reverse(score.size_bytes), index);
                    keep_best(&mut self.reports, top, key, (observation, detail));
                } else {
                    let key = (entry.path.clone(), index);
                    keep_best(&mut self.rejected, top, key, (observation, detail));
                }
                return true;
            }
        }
        // Source markers narrow a recursive veto only after revalidation at
        // the end of discovery, never while later aliases can still arrive.
        self.rows
            .push((index, observation, selected.then_some(detail)));
        false
    }

    fn observations(
        &self,
    ) -> impl Iterator<Item = (&CandidacyScore, &[(PathBuf, FsIdentity)])> + Clone {
        self.rows
            .iter()
            .map(|(_, row, _)| (row.score(), row.source_markers.as_slice()))
    }

    fn into_rows(
        self,
        reasons: Vec<WalkRejection>,
    ) -> impl Iterator<Item = (CandidacyScore, T, WalkRejection)> {
        let mut checked = self
            .rows
            .into_iter()
            .zip(reasons)
            .filter_map(|((index, row, detail), reason)| {
                detail.map(|value| (index, (row.into_score(), value, reason)))
            })
            .peekable();

        // Stable ties use receipt order, including when a later witness turns
        // an apparent admission into a rejected or report-only display row.
        let mut direct: Vec<_> = self
            .reports
            .into_iter()
            .map(|((_, index), row)| (index, row))
            .chain(
                self.rejected
                    .into_iter()
                    .map(|((_, index), row)| (index, row)),
            )
            .collect();
        direct.sort_unstable_by_key(|(index, _)| Reverse(*index));
        std::iter::from_fn(move || {
            if let Some((index, _)) = direct.last()
                && checked.peek().is_none_or(|(next, _)| index < next)
            {
                let (_, (row, detail)) = direct.pop()?;
                Some((row.into_score(), detail, WalkRejection::Veto))
            } else {
                checked.next().map(|(_, row)| row)
            }
        })
    }
}

impl CleanupWalk {
    /// Walk the configured roots to EOF and capture both omitted and unfinished paths.
    pub fn collect(config: WalkerConfig, protection: ProtectionRegistry) -> Result<Self> {
        Self::collect_inner(config, protection, None)
    }

    /// Stop discovery at the first limit, cancel its workers, and retain only
    /// the coverage they actually completed. Unread batches, in-flight work,
    /// and omitted scopes cannot authorize recursive cleanup.
    pub fn collect_bounded(
        config: WalkerConfig,
        protection: ProtectionRegistry,
        limits: CleanupWalkLimits,
    ) -> Result<Self> {
        Self::collect_inner(config, protection, Some(limits))
    }

    fn collect_inner(
        config: WalkerConfig,
        protection: ProtectionRegistry,
        limits: Option<CleanupWalkLimits>,
    ) -> Result<Self> {
        let started = Instant::now();
        let (mut walk, mut stream) = Self::start(config, protection, limits.is_some())?;
        let budget = limits.map(|limits| (started, limits));
        let budget_stop = loop {
            match Self::receive_entry(&mut stream, budget, walk.entries.len()) {
                Ok(Some(entry)) => walk.entries.push(entry),
                Ok(None) => break None,
                Err(stop) => break Some(stop),
            }
        };
        walk.finish_discovery(stream, budget_stop, None);
        Ok(walk)
    }

    fn receive_entry(
        stream: &mut WalkStream,
        budget: Option<(Instant, CleanupWalkLimits)>,
        received: usize,
    ) -> std::result::Result<Option<WalkEntry>, CleanupWalkStop> {
        let Some((started, limits)) = budget else {
            return Ok(stream.next());
        };
        let elapsed = started.elapsed();
        if elapsed >= limits.time_budget {
            return Err(CleanupWalkStop::TimeBudget);
        }
        if received >= limits.max_entries {
            return Err(CleanupWalkStop::EntryLimit);
        }
        match stream.recv_timeout(limits.time_budget.saturating_sub(elapsed)) {
            Ok(entry) => Ok(Some(entry)),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => Ok(None),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => Err(CleanupWalkStop::TimeBudget),
        }
    }

    /// No later pass takes up what this walk leaves, so it reads each listing
    /// to the end. A bounded walk goes level by level: one huge folder would
    /// use up its limits before anything in it was seen in full, so there the
    /// daemon's window stays.
    fn start(
        config: WalkerConfig,
        protection: ProtectionRegistry,
        bounded: bool,
    ) -> Result<(Self, WalkStream)> {
        let platform = detect_platform()?;
        let coverage = RootCoverage::new(
            &config.root_paths,
            config.follow_symlinks,
            config.cross_devices,
            platform.as_ref(),
        );
        let other_disks =
            other_disks_to_skip(platform.as_ref(), &config.root_paths, config.cross_devices);
        // Roots are not emitted as entries, but their identities connect aliases.
        let roots = config
            .root_paths
            .iter()
            .map(|path| (path.clone(), identity_for_path(path, true).ok()))
            .collect();
        let link_destinations = config.follow_symlinks.then(|| {
            config
                .root_paths
                .iter()
                .filter_map(|root| root.canonicalize().ok())
                .collect()
        });
        let walker = DirectoryWalker::new(config, protection).with_other_disks(other_disks);
        let walker = if bounded {
            walker.without_name_budget()
        } else {
            walker.with_whole_listings()
        };
        let stream = walker.stream()?;
        Ok((
            Self {
                entries: Vec::new(),
                walker,
                budget_stop: None,
                gaps: None,
                roots,
                link_destinations,
                coverage,
            },
            stream,
        ))
    }

    fn finish_discovery(
        &mut self,
        stream: WalkStream,
        budget_stop: Option<CleanupWalkStop>,
        unscored: Option<&Path>,
    ) {
        let stop_wait = if budget_stop.is_some() {
            self.walker.cancel_token().store(true, Ordering::Relaxed);
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        };
        self.gaps = stream.gaps_after_cancel(stop_wait).map(|mut gaps| {
            // Receiving acknowledges a walk receipt. If its scoring deadline
            // elapsed while receiving it, its scope still lacks evidence even
            // when every worker has already reached EOF.
            if let Some(path) = unscored {
                gaps.leave_unfinished(path, Below::Unknown);
            }
            gaps
        });
        // Reaching the entry limit exactly at EOF is still a complete walk.
        // Only the final worker receipt establishes this; an empty channel
        // while workers are active cannot authorize cleanup.
        self.budget_stop = budget_stop
            .filter(|_| self.gaps.as_ref().is_none_or(|gaps| !gaps.is_finished()))
            .or_else(|| {
                let folder = self.gaps.as_ref()?.long_listing()?;
                Some(CleanupWalkStop::LongListing(folder.to_path_buf()))
            });
    }

    /// Score discovery receipts without retaining their full metadata payloads.
    /// Every receipt, even an unclassified or undisplayed one, contributes its
    /// identity to final safety admission. Output is withheld until EOF and all
    /// omission receipts; `top` limits direct-veto details, never the potential
    /// admissions used by a caller's complete batch plan.
    pub fn stream_preview_ranked<T>(
        config: WalkerConfig,
        protection: ProtectionRegistry,
        score_entry: impl FnMut(&WalkEntry) -> Option<(WalkScore, T)>,
        retain: impl Fn(&CandidacyScore, bool) -> bool,
        top: usize,
        report_only: impl Fn(&CandidacyScore) -> bool,
    ) -> Result<CleanupPreview<impl Iterator<Item = (CandidacyScore, T, WalkRejection)>>> {
        let (walk, stream) = Self::start(config, protection, false)?;
        Ok(walk.score_stream(stream, None, score_entry, retain, top, report_only))
    }

    /// Bound discovery and scoring while retaining complete safety receipts.
    /// The cooperative wall-time allowance includes root preparation, waiting
    /// for entries and each scoring callback. A synchronous callback may
    /// outlast the allowance; no further callback starts after expiry is seen.
    /// Unread or received-but-unscored scopes cannot authorize cleanup.
    pub fn stream_preview_ranked_bounded<T>(
        config: WalkerConfig,
        protection: ProtectionRegistry,
        limits: CleanupWalkLimits,
        score_entry: impl FnMut(&WalkEntry) -> Option<(WalkScore, T)>,
        retain: impl Fn(&CandidacyScore, bool) -> bool,
        top: usize,
        report_only: impl Fn(&CandidacyScore) -> bool,
    ) -> Result<CleanupPreview<impl Iterator<Item = (CandidacyScore, T, WalkRejection)>>> {
        let started = Instant::now();
        let (walk, stream) = Self::start(config, protection, true)?;
        Ok(walk.score_stream(
            stream,
            Some((started, limits)),
            score_entry,
            retain,
            top,
            report_only,
        ))
    }

    fn score_stream<T>(
        mut self,
        mut stream: WalkStream,
        budget: Option<(Instant, CleanupWalkLimits)>,
        mut score_entry: impl FnMut(&WalkEntry) -> Option<(WalkScore, T)>,
        retain: impl Fn(&CandidacyScore, bool) -> bool,
        top: usize,
        report_only: impl Fn(&CandidacyScore) -> bool,
    ) -> CleanupPreview<impl Iterator<Item = (CandidacyScore, T, WalkRejection)>> {
        let mut scores = PreviewScores::new();
        let mut witnesses = Vec::new();
        let mut opaque_pruned_dirs = 0;
        let mut unscored = None;
        let budget_stop = loop {
            let entry = match Self::receive_entry(&mut stream, budget, witnesses.len()) {
                Ok(Some(entry)) => entry,
                Ok(None) => break None,
                Err(stop) => break Some(stop),
            };
            opaque_pruned_dirs += usize::from(entry.opaque_tree.as_ref().is_some_and(|tree| {
                tree.disposition == crate::scanner::patterns::OpaqueTreeDisposition::CandidateOpaque
            }));
            // A native receive can return a receipt as its timeout expires.
            // Keep that identity witness, but do not begin another expensive
            // callback or mistake the acknowledged scope for scored coverage.
            let expired =
                budget.is_some_and(|(started, limits)| started.elapsed() >= limits.time_budget);
            let observation = if expired {
                unscored = Some(entry.path.clone());
                None
            } else {
                score_entry(&entry)
            };
            let vetoed = scores.observe(
                witnesses.len(),
                &entry,
                observation,
                &retain,
                top,
                &report_only,
            );
            witnesses.push(PreviewWitness {
                identity: entry.metadata.identity(),
                path: entry.path.into_boxed_path(),
                vetoed,
            });
            if expired {
                break Some(CleanupWalkStop::TimeBudget);
            }
        };
        self.finish_discovery(stream, budget_stop, unscored.as_deref());
        let reasons = self.rejections_with_evidence(
            scores.observations(),
            witnesses.iter().map(PreviewWitness::observation),
        );
        CleanupPreview {
            walker: self.walker,
            scanned_entries: witnesses.len(),
            opaque_pruned_dirs,
            budget_stop: self.budget_stop,
            rows: scores.into_rows(reasons),
        }
    }

    /// Supply all scored observations before filtering, including hard vetoes
    /// below the display threshold. Unscored directories still connect aliases.
    pub fn rejections<'a>(
        &'a self,
        scores: impl IntoIterator<Item = &'a CandidacyScore, IntoIter: Clone>,
    ) -> Vec<WalkRejection> {
        self.rejections_with_markers(scores.into_iter().map(|score| (score, &[][..])), None)
    }

    /// Apply scoped source markers from the same scoring observation.
    pub fn walk_rejections<'a>(
        &'a self,
        scores: impl IntoIterator<Item = &'a WalkScore, IntoIter: Clone>,
    ) -> Vec<WalkRejection> {
        self.rejections_with_markers(
            scores
                .into_iter()
                .map(|observation| (observation.score(), observation.source_markers.as_slice())),
            None,
        )
    }

    /// Score a preview without retaining a full evidence ledger for every entry.
    /// `retain` sees the score and its own hard-veto flag. It selects rows to
    /// return, never the scope of the safety check. A retained row can still
    /// be rejected by an omitted descendant, ancestor or identity alias.
    pub fn score_preview<T>(
        &self,
        score_entry: impl FnMut(&WalkEntry) -> Option<(WalkScore, T)>,
        retain: impl Fn(&CandidacyScore, bool) -> bool,
    ) -> impl Iterator<Item = (CandidacyScore, T, WalkRejection)> {
        self.score_preview_ranked(score_entry, retain, usize::MAX, |_| false)
    }

    /// Bound display details for rows already certain to be rejected.
    /// Report-only vetoes rank by descending size, other vetoes by path.
    /// Each group retains at most `top` direct vetoes. Callers still rank the
    /// returned rows after coverage and alias checks can add more rejections.
    /// Potential admissions and source witnesses always reach those checks.
    pub fn score_preview_ranked<T>(
        &self,
        mut score_entry: impl FnMut(&WalkEntry) -> Option<(WalkScore, T)>,
        retain: impl Fn(&CandidacyScore, bool) -> bool,
        top: usize,
        report_only: impl Fn(&CandidacyScore) -> bool,
    ) -> impl Iterator<Item = (CandidacyScore, T, WalkRejection)> {
        let mut scores = PreviewScores::new();
        let mut omitted_vetoes = vec![false; self.entries.len()];
        for (index, (entry, veto)) in self.entries.iter().zip(&mut omitted_vetoes).enumerate() {
            *veto = scores.observe(index, entry, score_entry(entry), &retain, top, &report_only);
        }
        let reasons = self.rejections_with_markers(scores.observations(), Some(&omitted_vetoes));
        scores.into_rows(reasons)
    }

    fn rejections_with_markers<'a>(
        &'a self,
        scores: impl Iterator<Item = (&'a CandidacyScore, &'a [(PathBuf, FsIdentity)])> + Clone,
        omitted_vetoes: Option<&[bool]>,
    ) -> Vec<WalkRejection> {
        let entries = self
            .entries
            .iter()
            .enumerate()
            .map(|(index, entry)| SafetyObservation {
                path: &entry.path,
                identity: Some(entry.metadata.identity()),
                vetoed: omitted_vetoes.is_some_and(|vetoes| vetoes[index]),
            });
        self.rejections_with_evidence(scores, entries)
    }

    fn rejections_with_evidence<'a>(
        &'a self,
        scores: impl Iterator<Item = (&'a CandidacyScore, &'a [(PathBuf, FsIdentity)])> + Clone,
        entries: impl Iterator<Item = SafetyObservation<'a>> + Clone,
    ) -> Vec<WalkRejection> {
        if scores.clone().next().is_none() {
            return Vec::new();
        }
        let vetoes = if scores.clone().any(|(score, _)| hard_veto(score))
            || entries.clone().any(|entry| entry.vetoed)
        {
            let roots = self.roots.iter().map(|(path, identity)| SafetyObservation {
                path,
                identity: *identity,
                vetoed: false,
            });
            let mut local_vetoes = HashSet::new();
            let mut marker_observations = Vec::new();
            for (index, (score, markers)) in scores.clone().enumerate() {
                if markers.is_empty()
                    || score.decision.category_suspended
                    || !score
                        .identity
                        .is_some_and(|id| identity_for_path(&score.path, false).ok() == Some(id))
                {
                    continue;
                }
                // Only narrow when every witness can still be bound. The
                // project remains an identity bridge, so deleting an alias
                // of it, an enclosing tree, or the marker itself is refused.
                let start = marker_observations.len();
                for (path, id) in markers {
                    if identity_for_path(path, false).ok() == Some(*id) {
                        marker_observations.push(SafetyObservation {
                            path,
                            identity: Some(*id),
                            vetoed: true,
                        });
                    }
                }
                if marker_observations.len() - start == markers.len() {
                    // Key by observation, not by path. A second independent
                    // veto of the very same directory must keep its full scope.
                    local_vetoes.insert(index);
                }
            }
            let observations = scores.clone().enumerate().map(|(index, (score, _))| {
                let mut observation = SafetyObservation::from(score);
                if local_vetoes.contains(&index) {
                    observation.vetoed = false;
                }
                observation
            });
            rejected_with_evidence(
                observations,
                marker_observations
                    .iter()
                    .copied()
                    .chain(roots)
                    .chain(entries),
            )
        } else {
            vec![false; scores.clone().count()]
        };
        let coverage = self.gaps.as_ref().map(|gaps| self.coverage.check(gaps));
        scores
            .zip(vetoes)
            .map(|((score, _), vetoed)| {
                if vetoed {
                    WalkRejection::Veto
                } else if coverage
                    .as_ref()
                    .is_some_and(|check| check.hold(&score.path, score.identity).is_none())
                    && self.link_destinations.as_ref().is_none_or(|roots| {
                        score.path.canonicalize().is_ok_and(|resolved| {
                            roots.iter().any(|root| resolved.starts_with(root))
                        })
                    })
                {
                    WalkRejection::Admitted
                } else {
                    WalkRejection::Uncovered
                }
            })
            .collect()
    }

    /// Retain the eligible scores after resolving all source markers and vetoes.
    pub fn admit_walk_scores(&self, scores: Vec<WalkScore>) -> Vec<CandidacyScore> {
        let reasons = self.walk_rejections(&scores);
        scores
            .into_iter()
            .zip(reasons)
            .filter_map(|(score, reason)| {
                (reason == WalkRejection::Admitted).then(|| score.into_score())
            })
            .collect()
    }

    /// Keep covered, non-vetoed observations in their input order.
    pub fn admit(&self, mut scores: Vec<CandidacyScore>) -> Vec<CandidacyScore> {
        let mut reasons = self.rejections(&scores).into_iter();
        scores.retain(|_| reasons.next() == Some(WalkRejection::Admitted));
        scores
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::platform::pal::{MockPlatform, MountPoint, PlatformPaths};
    use std::collections::BTreeSet;

    fn ranked_preview_walk(root: &Path) -> CleanupWalk {
        // The parent will inherit a veto and tie in size with both big
        // report-only rows. The earlier direct tie is lexically last.
        let names = [
            "small",
            "parent",
            "big-z",
            "parent/clear",
            "mirror",
            "mirror/held",
            "a-held",
            "big-a",
            "project",
            "project/output",
        ];
        for name in names {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        let mut walk = CleanupWalk::collect(
            WalkerConfig {
                root_paths: vec![root.to_path_buf()],
                max_depth: 8,
                follow_symlinks: false,
                cross_devices: false,
                parallelism: 1,
                excluded_paths: HashSet::new(),
                opaque_pruning: false,
            },
            ProtectionRegistry::marker_only(),
        )
        .unwrap();
        walk.entries.sort_by_key(|entry| {
            names
                .iter()
                .position(|name| root.join(name) == entry.path)
                .unwrap()
        });
        // Simulate an alias without a bind mount. Even when mirror/held
        // falls outside the display limit, its veto must still reach parent.
        let parent = identity_for_path(&root.join("parent"), false).unwrap();
        let alias = walk
            .entries
            .iter_mut()
            .find(|e| e.path.ends_with("mirror"))
            .unwrap();
        alias.metadata.inode = parent.inode;
        walk
    }

    #[test]
    fn ranked_preview_bounds_details_and_preserves_alias_and_marker_vetoes() {
        use crate::core::config::ScoringConfig;
        use crate::scanner::patterns::ArtifactClassification;
        use crate::scanner::scoring::{ActiveReferenceSummary, CandidateInput, ScoringEngine};
        use std::rc::Rc;

        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let walk = ranked_preview_walk(&root);
        let marker = root.join("project/Cargo.toml");
        std::fs::write(&marker, "").unwrap();
        let marker_id = identity_for_path(&marker, false).unwrap();
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0);
        for top in [0, 1] {
            let details = Rc::new(());
            let preview = walk.score_preview_ranked(
                |entry| {
                    assert!(Rc::strong_count(&details) <= 1 + 2 * top);
                    let path = entry.path.strip_prefix(&root).unwrap().to_str().unwrap();
                    let direct =
                        matches!(path, "small" | "big-z" | "big-a" | "a-held" | "mirror/held");
                    let input = CandidateInput {
                        path: entry.path.clone(),
                        size_bytes: if path == "small" { 1 } else { 100 },
                        age: Duration::from_hours(24),
                        classification: ArtifactClassification::unknown(),
                        signals: entry.structural_signals,
                        active_references: ActiveReferenceSummary::default(),
                        is_open: false,
                        excluded: false,
                    };
                    let score = if direct || path == "project" {
                        engine.hard_veto(&input, "held")
                    } else {
                        engine.score_candidate(&input, 0.0)
                    };
                    let mut row = WalkScore::new(score, entry);
                    if path == "project" {
                        row.source_markers.push((marker.clone(), marker_id));
                    }
                    Some((row, direct.then(|| Rc::clone(&details))))
                },
                |score, _| !score.path.ends_with("mirror"),
                top,
                |score| {
                    ["small", "big-a", "big-z", "parent"]
                        .iter()
                        .any(|name| score.path.ends_with(name))
                },
            );
            assert_eq!(Rc::strong_count(&details), 1 + 2 * top);
            let rows: Vec<_> = preview
                .map(|(score, _, reason)| (score.path, reason))
                .collect();
            let mut expected = vec![(root.join("parent"), WalkRejection::Veto)];
            if top == 1 {
                expected.push((root.join("big-z"), WalkRejection::Veto));
            }
            expected.push((root.join("parent/clear"), WalkRejection::Admitted));
            if top == 1 {
                expected.push((root.join("a-held"), WalkRejection::Veto));
            }
            expected.push((root.join("project"), WalkRejection::Veto));
            expected.push((root.join("project/output"), WalkRejection::Admitted));
            assert_eq!(rows, expected);
            assert_eq!(Rc::strong_count(&details), 1);
        }
    }

    fn preview_observation(entry: &WalkEntry, held: bool) -> WalkScore {
        use crate::core::config::ScoringConfig;
        use crate::scanner::patterns::ArtifactClassification;
        use crate::scanner::scoring::{ActiveReferenceSummary, CandidateInput, ScoringEngine};

        let input = CandidateInput {
            path: entry.path.clone(),
            size_bytes: if entry.path.ends_with("small") {
                1
            } else {
                100
            },
            age: Duration::from_hours(24),
            classification: ArtifactClassification::unknown(),
            signals: entry.structural_signals,
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let engine = ScoringEngine::from_config(&ScoringConfig::default(), 0);
        let score = if held {
            engine.hard_veto(&input, "held")
        } else {
            engine.score_candidate(&input, 0.0)
        };
        WalkScore::new(score, entry)
    }

    #[test]
    fn streamed_preview_matches_full_walk_with_late_alias_and_source_vetoes() {
        for top in [0, 1, 3, usize::MAX] {
            let tmp = tempfile::tempdir_in("/tmp").unwrap();
            let root = tmp.path().canonicalize().unwrap();
            let mut walk = ranked_preview_walk(&root);
            let marker = root.join("project/Cargo.toml");
            std::fs::write(&marker, "source").unwrap();
            let marker_id = identity_for_path(&marker, false).unwrap();
            let score_entry = |entry: &WalkEntry| {
                let path = entry.path.strip_prefix(&root).unwrap().to_str().unwrap();
                // This bridge has no score at all. Its later descendant veto
                // must still reach the already-scored parent through identity.
                if path == "mirror" {
                    return None;
                }
                let held = matches!(
                    path,
                    "small" | "big-z" | "big-a" | "a-held" | "mirror/held" | "project"
                );
                let mut row = preview_observation(entry, held);
                if path == "project" {
                    row.source_markers.push((marker.clone(), marker_id));
                }
                Some((row, ()))
            };
            let report_only = |score: &CandidacyScore| {
                ["small", "big-a", "big-z", "parent"]
                    .iter()
                    .any(|name| score.path.ends_with(name))
            };
            let expected: Vec<_> = walk
                .score_preview_ranked(score_entry, |_, _| true, top, report_only)
                .collect();
            let count = walk.entries.len();
            let stream = WalkStream::from_entries(std::mem::take(&mut walk.entries));
            let preview =
                walk.score_stream(stream, None, score_entry, |_, _| true, top, report_only);
            assert_eq!(preview.scanned_entries, count);
            let actual: Vec<_> = preview.rows.collect();
            assert_eq!(actual, expected, "display limit {top}");
            let reasons: HashMap<_, _> = actual
                .iter()
                .map(|(score, (), reason)| (score.path.as_path(), *reason))
                .collect();
            assert_eq!(reasons[root.join("parent").as_path()], WalkRejection::Veto);
            assert_eq!(
                reasons[root.join("parent/clear").as_path()],
                WalkRejection::Admitted
            );
            assert_eq!(reasons[root.join("project").as_path()], WalkRejection::Veto);
            assert_eq!(
                reasons[root.join("project/output").as_path()],
                WalkRejection::Admitted
            );
            assert_eq!(
                actual
                    .iter()
                    .filter(|(_, (), reason)| *reason == WalkRejection::Admitted)
                    .count(),
                2,
                "top=0 and top=1 still retain the entire admitted population"
            );
        }
    }

    #[test]
    fn streamed_source_witness_is_revalidated_after_the_last_receipt() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mut walk = ranked_preview_walk(&root);
        let marker = root.join("project/Cargo.toml");
        std::fs::write(&marker, "original source").unwrap();
        let marker_id = identity_for_path(&marker, false).unwrap();
        let stream = WalkStream::from_entries(std::mem::take(&mut walk.entries));
        let preview = walk.score_stream(
            stream,
            None,
            |entry| {
                if entry.path == root.join("project") {
                    let mut row = preview_observation(entry, true);
                    row.source_markers.push((marker.clone(), marker_id));
                    Some((row, ()))
                } else if entry.path == root.join("project/output") {
                    // The container was scored before this final observation.
                    // A rebound marker cannot narrow its recursive protection.
                    std::fs::rename(&marker, root.join("original-marker")).unwrap();
                    std::fs::write(&marker, "replacement source").unwrap();
                    Some((preview_observation(entry, false), ()))
                } else {
                    None
                }
            },
            |_, held| !held,
            0,
            |_| false,
        );
        let rows: Vec<_> = preview.rows.collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0.path, root.join("project/output"));
        assert_eq!(rows[0].2, WalkRejection::Veto);
    }

    #[test]
    fn an_unscored_final_receipt_keeps_its_scope_uncovered_at_eof() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let mut walk = ranked_preview_walk(&root);
        let entry = walk
            .entries
            .iter()
            .find(|entry| entry.path == root.join("project/output"))
            .unwrap();
        let score = preview_observation(entry, false).into_score();
        assert_eq!(walk.rejections([&score]), [WalkRejection::Admitted]);

        // The stream acknowledged this receipt, so it has no unread work
        // left. Its omitted scoring evidence must still prevent EOF from
        // erasing the stop or admitting its recursive cleanup scope.
        walk.finish_discovery(
            WalkStream::from_entries(Vec::new()),
            Some(CleanupWalkStop::TimeBudget),
            Some(&score.path),
        );
        assert_eq!(walk.budget_stop, Some(CleanupWalkStop::TimeBudget));
        assert_eq!(walk.rejections([&score]), [WalkRejection::Uncovered]);
    }

    #[test]
    fn streamed_preview_preserves_omissions_and_complete_independent_scopes() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let hidden = root.join("container/unseen");
        std::fs::create_dir_all(hidden.join("leaf")).unwrap();
        std::fs::create_dir(root.join("complete")).unwrap();
        let config = WalkerConfig {
            root_paths: vec![root.clone()],
            max_depth: 8,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::from([hidden]),
            opaque_pruning: false,
        };
        let full = CleanupWalk::collect(config.clone(), ProtectionRegistry::marker_only()).unwrap();
        let mut expected: Vec<_> = full
            .score_preview(
                |entry| Some((preview_observation(entry, false), ())),
                |_, _| true,
            )
            .collect();
        let preview = CleanupWalk::stream_preview_ranked(
            config,
            ProtectionRegistry::marker_only(),
            |entry| Some((preview_observation(entry, false), ())),
            |_, _| true,
            0,
            |_| false,
        )
        .unwrap();
        assert_eq!(preview.scanned_entries, full.entries.len());
        let mut actual: Vec<_> = preview.rows.collect();
        expected.sort_by(|left, right| left.0.path.cmp(&right.0.path));
        actual.sort_by(|left, right| left.0.path.cmp(&right.0.path));
        assert_eq!(actual, expected);
        assert!(actual.iter().any(|(score, (), reason)| {
            score.path == root.join("container") && *reason == WalkRejection::Uncovered
        }));
        assert!(actual.iter().any(|(score, (), reason)| {
            score.path == root.join("complete") && *reason == WalkRejection::Admitted
        }));
    }

    /// bd-cv0w: no later pass takes up what a command leaves. An unbounded one
    /// reads a listing to the end. A bounded one keeps the daemon's window and
    /// says which folder it did not get through.
    #[test]
    fn a_command_reads_a_huge_folder_whole_or_names_it() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let long = root.join("long");
        std::fs::create_dir(&long).unwrap();
        for index in 0..=crate::scanner::walker::MAX_ENTRIES_PER_DIR {
            std::fs::File::create(long.join(index.to_string())).unwrap();
        }
        let config = WalkerConfig {
            root_paths: vec![root],
            max_depth: 8,
            follow_symlinks: false,
            cross_devices: false,
            parallelism: 1,
            excluded_paths: HashSet::new(),
            opaque_pruning: false,
        };
        let limits = |max_entries| CleanupWalkLimits {
            max_entries,
            time_budget: Duration::from_mins(5),
        };
        let admitted = |walk: &CleanupWalk| {
            let score = preview_observation(&walk.entries[0], false).into_score();
            walk.rejections([&score])
        };

        let whole =
            CleanupWalk::collect(config.clone(), ProtectionRegistry::marker_only()).unwrap();
        assert_eq!(whole.budget_stop, None);
        assert_eq!(admitted(&whole), [WalkRejection::Admitted]);

        let bounded = CleanupWalk::collect_bounded(
            config.clone(),
            ProtectionRegistry::marker_only(),
            limits(100),
        )
        .unwrap();
        assert_eq!(
            bounded.budget_stop,
            Some(CleanupWalkStop::LongListing(long))
        );
        assert_eq!(admitted(&bounded), [WalkRejection::Uncovered]);

        // A limit that ended the walk is the nearer reason.
        let stopped =
            CleanupWalk::collect_bounded(config, ProtectionRegistry::marker_only(), limits(0))
                .unwrap();
        assert_eq!(stopped.budget_stop, Some(CleanupWalkStop::EntryLimit));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn bounded_walk_can_reclaim_one_arbitrarily_named_tagged_cache() {
        use crate::core::config::ScoringConfig;
        use crate::scanner::deletion::{DeletionConfig, DeletionExecutor};
        use crate::scanner::patterns::{
            ArtifactCategory, ArtifactPatternRegistry, CustomPattern, OpaqueTreeDisposition,
        };
        use crate::scanner::scoring::{
            ActiveReferenceSummary, CandidateInput, DecisionAction, ScoringEngine,
        };
        use crate::scanner::walker::{classify_dir_as_walked, structural_signals_for_path};
        use std::fs;

        // Neither the basename nor the descendants are build-name patterns.
        // The existing tag proof must make the entire tree one reclaim unit,
        // including when a small pass cannot enumerate every descendant.
        for late_marker in [None, Some(".sbh-protect"), Some(".git")] {
            let tmp = tempfile::tempdir_in("/tmp").unwrap();
            let cache = tmp.path().join("unfamiliar-store");
            for index in 0..24 {
                let leaf = cache.join(format!("bucket-{index:02}"));
                fs::create_dir_all(&leaf).unwrap();
                fs::write(leaf.join("payload.bin"), vec![7u8; 4096]).unwrap();
            }
            fs::write(
                cache.join("CACHEDIR.TAG"),
                "Signature: 8a477f597d28d172789f06886806bc55\n",
            )
            .unwrap();
            let config = WalkerConfig {
                root_paths: vec![tmp.path().to_path_buf()],
                max_depth: 8,
                follow_symlinks: false,
                cross_devices: false,
                parallelism: 1,
                excluded_paths: HashSet::new(),
                opaque_pruning: true,
            };
            let limits = CleanupWalkLimits {
                max_entries: 2,
                time_budget: Duration::from_secs(30),
            };
            let walk = CleanupWalk::collect_bounded(
                config.clone(),
                ProtectionRegistry::marker_only(),
                limits,
            )
            .unwrap();
            assert_eq!(walk.budget_stop, None);
            assert_eq!(walk.entries.len(), 1);
            let entry = &walk.entries[0];
            assert_eq!(entry.path, cache);
            assert_eq!(
                entry.opaque_tree.as_ref().unwrap().disposition,
                OpaqueTreeDisposition::CandidateOpaque
            );
            assert!(entry.metadata.content_size_bytes >= 24 * 4096);
            let registry = ArtifactPatternRegistry::default();
            let (classification, _) = entry.walk_classification(&registry).unwrap();
            assert_eq!(
                classify_dir_as_walked(&registry, &cache, structural_signals_for_path(&cache))
                    .unwrap()
                    .0,
                classification,
                "index replay and a live walk must retain the same classification"
            );
            let input = CandidateInput {
                path: cache.clone(),
                size_bytes: entry.metadata.content_size_bytes,
                age: Duration::from_hours(48),
                classification,
                signals: entry.structural_signals,
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            let engine = ScoringEngine::from_config(&ScoringConfig::default(), 30);
            let mut score = engine.score_candidate(&input, 0.9);
            score.identity = Some(entry.metadata.identity());
            assert!(!score.vetoed, "{:?}", score.veto_reason);
            assert_eq!(score.decision.action, DecisionAction::Delete);
            assert_eq!(walk.rejections([&score]), [WalkRejection::Admitted]);

            let custom_registry = registry.clone().with_custom(vec![CustomPattern {
                name: "operator-cache-policy".into(),
                needle: "unfamiliar-store".into(),
                confidence: 0.99,
                category: ArtifactCategory::AgentWorkspace,
            }]);
            let custom_classification = entry.walk_classification(&custom_registry).unwrap().0;
            assert_eq!(
                custom_classification.category,
                ArtifactCategory::AgentWorkspace
            );
            assert_eq!(
                classify_dir_as_walked(
                    &custom_registry,
                    &cache,
                    structural_signals_for_path(&cache),
                )
                .unwrap()
                .0,
                custom_classification,
            );
            let custom_input = CandidateInput {
                classification: custom_classification,
                ..input.clone()
            };
            let mut calibrated = ScoringEngine::from_config(&ScoringConfig::default(), 30);
            calibrated.set_regret(
                HashMap::new(),
                HashSet::from(["AgentWorkspace".to_string()]),
            );
            let suspended = calibrated.score_candidate(&custom_input, 0.9);
            assert!(suspended.decision.category_suspended);
            assert_ne!(suspended.decision.action, DecisionAction::Delete);

            // This same finite slice cannot authorize the root when the tag
            // only influences scoring after ordinary recursive discovery.
            let ordinary = CleanupWalk::collect_bounded(
                WalkerConfig {
                    opaque_pruning: false,
                    ..config
                },
                ProtectionRegistry::marker_only(),
                limits,
            )
            .unwrap();
            assert_eq!(ordinary.budget_stop, Some(CleanupWalkStop::EntryLimit));
            assert_eq!(ordinary.rejections([&score]), [WalkRejection::Uncovered]);

            let executor = DeletionExecutor::new(
                DeletionConfig {
                    check_open_files: false,
                    require_identity: true,
                    quarantine_roots: vec![tmp.path().to_path_buf()],
                    ..DeletionConfig::default()
                },
                None,
            );
            let plan = executor.plan(walk.admit(vec![score]));
            assert_eq!(plan.candidates.len(), 1);
            if let Some(marker) = late_marker {
                fs::write(cache.join("bucket-23").join(marker), "preserve").unwrap();
            }
            let report = executor.execute(&plan, None);
            if late_marker.is_some() {
                assert_eq!(report.items_deleted, 0);
                assert_eq!(report.items_skipped, 1);
                assert_eq!(report.bytes_freed, 0);
                assert!(cache.join("bucket-23/payload.bin").is_file());
            } else {
                assert_eq!(report.items_deleted, 1, "{report:?}");
                assert_eq!(report.items_failed, 0);
                assert!(report.bytes_freed >= 24 * 4096);
                assert!(!cache.exists());
            }
        }
    }

    #[test]
    fn nested_unreadable_mount_does_not_invalidate_unrelated_volume_isolation() {
        let temp = tempfile::tempdir().unwrap();
        let root_a = temp.path().join("root-a");
        let root_b = temp.path().join("root-b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        let root_a = std::fs::canonicalize(&root_a).unwrap();
        let root_b = std::fs::canonicalize(&root_b).unwrap();
        let missing_nested = root_a.join("unreadable-nested");

        // Same-device mount entry directly inside root_a (missing path -> stat fails)
        // must only mark root_a's device ambiguous (here both roots share tmpfs/ext4,
        // so check single-root ambiguity and nested same-device detection).
        let platform = MockPlatform::new(
            vec![
                MountPoint {
                    path: PathBuf::from("/"),
                    device: "root-dev".into(),
                    fs_type: "apfs".into(),
                    is_ram_backed: false,
                },
                MountPoint {
                    path: missing_nested,
                    device: "root-dev".into(),
                    fs_type: "apfs".into(),
                    is_ram_backed: false,
                },
                // The table already says that this is another disk, so nobody
                // asks it, and it may be as dead as it likes (bd-ntbv).
                MountPoint {
                    path: root_b.join("dead-nested"),
                    device: "server:/share".into(),
                    fs_type: "nfs".into(),
                    is_ram_backed: false,
                },
            ],
            HashMap::new(),
            MockPlatform::healthy().memory_info().unwrap(),
            PlatformPaths::default(),
        );

        let coverage = RootCoverage::new(std::slice::from_ref(&root_a), false, false, &platform);
        assert!(
            coverage.isolated_roots.is_empty(),
            "unreadable nested mount inside root_a must still mark root_a ambiguous"
        );
        let coverage = RootCoverage::new(std::slice::from_ref(&root_b), false, false, &platform);
        assert_eq!(coverage.isolated_roots, std::slice::from_ref(&root_b));
        let crossing = RootCoverage::new(std::slice::from_ref(&root_b), false, true, &platform);
        assert!(crossing.isolated_roots.is_empty());

        // Nested existing dir on the SAME device as root_a simulates a bind mount
        // inside root_a -> must remain ambiguous even when cross_devices=false.
        let nested_same_dev = root_a.join("bind-nested");
        std::fs::create_dir_all(&nested_same_dev).unwrap();
        let bind_platform = MockPlatform::new(
            vec![
                MountPoint {
                    path: PathBuf::from("/"),
                    device: "root-dev".into(),
                    fs_type: "apfs".into(),
                    is_ram_backed: false,
                },
                MountPoint {
                    path: nested_same_dev,
                    device: "root-dev".into(),
                    fs_type: "apfs".into(),
                    is_ram_backed: false,
                },
            ],
            HashMap::new(),
            MockPlatform::healthy().memory_info().unwrap(),
            PlatformPaths::default(),
        );
        let bind_coverage =
            RootCoverage::new(std::slice::from_ref(&root_a), false, false, &bind_platform);
        assert!(
            bind_coverage.isolated_roots.is_empty(),
            "same-device nested bind mount must mark enclosing root ambiguous"
        );

        // Clean root without nested mounts remains isolated on its single mount.
        let clean_platform = MockPlatform::new(
            vec![MountPoint {
                path: PathBuf::from("/"),
                device: "root-dev".into(),
                fs_type: "apfs".into(),
                is_ram_backed: false,
            }],
            HashMap::new(),
            MockPlatform::healthy().memory_info().unwrap(),
            PlatformPaths::default(),
        );
        let clean_coverage =
            RootCoverage::new(std::slice::from_ref(&root_b), false, false, &clean_platform);
        assert_eq!(clean_coverage.isolated_roots, vec![root_b]);
    }

    /// bd-brq6: "some mount below a scan root shares its device, or cannot be
    /// read" made whole hosts look aliased. The mount table names the
    /// directory each mount shows, so only roots that really show the same
    /// ground twice are.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn only_mounts_that_show_the_same_ground_twice_alias_scan_roots() {
        // (what it is, mounts besides the root, scan roots, whether the walk
        // may cross volumes, roots that show the same ground twice)
        type Case = (
            &'static str,
            &'static str,
            &'static [&'static str],
            bool,
            &'static [&'static str],
        );
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        for dir in ["data/tmp", "data2", "home", "tmp"] {
            std::fs::create_dir_all(base.join(dir)).unwrap();
        }
        std::os::unix::fs::symlink(base.join("data"), base.join("link")).unwrap();
        let cases: [Case; 16] = [
            (
                "roots below roots on one volume",
                "",
                &["data", "data/tmp", "data2", "home", "tmp"],
                false,
                &[],
            ),
            (
                "a scan root and a link to it",
                "",
                &["data", "home", "link"],
                false,
                &["data", "link"],
            ),
            (
                "systemd's strict unit: writable paths bound onto themselves (vmi1227854)",
                "21 20 8:1 BASE/data BASE/data rw - ext4 /dev/sda1 rw\n\
                 22 20 8:1 BASE/home BASE/home rw - ext4 /dev/sda1 rw\n\
                 23 22 8:1 BASE/home/cache BASE/home/cache rw - ext4 /dev/sda1 rw\n\
                 24 20 0:37 / BASE/tmp rw - tmpfs tmpfs rw",
                &["data", "data/tmp", "home", "tmp"],
                false,
                &[],
            ),
            (
                "another user's FUSE mount, which answers root with EACCES (hz2, yto)",
                "21 20 0:99 / BASE/tmp/ffs/mnt rw - fuse none rw",
                &["data", "tmp"],
                true,
                &[],
            ),
            (
                "a scan root shown at a second one",
                "21 20 8:1 BASE/data/tmp BASE/home rw - ext4 /dev/sda1 rw",
                &["data", "data2", "home", "tmp"],
                false,
                &["data", "home"],
            ),
            (
                "a folder shown twice inside one root",
                "21 20 8:1 BASE/data/tmp BASE/data/again rw - ext4 /dev/sda1 rw",
                &["data", "data2"],
                false,
                &["data"],
            ),
            (
                "the folder around every root shown inside one of them",
                "21 20 8:1 BASE BASE/data/all rw - ext4 /dev/sda1 rw",
                &["data", "data2", "home"],
                false,
                &["data", "data2", "home"],
            ),
            (
                "a folder of a scan root shown outside all of them",
                "21 20 8:1 BASE/data/tmp BASE/elsewhere rw - ext4 /dev/sda1 rw",
                &["data", "home"],
                false,
                &[],
            ),
            (
                "a second volume below two roots, which the walk stays out of",
                "21 20 8:2 / BASE/data/disk rw - ext4 /dev/sdb1 rw\n\
                 22 20 8:2 /x BASE/home/x rw - ext4 /dev/sdb1 rw",
                &["data", "data2", "home"],
                false,
                &[],
            ),
            (
                "the same volume when the walk enters it",
                "21 20 8:2 / BASE/data/disk rw - ext4 /dev/sdb1 rw\n\
                 22 20 8:2 /x BASE/home/x rw - ext4 /dev/sdb1 rw",
                &["data", "data2", "home"],
                true,
                &["data", "home"],
            ),
            (
                "two subvolumes of one btrfs",
                "21 20 0:30 /@data BASE/data rw - btrfs /dev/sdb1 rw\n\
                 22 20 0:30 /@home BASE/home rw - btrfs /dev/sdb1 rw",
                &["data", "home"],
                false,
                &[],
            ),
            (
                "one subvolume shown twice",
                "21 20 0:30 /@data BASE/data rw - btrfs /dev/sdb1 rw\n\
                 22 20 0:30 /@data/tmp BASE/home rw - btrfs /dev/sdb1 rw",
                &["data", "data2", "home"],
                false,
                &["data", "home"],
            ),
            (
                "one NFS folder at two paths: every NFS mount claims to show `/`",
                "21 20 0:50 / BASE/data rw - nfs4 host:/export rw\n\
                 22 20 0:50 / BASE/home rw - nfs4 host:/export rw",
                &["data/tmp", "data2", "home"],
                false,
                &["data/tmp", "home"],
            ),
            (
                "an NFS folder shown again inside its own root",
                "21 20 0:50 / BASE/data rw - nfs4 host:/export rw\n\
                 22 21 0:50 / BASE/data/tmp rw - nfs4 host:/export rw",
                &["data", "home"],
                false,
                &["data"],
            ),
            (
                "two folders of one NFS mount",
                "21 20 0:50 / BASE rw - nfs4 host:/export rw",
                &["data", "data/tmp", "home"],
                false,
                &[],
            ),
            (
                "a mount hidden below a later one",
                "21 20 8:1 BASE/data BASE/home/copy rw - ext4 /dev/sda1 rw\n\
                 22 20 0:40 / BASE/home rw - tmpfs tmpfs rw",
                &["data", "home"],
                false,
                &[],
            ),
        ];
        for (name, mounts, roots, cross_devices, aliased) in cases {
            let table = format!("20 1 8:1 / / rw - ext4 /dev/sda1 rw\n{mounts}")
                .replace("BASE", base.to_str().unwrap());
            let mounts = crate::scanner::deletion::mounted_directories_in(&table)
                .unwrap_or_else(|| panic!("{name}: {table}"));
            let roots: Vec<PathBuf> = roots.iter().map(|root| base.join(root)).collect();
            let bindings: Vec<RootBinding<'_>> = roots
                .iter()
                .map(|root| {
                    (
                        root,
                        root.canonicalize().unwrap(),
                        identity_for_path(root, true).unwrap(),
                    )
                })
                .collect();
            let found = aliased_by_mounts(&bindings, &mounts, cross_devices).unwrap();
            assert_eq!(
                found.into_iter().cloned().collect::<BTreeSet<_>>(),
                aliased.iter().map(|root| base.join(root)).collect(),
                "{name}"
            );
        }
        // A table that contradicts itself proves nothing about any root.
        assert_eq!(
            crate::scanner::deletion::mounted_directories_in(
                "20 1 8:1 / / rw - ext4 /dev/sda1 rw\n22 21 8:1 /a /a rw - ext4 /dev/sda1 rw"
            ),
            None
        );
    }

    /// ts2 scans `/data/tmp` and, on a volume of its own, the
    /// `/data/tmp/cargo-target` below it. The outer walk stops at that
    /// boundary, and this used to hold everything the inner walk found, in
    /// every pass (bd-brq6). `/dev` and `/dev/shm` are such a pair on any
    /// Linux host.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_volume_below_a_scan_root_is_judged_by_its_own_root() {
        let roots = [PathBuf::from("/dev"), PathBuf::from("/dev/shm")];
        let platform = detect_platform().unwrap();
        let coverage = RootCoverage::new(&roots, false, false, platform.as_ref());
        assert_eq!(coverage.isolated_roots, roots);
        assert_ne!(
            coverage.root_devices[&roots[0]], coverage.root_devices[&roots[1]],
            "the test needs /dev/shm on a volume of its own"
        );

        let walker = DirectoryWalker::new(
            WalkerConfig {
                root_paths: vec![roots[0].clone()],
                max_depth: 2,
                follow_symlinks: false,
                cross_devices: false,
                parallelism: 1,
                excluded_paths: HashSet::new(),
                opaque_pruning: false,
            },
            ProtectionRegistry::marker_only(),
        );
        let mut stream = walker.stream().unwrap();
        stream.by_ref().for_each(drop);
        let gaps = stream.gaps_after_cancel(Duration::ZERO).unwrap();
        assert_eq!(gaps.skipped(&roots[1]), Some(Below::Separate));

        let check = coverage.check(&gaps);
        let inner = Path::new("/dev/shm/left-behind");
        assert_eq!(check.hold(inner, None), None);
        assert_eq!(
            check.hold(&roots[1], None),
            Some(Hold::Contains(&roots[1])),
            "the walk did not look into it"
        );
        assert!(matches!(
            check.hold(&roots[0], None),
            Some(Hold::Contains(_))
        ));
        assert_eq!(
            coverage.isolated_scope(inner),
            Some(roots[0].as_path()),
            "the folders between nested roots need their own proof"
        );
        // Neither a root nor a folder around one may go ahead of its walk.
        for root in &roots {
            assert_eq!(coverage.isolated_scope(root), None);
        }
    }
}
