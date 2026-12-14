//! Final traversal receipts used to admit recursive cleanup scopes.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::core::errors::Result;
use crate::platform::pal::{Platform, detect_platform};
use crate::scanner::planner::{SafetyObservation, hard_veto, rejected_with_evidence};
use crate::scanner::protection::ProtectionRegistry;
use crate::scanner::scoring::{CandidacyScore, WalkScore};
use crate::scanner::walker::{
    DirectoryWalker, FsIdentity, WalkEntry, WalkStream, WalkerConfig, identity_for_path,
};

/// A no-follow walk through disjoint canonical roots on one mount per device
/// has unique directory spellings. Elsewhere unfinished branches might hide
/// aliases of candidates on the same filesystem.
#[derive(Default)]
pub(crate) struct RootCoverage {
    pub(crate) isolated_roots: Vec<PathBuf>,
    pub(crate) root_devices: HashMap<PathBuf, u64>,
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
        let Ok(mounts) = platform.mount_points() else {
            return result;
        };
        let mut bindings = Vec::new();
        for root in roots {
            let (Ok(real), Ok(id)) = (std::fs::canonicalize(root), identity_for_path(root, true))
            else {
                // An unresolved scan root might be another route to any device.
                return result;
            };
            result.root_devices.insert(root.clone(), id.device_id);
            bindings.push((root, real, id));
        }
        // Bind mounts can expose the same directory through an unrelated root.
        // Mark both the mounted and enclosing devices ambiguous; independent
        // volumes retain their early dispatch and partial coverage receipts.
        let mut ambiguous = HashSet::new();
        let mut owners = HashMap::new();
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
                if mount.path != *real && mount.path.starts_with(real) {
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
                    // A different-device nested mount (e.g. a tmpfs or loopback
                    // mount inside /tmp or /data/tmp) is never entered when
                    // `cross_devices == false` and cannot share (dev, ino) with
                    // entries on `id.device_id`.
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

    pub(crate) fn covered<'a>(
        &'a self,
        unfinished: &'a [PathBuf],
        popped: Option<&'a Path>,
    ) -> impl Fn(&CandidacyScore) -> bool + 'a {
        // Index once: a full scan may rank hundreds of thousands of rows
        // alongside thousands of independent depth or protection boundaries.
        let gaps: BTreeSet<&Path> = unfinished
            .iter()
            .map(PathBuf::as_path)
            .chain(popped)
            .collect();
        let isolated: HashSet<&Path> = self.isolated_roots.iter().map(PathBuf::as_path).collect();
        let mut every_gap_mapped = true;
        let mut gap_devices = HashSet::new();
        for gap in &gaps {
            let mut devices = gap
                .ancestors()
                .filter(|root| isolated.contains(root))
                .filter_map(|root| self.root_devices.get(root));
            let Some(&device) = devices.next() else {
                every_gap_mapped = false;
                break;
            };
            // Cross-device proof needs a different isolated device for each
            // gap. A gap mapped to multiple devices can satisfy any known ID.
            if devices.all(|&other| other == device) {
                gap_devices.insert(device);
            }
        }

        move |row| {
            if gaps.is_empty() {
                return true;
            }
            let path = row.path.as_path();
            let overlaps = path.ancestors().any(|ancestor| gaps.contains(ancestor))
                || gaps
                    .range(path..)
                    .next()
                    .is_some_and(|gap| gap.starts_with(path));
            !overlaps
                && (path.ancestors().any(|parent| isolated.contains(parent))
                    || (every_gap_mapped
                        && row
                            .identity
                            .is_some_and(|id| !gap_devices.contains(&id.device_id))))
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

/// Why discovery stopped before receiving the end of the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupWalkStop {
    /// The retained observation limit was reached.
    EntryLimit,
    /// Discovery or streamed scoring used its wall-time allowance.
    TimeBudget,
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
    gaps: Option<Vec<PathBuf>>,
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
    /// A cooperative discovery/scoring limit left some scope unfinished.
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
        let (mut walk, mut stream) = Self::start(config, protection)?;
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

    fn start(config: WalkerConfig, protection: ProtectionRegistry) -> Result<(Self, WalkStream)> {
        let coverage = RootCoverage::new(
            &config.root_paths,
            config.follow_symlinks,
            config.cross_devices,
            detect_platform()?.as_ref(),
        );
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
        let walker = DirectoryWalker::new(config, protection);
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
        unscored: Option<PathBuf>,
    ) {
        let omissions = stream.omitted_scopes();
        let stop_wait = if budget_stop.is_some() {
            self.walker.cancel_token().store(true, Ordering::Relaxed);
            Duration::from_secs(2)
        } else {
            Duration::ZERO
        };
        let unfinished = stream.unfinished_after_cancel(stop_wait).map(|mut paths| {
            // Receiving acknowledges a walk receipt. If its scoring deadline
            // elapsed while receiving it, its scope still lacks evidence even
            // when every worker has already reached EOF.
            paths.extend(unscored);
            paths
        });
        // Reaching the entry limit exactly at EOF is still a complete walk.
        // Only the final worker receipt establishes this; an empty channel
        // while workers are active cannot authorize cleanup.
        self.budget_stop =
            budget_stop.filter(|_| unfinished.as_ref().is_none_or(|paths| !paths.is_empty()));
        self.gaps = unfinished.and_then(|mut gaps| {
            gaps.extend(omissions.lock().take()?);
            Some(gaps)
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
        let (walk, stream) = Self::start(config, protection)?;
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
        let (walk, stream) = Self::start(config, protection)?;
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
        self.finish_discovery(stream, budget_stop, unscored);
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
        let covered = self
            .gaps
            .as_deref()
            .map(|gaps| self.coverage.covered(gaps, None));
        scores
            .zip(vetoes)
            .map(|((score, _), vetoed)| {
                if vetoed {
                    WalkRejection::Veto
                } else if covered.as_ref().is_some_and(|check| check(score))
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
            Some(score.path.clone()),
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
                    device: "tmpfs".into(),
                    fs_type: "tmpfs".into(),
                    is_ram_backed: true,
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
}
