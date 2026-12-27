//! Persistent scanner v2 candidate index.
//!
//! This index is keyed by filesystem identity and stores one record per
//! candidate root. It deliberately does not model every child entry in opaque
//! artifact trees; the walker/scorer decide which root is a candidate, and this
//! module persists that root's freshness and safety state.

#![allow(missing_docs)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::ops::Bound::{Excluded, Unbounded};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::config::ScannerConfig;
use crate::core::errors::{Result, SbhError};
use crate::scanner::patterns::{
    ArtifactCategory, ArtifactClassification, OpaqueTreeClassification, OpaqueTreeDisposition,
    StructuralSignals,
};
use crate::scanner::planner::{IdentityPaths, SafetyObservation, hard_veto, rejected_scopes};
use crate::scanner::scoring::{
    CandidacyScore, DecisionAction, DecisionOutcome, EvidenceLedger, ScoreFactors,
};
use crate::scanner::walker::{FsEntryKind, FsIdentity};

mod checkpoint;
mod replay;

pub(crate) use replay::ReplayObjective;

/// Older checkpoints scored shared Cargo roots as whole cleanup units. Their
/// persisted activity vetoes can cover independently idle profiles forever.
/// Rediscover under the current candidate boundaries instead of selectively
/// discarding historical protection or alias evidence from the old format.
const CHECKPOINT_VERSION: u32 = 5;

/// Native identity checks per completed scanner pass. This bounds maintenance
/// work, not the size of the live index or a blocking filesystem syscall.
pub const STALE_OBSERVATION_PROBE_BUDGET: usize = 256;

/// Records above which the live index gives up its unused vetoes.
///
/// A record takes about 1.5 KB of memory, and the daemon slows down at 512 MB:
/// 319,310 records did that to one server for 37 hours (2026-12-26).
pub const LIVE_RECORD_LIMIT: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IndexedEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl From<FsEntryKind> for IndexedEntryKind {
    fn from(value: FsEntryKind) -> Self {
        match value {
            FsEntryKind::File => Self::File,
            FsEntryKind::Directory => Self::Directory,
            FsEntryKind::Symlink => Self::Symlink,
            FsEntryKind::Other => Self::Other,
        }
    }
}

impl From<IndexedEntryKind> for FsEntryKind {
    fn from(value: IndexedEntryKind) -> Self {
        match value {
            IndexedEntryKind::File => Self::File,
            IndexedEntryKind::Directory => Self::Directory,
            IndexedEntryKind::Symlink => Self::Symlink,
            IndexedEntryKind::Other => Self::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IndexedIdentity {
    pub device_id: u64,
    pub inode: u64,
    pub kind: IndexedEntryKind,
}

impl From<FsIdentity> for IndexedIdentity {
    fn from(value: FsIdentity) -> Self {
        Self {
            device_id: value.device_id,
            inode: value.inode,
            kind: value.kind.into(),
        }
    }
}

impl From<IndexedIdentity> for FsIdentity {
    fn from(value: IndexedIdentity) -> Self {
        Self {
            device_id: value.device_id,
            inode: value.inode,
            kind: value.kind.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexedPruneDecision {
    None,
    CandidateOpaque,
    ProtectedOpaque,
    SignalOnly,
}

impl IndexedPruneDecision {
    fn from_opaque_tree(opaque_tree: Option<&OpaqueTreeClassification>) -> Self {
        let Some(opaque_tree) = opaque_tree else {
            return Self::None;
        };
        match opaque_tree.disposition {
            OpaqueTreeDisposition::CandidateOpaque => Self::CandidateOpaque,
            OpaqueTreeDisposition::ProtectedOpaque => Self::ProtectedOpaque,
            OpaqueTreeDisposition::SignalOnly => Self::SignalOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateSafetyState {
    Unknown,
    Safe,
    ActiveReference,
    Vetoed,
    Failed,
}

impl CandidateSafetyState {
    fn is_veto(self) -> bool {
        matches!(self, Self::Vetoed | Self::ActiveReference)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateFreshness {
    Fresh,
    Missing,
    IdentityChanged,
    MetadataChanged,
    EventGenerationChanged,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScannerIndexLoadStatus {
    Loaded,
    Missing,
    Stale(String),
    Corrupt(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerIndexContext {
    pub root_fingerprint: String,
    pub config_fingerprint: String,
}

impl ScannerIndexContext {
    #[must_use]
    pub fn from_roots_and_config(root_paths: &[PathBuf], scanner_config: &ScannerConfig) -> Self {
        Self {
            root_fingerprint: root_fingerprint(root_paths),
            config_fingerprint: config_fingerprint(scanner_config),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateIndexRecord {
    #[serde(with = "crate::core::path_serde")]
    pub path: PathBuf,
    pub identity: IndexedIdentity,
    pub parent_identity: Option<IndexedIdentity>,
    pub parent_mtime_nanos: Option<u128>,
    pub candidate_mtime_nanos: u128,
    pub candidate_ctime_nanos: Option<u128>,
    pub size_estimate_bytes: u64,
    pub prune_decision: IndexedPruneDecision,
    pub score: Option<f64>,
    pub safety_state: CandidateSafetyState,
    pub fail_count: u32,
    pub cooldown_until_nanos: Option<u128>,
    pub event_generation: u64,
    /// The structural evidence the walk found under the candidate (markers
    /// under `debug/`, a `CACHEDIR.TAG`, object files). These describe the
    /// indexed observation. Reclaim replay renews evidence on disk.
    #[serde(default)]
    pub structural_signals: StructuralSignals,
}

impl CandidateIndexRecord {
    fn safety_observation(&self) -> SafetyObservation<'_> {
        SafetyObservation {
            path: &self.path,
            identity: Some(self.identity.into()),
            vetoed: self.safety_state.is_veto(),
        }
    }

    /// Missing and positively rebound paths retire old evidence. An
    /// unreadable directory cannot establish that its veto disappeared.
    fn may_still_name_object(&self) -> bool {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) => identity_from_metadata(&metadata) == self.identity,
            Err(error) => !matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ),
        }
    }

    pub fn from_candidate_score(
        score: &CandidacyScore,
        opaque_tree: Option<&OpaqueTreeClassification>,
        structural_signals: StructuralSignals,
        event_generation: u64,
    ) -> Result<Option<Self>> {
        let Some(identity) = score.identity else {
            return Ok(None);
        };
        let Some(mut row) = Self::from_binding(&score.path, identity.into(), event_generation)?
        else {
            return Ok(None);
        };
        row.size_estimate_bytes = score.size_bytes;
        row.prune_decision = IndexedPruneDecision::from_opaque_tree(opaque_tree);
        row.score = Some(score.total_score);
        row.safety_state = safety_state_from_score(score);
        row.structural_signals = structural_signals;
        Ok(Some(row))
    }

    fn from_binding(
        path: &Path,
        identity: IndexedIdentity,
        event_generation: u64,
    ) -> Result<Option<Self>> {
        let metadata = fs::symlink_metadata(path).map_err(|e| SbhError::io(path, e))?;
        // Never attach a replacement's metadata to the old scanner identity.
        // The next walk may index the replacement with its own evidence.
        if identity_from_metadata(&metadata) != identity {
            return Ok(None);
        }
        let (parent_identity, parent_mtime_nanos) = parent_snapshot(path);

        Ok(Some(Self {
            path: path.to_owned(),
            identity,
            parent_identity,
            parent_mtime_nanos,
            candidate_mtime_nanos: system_time_nanos(
                metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            ),
            candidate_ctime_nanos: ctime_for_path(path).map(system_time_nanos),
            size_estimate_bytes: 0,
            prune_decision: IndexedPruneDecision::None,
            score: None,
            safety_state: CandidateSafetyState::Unknown,
            fail_count: 0,
            cooldown_until_nanos: None,
            event_generation,
            structural_signals: StructuralSignals::default(),
        }))
    }

    #[must_use]
    pub fn freshness(
        &self,
        current_identity: Option<IndexedIdentity>,
        entry_modified_nanos: Option<u128>,
        status_change_nanos: Option<u128>,
        current_event_generation: u64,
    ) -> CandidateFreshness {
        let Some(current_identity) = current_identity else {
            return CandidateFreshness::Missing;
        };
        if current_identity != self.identity {
            return CandidateFreshness::IdentityChanged;
        }
        if current_event_generation != self.event_generation {
            return CandidateFreshness::EventGenerationChanged;
        }
        if entry_modified_nanos != Some(self.candidate_mtime_nanos)
            || status_change_nanos != self.candidate_ctime_nanos
        {
            return CandidateFreshness::MetadataChanged;
        }
        CandidateFreshness::Fresh
    }

    #[must_use]
    pub fn parent_discovery_valid(
        &self,
        parent_identity: Option<IndexedIdentity>,
        parent_mtime_nanos: Option<u128>,
    ) -> bool {
        self.parent_identity == parent_identity && self.parent_mtime_nanos == parent_mtime_nanos
    }

    /// The same filesystem object in the same observed state: what a failure
    /// backoff belongs to. The priority pre-scan and the walk describe one
    /// directory with different size estimates, prune decisions and
    /// structural evidence; comparing those (`evidence_matches`) reset the
    /// backoff whenever both saw a directory in one pass, so a refused
    /// candidate was dispatched again on the next.
    #[must_use]
    pub fn same_object(&self, other: &Self) -> bool {
        self.path == other.path && self.same_object_state(other)
    }

    fn same_object_state(&self, other: &Self) -> bool {
        self.identity == other.identity
            && self.candidate_mtime_nanos == other.candidate_mtime_nanos
            && self.candidate_ctime_nanos == other.candidate_ctime_nanos
    }

    fn inherit_backoff(&mut self, existing: &Self) {
        if self.same_object_state(existing) {
            self.fail_count = existing.fail_count;
            self.cooldown_until_nanos = existing.cooldown_until_nanos;
            if existing.safety_state == CandidateSafetyState::Failed
                && self.safety_state == CandidateSafetyState::Safe
            {
                self.safety_state = CandidateSafetyState::Failed;
            }
        }
    }

    fn alias_binding_current(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            identity_from_metadata(&metadata) == self.identity
                && metadata.modified().ok().map(system_time_nanos)
                    == Some(self.candidate_mtime_nanos)
                && ctime_for_path(&self.path).map(system_time_nanos) == self.candidate_ctime_nanos
        })
    }

    #[must_use]
    pub fn evidence_matches(&self, other: &Self) -> bool {
        self.path == other.path
            && self.identity == other.identity
            && self.candidate_mtime_nanos == other.candidate_mtime_nanos
            && self.candidate_ctime_nanos == other.candidate_ctime_nanos
            && self.size_estimate_bytes == other.size_estimate_bytes
            && self.prune_decision == other.prune_decision
            && self.structural_signals == other.structural_signals
    }

    /// A `CandidacyScore` fabricated from the persisted total score (every
    /// factor set to it, no vetoes). Never a dispatch verdict: the daemon
    /// re-scores the path with fresh evidence instead.
    #[deprecated(
        note = "persisted scores are hints; re-score the path with fresh evidence (bd-rc-master-ajg1.8.1)"
    )]
    #[must_use]
    pub fn to_candidate_score(&self) -> CandidacyScore {
        let total_score = self.score.unwrap_or(0.0).clamp(0.0, 1.0);
        CandidacyScore {
            path: self.path.clone(),
            identity: Some(self.identity.into()),
            total_score,
            factors: ScoreFactors {
                location: total_score,
                name: total_score,
                age: total_score,
                size: total_score,
                structure: total_score,
                pressure_multiplier: 1.0,
            },
            vetoed: false,
            veto_reason: None,
            classification: ArtifactClassification {
                pattern_name: std::borrow::Cow::Borrowed("indexed-v2-candidate"),
                category: ArtifactCategory::Unknown,
                name_confidence: total_score,
                structural_confidence: total_score,
                combined_confidence: total_score,
            },
            size_bytes: self.size_estimate_bytes,
            age: Duration::ZERO,
            decision: DecisionOutcome {
                action: DecisionAction::Delete,
                posterior_abandoned: total_score,
                expected_loss_keep: total_score,
                expected_loss_delete: 1.0 - total_score,
                calibration_score: total_score,
                fallback_active: false,
                certainty: crate::scanner::scoring::ArtifactCertainty::Unclear,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: "v2 persistent index candidate".to_string(),
            },
        }
    }
}

fn safety_state_from_score(score: &CandidacyScore) -> CandidateSafetyState {
    if !hard_veto(score) {
        return CandidateSafetyState::Safe;
    }
    if score.veto_reason.as_ref().is_some_and(|reason| {
        reason.contains("active reference")
            || reason.contains("currently open")
            || reason.contains("Cannot reclaim safely")
    }) {
        CandidateSafetyState::ActiveReference
    } else {
        CandidateSafetyState::Vetoed
    }
}

#[derive(Debug, Clone)]
pub struct ScannerCandidateIndex {
    context: ScannerIndexContext,
    event_generation: u64,
    records: BTreeMap<IndexedIdentity, CandidateIndexRecord>,
    /// One current identity per observed path. A rebuilt artifact must retire
    /// its old inode's replay hint rather than leave both in the ranked queue.
    /// Derived from records on load, never independently persisted.
    paths: BTreeMap<PathBuf, IndexedIdentity>,
    /// Other observed spellings contribute evidence, never another ranked
    /// replay slot for the same identity.
    aliases: BTreeMap<PathBuf, CandidateIndexRecord>,
    /// Derived reverse lookup: retiring one binding must not scan or probe
    /// every other alias before it can preserve an alternate spelling.
    alias_paths: BTreeMap<IndexedIdentity, BTreeSet<PathBuf>>,
    /// Keep maintenance moving through both namespaces, including when path
    /// events invalidate hints without advancing the global generation.
    stale_cursor: StaleObservationCursor,
}

#[derive(Debug, Clone, Default)]
struct StaleObservationCursor {
    primary_after: Option<IndexedIdentity>,
    alias_after: Option<PathBuf>,
    next_alias: bool,
}

impl ScannerCandidateIndex {
    #[must_use]
    pub fn new(context: ScannerIndexContext) -> Self {
        Self {
            context,
            event_generation: 0,
            records: BTreeMap::new(),
            paths: BTreeMap::new(),
            aliases: BTreeMap::new(),
            alias_paths: BTreeMap::new(),
            stale_cursor: StaleObservationCursor::default(),
        }
    }

    #[must_use]
    pub fn context(&self) -> &ScannerIndexContext {
        &self.context
    }

    #[must_use]
    pub fn event_generation(&self) -> u64 {
        self.event_generation
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    #[must_use]
    pub fn get(&self, identity: IndexedIdentity) -> Option<&CandidateIndexRecord> {
        self.records.get(&identity)
    }

    pub fn upsert(&mut self, mut record: CandidateIndexRecord) {
        record.event_generation = self.event_generation;
        self.remove_alias(&record.path);
        // A fresh observation of this path supersedes every earlier identity
        // at that path, even when the new candidate is vetoed or has no score.
        // Otherwise an obsolete high score can monopolize a bounded replay.
        if let Some(previous) = self.paths.get(&record.path).copied()
            && previous != record.identity
        {
            self.forget_observation(&record.path, previous);
        }
        if let Some(existing) = self.records.get(&record.identity) {
            let alias = if existing.path == record.path {
                None
            } else {
                // Rename or a newly observed alias of the same identity:
                // reusing its old path later must not retire this new binding.
                self.paths.remove(&existing.path);
                // A rename retires the old spelling. A live alias still
                // connects its descendants and direct veto to this object.
                existing.may_still_name_object().then(|| existing.clone())
            };
            record.inherit_backoff(existing);
            if let Some(alias) = alias {
                self.insert_alias(alias);
            }
        }
        self.paths.insert(record.path.clone(), record.identity);
        self.records.insert(record.identity, record);
    }

    /// Renew one obsolete whole-root nomination as an unrankable container.
    /// The caller must freshly prove the Cargo container and apply current
    /// direct protection checks. This supersedes only the observed spelling:
    /// other aliases and descendant refusals keep their own safety evidence.
    pub(crate) fn observe_cargo_container(
        &mut self,
        path: &Path,
        identity: IndexedIdentity,
    ) -> Result<Option<CandidateIndexRecord>> {
        let previous = if self.paths.get(path) == Some(&identity) {
            self.records.get(&identity)
        } else {
            self.aliases
                .get(path)
                .filter(|row| row.identity == identity)
        };
        let Some(previous) = previous else {
            return Ok(None);
        };
        if previous.prune_decision == IndexedPruneDecision::SignalOnly
            && previous.score.is_none()
            && previous.safety_state == CandidateSafetyState::Unknown
        {
            return Ok(None);
        }
        let Some(mut container) =
            CandidateIndexRecord::from_binding(path, identity, self.event_generation)?
        else {
            return Ok(None);
        };
        container.prune_decision = IndexedPruneDecision::SignalOnly;
        self.upsert(container.clone());
        Ok(Some(container))
    }

    #[must_use]
    pub fn candidate_in_cooldown(&self, record: &CandidateIndexRecord, now: SystemTime) -> bool {
        self.records.get(&record.identity).is_some_and(|existing| {
            existing.same_object_state(record) && self.in_cooldown(record.identity, now)
        })
    }

    /// The `limit` best current-generation candidates (safe or previously
    /// failed, finite positive scores, not cooling down), best score then
    /// largest first. Ties break by path and identity, not discovery order.
    /// Uses O(limit) ranking storage rather than sorting the entire index.
    /// These remain hints: the daemon re-stats and re-scores each result
    /// with fresh vetoes before dispatch (`replay_indexed_record`).
    #[must_use]
    pub fn ranked_records(&self, now: SystemTime, limit: usize) -> Vec<CandidateIndexRecord> {
        self.ranked_matching(now, limit, ReplayObjective::Bytes, |_| true)
    }

    /// [`Self::ranked_records`] restricted to records under one of `roots`.
    /// One index serves every pass over the configured roots; a pass replays
    /// only what lies under the roots it was asked to relieve.
    #[must_use]
    pub fn ranked_records_within(
        &self,
        roots: &[PathBuf],
        now: SystemTime,
        limit: usize,
    ) -> Vec<CandidateIndexRecord> {
        self.ranked_matching(now, limit, ReplayObjective::Bytes, |record| {
            roots.iter().any(|root| record.path.starts_with(root))
        })
    }

    /// Inode-relief hints under the currently admitted roots. Unlike a byte
    /// shortlist, this includes zero-byte directory identities: their removal
    /// may release inodes without releasing allocated blocks. Every returned
    /// hint still needs fresh scoring and resource-specific mutation authority.
    #[must_use]
    pub fn ranked_inode_records_within(
        &self,
        roots: &[PathBuf],
        now: SystemTime,
        limit: usize,
    ) -> Vec<CandidateIndexRecord> {
        self.ranked_matching(now, limit, ReplayObjective::Inodes, |record| {
            roots.iter().any(|root| record.path.starts_with(root))
        })
    }

    pub(crate) fn safety_observations(
        &self,
    ) -> impl Iterator<Item = SafetyObservation<'_>> + Clone {
        self.records
            .values()
            .chain(self.aliases.values())
            .map(CandidateIndexRecord::safety_observation)
    }

    /// Apply an in-memory admission predicate before spending shortlist slots.
    /// Safety evidence from every spelling remains visible across scopes.
    pub(crate) fn ranked_matching(
        &self,
        now: SystemTime,
        limit: usize,
        objective: ReplayObjective,
        within_scope: impl Fn(&CandidateIndexRecord) -> bool,
    ) -> Vec<CandidateIndexRecord> {
        if limit == 0 {
            return Vec::new();
        }
        // Apply the full graph before scope, score, cooldown or heap limits.
        // With no vetoes ranking still needs only the bounded heap.
        let evidence = self.safety_observations();
        let denied = evidence
            .clone()
            .any(|row| row.vetoed)
            .then(|| rejected_scopes(evidence));
        let now_nanos = system_time_nanos(now);
        let admitted = |i: usize, row: &CandidateIndexRecord| {
            denied.as_ref().is_none_or(|flags| !flags[i])
                && within_scope(row)
                && replay::eligible(row, self.event_generation, now_nanos, objective)
        };
        // A scoped pass may see only an alternate spelling. Keep one usable
        // spelling per object and renew alternate bindings before nomination.
        let mut alternate = BTreeMap::new();
        for (i, alias) in self.aliases.values().enumerate() {
            if admitted(i + self.records.len(), alias)
                && !self.in_cooldown(alias.identity, now)
                && alias.alias_binding_current()
            {
                alternate
                    .entry(alias.identity)
                    .and_modify(|best: &mut &CandidateIndexRecord| {
                        if replay::compare(alias, best).is_lt() {
                            *best = alias;
                        }
                    })
                    .or_insert(alias);
            }
        }
        let eligible_scope = self.records.values().enumerate().filter_map(|(i, record)| {
            if admitted(i, record) {
                Some(record)
            } else {
                alternate.get(&record.identity).copied()
            }
        });
        replay::ranked_records(
            eligible_scope,
            self.event_generation,
            now_nanos,
            limit,
            objective,
        )
    }

    /// Forget a record whose path is gone or now names another object. A
    /// replacement is indexed with its own evidence when a walk finds it.
    pub fn forget(&mut self, identity: IndexedIdentity) {
        if let Some(record) = self.records.remove(&identity)
            && self.paths.get(&record.path) == Some(&identity)
        {
            self.paths.remove(&record.path);
        }
        self.forget_aliases(identity);
    }

    fn insert_alias(&mut self, alias: CandidateIndexRecord) {
        self.remove_alias(&alias.path);
        self.alias_paths
            .entry(alias.identity)
            .or_default()
            .insert(alias.path.clone());
        self.aliases.insert(alias.path.clone(), alias);
    }

    fn remove_alias(&mut self, path: &Path) -> Option<CandidateIndexRecord> {
        let alias = self.aliases.remove(path)?;
        if let std::collections::btree_map::Entry::Occupied(mut paths) =
            self.alias_paths.entry(alias.identity)
        {
            paths.get_mut().remove(path);
            if paths.get().is_empty() {
                paths.remove();
            }
        }
        Some(alias)
    }

    fn forget_aliases(&mut self, identity: IndexedIdentity) {
        if let Some(paths) = self.alias_paths.remove(&identity) {
            for path in paths {
                self.aliases.remove(&path);
            }
        }
    }

    /// Missing or replaced at this spelling. Other observed bindings still
    /// contribute their own safety evidence.
    pub(crate) fn forget_observation(&mut self, path: &Path, identity: IndexedIdentity) {
        if self.paths.get(path) == Some(&identity) {
            self.paths.remove(path);
            if let Some(previous) = self.records.remove(&identity) {
                let next = self.alias_paths.get(&identity).and_then(|paths| {
                    paths
                        .iter()
                        .find(|path| {
                            self.aliases
                                .get(*path)
                                .is_some_and(CandidateIndexRecord::may_still_name_object)
                        })
                        .cloned()
                });
                if let Some(mut promoted) = next.and_then(|key| self.remove_alias(&key)) {
                    promoted.inherit_backoff(&previous);
                    if !promoted.alias_binding_current() {
                        promoted.score = None;
                        if !promoted.safety_state.is_veto() {
                            promoted.safety_state = CandidateSafetyState::Unknown;
                        }
                    }
                    self.paths.insert(promoted.path.clone(), identity);
                    self.records.insert(identity, promoted);
                } else {
                    // No binding remains. Orphaned aliases cannot restore
                    // this identity and must not poison a future checkpoint.
                    self.forget_aliases(identity);
                }
            }
        } else if self
            .aliases
            .get(path)
            .is_some_and(|record| record.identity == identity)
        {
            self.remove_alias(path);
        }
    }

    /// A fresh replay can discover a veto after the shortlist was built.
    /// Record the direct refusal separately from retry backoff.
    pub(crate) fn mark_observed_veto(&mut self, path: &Path, identity: IndexedIdentity) -> bool {
        let row = if self.paths.get(path) == Some(&identity) {
            self.records.get_mut(&identity)
        } else {
            self.aliases
                .get_mut(path)
                .filter(|row| row.identity == identity)
        };
        if let Some(row) = row {
            if !row.safety_state.is_veto() {
                row.safety_state = CandidateSafetyState::Vetoed;
            }
            row.may_still_name_object()
        } else if let Ok(Some(mut row)) =
            CandidateIndexRecord::from_binding(path, identity, self.event_generation)
        {
            // Protected or unrankable observations can be the only evidence
            // keeping a later replay of their enclosing artifact safe.
            row.safety_state = CandidateSafetyState::Vetoed;
            self.upsert(row);
            true
        } else {
            false
        }
    }

    /// Publish the pass's direct safety evidence after all score upserts.
    /// Unclassified directory spellings are stored only when they establish
    /// an observed identity bridge. A bridge is evidence, not a nomination.
    pub(crate) fn remember_pass_safety<'a>(
        &mut self,
        observations: impl IntoIterator<Item = SafetyObservation<'a>, IntoIter: Clone>,
    ) -> bool {
        let observations = observations.into_iter();
        let mut first = IdentityPaths::new(&observations, observations.size_hint().0);
        let mut dirty = false;
        let mut unbound = Vec::new();
        for row in observations {
            let Some(binding) = row.identity else {
                if row.vetoed {
                    unbound.push(row.path);
                }
                continue;
            };
            let identity = IndexedIdentity::from(binding);
            if row.vetoed {
                if !self.mark_observed_veto(row.path, identity) {
                    unbound.push(row.path);
                }
                // Replay may already have applied it to the in-memory index.
                dirty = true;
            }
            if identity.kind != IndexedEntryKind::Directory {
                continue;
            }
            // Only the comparison within this pass can skip singletons.
            // A lone observation can still alias a persisted nomination.
            if let Some(earlier) = first.other_path(binding, row.path) {
                dirty |= self.remember_bridge(earlier, identity);
                dirty |= self.remember_bridge(row.path, identity);
            } else if self
                .records
                .get(&identity)
                .is_some_and(|record| record.path != row.path)
            {
                dirty |= self.remember_bridge(row.path, identity);
            }
        }
        drop(first);
        // A witness may have vanished between the walk and publication.
        // Revoke enclosing positive hints across the newly recorded aliases;
        // a later walk may re-score them, while older hard vetoes stay intact.
        let revoked = self.invalidate_paths(unbound);
        dirty || revoked > 0
    }

    fn remember_bridge(&mut self, path: &Path, identity: IndexedIdentity) -> bool {
        if self.paths.get(path) == Some(&identity)
            || self
                .aliases
                .get(path)
                .is_some_and(|row| row.identity == identity)
        {
            return false;
        }
        let Ok(Some(row)) =
            CandidateIndexRecord::from_binding(path, identity, self.event_generation)
        else {
            return false;
        };
        if self.records.contains_key(&identity) {
            if let Some(displaced) = self.paths.get(path).copied() {
                self.forget_observation(path, displaced);
            }
            self.insert_alias(row);
        } else {
            self.upsert(row);
        }
        true
    }

    /// The primary records in use, in index order.
    ///
    /// These are all folders that sbh has scored, also one it must keep today,
    /// everything else that is no veto, and the vetoes that touch one of these
    /// at any known spelling.
    ///
    /// A veto refuses what lies above or below it, so one beside all of these
    /// refuses nothing. When a folder there is scored for the first time, that
    /// pass looks for vetoes itself, as it does with an empty index. On the
    /// four servers with the largest indexes (2026-12-26), 77% to 99% of the
    /// records were such vetoes, most of them a `Cargo.toml` in source code.
    fn records_in_use(&self) -> Vec<&CandidateIndexRecord> {
        let needed = |row: &CandidateIndexRecord| {
            !row.safety_state.is_veto()
                || row.score.is_some()
                || row.fail_count > 0
                // Joins the vetoes and candidates below two spellings of one folder.
                || self.alias_paths.contains_key(&row.identity)
        };
        let mut kept = HashSet::new();
        let mut above = HashSet::new();
        let primary = self.records.values().filter(|row| needed(row));
        for row in primary.chain(self.aliases.values()) {
            kept.insert(row.path.as_path());
            above.extend(row.path.ancestors().skip(1));
        }
        self.records
            .values()
            .filter(|row| {
                needed(row)
                    || above.contains(row.path.as_path())
                    || row.path.ancestors().any(|path| kept.contains(path))
            })
            .collect()
    }

    /// Retire obsolete observations with bounded native maintenance work.
    ///
    /// Path events revoke scores without advancing the global generation, so
    /// an invalidated deleted row will never enter replay for revalidation.
    /// A retained cursor checks primary and alternate spellings fairly even
    /// in that generation. Only confirmed absence or replacement retires a
    /// binding; unreadable safety evidence remains intact. Older-generation
    /// hints without veto, alias or retry evidence can still retire in memory.
    /// Above [`LIVE_RECORD_LIMIT`] only the records in use stay.
    /// Returns the number of primary or alternate observations retired.
    pub fn evict_stale(&mut self, now: SystemTime) -> usize {
        self.evict_stale_with_probe(now, STALE_OBSERVATION_PROBE_BUDGET, |path| {
            fs::symlink_metadata(path)
        })
    }

    fn evict_stale_with_probe(
        &mut self,
        now: SystemTime,
        probe_budget: usize,
        mut probe: impl FnMut(&Path) -> std::io::Result<fs::Metadata>,
    ) -> usize {
        let now_nanos = system_time_nanos(now);
        let generation = self.event_generation;
        let before = self.records.len().saturating_add(self.aliases.len());
        let mut primary_left = self.records.len();
        let mut alias_left = self.aliases.len();
        for _ in 0..before.min(probe_budget) {
            let Some((path, identity, is_alias)) =
                self.next_stale_observation(primary_left > 0, alias_left > 0)
            else {
                break;
            };
            if is_alias {
                alias_left -= 1;
            } else {
                primary_left -= 1;
            }
            let retired = match probe(&path) {
                Ok(metadata) => identity_from_metadata(&metadata) != identity,
                Err(error) => matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ),
            };
            if retired {
                self.retire_observed_binding(&path, identity);
            }
        }
        let alias_paths = &self.alias_paths;
        self.records.retain(|_, record| {
            record.safety_state.is_veto()
                || record.event_generation == generation
                || alias_paths.contains_key(&record.identity)
                || record
                    .cooldown_until_nanos
                    .is_some_and(|until| now_nanos < until)
                // A failing path keeps its growing backoff until the bounded
                // sweep positively establishes that this binding has gone.
                || record.fail_count > 0
        });
        if self.records.len() > LIVE_RECORD_LIMIT {
            let used: HashSet<_> = self
                .records_in_use()
                .into_iter()
                .map(|record| record.identity)
                .collect();
            self.records.retain(|identity, _| used.contains(identity));
        }
        let records = &self.records;
        self.paths
            .retain(|_, identity| records.contains_key(identity));
        before.saturating_sub(self.records.len().saturating_add(self.aliases.len()))
    }

    fn next_stale_observation(
        &mut self,
        allow_primary: bool,
        allow_alias: bool,
    ) -> Option<(PathBuf, IndexedIdentity, bool)> {
        let primary = || {
            if !allow_primary {
                return None;
            }
            let after = self.stale_cursor.primary_after.map_or(Unbounded, Excluded);
            self.records
                .range((after, Unbounded))
                .next()
                .or_else(|| self.records.first_key_value())
                .map(|(identity, row)| (row.path.clone(), *identity, false))
        };
        let alias = || {
            if !allow_alias {
                return None;
            }
            let after = self
                .stale_cursor
                .alias_after
                .as_deref()
                .map_or(Unbounded, Excluded);
            self.aliases
                .range::<Path, _>((after, Unbounded))
                .next()
                .or_else(|| self.aliases.first_key_value())
                .map(|(path, row)| (path.clone(), row.identity, true))
        };
        let next = if self.stale_cursor.next_alias {
            alias().or_else(primary)
        } else {
            primary().or_else(alias)
        };
        if let Some((path, identity, is_alias)) = &next {
            if *is_alias {
                self.stale_cursor.alias_after = Some(path.clone());
            } else {
                self.stale_cursor.primary_after = Some(*identity);
            }
            self.stale_cursor.next_alias = !self.stale_cursor.next_alias;
        }
        next
    }

    /// The sweep has already confirmed this exact spelling disappeared or
    /// changed identity. Preserve other historical spellings without doing
    /// further native work outside its budget. An unverified promoted alias
    /// contributes safety and backoff, but needs fresh scoring before replay.
    fn retire_observed_binding(&mut self, path: &Path, identity: IndexedIdentity) {
        if self.paths.get(path) == Some(&identity) {
            self.paths.remove(path);
            let Some(previous) = self.records.remove(&identity) else {
                return;
            };
            let alternate = self
                .alias_paths
                .get(&identity)
                .and_then(|paths| paths.first().cloned());
            if let Some(mut promoted) = alternate.and_then(|path| self.remove_alias(&path)) {
                promoted.inherit_backoff(&previous);
                promoted.score = None;
                if !promoted.safety_state.is_veto() {
                    promoted.safety_state = CandidateSafetyState::Unknown;
                }
                self.paths.insert(promoted.path.clone(), identity);
                self.records.insert(identity, promoted);
            }
        } else if self
            .aliases
            .get(path)
            .is_some_and(|row| row.identity == identity)
        {
            self.remove_alias(path);
        }
    }

    /// Persisted scores turned straight into dispatchable candidates. Kept
    /// for the index's own tests; the daemon never dispatches from it.
    #[deprecated(
        note = "persisted scores are hints; use ranked_records and re-score each record (bd-rc-master-ajg1.8.1)"
    )]
    #[must_use]
    pub fn ranked_candidate_scores(&self, now: SystemTime, limit: usize) -> Vec<CandidacyScore> {
        #[allow(deprecated)]
        self.ranked_records(now, limit)
            .iter()
            .map(CandidateIndexRecord::to_candidate_score)
            .collect()
    }

    pub fn mark_event_overflow(&mut self) {
        if let Some(next) = self.event_generation.checked_add(1) {
            self.event_generation = next;
        } else {
            // Saturation would make a subsequent overflow leave every record
            // apparently fresh. Reset only after revoking all old records.
            self.records.clear();
            self.paths.clear();
            self.aliases.clear();
            self.alias_paths.clear();
            self.stale_cursor = StaleObservationCursor::default();
            self.event_generation = 0;
        }
    }

    pub fn record_failure(
        &mut self,
        identity: IndexedIdentity,
        now: SystemTime,
        base_cooldown: Duration,
        max_cooldown: Duration,
    ) {
        let Some(record) = self.records.get_mut(&identity) else {
            return;
        };
        record.fail_count = record.fail_count.saturating_add(1);
        // Executor feedback may arrive after a newer walk observed a veto or
        // event invalidation revoked this hint. Failure is retry state, never
        // permission to replace that stronger safety evidence.
        if record.safety_state == CandidateSafetyState::Safe {
            record.safety_state = CandidateSafetyState::Failed;
        }

        let shift = record.fail_count.saturating_sub(1).min(31);
        let multiplier = 1_u32.checked_shl(shift).unwrap_or(u32::MAX);
        let cooldown = base_cooldown.saturating_mul(multiplier).min(max_cooldown);
        record.cooldown_until_nanos = Some(system_time_nanos(now + cooldown));
    }

    #[must_use]
    pub fn in_cooldown(&self, identity: IndexedIdentity, now: SystemTime) -> bool {
        let Some(record) = self.records.get(&identity) else {
            return false;
        };
        record
            .cooldown_until_nanos
            .is_some_and(|until| system_time_nanos(now) < until)
    }

    /// Publish a complete, synced checkpoint without cloning the record map.
    /// Failure before publication leaves the previous checkpoint intact.
    pub fn save_checkpoint(&self, path: &Path) -> Result<()> {
        checkpoint::save(self, path)
    }

    /// Load a bounded regular-file snapshot; unusable caches yield an empty
    /// index so the scanner can rediscover candidates instead of failing boot.
    #[must_use]
    pub fn load_checkpoint(
        path: &Path,
        expected_context: ScannerIndexContext,
    ) -> (Self, ScannerIndexLoadStatus) {
        checkpoint::load(path, expected_context)
    }
}

fn root_fingerprint(root_paths: &[PathBuf]) -> String {
    let mut roots = root_paths.to_vec();
    roots.sort();

    let mut hasher = Sha256::new();
    for root in roots {
        hasher.update(root.as_os_str().as_encoded_bytes());
        match fs::symlink_metadata(&root) {
            Ok(metadata) => {
                let identity = identity_from_metadata(&metadata);
                hasher.update(identity.device_id.to_le_bytes());
                hasher.update(identity.inode.to_le_bytes());
                hasher.update([identity.kind as u8]);
            }
            Err(_) => hasher.update(b"missing-root"),
        }
    }
    hex_hash(hasher.finalize().into())
}

fn config_fingerprint(scanner_config: &ScannerConfig) -> String {
    let bytes = serde_json::to_vec(scanner_config).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_hash(hasher.finalize().into())
}

fn parent_snapshot(path: &Path) -> (Option<IndexedIdentity>, Option<u128>) {
    let Some(parent) = path.parent() else {
        return (None, None);
    };
    let Ok(metadata) = fs::symlink_metadata(parent) else {
        return (None, None);
    };
    (
        Some(identity_from_metadata(&metadata)),
        metadata.modified().ok().map(system_time_nanos),
    )
}

fn identity_from_metadata(metadata: &fs::Metadata) -> IndexedIdentity {
    let kind = if metadata.file_type().is_symlink() {
        IndexedEntryKind::Symlink
    } else if metadata.is_dir() {
        IndexedEntryKind::Directory
    } else if metadata.is_file() {
        IndexedEntryKind::File
    } else {
        IndexedEntryKind::Other
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        IndexedIdentity {
            device_id: metadata.dev(),
            inode: metadata.ino(),
            kind,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        IndexedIdentity {
            device_id: 0,
            inode: 0,
            kind,
        }
    }
}

fn ctime_for_path(path: &Path) -> Option<SystemTime> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path).ok()?;
        let secs = metadata.ctime();
        let nanos = metadata.ctime_nsec();
        if secs < 0 || nanos < 0 {
            return None;
        }
        Some(UNIX_EPOCH + Duration::new(u64::try_from(secs).ok()?, u32::try_from(nanos).ok()?))
    }
    #[cfg(not(unix))]
    {
        fs::symlink_metadata(path).ok()?.created().ok()
    }
}

fn system_time_nanos(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_nanos()
}

fn hex_hash(hash: [u8; 32]) -> String {
    use std::fmt::Write as _;
    hash.iter().fold(String::with_capacity(64), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::ScannerEngineMode;
    use crate::scanner::patterns::{
        ArtifactCategory, ArtifactClassification, OpaqueTreeClassification,
    };
    use crate::scanner::scoring::{DecisionAction, DecisionOutcome, EvidenceLedger, ScoreFactors};
    use crate::scanner::walker::FsEntryKind;
    use std::borrow::Cow;

    fn identity(n: u64) -> IndexedIdentity {
        IndexedIdentity {
            device_id: 7,
            inode: n,
            kind: IndexedEntryKind::Directory,
        }
    }

    fn context(label: &str) -> ScannerIndexContext {
        ScannerIndexContext {
            root_fingerprint: format!("root-{label}"),
            config_fingerprint: format!("config-{label}"),
        }
    }

    fn record(id: IndexedIdentity, parent: IndexedIdentity) -> CandidateIndexRecord {
        CandidateIndexRecord {
            path: PathBuf::from(format!("/tmp/target-{}", id.inode)),
            identity: id,
            parent_identity: Some(parent),
            parent_mtime_nanos: Some(100),
            candidate_mtime_nanos: 200,
            candidate_ctime_nanos: Some(300),
            size_estimate_bytes: 1024,
            prune_decision: IndexedPruneDecision::CandidateOpaque,
            score: Some(0.9),
            safety_state: CandidateSafetyState::Safe,
            fail_count: 0,
            cooldown_until_nanos: None,
            event_generation: 0,
            structural_signals: StructuralSignals::default(),
        }
    }

    fn observed_record(path: &Path, safety: CandidateSafetyState) -> CandidateIndexRecord {
        let identity = identity_from_metadata(&fs::symlink_metadata(path).unwrap());
        let mut row = CandidateIndexRecord::from_binding(path, identity, 0)
            .unwrap()
            .unwrap();
        row.score = Some(0.9);
        row.size_estimate_bytes = 1024;
        row.safety_state = safety;
        row
    }

    fn score(path: PathBuf, fs_identity: FsIdentity) -> CandidacyScore {
        CandidacyScore {
            path,
            identity: Some(fs_identity),
            total_score: 0.9,
            factors: ScoreFactors {
                location: 0.8,
                name: 0.9,
                age: 0.8,
                size: 0.7,
                structure: 0.9,
                pressure_multiplier: 1.0,
            },
            vetoed: false,
            veto_reason: None,
            classification: ArtifactClassification {
                pattern_name: Cow::Borrowed("target"),
                category: ArtifactCategory::RustTarget,
                name_confidence: 0.95,
                structural_confidence: 0.95,
                combined_confidence: 0.95,
            },
            size_bytes: 1024,
            age: Duration::from_hours(1),
            decision: DecisionOutcome {
                action: DecisionAction::Delete,
                posterior_abandoned: 0.9,
                expected_loss_keep: 1.0,
                expected_loss_delete: 0.1,
                calibration_score: 0.9,
                fallback_active: false,
                certainty: crate::scanner::scoring::ArtifactCertainty::Definite,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: "test".to_string(),
            },
        }
    }

    #[test]
    #[cfg(unix)]
    fn cargo_container_renewal_preserves_other_alias_and_profile_refusals() {
        let temporary = tempfile::tempdir().unwrap();
        let real = temporary.path().join("real");
        let alias = temporary.path().join("alias");
        let root = real.join("shared-objects");
        let debug = root.join("debug");
        let release = root.join("release");
        fs::create_dir_all(&debug).unwrap();
        fs::create_dir(&release).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let alias_root = alias.join("shared-objects");
        let original = observed_record(&root, CandidateSafetyState::Vetoed);
        let alternate = observed_record(&alias_root, CandidateSafetyState::Vetoed);
        let busy = observed_record(&debug, CandidateSafetyState::ActiveReference);
        let idle = observed_record(&release, CandidateSafetyState::Safe);
        let mut index = ScannerCandidateIndex::new(context("cargo-containers"));
        for row in [&original, &alternate, &busy, &idle] {
            index.upsert(row.clone());
        }
        assert!(index.ranked_records(SystemTime::now(), 10).is_empty());

        let renewed = index
            .observe_cargo_container(&root, original.identity)
            .unwrap()
            .unwrap();
        assert_eq!(renewed.prune_decision, IndexedPruneDecision::SignalOnly);
        assert_eq!(renewed.safety_state, CandidateSafetyState::Unknown);
        assert_eq!(renewed.score, None);
        assert!(index.ranked_records(SystemTime::now(), 10).is_empty());
        assert!(index.safety_observations().any(|row| {
            row.path == alias_root && row.identity == Some(original.identity.into()) && row.vetoed
        }));

        // Only a separately renewed alias can supersede its own old scope.
        index
            .observe_cargo_container(&alias_root, alternate.identity)
            .unwrap()
            .unwrap();
        assert_eq!(
            index.ranked_records(SystemTime::now(), 10),
            vec![idle.clone()]
        );
        assert!(
            index
                .safety_observations()
                .any(|row| row.path == debug && row.vetoed)
        );
        assert_eq!(
            index
                .safety_observations()
                .filter(|row| { row.identity == Some(original.identity.into()) })
                .count(),
            2,
            "both directory spellings remain identity bridges"
        );

        let checkpoint = temporary.path().join("index.json");
        index.save_checkpoint(&checkpoint).unwrap();
        let (restored, status) =
            ScannerCandidateIndex::load_checkpoint(&checkpoint, index.context().clone());
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        assert_eq!(restored.ranked_records(SystemTime::now(), 10), vec![idle]);
        assert!(
            restored
                .safety_observations()
                .any(|row| row.path == debug && row.vetoed)
        );

        // A replaced directory is not a fresh observation of the old inode.
        fs::rename(&root, real.join("previous-objects")).unwrap();
        fs::create_dir(&root).unwrap();
        assert!(
            index
                .observe_cargo_container(&root, original.identity)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    #[cfg(unix)]
    fn replay_keeps_vetoes_across_live_aliases_restarts_and_scoped_events() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("original");
        let mirror = tmp.path().join("mirror");
        let target = real.join("target");
        let hold = target.join("hold");
        let clear = target.join("clear");
        fs::create_dir_all(&hold).unwrap();
        fs::create_dir(&clear).unwrap();
        std::os::unix::fs::symlink(&real, &mirror).unwrap();
        let fixture = |path: &Path, score_value, safety_state| {
            let id = identity_from_metadata(&fs::symlink_metadata(path).unwrap());
            let mut row = record(id, identity(99));
            row.path = path.to_path_buf();
            row.score = score_value;
            row.safety_state = safety_state;
            row
        };
        let mut index = ScannerCandidateIndex::new(context("alias"));
        let alias_target = mirror.join("target");
        let roots = [alias_target.clone()];
        let old_parent = fixture(&target, Some(0.2), CandidateSafetyState::Safe);
        let parent = fixture(&alias_target, Some(1.0), CandidateSafetyState::Safe);
        let child = fixture(&hold, None, CandidateSafetyState::ActiveReference);
        let sibling = fixture(
            &alias_target.join("clear"),
            Some(0.4),
            CandidateSafetyState::Safe,
        );
        for row in [&old_parent, &parent, &child, &sibling] {
            index.upsert(row.clone());
        }
        let checkpoint = tmp.path().join("index.json");
        index.save_checkpoint(&checkpoint).unwrap();
        let (mut index, status) =
            ScannerCandidateIndex::load_checkpoint(&checkpoint, index.context().clone());
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1),
            vec![sibling.clone()]
        );
        index.invalidate_paths([hold.as_path()]);
        assert_eq!(index.get(parent.identity).unwrap().score, None);
        index.mark_event_overflow();
        index.evict_stale(UNIX_EPOCH);
        index.upsert(parent.clone());
        index.upsert(sibling.clone());
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1)[0].path,
            sibling.path
        );

        // A reliable rescore at the original veto path releases the parent.
        let mut resumed = child.clone();
        resumed.safety_state = CandidateSafetyState::Safe;
        resumed.score = Some(0.1);
        index.upsert(resumed);
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1)[0].path,
            parent.path
        );

        // The same inode can have different path-specific vetoes. Seeing it
        // safely through another spelling must not undo a refusal at hold.
        index.mark_observed_veto(&child.path, child.identity);
        let alias_child = fixture(
            &alias_target.join("hold"),
            Some(0.95),
            CandidateSafetyState::Safe,
        );
        index.upsert(alias_child.clone());
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1)[0].path,
            sibling.path
        );
        index.forget_observation(&alias_child.path, alias_child.identity);
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1)[0].path,
            sibling.path
        );
        index.forget_observation(&child.path, child.identity);
        assert_eq!(
            index.ranked_records_within(&roots, UNIX_EPOCH, 1)[0].path,
            parent.path
        );
    }

    #[test]
    #[cfg(unix)]
    fn scoped_replay_renews_alternate_names_deduplicates_and_keeps_backoff() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("A");
        let link = tmp.path().join("B");
        let a = original.join("target");
        let b = link.join("target");
        fs::create_dir_all(&a).unwrap();
        std::os::unix::fs::symlink(&original, &link).unwrap();
        let id = identity_from_metadata(&fs::symlink_metadata(&a).unwrap());
        let observed = |path: &Path, rank| {
            let mut row = CandidateIndexRecord::from_binding(path, id, 0)
                .unwrap()
                .unwrap();
            row.score = Some(rank);
            row.size_estimate_bytes = 100;
            row.safety_state = CandidateSafetyState::Safe;
            row
        };
        let mut index = ScannerCandidateIndex::new(context("scoped-alias"));
        index.upsert(observed(&a, 0.8));
        index.upsert(observed(&b, 0.9));
        let scopes = [original];
        assert_eq!(
            index.ranked_records_within(&scopes, UNIX_EPOCH, 1)[0].path,
            a
        );
        assert_eq!(index.ranked_records(UNIX_EPOCH, 10).len(), 1);
        index.record_failure(
            id,
            UNIX_EPOCH,
            Duration::from_secs(10),
            Duration::from_secs(30),
        );
        assert!(
            index
                .ranked_records_within(&scopes, UNIX_EPOCH, 1)
                .is_empty()
        );
        // The alternate was positively identified and rescored. Switching
        // primary cannot shorten the retry backoff for the same object.
        index.upsert(observed(&a, 0.8));
        assert!(index.ranked_records(UNIX_EPOCH, 10).is_empty());
        index.forget_observation(&a, id);
        assert!(index.ranked_records(UNIX_EPOCH, 10).is_empty());
        assert_eq!(
            index.ranked_records(UNIX_EPOCH + Duration::from_secs(10), 10)[0].path,
            b
        );
        assert!(
            index
                .ranked_records_within(&scopes, UNIX_EPOCH + Duration::from_secs(10), 1)
                .is_empty()
        );

        index.upsert(observed(&a, 0.8));
        fs::create_dir(b.join("new-child")).unwrap();
        assert!(
            index
                .ranked_records_within(&[link], UNIX_EPOCH + Duration::from_secs(10), 1)
                .is_empty(),
            "stale alternate metadata requires a fresh walk"
        );
    }

    #[cfg(unix)]
    #[test]
    fn large_pass_keeps_late_aliases_persisted_bridges_and_singleton_vetoes() {
        fn observation(path: &Path, vetoed: bool) -> SafetyObservation<'_> {
            SafetyObservation {
                path,
                identity: Some(identity_from_metadata(&fs::symlink_metadata(path).unwrap()).into()),
                vetoed,
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        let mirror = tmp.path().join("mirror");
        let fresh = real.join("fresh");
        let persisted = real.join("persisted");
        fs::create_dir_all(&fresh).unwrap();
        fs::create_dir_all(&persisted).unwrap();
        std::os::unix::fs::symlink(&real, &mirror).unwrap();
        let fresh_alias = mirror.join("fresh");
        let persisted_alias = mirror.join("persisted");
        let hold = persisted_alias.join("hold");
        fs::create_dir(&hold).unwrap();
        let mut index = ScannerCandidateIndex::new(context("wide-pass"));
        index.upsert(observed_record(&persisted, CandidateSafetyState::Safe));
        assert_eq!(index.ranked_records(UNIX_EPOCH, 2).len(), 1);

        let first = observation(&fresh, false);
        let other_device = first.identity.unwrap().device_id.wrapping_add(1);
        let unrelated = (1..=8192_u64).map(|inode| SafetyObservation {
            path: tmp.path(),
            identity: Some(FsIdentity {
                device_id: other_device,
                inode,
                kind: FsEntryKind::Directory,
            }),
            vetoed: false,
        });
        // Only fresh has a repeated identity in this pass. The singleton
        // persisted_alias still connects the hold to the old nomination.
        let rows = std::iter::once(first).chain(unrelated).chain([
            observation(&persisted_alias, false),
            observation(&hold, true),
            observation(&fresh_alias, false),
        ]);
        assert!(index.remember_pass_safety(rows));
        assert_eq!(index.len(), 3);
        assert_eq!(index.aliases.len(), 2);
        assert_eq!(
            index.aliases[&fresh_alias].identity,
            IndexedIdentity::from(first.identity.unwrap())
        );
        assert!(index.aliases.contains_key(&persisted_alias));
        assert!(index.ranked_records(UNIX_EPOCH, 2).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unclassified_alias_bridges_keep_recursive_replay_safe_after_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        let alternate = tmp.path().join("alternate");
        let bridge = target.join("bridge");
        let other_bridge = alternate.join("bridge");
        let hold = other_bridge.join("hold");
        let peer = tmp.path().join("peer");
        let ordinary = target.join("ordinary");
        fs::create_dir_all(bridge.join("hold")).unwrap();
        fs::create_dir(&ordinary).unwrap();
        fs::create_dir(&peer).unwrap();
        std::os::unix::fs::symlink(&target, &alternate).unwrap();
        let binding = |path: &Path| identity_from_metadata(&fs::symlink_metadata(path).unwrap());
        let ctx = context("pass-bridges");
        let mut index = ScannerCandidateIndex::new(ctx.clone());
        for path in [&target, &peer] {
            let mut row = CandidateIndexRecord::from_binding(path, binding(path), 0)
                .unwrap()
                .unwrap();
            row.score = Some(1.0);
            row.size_estimate_bytes = 10;
            row.safety_state = CandidateSafetyState::Safe;
            index.upsert(row);
        }
        assert!(
            index.remember_pass_safety([&hold, &ordinary, &other_bridge, &bridge].map(|path| {
                SafetyObservation {
                    path,
                    identity: Some(binding(path).into()),
                    vetoed: path == &hold,
                }
            }))
        );
        assert!(index.get(binding(&ordinary)).is_none());
        let checkpoint = tmp.path().join("index.json");
        index.save_checkpoint(&checkpoint).unwrap();
        let (restored, status) = ScannerCandidateIndex::load_checkpoint(&checkpoint, ctx);
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        let ranked = restored.ranked_records(UNIX_EPOCH, 10);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].path, peer);

        // The event feed can miss a move. Even a scored hold must expire
        // when its old path is confirmed gone, without a generation change.
        let mut restored = restored;
        let mut scored_hold = restored.get(binding(&hold)).unwrap().clone();
        scored_hold.score = Some(0.5);
        restored.upsert(scored_hold);
        fs::rename(&hold, other_bridge.join("moved")).unwrap();
        assert_eq!(restored.evict_stale(UNIX_EPOCH), 1);
        assert_eq!(restored.ranked_records(UNIX_EPOCH, 10).len(), 2);

        // Both bridge spellings disappear. A path-specific failure cannot
        // leave unowned alias rows that invalidate the entire checkpoint.
        let id = binding(&bridge);
        let primary = restored.get(id).unwrap().path.clone();
        fs::rename(&bridge, target.join("moved-bridge")).unwrap();
        restored.forget_observation(&primary, id);
        restored.save_checkpoint(&checkpoint).unwrap();
        let (_, status) =
            ScannerCandidateIndex::load_checkpoint(&checkpoint, context("pass-bridges"));
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
    }

    #[test]
    fn category_suspension_and_reason_only_veto_survive_indexing() {
        let mut held = score("/held".into(), identity(1).into());
        held.decision.category_suspended = true;
        assert_eq!(safety_state_from_score(&held), CandidateSafetyState::Vetoed);
        held.decision.category_suspended = false;
        held.veto_reason = Some("active reference".into());
        assert_eq!(
            safety_state_from_score(&held),
            CandidateSafetyState::ActiveReference
        );
    }

    #[test]
    fn checkpoint_survives_restart() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("scanner-index.json");
        let ctx = context("same");
        let mut index = ScannerCandidateIndex::new(ctx.clone());
        let record = record(identity(1), identity(99));
        index.upsert(record.clone());
        index.save_checkpoint(&path).unwrap();

        let (loaded, status) = ScannerCandidateIndex::load_checkpoint(&path, ctx);

        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get(record.identity), Some(&record));
    }

    #[test]
    fn stale_config_invalidates_checkpoint() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("scanner-index.json");
        let mut index = ScannerCandidateIndex::new(context("old"));
        index.upsert(record(identity(1), identity(99)));
        index.save_checkpoint(&path).unwrap();

        let (loaded, status) = ScannerCandidateIndex::load_checkpoint(&path, context("new"));

        assert!(matches!(status, ScannerIndexLoadStatus::Stale(_)));
        assert!(loaded.is_empty());
    }

    #[test]
    fn corrupt_checkpoint_invalidates() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("scanner-index.json");
        fs::write(&path, "{not valid json").unwrap();

        let (loaded, status) = ScannerCandidateIndex::load_checkpoint(&path, context("same"));

        assert!(matches!(status, ScannerIndexLoadStatus::Corrupt(_)));
        assert!(loaded.is_empty());
    }

    #[test]
    fn parent_mtime_does_not_prove_candidate_freshness() {
        let parent = identity(99);
        let record = record(identity(1), parent);

        assert!(record.parent_discovery_valid(Some(parent), Some(100)));
        assert_eq!(
            record.freshness(Some(identity(1)), Some(201), Some(300), 0),
            CandidateFreshness::MetadataChanged,
            "candidate mtime must invalidate even when parent discovery metadata is unchanged"
        );
    }

    #[test]
    fn event_generation_invalidates_candidate_freshness() {
        let record = record(identity(1), identity(99));

        assert_eq!(
            record.freshness(Some(identity(1)), Some(200), Some(300), 1),
            CandidateFreshness::EventGenerationChanged
        );
    }

    #[test]
    fn records_failure_backoff() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let id = identity(1);
        index.upsert(record(id, identity(99)));
        let now = UNIX_EPOCH + Duration::from_secs(1_000);

        index.record_failure(id, now, Duration::from_secs(10), Duration::from_mins(1));

        assert!(index.in_cooldown(id, now + Duration::from_secs(5)));
        assert!(!index.in_cooldown(id, now + Duration::from_secs(11)));
        assert_eq!(index.get(id).unwrap().fail_count, 1);
    }

    #[test]
    fn replay_is_scoped_to_the_pass_roots() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let mut inside = record(identity(1), identity(99));
        inside.path = PathBuf::from("/data/tmp/build-1/target");
        let mut outside = record(identity(2), identity(99));
        outside.path = PathBuf::from("/home/u/.cache/uv");
        let mut sibling = record(identity(3), identity(99));
        sibling.path = PathBuf::from("/data/tmpx/target");
        index.upsert(inside);
        index.upsert(outside);
        index.upsert(sibling);
        let now = UNIX_EPOCH + Duration::from_secs(1_000);

        let ranked = index.ranked_records_within(&[PathBuf::from("/data/tmp")], now, 8);

        assert_eq!(
            ranked.iter().map(|r| r.identity).collect::<Vec<_>>(),
            vec![identity(1)]
        );
        assert_eq!(index.ranked_records(now, 8).len(), 3);
    }

    #[test]
    fn forget_removes_only_the_named_identity() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let old = record(identity(1), identity(99));
        let path = old.path.clone();
        index.upsert(old);
        let mut replacement = record(identity(2), identity(99));
        replacement.path = path.clone();
        index.upsert(replacement);

        // The superseded identity is already gone; forgetting it again must
        // not unbind the path from its replacement.
        index.forget(identity(1));
        assert_eq!(index.paths.get(&path), Some(&identity(2)));

        index.forget(identity(2));
        assert!(index.is_empty());
        assert!(index.paths.is_empty());
    }

    #[test]
    fn eviction_keeps_current_cooling_and_failing_records() {
        let tmp = tempfile::tempdir().unwrap();
        let mut index = ScannerCandidateIndex::new(context("same"));
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        let base = Duration::from_secs(10);
        let max = Duration::from_mins(1);
        let at = |name: &str| {
            let path = tmp.path().join(name);
            fs::create_dir(&path).unwrap();
            observed_record(&path, CandidateSafetyState::Safe)
        };
        // Written in generation 0, then the generation advances.
        let stale = at("stale");
        let cooling = at("cooling");
        let failing = at("failing");
        let failed_and_gone = at("failed-and-gone");
        for row in [&stale, &cooling, &failing, &failed_and_gone] {
            index.upsert(row.clone());
        }
        for row in [&cooling, &failing, &failed_and_gone] {
            index.record_failure(row.identity, now, base, max);
        }
        index.mark_event_overflow();
        let current = at("current");
        index.upsert(current.clone());

        let later = now + Duration::from_secs(5);
        assert_eq!(index.evict_stale(later), 1, "only the idle stale record");
        assert!(index.get(stale.identity).is_none());
        assert!(index.get(cooling.identity).is_some());

        // After the cooldowns: a failing path that still exists keeps its
        // backoff history; one that is gone is dropped.
        fs::rename(&cooling.path, tmp.path().join("retired-cooling")).unwrap();
        fs::rename(&failed_and_gone.path, tmp.path().join("retired-failure")).unwrap();
        let after = now + Duration::from_secs(30);
        assert_eq!(index.evict_stale(after), 2);
        assert!(index.get(failing.identity).is_some());
        assert!(index.get(current.identity).is_some());
        assert_eq!(index.paths.len(), index.len());
    }

    /// ts2 (2026-12-26): 319,310 records, 99% of them vetoes that touched no
    /// folder sbh had ever scored, and none was ever given up.
    #[test]
    fn a_full_index_gives_up_only_the_vetoes_that_touch_nothing_scored() {
        use CandidateSafetyState::{Safe, Vetoed};

        let tmp = tempfile::tempdir().unwrap();
        let template = observed_record(tmp.path(), Vetoed);
        let row = |path: String, inode: usize, safety_state, score| CandidateIndexRecord {
            path: PathBuf::from(path),
            identity: IndexedIdentity {
                inode: inode as u64,
                ..template.identity
            },
            safety_state,
            score,
            ..template.clone()
        };
        let source = |inode| row(format!("/src/{inode}/Cargo.toml"), inode, Vetoed, None);
        let sweep = |index: &mut ScannerCandidateIndex| {
            index.evict_stale_with_probe(SystemTime::now(), 0, |_| unreachable!())
        };
        let used = [
            ("/cache/free", Safe, Some(0.9)),
            ("/cache/held", Safe, Some(0.9)),
            ("/cache/held/deep/Cargo.toml", Vetoed, None),
            // Too young today, and it will still hold source code tomorrow.
            ("/cache/young", Vetoed, Some(0.0)),
            ("/cache/young/deep/Cargo.toml", Vetoed, None),
        ];
        let mut index = ScannerCandidateIndex::new(context("full"));
        for (inode, (path, safety_state, score)) in used.into_iter().enumerate() {
            index.upsert(row(path.to_string(), inode, safety_state, score));
        }
        for inode in used.len()..LIVE_RECORD_LIMIT {
            index.upsert(source(inode));
        }
        assert_eq!(sweep(&mut index), 0, "nothing goes while there is room");
        assert_eq!(index.len(), LIVE_RECORD_LIMIT);

        index.upsert(source(LIVE_RECORD_LIMIT));
        assert_eq!(sweep(&mut index), LIVE_RECORD_LIMIT + 1 - used.len());
        let paths: Vec<_> = index.paths.keys().collect();
        assert_eq!(paths, used.map(|(path, ..)| Path::new(path)));

        index.upsert(row("/cache/young".to_string(), 3, Safe, Some(0.9)));
        let ranked = index.ranked_records(SystemTime::now(), 10);
        assert_eq!(ranked.len(), 1, "both folders with source code stay held");
        assert_eq!(ranked[0].path, Path::new("/cache/free"));
    }

    #[test]
    fn ordinary_path_events_retire_deleted_hints_without_a_generation_change() {
        let tmp = tempfile::tempdir().unwrap();
        let gone = tmp.path().join("gone");
        let live = tmp.path().join("live");
        fs::create_dir(&gone).unwrap();
        fs::create_dir(&live).unwrap();
        let obsolete = observed_record(&gone, CandidateSafetyState::Safe);
        let current = observed_record(&live, CandidateSafetyState::Safe);
        let mut index = ScannerCandidateIndex::new(context("ordinary-events"));
        index.upsert(obsolete.clone());
        index.upsert(current.clone());
        fs::rename(&gone, tmp.path().join("retained-payload")).unwrap();
        assert_eq!(index.invalidate_paths([gone.as_path()]), 1);
        assert_eq!(index.event_generation(), 0);
        assert_eq!(
            index.get(obsolete.identity).unwrap().safety_state,
            CandidateSafetyState::Unknown
        );
        assert_eq!(index.evict_stale(SystemTime::now()), 1);
        assert_eq!(index.event_generation(), 0);
        assert!(index.get(obsolete.identity).is_none());
        assert!(!index.paths.contains_key(&gone));
        assert_eq!(index.ranked_records(SystemTime::now(), 10), vec![current]);
    }

    #[cfg(unix)]
    #[test]
    fn stale_sweep_bounds_probes_and_advances_through_primary_and_alias_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let original = tmp.path().join("original");
        let alias = tmp.path().join("alias");
        let retained = tmp.path().join("retained");
        fs::create_dir(&original).unwrap();
        fs::create_dir(&retained).unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let mut index = ScannerCandidateIndex::new(context("sweep-budget"));
        let count = STALE_OBSERVATION_PROBE_BUDGET + 17;
        for ordinal in 0..count {
            let name = format!("target-{ordinal:04}");
            let path = original.join(&name);
            fs::create_dir(&path).unwrap();
            index.upsert(observed_record(&path, CandidateSafetyState::Safe));
            index.upsert(observed_record(
                &alias.join(&name),
                CandidateSafetyState::Safe,
            ));
            fs::rename(&path, retained.join(name)).unwrap();
        }
        assert_eq!(index.records.len(), count);
        assert_eq!(index.aliases.len(), count);
        index.invalidate_paths([original.as_path(), alias.as_path()]);
        for pass in 0..8 {
            let mut probed = Vec::new();
            let retired = index.evict_stale_with_probe(
                SystemTime::now(),
                STALE_OBSERVATION_PROBE_BUDGET,
                |path| {
                    probed.push(path.to_path_buf());
                    fs::symlink_metadata(path)
                },
            );
            assert!(probed.len() <= STALE_OBSERVATION_PROBE_BUDGET);
            assert!(retired > 0, "pass {pass} must make progress");
            if pass == 0 {
                assert_eq!(probed.len(), STALE_OBSERVATION_PROBE_BUDGET);
                assert!(probed.iter().any(|path| path.starts_with(&original)));
                assert!(probed.iter().any(|path| path.starts_with(&alias)));
                assert!(!index.is_empty(), "one pass cannot inspect every binding");
            }
            if index.is_empty() {
                break;
            }
        }
        assert!(index.is_empty());
        assert!(index.paths.is_empty());
        assert!(index.aliases.is_empty());
        assert!(index.alias_paths.is_empty());
        assert_eq!(index.event_generation(), 0);
    }

    #[test]
    fn stale_sweep_retires_replaced_identity_without_admitting_the_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("target");
        fs::create_dir(&path).unwrap();
        let old = observed_record(&path, CandidateSafetyState::Vetoed);
        let mut index = ScannerCandidateIndex::new(context("sweep-replacement"));
        index.upsert(old.clone());
        // Keep the old inode allocated so this is a proved different binding.
        fs::rename(&path, tmp.path().join("retained-target")).unwrap();
        fs::create_dir(&path).unwrap();
        fs::write(path.join("keep.txt"), b"new contents").unwrap();
        let replacement = observed_record(&path, CandidateSafetyState::Safe);
        assert_ne!(old.identity, replacement.identity);
        assert_eq!(index.evict_stale(SystemTime::now()), 1);
        assert!(index.get(old.identity).is_none());
        assert!(index.ranked_records(SystemTime::now(), 10).is_empty());
        assert_eq!(fs::read(path.join("keep.txt")).unwrap(), b"new contents");
        index.upsert(replacement.clone());
        assert_eq!(
            index.ranked_records(SystemTime::now(), 10),
            vec![replacement]
        );
    }

    #[cfg(unix)]
    #[test]
    fn stale_primary_promotes_retained_alias_without_losing_veto_or_backoff() {
        let tmp = tempfile::tempdir().unwrap();
        let physical = tmp.path().join("physical");
        fs::create_dir_all(physical.join("target")).unwrap();
        let views: Vec<_> = ["a-veto", "b-bridge", "c-primary"]
            .into_iter()
            .map(|name| {
                let view = tmp.path().join(name);
                std::os::unix::fs::symlink(&physical, &view).unwrap();
                view.join("target")
            })
            .collect();
        let peer = tmp.path().join("peer");
        fs::create_dir(&peer).unwrap();
        let mut index = ScannerCandidateIndex::new(context("sweep-aliases"));
        let held = observed_record(&views[0], CandidateSafetyState::Vetoed);
        index.upsert(held.clone());
        for view in &views[1..] {
            index.upsert(observed_record(view, CandidateSafetyState::Safe));
        }
        let now = SystemTime::now();
        index.record_failure(
            held.identity,
            now,
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let cooldown = index.get(held.identity).unwrap().cooldown_until_nanos;
        index.mark_event_overflow();
        let mut peer = observed_record(&peer, CandidateSafetyState::Safe);
        index.upsert(peer.clone());
        // Each upsert is stamped with the index's current event generation.
        peer.event_generation = index.event_generation;
        fs::rename(
            views[2].parent().unwrap(),
            tmp.path().join("retired-primary-view"),
        )
        .unwrap();
        assert_eq!(index.evict_stale(now), 1);
        let promoted = index.get(held.identity).unwrap();
        assert_eq!(promoted.path, views[0]);
        assert_eq!(promoted.safety_state, CandidateSafetyState::Vetoed);
        assert_eq!(promoted.fail_count, 1);
        assert_eq!(promoted.cooldown_until_nanos, cooldown);
        assert_eq!(index.aliases.len(), 1);
        assert!(index.aliases.contains_key(&views[1]));
        assert_eq!(
            index.ranked_records(now + Duration::from_secs(120), 10),
            vec![peer]
        );

        // The derived reverse lookup is rebuilt on load; the surviving
        // spellings still block the same physical object after a restart.
        let checkpoint = tmp.path().join("index.json");
        index.save_checkpoint(&checkpoint).unwrap();
        let (mut restored, status) =
            ScannerCandidateIndex::load_checkpoint(&checkpoint, index.context().clone());
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        assert_eq!(restored.alias_paths, index.alias_paths);
        let mut newly_scored = observed_record(&views[1], CandidateSafetyState::Safe);
        newly_scored.score = Some(1.0);
        restored.upsert(newly_scored);
        assert!(
            restored
                .ranked_records(SystemTime::now() + Duration::from_secs(120), 10)
                .iter()
                .all(|row| row.identity != held.identity)
        );
    }

    #[test]
    fn stale_sweep_preserves_unreadable_veto_and_failed_binding() {
        let tmp = tempfile::tempdir().unwrap();
        let held = tmp.path().join("held");
        let failed = tmp.path().join("failed");
        fs::create_dir(&held).unwrap();
        fs::create_dir(&failed).unwrap();
        let held = observed_record(&held, CandidateSafetyState::ActiveReference);
        let failed = observed_record(&failed, CandidateSafetyState::Safe);
        let mut index = ScannerCandidateIndex::new(context("sweep-unreadable"));
        index.upsert(held.clone());
        index.upsert(failed.clone());
        let now = SystemTime::now();
        index.record_failure(
            failed.identity,
            now,
            Duration::from_secs(1),
            Duration::from_secs(10),
        );
        index.mark_event_overflow();
        let mut probes = 0;
        assert_eq!(
            index.evict_stale_with_probe(now + Duration::from_secs(20), 10, |_| {
                probes += 1;
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }),
            0
        );
        assert_eq!(probes, 2);
        assert_eq!(
            index.get(held.identity).unwrap().safety_state,
            CandidateSafetyState::ActiveReference
        );
        assert_eq!(index.get(failed.identity).unwrap().fail_count, 1);
        assert!(index.ranked_records(SystemTime::now(), 10).is_empty());
    }

    #[test]
    fn upsert_preserves_backoff_for_same_evidence() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let id = identity(1);
        let record = record(id, identity(99));
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        index.upsert(record.clone());
        index.record_failure(id, now, Duration::from_secs(10), Duration::from_mins(1));

        index.upsert(record);

        assert!(index.in_cooldown(id, now + Duration::from_secs(5)));
        assert_eq!(index.get(id).unwrap().fail_count, 1);
    }

    #[test]
    fn upsert_resets_backoff_when_evidence_changes() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let id = identity(1);
        let mut changed = record(id, identity(99));
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        index.upsert(record(id, identity(99)));
        index.record_failure(id, now, Duration::from_secs(10), Duration::from_mins(1));
        changed.candidate_mtime_nanos += 1;

        index.upsert(changed);

        assert!(!index.in_cooldown(id, now + Duration::from_secs(5)));
        assert_eq!(index.get(id).unwrap().fail_count, 0);
    }

    #[test]
    fn ranked_candidates_come_from_safe_non_cooled_records() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let high = identity(1);
        let low = identity(2);
        let cooled = identity(3);
        let mut high_record = record(high, identity(99));
        high_record.score = Some(0.9);
        high_record.size_estimate_bytes = 100;
        let mut low_record = record(low, identity(99));
        low_record.score = Some(0.6);
        low_record.size_estimate_bytes = 200;
        let mut cooled_record = record(cooled, identity(99));
        cooled_record.score = Some(0.95);
        index.upsert(low_record);
        index.upsert(high_record);
        index.upsert(cooled_record);
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        index.record_failure(cooled, now, Duration::from_secs(10), Duration::from_mins(1));

        #[allow(deprecated)]
        let ranked = index.ranked_candidate_scores(now + Duration::from_secs(5), 8);

        assert_eq!(ranked.len(), 2);
        assert_eq!(ranked[0].identity, Some(FsIdentity::from(high)));
        assert_eq!(ranked[1].identity, Some(FsIdentity::from(low)));
    }

    #[test]
    fn ranked_candidates_retry_failed_records_after_cooldown() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let failed = identity(1);
        let now = UNIX_EPOCH + Duration::from_secs(1_000);
        index.upsert(record(failed, identity(99)));
        index.record_failure(failed, now, Duration::from_secs(10), Duration::from_mins(1));

        #[allow(deprecated)]
        let cooling = index.ranked_candidate_scores(now + Duration::from_secs(5), 8);
        assert!(
            cooling.is_empty(),
            "expected no ranked candidates while the failure cooldown is active, got {cooling:?}"
        );

        #[allow(deprecated)]
        let ranked = index.ranked_candidate_scores(now + Duration::from_secs(11), 8);

        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].identity, Some(FsIdentity::from(failed)));
    }

    #[test]
    fn opaque_candidate_is_one_record_not_children() {
        let mut index = ScannerCandidateIndex::new(context("same"));
        let tmp = tempfile::tempdir().unwrap();
        let candidate = tmp.path().join("target");
        fs::create_dir(&candidate).unwrap();
        fs::create_dir(candidate.join("debug")).unwrap();
        fs::write(candidate.join("debug").join("object.o"), "obj").unwrap();
        let metadata = fs::symlink_metadata(&candidate).unwrap();
        let score = score(
            candidate,
            FsIdentity {
                device_id: identity_from_metadata(&metadata).device_id,
                inode: identity_from_metadata(&metadata).inode,
                kind: FsEntryKind::Directory,
            },
        );
        let opaque = OpaqueTreeClassification {
            disposition: OpaqueTreeDisposition::CandidateOpaque,
            reason: "test".into(),
            classification: score.classification.clone(),
            registry_classification: false,
            tree_last_modified: None,
            tree_activity_incomplete: false,
        };
        let record = CandidateIndexRecord::from_candidate_score(
            &score,
            Some(&opaque),
            StructuralSignals::default(),
            index.event_generation(),
        )
        .unwrap()
        .unwrap();

        index.upsert(record);

        assert_eq!(index.len(), 1);
        assert!(
            index
                .get(IndexedIdentity::from(score.identity.unwrap()))
                .is_some_and(
                    |record| record.prune_decision == IndexedPruneDecision::CandidateOpaque
                )
        );
    }

    #[test]
    fn context_changes_when_scanner_config_changes() {
        let roots = vec![PathBuf::from("/tmp")];
        let v1_config = ScannerConfig {
            engine: ScannerEngineMode::V1,
            ..Default::default()
        };
        let v2_config = ScannerConfig {
            engine: ScannerEngineMode::V2,
            ..Default::default()
        };
        let v1 = ScannerIndexContext::from_roots_and_config(&roots, &v1_config);
        let v2 = ScannerIndexContext::from_roots_and_config(&roots, &v2_config);

        assert_ne!(v1.config_fingerprint, v2.config_fingerprint);
    }

    fn assert_path_index_consistent(index: &ScannerCandidateIndex) {
        assert_eq!(index.paths.len(), index.records.len());
        for (identity, record) in &index.records {
            assert_eq!(index.paths.get(&record.path), Some(identity));
        }
    }

    #[test]
    fn rebuilding_one_path_does_not_accumulate_replayable_old_inodes() {
        let mut index = ScannerCandidateIndex::new(context("rebuild"));
        for inode in 1..=1000 {
            let mut current = record(identity(inode), identity(99));
            current.path = PathBuf::from("/cache/rebuilt/target");
            current.score = Some(if inode == 1 { 0.99 } else { 0.6 });
            index.upsert(current.clone());
            assert_eq!(index.len(), 1);
            assert_eq!(index.ranked_records(UNIX_EPOCH, 1), vec![current]);
            assert_path_index_consistent(&index);
        }
    }

    #[test]
    fn a_vetoed_replacement_retires_the_old_high_score_without_starving_other_work() {
        for state in [
            CandidateSafetyState::Vetoed,
            CandidateSafetyState::ActiveReference,
        ] {
            let mut index = ScannerCandidateIndex::new(context("veto"));
            let mut old = record(identity(1), identity(99));
            old.score = Some(0.99);
            let useful = record(identity(2), identity(99));
            index.upsert(old.clone());
            index.upsert(useful.clone());
            let mut replacement = old.clone();
            replacement.identity = identity(3);
            replacement.safety_state = state;
            index.upsert(replacement);
            assert!(index.get(old.identity).is_none());
            assert_eq!(index.ranked_records(UNIX_EPOCH, 1), vec![useful]);
            assert_path_index_consistent(&index);
        }
    }

    #[test]
    fn late_failure_for_a_retired_inode_does_not_cool_down_its_replacement() {
        let mut index = ScannerCandidateIndex::new(context("late-failure"));
        let old = record(identity(1), identity(99));
        index.upsert(old.clone());
        index.record_failure(
            old.identity,
            UNIX_EPOCH,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let mut replacement = old.clone();
        replacement.identity = identity(2);
        index.upsert(replacement.clone());
        index.record_failure(
            old.identity,
            UNIX_EPOCH,
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        assert_eq!(index.ranked_records(UNIX_EPOCH, 1), vec![replacement]);
        assert!(index.get(old.identity).is_none());
        assert_path_index_consistent(&index);
    }

    #[test]
    fn reusing_an_old_path_after_a_rename_preserves_the_renamed_candidate() {
        let mut index = ScannerCandidateIndex::new(context("rename"));
        let original = record(identity(1), identity(99));
        let mut renamed = original.clone();
        renamed.path = PathBuf::from("/cache/new-name");
        index.upsert(original.clone());
        index.upsert(renamed.clone());
        let mut replacement = original;
        replacement.identity = identity(2);
        index.upsert(replacement.clone());
        assert_eq!(index.len(), 2);
        assert_eq!(index.get(renamed.identity), Some(&renamed));
        assert_eq!(index.get(replacement.identity), Some(&replacement));
        assert_path_index_consistent(&index);
    }

    #[test]
    fn rename_over_an_indexed_path_retires_only_the_displaced_identity() {
        let mut index = ScannerCandidateIndex::new(context("replace-rename"));
        let first = record(identity(1), identity(99));
        let second = record(identity(2), identity(99));
        index.upsert(first.clone());
        index.upsert(second.clone());
        let mut renamed = first.clone();
        renamed.path = second.path;
        index.upsert(renamed.clone());
        assert!(index.get(second.identity).is_none());
        assert_eq!(index.get(first.identity), Some(&renamed));
        let mut third = first;
        third.identity = identity(3);
        index.upsert(third);
        assert_eq!(index.len(), 2);
        assert_eq!(index.get(renamed.identity), Some(&renamed));
        assert_path_index_consistent(&index);
    }

    #[test]
    fn replacement_lookup_is_rebuilt_after_checkpoint_restart() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("checkpoint.json");
        let mut index = ScannerCandidateIndex::new(context("restart"));
        let old = record(identity(1), identity(99));
        index.upsert(old.clone());
        index.save_checkpoint(&path).unwrap();
        let (mut restarted, status) = ScannerCandidateIndex::load_checkpoint(&path, index.context);
        assert_eq!(status, ScannerIndexLoadStatus::Loaded);
        assert_path_index_consistent(&restarted);
        let mut current = old.clone();
        current.identity = identity(2);
        restarted.upsert(current.clone());
        assert!(restarted.get(old.identity).is_none());
        assert_eq!(restarted.ranked_records(UNIX_EPOCH, 1), vec![current]);
        assert_path_index_consistent(&restarted);
    }

    #[test]
    fn overflow_clears_path_bindings_before_generation_reuse() {
        let mut index = ScannerCandidateIndex::new(context("overflow"));
        index.event_generation = u64::MAX;
        index.upsert(record(identity(1), identity(99)));
        index.mark_event_overflow();
        assert!(index.paths.is_empty());
        let mut current = record(identity(2), identity(99));
        current.path = record(identity(1), identity(99)).path;
        index.upsert(current.clone());
        assert_eq!(index.ranked_records(UNIX_EPOCH, 1), vec![current]);
        assert_path_index_consistent(&index);
    }

    #[test]
    fn identical_inode_numbers_on_different_devices_remain_independent() {
        let mut index = ScannerCandidateIndex::new(context("devices"));
        let first = record(identity(1), identity(99));
        let mut second = first.clone();
        second.identity.device_id += 1;
        second.path = PathBuf::from("/other-device/target");
        index.upsert(first.clone());
        index.upsert(second.clone());
        assert_eq!(index.len(), 2);
        assert_eq!(index.get(first.identity), Some(&first));
        assert_eq!(index.get(second.identity), Some(&second));
        assert_path_index_consistent(&index);
    }

    #[cfg(unix)]
    #[test]
    fn observed_real_directory_replacement_revokes_the_old_replay_hint() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("target");
        fs::create_dir(&path).unwrap();
        let old_identity = identity_from_metadata(&fs::symlink_metadata(&path).unwrap());
        let old_score = score(path.clone(), old_identity.into());
        let old = CandidateIndexRecord::from_candidate_score(
            &old_score,
            None,
            StructuralSignals::default(),
            0,
        )
        .unwrap()
        .unwrap();
        let mut index = ScannerCandidateIndex::new(context("filesystem"));
        index.upsert(old);
        // Preserve the original inode so this is deterministic even on a
        // filesystem that immediately recycles deleted directory identities.
        let retired = temp.path().join("retired-original");
        fs::rename(&path, &retired).unwrap();
        fs::create_dir(&path).unwrap();
        let new_identity = identity_from_metadata(&fs::symlink_metadata(&path).unwrap());
        assert_ne!(new_identity, old_identity);
        let mut fresh_score = score(path, new_identity.into());
        fresh_score.vetoed = true;
        fresh_score.veto_reason = Some("currently open".into());
        let fresh = CandidateIndexRecord::from_candidate_score(
            &fresh_score,
            None,
            StructuralSignals::default(),
            0,
        )
        .unwrap()
        .unwrap();
        index.upsert(fresh);
        assert!(index.get(old_identity).is_none());
        assert!(index.ranked_records(SystemTime::now(), 10).is_empty());
        assert!(
            retired.is_dir(),
            "retiring an index hint never deletes its artifact"
        );
        assert_path_index_consistent(&index);
    }
}
