//! Multi-factor candidacy scoring engine: location, name, age, size, structure weights
//! with hard vetoes and pressure multiplier.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::core::config::ScoringConfig;
use crate::monitor::pid::PressureLevel;
use crate::platform::cleanup_catalog::{CleanupConfidence, CleanupRule, ReclaimCommand};
use crate::platform::types::{SacredPath, SacredPathSource};
use crate::platform::{linux, macos};
use crate::scanner::patterns::{
    ArtifactCategory, ArtifactClassification, StructuralSignals, is_cargo_cache_store,
    is_cargo_registry_internal_path, is_obvious_build_artifact_basename, is_tmp_like_path,
    is_uv_cache_internal_path, within_protected_swiftpm_store,
};
use crate::scanner::protection::{
    SacredOverlap, SacredOverlapKind, StowawayScanConfig, find_sacred_overlaps_with_config,
};
use crate::scanner::walker::{FsEntryKind, FsIdentity, identity_for_path};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoringWeights {
    pub location: f64,
    pub name: f64,
    pub age: f64,
    pub size: f64,
    pub structure: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoreFactors {
    pub location: f64,
    pub name: f64,
    pub age: f64,
    pub size: f64,
    pub structure: f64,
    pub pressure_multiplier: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionAction {
    Keep,
    Delete,
    Review,
}

/// How certain the structural evidence is that a candidate is regenerable.
///
/// Computed from evidence that does not depend on the directory's name, so an
/// arbitrarily named cargo target still classifies.
///
/// Ordering is by certainty: `Unclear < Likely < Definite`. The behavior
/// matrix's cleanup actions gate dispatch on this (see
/// `min_certainty_for` in the daemon): a `HighConfidenceCandidates` cell
/// dispatches only `Definite` candidates, `DefiniteCandidates` also dispatches
/// `Likely`, and `AnyDefiniteCandidate` dispatches every `Delete` verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArtifactCertainty {
    /// No structural marker and no confident name match.
    Unclear,
    /// A confident name match backed by at least one structural marker, or a
    /// recognized artifact category inside a temporary root.
    Likely,
    /// A validated `CACHEDIR.TAG`, two or more Rust build markers, a verified
    /// Cargo unit layout, a Go build cache layout, SwiftPM build products,
    /// `node_modules` under a temporary root, or a macOS regenerable-cache
    /// catalog rule (DerivedData, Electron caches).
    Definite,
}

impl ArtifactCertainty {
    /// Stable lowercase label for JSON and log output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unclear => "unclear",
            Self::Likely => "likely",
            Self::Definite => "definite",
        }
    }

    /// Numeric rank (`Unclear` = 0, `Likely` = 1, `Definite` = 2).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Unclear => 0,
            Self::Likely => 1,
            Self::Definite => 2,
        }
    }

    /// Inverse of [`Self::rank`]; out-of-range values clamp to `Definite`.
    #[must_use]
    pub const fn from_rank(rank: u8) -> Self {
        match rank {
            0 => Self::Unclear,
            1 => Self::Likely,
            _ => Self::Definite,
        }
    }
}

impl fmt::Display for ArtifactCertainty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Classify structural certainty from the classifier output, the structural
/// signals the walker collected, and the location factor (`>= 0.9` means a
/// temporary root such as `/tmp` or `/data/tmp`).
#[must_use]
pub fn classify_certainty(
    classification: &ArtifactClassification,
    signals: StructuralSignals,
    location_factor: f64,
) -> ArtifactCertainty {
    let rust_markers = u8::from(signals.has_incremental)
        + u8::from(signals.has_deps)
        + u8::from(signals.has_fingerprint);
    let in_temp_root = location_factor >= 0.9;
    let pattern = classification.pattern_name.as_ref();

    let definite = signals.regenerable_cache_tag()
        || rust_markers >= 2
        || (classification.category == ArtifactCategory::GoCache
            && classification.structural_confidence >= 0.9)
        || (classification.category == ArtifactCategory::RustTarget
            && pattern == crate::scanner::rustc_incremental::PATTERN_NAME
            && classification.structural_confidence >= 0.9)
        || (classification.category == ArtifactCategory::RustTarget
            && matches!(
                pattern,
                crate::scanner::cargo_profile::PATTERN_NAME
                    | crate::scanner::cargo_profile::ROOT_PATTERN_NAME
            )
            && classification.structural_confidence >= 0.9)
        || (classification.category == ArtifactCategory::BuildOutput
            && pattern == crate::scanner::patterns::SWIFTPM_BUILD_PRODUCTS
            && classification.structural_confidence >= 0.9)
        || (classification.category == ArtifactCategory::NodeModules && in_temp_root)
        || pattern == "xcode-derived-data"
        // A copy of an installed app, made again at every launch.
        || pattern == "opaque-browser-code-sign-clone"
        || pattern.starts_with("electron-");
    if definite {
        return ArtifactCertainty::Definite;
    }

    let has_marker = rust_markers >= 1
        || signals.has_build
        || signals.mostly_object_files
        || signals.has_strong_signal();
    let recognized_category = !matches!(classification.category, ArtifactCategory::Unknown);
    let confident_name = classification.name_confidence >= 0.85;
    if (confident_name && has_marker)
        || (in_temp_root && recognized_category)
        || signals.has_strong_signal()
    {
        ArtifactCertainty::Likely
    } else {
        ArtifactCertainty::Unclear
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceTerm {
    pub name: &'static str,
    pub weight: f64,
    pub value: f64,
    pub contribution: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EvidenceLedger {
    pub terms: Vec<EvidenceTerm>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActiveReferenceSummary {
    pub processes: Vec<ActiveReferenceProcess>,
    /// The link or service definition through which a program in the tree is
    /// installed (bd-m5gu). It is needed whether or not it runs right now.
    pub installed_at: Option<PathBuf>,
    pub incomplete_reason: Option<String>,
}

// Each flag is an independent kind of evidence the veto names.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveReferenceProcess {
    pub pid: i32,
    pub name: Option<String>,
    pub open_file_descriptors: usize,
    pub running_executable: bool,
    pub mmap_regions: usize,
    /// The process's working directory is inside the tree (bd-d1kt).
    pub working_directory: bool,
    /// The process names the tree as its cargo home or target directory.
    pub build_directory: bool,
    /// The process is a running instance of the app this browser code-sign
    /// clone copies, started just before the clone was made (bd-39da).
    pub app_instance: bool,
}

impl ActiveReferenceSummary {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.incomplete_reason.is_none() && !self.is_in_use()
    }

    pub fn add_open_file_descriptor(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).open_file_descriptors += 1;
    }

    pub fn add_running_executable(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).running_executable = true;
    }

    pub fn add_mmap_region(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).mmap_regions += 1;
    }

    /// A process working inside a tree is using it even when it holds no
    /// descriptor there at the instant of the sweep (bd-d1kt): rustc compiles
    /// a registry crate from that crate's source directory, opening each file
    /// only for as long as it reads it.
    pub fn add_working_directory(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).working_directory = true;
    }

    /// A running build names the tree as its cargo home or target directory
    /// (bd-d1kt). It is in use for as long as that build runs.
    pub fn add_build_directory(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).build_directory = true;
    }

    /// A browser need not hold its code-sign clone open while it runs, yet
    /// needs it to launch helpers after an in-place update (bd-39da).
    pub fn add_app_instance(&mut self, pid: i32, name: Option<String>) {
        self.process_mut(pid, name).app_instance = true;
    }

    pub fn mark_incomplete(&mut self, reason: impl Into<String>) {
        self.incomplete_reason = Some(reason.into());
    }

    #[must_use]
    pub fn safe_reclaim_reason(&self) -> Option<Cow<'static, str>> {
        let active = self
            .processes
            .iter()
            .filter(|process| !process.is_empty())
            .collect::<Vec<_>>();
        let mut reasons = active
            .iter()
            .take(3)
            .map(|process| process.safe_reclaim_reason())
            .collect::<Vec<_>>();
        let remaining = active.len().saturating_sub(reasons.len());
        if remaining > 0 {
            reasons.push(format!("and {remaining} more processes"));
        }
        if let Some(installed_at) = &self.installed_at {
            reasons.push(format!(
                "{} runs a program from here",
                installed_at.display()
            ));
        }
        if reasons.is_empty() {
            return self.incomplete_reason.clone().map(Cow::Owned);
        }
        reasons.extend(self.incomplete_reason.clone());

        Some(Cow::Owned(format!(
            "Cannot reclaim safely: {}",
            reasons.join("; ")
        )))
    }

    /// Whether something was found that needs the tree. What an incomplete
    /// sweep may have missed does not count.
    #[must_use]
    pub fn is_in_use(&self) -> bool {
        self.installed_at.is_some() || self.processes.iter().any(|process| !process.is_empty())
    }

    /// The private walk index owns its summaries from construction and keeps
    /// them in PID order. Borrow names until a process actually needs one.
    /// Public callers can supply an unsorted list, so their mutators retain
    /// the general lookup below.
    pub(super) fn indexed_process_mut(
        &mut self,
        pid: i32,
        name: Option<&str>,
    ) -> &mut ActiveReferenceProcess {
        let index = match self.processes.binary_search_by_key(&pid, |p| p.pid) {
            Ok(index) => index,
            Err(index) => {
                self.processes
                    .insert(index, ActiveReferenceProcess::new(pid));
                index
            }
        };
        let process = &mut self.processes[index];
        if process.name.is_none() {
            process.name = name.filter(|value| !value.is_empty()).map(str::to_owned);
        }
        process
    }

    fn process_mut(&mut self, pid: i32, name: Option<String>) -> &mut ActiveReferenceProcess {
        let index = if let Some(index) = self.processes.iter().position(|p| p.pid == pid) {
            index
        } else {
            self.processes.push(ActiveReferenceProcess::new(pid));
            self.processes.sort_by_key(|p| p.pid);
            self.processes
                .iter()
                .position(|p| p.pid == pid)
                .expect("inserted active-reference process must be present")
        };

        let process = &mut self.processes[index];
        if process.name.is_none()
            && let Some(name) = name.filter(|value| !value.is_empty())
        {
            process.name = Some(name);
        }
        process
    }
}

impl ActiveReferenceProcess {
    fn new(pid: i32) -> Self {
        Self {
            pid,
            name: None,
            open_file_descriptors: 0,
            running_executable: false,
            mmap_regions: 0,
            working_directory: false,
            build_directory: false,
            app_instance: false,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.open_file_descriptors == 0
            && !self.running_executable
            && self.mmap_regions == 0
            && !self.working_directory
            && !self.build_directory
            && !self.app_instance
    }

    fn safe_reclaim_reason(&self) -> String {
        let name = self.name.as_deref().filter(|name| !name.is_empty());
        let label = name.map_or_else(
            || format!("pid {}", self.pid),
            |name| format!("pid {} ({name})", self.pid),
        );
        let mut evidence = Vec::new();
        if self.open_file_descriptors > 0 {
            evidence.push(pluralize(
                self.open_file_descriptors,
                "open file descriptor",
                "open file descriptors",
            ));
        }
        if self.running_executable {
            evidence.push("1 running executable".to_string());
        }
        if self.mmap_regions > 0 {
            evidence.push(pluralize(self.mmap_regions, "mmap region", "mmap regions"));
        }
        if self.working_directory {
            evidence.push("its working directory here".to_string());
        }
        if self.build_directory {
            evidence.push("its cargo home or target directory here".to_string());
        }
        if self.app_instance {
            evidence.push("the running app this clone was made for".to_string());
        }
        format!("{label} has {}", evidence.join(", "))
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DecisionOutcome {
    pub action: DecisionAction,
    pub posterior_abandoned: f64,
    pub expected_loss_keep: f64,
    pub expected_loss_delete: f64,
    pub calibration_score: f64,
    pub fallback_active: bool,
    /// Structural certainty that the candidate is regenerable output.
    pub certainty: ArtifactCertainty,
    /// True when `posterior_abandoned` was raised to the configured
    /// `scoring.posterior_floor_definite` because the candidate is `Definite`.
    pub posterior_floor_applied: bool,
    /// The regret calibration factor applied to `calibration_score` (1 when
    /// the category has no regret evidence).
    pub regret_calibration: f64,
    /// True when the category's deletions are suspended after a regret
    /// alarm (a `Delete` verdict became `Review`).
    pub category_suspended: bool,
}

/// A score paired with evidence that is meaningful only during admission
/// against the completed walk that observed the source container.
pub struct WalkScore {
    score: CandidacyScore,
    pub(crate) source_markers: Vec<(PathBuf, FsIdentity)>,
}

impl WalkScore {
    #[must_use]
    pub fn new(mut score: CandidacyScore, entry: &crate::scanner::walker::WalkEntry) -> Self {
        score.identity = (score.path == entry.path).then(|| entry.metadata.identity());
        Self {
            score,
            source_markers: Vec::new(),
        }
    }

    #[must_use]
    pub fn score(&self) -> &CandidacyScore {
        &self.score
    }

    #[must_use]
    pub fn into_score(self) -> CandidacyScore {
        self.score
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct CandidacyScore {
    pub path: PathBuf,
    pub identity: Option<FsIdentity>,
    pub total_score: f64,
    pub factors: ScoreFactors,
    pub vetoed: bool,
    pub veto_reason: Option<Cow<'static, str>>,
    pub classification: ArtifactClassification,
    pub size_bytes: u64,
    pub age: Duration,
    pub decision: DecisionOutcome,
    pub ledger: EvidenceLedger,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CandidateInput {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub age: Duration,
    pub classification: ArtifactClassification,
    pub signals: StructuralSignals,
    pub active_references: ActiveReferenceSummary,
    pub is_open: bool,
    pub excluded: bool,
}

const HARD_REFUSE_BUNDLE_EXTENSIONS: &[&str] = &[
    "photoslibrary",
    "fcpbundle",
    "imovielibrary",
    "app",
    "framework",
    "bundle",
    "plugin",
    "kext",
    "lrcat",
    "lrlibrary",
    "aplibrary",
];

/// Deterministic score engine with expected-loss decision layer.
#[derive(Debug, Clone)]
pub struct ScoringEngine {
    weights: ScoringWeights,
    min_file_age: Duration,
    min_score: f64,
    false_positive_loss: f64,
    false_negative_loss: f64,
    calibration_floor: f64,
    posterior_floor_definite: f64,
    /// Idle time a candidate needs before a Green or Yellow daemon pass may
    /// delete it, and a `Definite` one the posterior floor there
    /// (`scoring.definite_floor_maintenance_idle_hours`).
    definite_floor_maintenance_idle: Duration,
    /// Whether this engine scores a Green or Yellow daemon pass; see
    /// [`Self::set_maintenance_pass`]. Off for every other caller.
    maintenance_pass: bool,
    /// The disk level of the daemon pass; see [`Self::set_pass_level`].
    pass_level: PressureLevel,
    /// Include the detailed contributions and summary used by decision records.
    emit_evidence_ledger: bool,
    /// Regret calibration factor per category key (`{:?}` of the
    /// category); absent means 1.
    category_calibration: HashMap<String, f64>,
    /// Categories whose deletions are paused after a regret alarm.
    suspended_categories: HashSet<String>,
    /// sbh's earlier deletions of each warm-cache path within
    /// [`CACHE_REDELETION_MEMORY`]; absent means none (bd-tz67).
    cache_redeletions: HashMap<PathBuf, u32>,
}

impl ScoringEngine {
    /// Mark the pass this engine scores as a Green or Yellow daemon pass
    /// (bd-i9uh). There nothing is deleted, and the definite fast lane does
    /// not apply, until a candidate has been idle for
    /// `scoring.definite_floor_maintenance_idle_hours`: nothing is worth a
    /// cold rebuild of a target in use today on a disk with room to spare. trj decided DELETE at Green on a 76 GB shared cargo target
    /// written 45 minutes earlier; csd deleted a shared `cargo-target` at 35
    /// minutes idle on two days running, rebuilt each time. Orange and above,
    /// and an operator's own `sbh scan` or `sbh clean`, keep the floor at any
    /// age past `scanner.min_file_age_minutes`. The level decides, not the
    /// urgency: a freshly pressured mount's controller urgency starts low.
    pub fn set_maintenance_pass(&mut self, maintenance: bool) {
        self.maintenance_pass = maintenance;
    }

    /// Tell the engine the disk level of the daemon pass it scores. Green and
    /// Yellow make it a maintenance pass (see [`Self::set_maintenance_pass`]);
    /// from Orange on, build output in temp storage goes sooner (see
    /// [`TEMP_FAST_TRACK_IDLE_MINUTES`]). Every other caller has neither.
    pub fn set_pass_level(&mut self, level: PressureLevel) {
        self.set_maintenance_pass(level < PressureLevel::Orange);
        self.pass_level = level;
    }

    /// Whether the minimum age holds this candidate back. The temp fast-track
    /// lifts this one rule and nothing else: the score and every longer idle
    /// rule go by the real idle time.
    fn too_young(&self, input: &CandidateInput) -> bool {
        input.age < self.min_file_age
            && !temp_fast_track_applies(
                input.age,
                self.min_file_age,
                self.pass_level,
                &input.path,
                &input.classification,
                || candidate_arrival_age(&input.path),
            )
    }

    /// Apply sbh's own deletion history of warm caches (see
    /// [`cache_redeletion_counts`]): each earlier deletion of a path doubles
    /// its idle floor, including under Red/Critical pressure.
    pub fn set_cache_redeletions(&mut self, counts: HashMap<PathBuf, u32>) {
        self.cache_redeletions = counts;
    }

    /// Apply the regret calibrator's view: a factor per category that
    /// multiplies the classification calibration, and the categories whose
    /// `Delete` verdicts become `Review` for now.
    pub fn set_regret(&mut self, calibrations: HashMap<String, f64>, suspended: HashSet<String>) {
        self.category_calibration = calibrations;
        self.suspended_categories = suspended;
    }

    /// The regret calibration factor in force for a category key.
    #[must_use]
    pub fn regret_calibration_for(&self, category_key: &str) -> f64 {
        self.category_calibration
            .get(category_key)
            .copied()
            .unwrap_or(1.0)
            .clamp(0.0, 1.0)
    }

    #[must_use]
    pub fn from_config(scoring: &ScoringConfig, min_file_age_minutes: u64) -> Self {
        Self {
            weights: ScoringWeights {
                location: scoring.location_weight.max(0.0),
                name: scoring.name_weight.max(0.0),
                age: scoring.age_weight.max(0.0),
                size: scoring.size_weight.max(0.0),
                structure: scoring.structure_weight.max(0.0),
            },
            min_file_age: Duration::from_secs(min_file_age_minutes.saturating_mul(60)),
            min_score: scoring.min_score,
            false_positive_loss: scoring.false_positive_loss,
            false_negative_loss: scoring.false_negative_loss,
            calibration_floor: scoring.calibration_floor,
            posterior_floor_definite: scoring.posterior_floor_definite.clamp(0.0, 1.0),
            definite_floor_maintenance_idle: Duration::from_hours(
                scoring.definite_floor_maintenance_idle_hours,
            ),
            maintenance_pass: false,
            pass_level: PressureLevel::Green,
            emit_evidence_ledger: true,
            category_calibration: HashMap::new(),
            suspended_categories: HashSet::new(),
            cache_redeletions: HashMap::new(),
        }
    }

    /// Score read-only previews without allocating a contribution list and
    /// formatted summary for every observed path. The preview uses the score
    /// factors, decisions and vetoes directly, including for `scan --explain`.
    /// Keep the default ledger for decision records and execution receipts.
    #[must_use]
    pub fn without_evidence_ledger(mut self) -> Self {
        self.emit_evidence_ledger = false;
        self
    }

    /// Score one candidate deterministically.
    #[must_use]
    pub fn score_candidate(&self, input: &CandidateInput, urgency: f64) -> CandidacyScore {
        self.score_candidate_inner(input, urgency, &[])
    }

    /// Score one candidate after applying sacred-path overlap evidence.
    #[must_use]
    pub fn score_candidate_with_sacred_overlaps(
        &self,
        input: &CandidateInput,
        urgency: f64,
        sacred_overlaps: &[SacredOverlap],
    ) -> CandidacyScore {
        self.score_candidate_inner(input, urgency, sacred_overlaps)
    }

    /// Preserve independent protections before narrowing a fully walked source
    /// container to its directly witnessed markers. Other consumers still see
    /// a hard Keep, including when the score is used outside a completed walk.
    #[must_use]
    pub fn score_walked_source_container(
        &self,
        entry: &crate::scanner::walker::WalkEntry,
        input: &CandidateInput,
        urgency: f64,
        sacred_overlaps: &[SacredOverlap],
    ) -> WalkScore {
        let markers = entry.source_container_markers(&input.classification);
        self.score_walked_source_container_with_markers(
            entry,
            input,
            urgency,
            sacred_overlaps,
            markers,
        )
    }

    /// Inspect the supplied protection catalog before scoring a walked entry.
    /// A verified SwiftPM workspace database can have a narrower boundary only
    /// after a full bounded probe retains all independent protection rules.
    /// The overlap-only API cannot establish that evidence and stays conservative.
    pub fn score_walked_with_sacred_catalog(
        &self,
        entry: &crate::scanner::walker::WalkEntry,
        input: &CandidateInput,
        urgency: f64,
        sacred_paths: &[SacredPath],
        containment_config: StowawayScanConfig,
    ) -> crate::core::errors::Result<(WalkScore, Vec<SacredOverlap>)> {
        let mut overlaps =
            find_sacred_overlaps_with_config(&input.path, sacred_paths, containment_config)?;
        let mut markers = entry.source_container_markers(&input.classification);
        if entry.path == input.path && !markers.is_empty() {
            let workspace = input.path.join(".build");
            let manifest = input.path.join("Package.swift");
            let databases = ["build.db", "plugin-tools.db"].map(|name| workspace.join(name));
            let workspace_database_match = overlaps.iter().any(|overlap| {
                overlap.kind == SacredOverlapKind::ContainsSacred
                    && overlap.source == SacredPathSource::Builtin
                    && overlap.pattern == "*.db"
                    && databases.contains(&overlap.matched_path)
            });
            if workspace_database_match
                && crate::scanner::patterns::classify_swiftpm_tree(&workspace).is_some()
                && let Ok(manifest_id) = identity_for_path(&manifest, false)
                && manifest_id.kind == FsEntryKind::File
            {
                // The initial first-match result may hide customer databases,
                // operator rules on the same path, or a truncated remainder.
                // Keep the original entry/directory budgets and fail closed on
                // every independent match from this complete bounded probe.
                overlaps = find_sacred_overlaps_with_config(
                    &input.path,
                    sacred_paths,
                    StowawayScanConfig {
                        stop_after_first: false,
                        ..containment_config
                    },
                )?;
                // Only these two SwiftPM-owned databases have a known sibling
                // boundary. A symlink, unreadable file, or any other database
                // remains an independent veto of the entire source container.
                for database in databases {
                    if let Ok(identity) = identity_for_path(&database, false)
                        && identity.kind == FsEntryKind::File
                    {
                        markers.push((database, identity));
                    }
                }
                markers.push((manifest, manifest_id));
            }
        }
        let score = self
            .score_walked_source_container_with_markers(entry, input, urgency, &overlaps, markers);
        Ok((score, overlaps))
    }

    fn score_walked_source_container_with_markers(
        &self,
        entry: &crate::scanner::walker::WalkEntry,
        input: &CandidateInput,
        urgency: f64,
        sacred_overlaps: &[SacredOverlap],
        markers: Vec<(PathBuf, FsIdentity)>,
    ) -> WalkScore {
        if entry.path != input.path || markers.is_empty() {
            return WalkScore::new(
                self.score_candidate_with_sacred_overlaps(input, urgency, sacred_overlaps),
                entry,
            );
        }
        // A built-in match on a directly observed marker, or a workspace file
        // witnessed after the full catalog probe, has the identical boundary.
        // All other sacred matches, including truncated scans and protected
        // ancestors, retain their recursive protection.
        let independent = sacred_overlaps
            .iter()
            .filter(|overlap| {
                !(overlap.kind == SacredOverlapKind::ContainsSacred
                    && overlap.source == SacredPathSource::Builtin
                    && markers
                        .iter()
                        .any(|(path, _)| path == &overlap.matched_path))
            })
            .cloned()
            .collect::<Vec<_>>();
        if let Some(reason) = self.veto_reason(input, urgency, &independent, true) {
            return WalkScore::new(self.vetoed(input, reason), entry);
        }
        if self
            .suspended_categories
            .contains(&format!("{:?}", input.classification.category))
        {
            return WalkScore::new(
                self.hard_veto(input, "cleanup is suspended for this category"),
                entry,
            );
        }
        let reason = if entry.structural_signals.has_git {
            "path contains .git"
        } else if entry.structural_signals.has_cargo_toml {
            "contains Cargo.toml without build-artifact markers"
        } else {
            "contains Package.swift"
        };
        let mut observation = WalkScore::new(self.hard_veto(input, reason), entry);
        observation.source_markers = markers;
        observation
    }

    #[must_use]
    pub fn hard_veto(
        &self,
        input: &CandidateInput,
        reason: impl Into<Cow<'static, str>>,
    ) -> CandidacyScore {
        self.vetoed(input, reason.into())
    }

    #[allow(clippy::too_many_lines)]
    fn score_candidate_inner(
        &self,
        input: &CandidateInput,
        urgency: f64,
        sacred_overlaps: &[SacredOverlap],
    ) -> CandidacyScore {
        if let Some(reason) = self.veto_reason(input, urgency, sacred_overlaps, false) {
            return self.vetoed(input, reason);
        }

        let factors = ScoreFactors {
            location: factor_location(&input.path),
            name: factor_name(&input.path, &input.classification),
            age: factor_age(input.age),
            size: factor_size(input.size_bytes),
            structure: factor_structure(input.signals),
            pressure_multiplier: pressure_multiplier(urgency),
        };

        let base = self.weights.structure.mul_add(
            factors.structure,
            self.weights.size.mul_add(
                factors.size,
                self.weights.age.mul_add(
                    factors.age,
                    self.weights
                        .location
                        .mul_add(factors.location, self.weights.name * factors.name),
                ),
            ),
        );
        let total = (base * factors.pressure_multiplier).clamp(0.0, 3.0);

        // Definite-artifact fast lane: structural evidence (a validated
        // CACHEDIR.TAG, Rust build markers, ...) sets a floor on the posterior
        // that the score-derived sigmoid alone cannot reach for a modest-sized,
        // hours-old target. Every veto ran before this point; the floor only
        // changes the prior fed into the expected-loss decision, never a veto.
        let certainty = classify_certainty(&input.classification, input.signals, factors.location);
        let raw_posterior = posterior_from_score(total, input.classification.combined_confidence);
        // In a Green or Yellow daemon pass nothing younger than the
        // maintenance idle wait is deleted, and the fast lane waits for it
        // too (bd-i9uh; see `set_maintenance_pass`).
        let maintenance_idle_wait =
            self.maintenance_pass && input.age < self.definite_floor_maintenance_idle;
        let posterior_floor_withheld = certainty == ArtifactCertainty::Definite
            && maintenance_idle_wait
            && raw_posterior < self.posterior_floor_definite;
        let posterior_floor_applied = certainty == ArtifactCertainty::Definite
            && !posterior_floor_withheld
            && raw_posterior < self.posterior_floor_definite;
        let posterior_abandoned = if posterior_floor_applied {
            self.posterior_floor_definite
        } else {
            raw_posterior
        };
        let base_expected_loss_keep = posterior_abandoned * self.false_negative_loss;
        let base_expected_loss_delete = (1.0 - posterior_abandoned) * self.false_positive_loss;
        // Regret calibration (Q4): what actually happened to this category's
        // past deletions scales the calibration the decision layer sees, so
        // a category with observed regret needs a higher posterior to delete.
        let category_key = format!("{:?}", input.classification.category);
        let regret_calibration = self.regret_calibration_for(&category_key);
        let calibration = calibration_score(input.classification.combined_confidence, factors)
            * regret_calibration;
        let fallback_active = calibration < self.calibration_floor;
        let uncertainty = epistemic_uncertainty(posterior_abandoned, calibration);
        let (expected_loss_keep, expected_loss_delete) = uncertainty_adjusted_losses(
            base_expected_loss_keep,
            base_expected_loss_delete,
            posterior_abandoned,
            calibration,
            uncertainty,
        );

        // A Definite artifact is decided by its posterior, not by the
        // pressure-scaled score: the min_score gate is what kept stale
        // targets alive at Green (score 0.67 at urgency 0.05 vs 0.70), which
        // is exactly the maintenance case the floor exists for.
        let min_score_gate = if posterior_floor_applied {
            0.0
        } else {
            self.min_score
        };
        let action = manual_review_override(
            &input.classification,
            decide_action(
                total,
                min_score_gate,
                expected_loss_keep,
                expected_loss_delete,
                posterior_abandoned,
                calibration,
                fallback_active,
                uncertainty,
            ),
        );
        // A suspended category (its regret e-process alarmed) keeps its
        // evidence but does not delete until the suspension lapses.
        let category_suspended = self.suspended_categories.contains(&category_key);
        let action = if category_suspended && action == DecisionAction::Delete {
            DecisionAction::Review
        } else {
            action
        };
        // Withholding the floor does not hold a young candidate whose own
        // posterior clears it. The controller's urgency can be near 1 in a
        // Yellow pass, and the pressure multiplier's cap (3.0) saturates the
        // posterior at the pattern's confidence: one host deleted a
        // 2-hour-idle rch pool target at Yellow that way (posterior 0.93, no
        // floor), the same target it had deleted at 80 minutes idle that
        // morning. The level decides, so the wait caps the verdict itself at
        // Review.
        let maintenance_idle_held = maintenance_idle_wait && action == DecisionAction::Delete;
        let action = if maintenance_idle_held {
            DecisionAction::Review
        } else {
            action
        };
        // A veto like the others, but it may read the whole folder, so it is
        // asked only about one that would go now.
        if action == DecisionAction::Delete
            && let Some(reason) = named_scratch_activity_veto_reason(input)
        {
            return self.vetoed(input, reason);
        }

        let ledger = if self.emit_evidence_ledger {
            let mut ledger = build_ledger(
                factors,
                self.weights,
                posterior_abandoned,
                base_expected_loss_keep,
                base_expected_loss_delete,
                expected_loss_keep,
                expected_loss_delete,
                calibration,
                uncertainty,
                action,
                certainty,
                posterior_floor_applied.then_some(self.posterior_floor_definite),
            );
            if posterior_floor_withheld {
                let _ = write!(
                    ledger.summary,
                    "; posterior_floor_withheld=idle {}m below {}h in a Green/Yellow pass",
                    input.age.as_secs() / 60,
                    self.definite_floor_maintenance_idle.as_secs() / 3600
                );
            }
            if maintenance_idle_held {
                let _ = write!(
                    ledger.summary,
                    "; maintenance_idle_wait=Delete held: idle {}m below {}h in a Green/Yellow pass",
                    input.age.as_secs() / 60,
                    self.definite_floor_maintenance_idle.as_secs() / 3600
                );
            }
            // The veto let it pass although it is younger, see `too_young`.
            if input.age < self.min_file_age {
                let _ = write!(
                    ledger.summary,
                    "{TEMP_FAST_TRACK_NOTE}idle {}s instead of {}m in temp storage at {:?}",
                    input.age.as_secs(),
                    self.min_file_age.as_secs() / 60,
                    self.pass_level
                );
            }
            ledger
        } else {
            EvidenceLedger::default()
        };

        CandidacyScore {
            path: input.path.clone(),
            identity: None,
            total_score: total,
            factors,
            vetoed: false,
            veto_reason: None,
            classification: input.classification.clone(),
            size_bytes: input.size_bytes,
            age: input.age,
            decision: DecisionOutcome {
                action,
                posterior_abandoned,
                expected_loss_keep,
                expected_loss_delete,
                calibration_score: calibration,
                fallback_active,
                certainty,
                posterior_floor_applied,
                regret_calibration,
                category_suspended,
            },
            ledger,
        }
    }

    /// Score and rank many candidates.
    ///
    /// Tie-break is path lexicographic order to preserve determinism.
    #[must_use]
    pub fn score_batch(&self, candidates: &[CandidateInput], urgency: f64) -> Vec<CandidacyScore> {
        let mut scores = candidates
            .iter()
            .map(|candidate| self.score_candidate(candidate, urgency))
            .collect::<Vec<_>>();
        scores.sort_unstable_by(|left, right| {
            right
                .total_score
                .partial_cmp(&left.total_score)
                .unwrap_or(Ordering::Equal)
                .then_with(|| left.path.cmp(&right.path))
        });
        scores
    }

    #[allow(clippy::too_many_lines)]
    fn veto_reason(
        &self,
        input: &CandidateInput,
        urgency: f64,
        sacred_overlaps: &[SacredOverlap],
        source_container: bool,
    ) -> Option<Cow<'static, str>> {
        if has_git_component(&input.path) || (!source_container && input.signals.has_git) {
            return Some(Cow::Borrowed("path contains .git"));
        }
        if !source_container && input.signals.has_package_swift {
            return Some(Cow::Borrowed("contains Package.swift"));
        }
        if let Some(reason) = report_only_cleanup_rule_veto_reason(input) {
            return Some(reason);
        }
        if is_system_path(&input.path) {
            return Some(Cow::Borrowed("system path is never deletable"));
        }
        if is_cargo_registry_internal_path(&input.path) {
            return Some(Cow::Borrowed(
                "inside a cargo registry/git store: crate source, not build output",
            ));
        }
        if is_uv_cache_internal_path(&input.path) {
            return Some(Cow::Borrowed(
                "inside a uv cache entry: installed packages, managed by uv",
            ));
        }
        if within_protected_swiftpm_store(&input.path) {
            return Some(Cow::Borrowed(
                "inside SwiftPM dependency storage, outside the product directory",
            ));
        }
        let earlier_deletions = self
            .cache_redeletions
            .get(&input.path)
            .copied()
            .unwrap_or(0);
        if let Some(reason) = rch_target_veto_reason(&input.path, urgency, earlier_deletions) {
            return Some(reason);
        }
        if let Some(reason) = rch_go_veto_reason(&input.path, urgency, earlier_deletions) {
            return Some(reason);
        }
        if let Some(reason) =
            go_cache_redeletion_veto_reason(input, self.min_file_age, urgency, earlier_deletions)
        {
            return Some(reason);
        }
        // The executor refuses symlinks (removal would follow them out of the
        // tree) and unlinking one frees nothing, so a symlink nominated by
        // name (a pnpm-style `node_modules` link) was re-proposed and refused
        // every pass (ts2: 612 executor skips of five links in three days).
        if std::fs::symlink_metadata(&input.path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Some(Cow::Borrowed("symlink: removing it frees nothing"));
        }
        if !source_container
            && input.signals.has_cargo_toml
            && !input.signals.has_strong_signal()
            && !cleanup_rule_allows_embedded_manifest(&input.classification)
        {
            return Some(Cow::Borrowed(
                "contains Cargo.toml without build-artifact markers",
            ));
        }
        if is_ambiguous_target_name_without_cargo_markers(input) {
            return Some(Cow::Borrowed(
                "target-like name lacks Cargo build markers outside temporary storage",
            ));
        }
        if let Some(reason) = sacred_overlap_veto_reason(sacred_overlaps) {
            return Some(reason);
        }
        if let Some(reason) = cleanup_rule_veto_reason(input) {
            return Some(reason);
        }
        if input.excluded {
            return Some(Cow::Borrowed("matched user exclusion"));
        }
        if let Some(extension) = hard_refuse_bundle_extension(&input.path) {
            return Some(Cow::Owned(format!(
                "protected bundle/project extension .{extension}"
            )));
        }
        if self.too_young(input) {
            return Some(Cow::Owned(format!(
                "age {}s below minimum {}s",
                input.age.as_secs(),
                self.min_file_age.as_secs()
            )));
        }
        if let Some(reason) = input.active_references.safe_reclaim_reason() {
            return Some(reason);
        }
        if input.is_open {
            return Some(Cow::Borrowed("currently open by another process"));
        }
        // Last, so every more specific reason wins: the executor's two
        // source-tree refusals, applied at nomination. A candidate either
        // would fail is never deleted, but approving it cost a dispatch, a
        // re-dispatch from the index every pass and an "empty pass" back-off
        // (fmd: 902 refused plans an hour, hz1: 58 back-offs at Critical,
        // 2026-09-30). The executor keeps its own checks.
        if !source_container
            && crate::scanner::deletion::is_hardcoded_source_tree_given(
                &input.path,
                input.signals.has_strong_signal(),
            )
        {
            return Some(Cow::Borrowed(
                "inside a project source tree and not an obvious build-artifact name",
            ));
        }
        if !source_container
            && input.classification.category != ArtifactCategory::GoCache
            && crate::scanner::deletion::source_marker_within(&input.path, 4096)
        {
            return Some(Cow::Borrowed("contains source-code marker files"));
        }
        named_scratch_veto_reason(input)
            .or_else(|| node_modules_veto_reason(input))
            .or_else(|| build_output_veto_reason(input))
            .or_else(|| cargo_store_veto_reason(input))
    }

    fn vetoed(&self, input: &CandidateInput, reason: Cow<'static, str>) -> CandidacyScore {
        CandidacyScore {
            path: input.path.clone(),
            identity: None,
            total_score: 0.0,
            factors: ScoreFactors {
                location: 0.0,
                name: 0.0,
                age: 0.0,
                size: 0.0,
                structure: 0.0,
                pressure_multiplier: 1.0,
            },
            vetoed: true,
            veto_reason: Some(reason),
            classification: input.classification.clone(),
            size_bytes: input.size_bytes,
            age: input.age,
            decision: DecisionOutcome {
                action: DecisionAction::Keep,
                posterior_abandoned: 0.0,
                expected_loss_keep: 0.0,
                expected_loss_delete: self.false_positive_loss,
                calibration_score: 0.0,
                fallback_active: true,
                certainty: ArtifactCertainty::Unclear,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: if self.emit_evidence_ledger {
                    "hard veto applied".to_string()
                } else {
                    String::new()
                },
            },
        }
    }
}

/// Which kind of rch-managed remote `CARGO_TARGET_DIR` a path is, if any.
///
/// rch names every forwarded target dir `.rch-target-<worker>-<marker>-<key>`,
/// where the marker is one of `job` / `pid` (one build) or `pool` (the default:
/// a dir REUSED across every future job with the same build dimensions).
/// See `rch-common/src/stale_target_reap.rs` — `REAP_GLOBS` is exactly
/// `.rch-target-*-job-*`, `.rch-target-*-pid-*`, `.rch-target-*-pool-*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RchTargetKind {
    /// `-job-` / `-pid-`: scoped to a single dispatch.
    PerJob,
    /// `-pool-`: a long-lived warm cache shared by concurrent and future jobs.
    Pooled,
}

impl RchTargetKind {
    /// Idle time rch itself requires before reclaiming this kind of dir.
    ///
    /// Mirrors `rch-common::remediation_config`:
    /// `DEFAULT_POOLED_REAPER_IDLE_HOURS = 12` for per-job dirs and
    /// `DEFAULT_POOLED_REAPER_POOLED_IDLE_HOURS = 168` (7 days) for pooled ones.
    /// rch validates that the pooled floor is never set below 24h, because
    /// "pooled dirs are warm caches, not short-TTL targets".
    const fn required_idle(self) -> Duration {
        match self {
            Self::PerJob => Duration::from_hours(RCH_PER_JOB_IDLE_HOURS),
            Self::Pooled => Duration::from_hours(RCH_POOLED_IDLE_HOURS),
        }
    }

    /// Idle floor at this urgency: rch's own floor normally, and a short
    /// least-recently-used floor once urgency reaches `RCH_PRESSURE_URGENCY`.
    ///
    /// rch's floors optimize warm-cache reuse, not disk survival: a pool in
    /// daily use is never idle for 7 days, so pools grew without bound while
    /// the host filled (fleet audit 2026-09-24: 85-133 GB single pools, ~400
    /// GB fleet-wide, no reaper covering `/data/tmp/rch`). On a disk that
    /// pressured, a pool nobody has written for an hour is the cheapest large reclaim
    /// there is: the cost is one cold rebuild, against a full disk that fails
    /// every build. A pool written within the floor stays vetoed at every
    /// urgency, and the open-file and active-lease rails still apply.
    fn idle_floor(self, urgency: f64) -> Duration {
        if urgency < RCH_PRESSURE_URGENCY {
            return self.required_idle();
        }
        match self {
            Self::PerJob => Duration::from_mins(RCH_PRESSURE_PER_JOB_IDLE_MINUTES),
            Self::Pooled => Duration::from_mins(RCH_PRESSURE_POOLED_IDLE_MINUTES),
        }
    }

    /// [`Self::idle_floor`] after `earlier_deletions` sbh deletions of the
    /// same path within [`CACHE_REDELETION_MEMORY`]: the floor doubles per
    /// deletion, up to rch's own floor (bd-tz67).
    ///
    /// A path that keeps coming back is a warm cache in use. Deleting it
    /// again at the short floor buys a cold rebuild every cycle and frees
    /// nothing for long: hz3 deleted one frankenterm release pool three times
    /// in three days, each at about 1 h idle, and rch rebuilt it 20-29 minutes
    /// later every time. The repeat-deletion dampener cannot stop this,
    /// because it stands aside at Red and Critical, where 774 GB workers sit
    /// permanently.
    fn idle_floor_after(self, urgency: f64, earlier_deletions: u32) -> Duration {
        let floor = self.idle_floor(urgency);
        let factor = 1u32.checked_shl(earlier_deletions).unwrap_or(u32::MAX);
        floor
            .saturating_mul(factor)
            .min(self.required_idle())
            .max(floor)
    }

    const fn label(self) -> &'static str {
        match self {
            Self::PerJob => "per-job",
            Self::Pooled => "pooled",
        }
    }
}

/// Urgency at which rch target dirs switch from rch's warm-cache idle floors
/// to the short pressure floors.
///
/// With the default controller gains this is reached from roughly the middle
/// of Orange (about 12% free on a 1 TiB volume) and always at Red. It is
/// still stricter than the `rch-pool-janitor` the fleet already runs safely
/// (usage >= 80% and 60 minutes idle).
pub(crate) const RCH_PRESSURE_URGENCY: f64 = 0.7;

/// rch's own idle floor for a per-job target dir.
pub(crate) const RCH_PER_JOB_IDLE_HOURS: u64 = 12;

/// rch's own idle floor for a pooled (warm-cache) target dir.
pub(crate) const RCH_POOLED_IDLE_HOURS: u64 = 168;

/// Per-job idle floor once urgency reaches [`RCH_PRESSURE_URGENCY`].
pub(crate) const RCH_PRESSURE_PER_JOB_IDLE_MINUTES: u64 = 30;

/// Pooled idle floor once urgency reaches [`RCH_PRESSURE_URGENCY`].
pub(crate) const RCH_PRESSURE_POOLED_IDLE_MINUTES: u64 = 60;

/// How long sbh remembers deleting a warm cache when it sets that path's
/// idle floor: rch's own pooled floor, so a cache left alone that long
/// starts over with its first-deletion behavior.
pub const CACHE_REDELETION_MEMORY: Duration = Duration::from_hours(RCH_POOLED_IDLE_HOURS);

/// Whether a path's idle floor backs off per repeat deletion: an rch target
/// dir or anything in one, anything in a `.rch-go` dir, or a structurally
/// identified Go cache.
///
/// `GoCache` is produced by the classifier only for a cache's on-disk layout;
/// a cache-like name or the generic `CacheDir` category is not sufficient.
#[must_use]
pub fn is_warm_cache(path: &Path, category: ArtifactCategory) -> bool {
    rch_target_root(path).is_some()
        || rch_go_root(path).is_some()
        || category == ArtifactCategory::GoCache
}

/// Count sbh's recent deletions of each warm-cache path.
///
/// Read `(path, category, deleted at)` records within [`CACHE_REDELETION_MEMORY`]
/// of `now`; a record stamped after `now` counts too.
///
/// Other paths are ignored.
#[must_use]
pub fn cache_redeletion_counts<P: AsRef<Path>>(
    deletions: impl IntoIterator<Item = (P, ArtifactCategory, std::time::SystemTime)>,
    now: std::time::SystemTime,
) -> HashMap<PathBuf, u32> {
    let mut counts: HashMap<PathBuf, u32> = HashMap::new();
    for (path, category, deleted_at) in deletions {
        let path = path.as_ref();
        let recent = !now
            .duration_since(deleted_at)
            .is_ok_and(|age| age > CACHE_REDELETION_MEMORY);
        if recent && is_warm_cache(path, category) {
            let count = counts.entry(path.to_path_buf()).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    counts
}

/// The note a veto adds when earlier deletions raised the floor.
fn redeletion_note(earlier_deletions: u32, raised: bool) -> String {
    if !raised {
        return String::new();
    }
    let plural = if earlier_deletions == 1 { "" } else { "s" };
    format!(", raised by {earlier_deletions} earlier deletion{plural} of this path")
}

/// Classify a path as an rch-managed target dir by its basename.
///
/// Scope is deliberately exactly rch's `REAP_GLOBS` — the marker-bearing
/// `.rch-target-*-{job,pid,pool}-*` shapes. Bare `rch_target_*` / `target`
/// trees keep their existing scoring: rch reaps those too, but they have always
/// been safe, high-yield reclaims here and widening the contract to cover them
/// would freeze a lot of genuinely dead space.
#[must_use]
pub fn classify_rch_target(path: &Path) -> Option<RchTargetKind> {
    let name = path.file_name()?.to_str()?;
    // Only the dotted spelling is rch's own; `rch-target-` without the dot is
    // matched too because rch's globs tolerate it.
    let stem = name.strip_prefix('.')?;
    if !stem.starts_with("rch-target-") {
        return None;
    }
    if stem.contains("-pool-") {
        return Some(RchTargetKind::Pooled);
    }
    if stem.contains("-job-") || stem.contains("-pid-") {
        return Some(RchTargetKind::PerJob);
    }
    // A dotted rch target dir carrying a marker we don't know yet. Treat it as
    // rch-managed at the per-job floor rather than letting it fall through to
    // name/size scoring, which is exactly how a live pool dir got deleted.
    Some(RchTargetKind::PerJob)
}

/// The rch target dir that `path` is, or lies in.
fn rch_target_root(path: &Path) -> Option<(&Path, RchTargetKind)> {
    path.ancestors()
        .find_map(|dir| classify_rch_target(dir).map(|kind| (dir, kind)))
}

/// Runaway guard for the idle probe below — *not* a correctness knob.
///
/// rch's own test is `find <dir> -mmin -N -print -quit`: early-exit on the first
/// fresh entry, and a full traversal when the dir really is idle. We mirror that,
/// because proving "nothing here is fresh" genuinely requires visiting
/// everything. The cap only stops a pathological tree from stalling a scan; a
/// real cargo target dir is comfortably inside it.
///
/// Exceeding it yields [`TreeActivity::Unknown`], which vetoes: guessing
/// costs a cold rebuild of the whole crate graph. Under pressure the
/// budget is [`RCH_IDLE_PROBE_MAX_ENTRIES_UNDER_PRESSURE`], because the pools
/// that matter most then are the biggest ones (a 130 GB pool holds well over
/// 400k entries) and no rch reaper was found covering them on the fleet.
const RCH_IDLE_PROBE_MAX_ENTRIES: usize = 400_000;

/// Idle-probe budget once urgency reaches [`RCH_PRESSURE_URGENCY`].
pub(crate) const RCH_IDLE_PROBE_MAX_ENTRIES_UNDER_PRESSURE: usize = 2_000_000;

/// Outcome of asking "has anything in this tree been written recently?".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeActivity {
    /// Found a file modified within the window — the tree is in use.
    Active,
    /// Walked the whole tree; nothing was modified within the window.
    IdleThroughout,
    /// Could not decide (IO error, or the tree exceeded the probe budget).
    Unknown,
}

/// Whether anything under `root` was modified within `window`.
///
/// This is deliberately *recursive*. `EntryMetadata::effective_age_timestamp`
/// ages directories by birth time, which is right for ordinary build caches but
/// catastrophic for rch pool dirs: a pool dir created days ago and rebuilt into
/// continuously ever since still reports an age of days, so it scores as
/// maximally abandoned while a build is actively writing to it. rch's own
/// reaper instead asks whether the *tree* has seen file activity, and that is
/// the question we have to answer too.
fn rch_tree_activity(root: &Path, window: Duration, max_entries: usize) -> TreeActivity {
    tree_activity(root, window, max_entries, true)
}

/// [`rch_tree_activity`], which without `folders` looks only at files: a folder
/// also counts as modified when sbh itself removed something from it.
fn tree_activity(root: &Path, window: Duration, max_entries: usize, folders: bool) -> TreeActivity {
    let Some(cutoff) = std::time::SystemTime::now().checked_sub(window) else {
        return TreeActivity::Unknown;
    };
    let Ok(root_metadata) = std::fs::symlink_metadata(root) else {
        return TreeActivity::Unknown;
    };
    if !root_metadata.is_dir() {
        return TreeActivity::Unknown;
    }
    // Creating, removing or renaming a direct child can leave the root
    // as the only recent write in an otherwise old cache tree.
    match root_metadata.modified() {
        Ok(modified) if folders && modified > cutoff => return TreeActivity::Active,
        Ok(_) => {}
        Err(_) => return TreeActivity::Unknown,
    }
    let mut stack = vec![root.to_path_buf()];
    let mut seen = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            // Unreadable subtree: we cannot prove the dir is idle.
            return TreeActivity::Unknown;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return TreeActivity::Unknown;
            };
            seen += 1;
            if seen > max_entries {
                return TreeActivity::Unknown;
            }
            // Symlinks are not followed: only real files in this tree count as
            // activity, and following them could escape the tree entirely.
            let Ok(meta) = entry.metadata() else {
                return TreeActivity::Unknown;
            };
            if meta.is_symlink() {
                continue;
            }
            match meta.modified() {
                Ok(modified) if modified > cutoff && (folders || !meta.is_dir()) => {
                    return TreeActivity::Active;
                }
                Ok(_) => {}
                Err(_) => return TreeActivity::Unknown,
            }
            if meta.is_dir() {
                stack.push(entry.path());
            }
        }
    }
    TreeActivity::IdleThroughout
}

/// Hard-veto rch target dirs unless they are idle past the floor for this
/// urgency and this path's earlier deletions (see
/// [`RchTargetKind::idle_floor_after`]).
///
/// Deleting a live pool dir does not reclaim reusable space — it forces every
/// subsequent dispatch sharing those build dimensions to rebuild the whole
/// crate graph from cold, and can clip a build already in flight.
///
/// So does deleting a part of it, and the part's own age does not show it: a
/// build for another target reads `<pool>/debug`, its build scripts and macros,
/// and writes only below `<pool>/<triple>`. A part therefore waits until the
/// whole dir has been idle (bd-gut4: 465 parts in a week, some 12 minutes
/// after their last write).
fn rch_target_veto_reason(
    path: &Path,
    urgency: f64,
    earlier_deletions: u32,
) -> Option<Cow<'static, str>> {
    let (root, kind) = rch_target_root(path)?;
    let required = kind.idle_floor_after(urgency, earlier_deletions);
    let max_entries = if urgency < RCH_PRESSURE_URGENCY {
        RCH_IDLE_PROBE_MAX_ENTRIES
    } else {
        RCH_IDLE_PROBE_MAX_ENTRIES_UNDER_PRESSURE
    };
    // For a part only files count: once sbh has removed the first part, the
    // folder above it looks freshly used and would hold the next one back.
    match tree_activity(root, required, max_entries, root == path) {
        TreeActivity::IdleThroughout => None,
        TreeActivity::Active => Some(Cow::Owned(format!(
            "rch {} target dir has file activity within the {}m idle floor{}",
            kind.label(),
            required.as_secs() / 60,
            redeletion_note(earlier_deletions, required > kind.idle_floor(urgency))
        ))),
        TreeActivity::Unknown => Some(Cow::Owned(format!(
            "rch {} target dir idleness could not be established",
            kind.label()
        ))),
    }
}

/// The `.rch-go` dir holding `path` (the dir itself or anything inside it).
///
/// rch pins GOCACHE, GOMODCACHE and GOPATH of every job to
/// `<project>/.rch-go/{cache,mod,path}` on the worker (rch `transfer.rs`,
/// `managed_remote_env_value`), where `<project>` is the synced project root
/// that every later job of the same project reuses. That makes them warm
/// caches shared across jobs, like `.rch-target-*-pool-*`, not per-job output.
fn rch_go_root(path: &Path) -> Option<&Path> {
    path.ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == ".rch-go"))
}

/// Hard-veto rch's per-project Go caches while the project is in use, at the
/// pooled idle floors (bd-q0ms).
///
/// Their own age misjudges them: a module cache is written only when a module
/// is downloaded, and Go refreshes a build-cache entry's mtime at most hourly,
/// so both look idle while every job reads them. hz4 and hz2 deleted
/// `.rch-go/mod` at 0.8 h and 0.5 h of age and the project's next job fetched
/// it again 7 and 15 minutes later (regrets, 2026-10-31); each regret then
/// locked the whole GoCache category on that host for 30 days.
///
/// Activity is the project's: anything written in the whole `.rch-go` tree,
/// or in `<project>/.rch-tmp`, the TMPDIR rch forces on every job, whose own
/// mtime moves whenever a job's tool makes and removes a temp dir there.
fn rch_go_veto_reason(
    path: &Path,
    urgency: f64,
    earlier_deletions: u32,
) -> Option<Cow<'static, str>> {
    let go_root = rch_go_root(path)?;
    let kind = RchTargetKind::Pooled;
    let required = kind.idle_floor_after(urgency, earlier_deletions);
    let max_entries = if urgency < RCH_PRESSURE_URGENCY {
        RCH_IDLE_PROBE_MAX_ENTRIES
    } else {
        RCH_IDLE_PROBE_MAX_ENTRIES_UNDER_PRESSURE
    };
    let job_tmp = go_root.parent().map(|project| project.join(".rch-tmp"));
    let tmp_activity = job_tmp
        .as_deref()
        .map_or(TreeActivity::IdleThroughout, |tmp| {
            rch_job_tmp_activity(tmp, required, max_entries)
        });
    let activity = match tmp_activity {
        TreeActivity::Active => TreeActivity::Active,
        tmp => match (rch_tree_activity(go_root, required, max_entries), tmp) {
            (TreeActivity::Active, _) => TreeActivity::Active,
            (TreeActivity::Unknown, _) | (_, TreeActivity::Unknown) => TreeActivity::Unknown,
            _ => TreeActivity::IdleThroughout,
        },
    };
    match activity {
        TreeActivity::IdleThroughout => None,
        TreeActivity::Active => Some(Cow::Owned(format!(
            "rch project Go cache (pooled) has job activity within the {}m idle floor{}",
            required.as_secs() / 60,
            redeletion_note(earlier_deletions, required > kind.idle_floor(urgency))
        ))),
        TreeActivity::Unknown => Some(Cow::Borrowed(
            "rch project Go cache (pooled) idleness could not be established",
        )),
    }
}

/// A shared Go cache rebuilt after sbh deleted it is useful even when the
/// outcome window called that deletion clean (bd-tz67). Go refreshes build
/// cache mtimes at most hourly and does not refresh module files on reads.
/// Require progressively longer idleness of that exact tree before deleting
/// it again; an old root with a newly written descendant is still active.
///
/// First deletions keep their existing scoring and perform no extra probe.
/// Subsequent ones double the configured minimum age (at least the normal
/// 30-minute floor), up to the history window. A configured floor longer
/// than that window still wins. rch Go caches keep their project-wide probe
/// and their existing pooled floors instead.
fn go_cache_redeletion_veto_reason(
    input: &CandidateInput,
    min_file_age: Duration,
    urgency: f64,
    earlier_deletions: u32,
) -> Option<Cow<'static, str>> {
    if earlier_deletions == 0
        || input.classification.category != ArtifactCategory::GoCache
        || rch_target_root(&input.path).is_some()
        || rch_go_root(&input.path).is_some()
    {
        return None;
    }
    let base = min_file_age.max(Duration::from_mins(30));
    let factor = 1u32.checked_shl(earlier_deletions).unwrap_or(u32::MAX);
    let required = base
        .saturating_mul(factor)
        .min(CACHE_REDELETION_MEMORY)
        .max(base);
    let max_entries = if urgency < RCH_PRESSURE_URGENCY {
        RCH_IDLE_PROBE_MAX_ENTRIES
    } else {
        RCH_IDLE_PROBE_MAX_ENTRIES_UNDER_PRESSURE
    };
    let activity = if input.age < required {
        TreeActivity::Active
    } else {
        match std::fs::symlink_metadata(&input.path) {
            Ok(metadata) if metadata.is_dir() => match metadata.modified() {
                Ok(modified) if modified.elapsed().is_ok_and(|age| age >= required) => {
                    rch_tree_activity(&input.path, required, max_entries)
                }
                Ok(_) => TreeActivity::Active,
                Err(_) => TreeActivity::Unknown,
            },
            _ => TreeActivity::Unknown,
        }
    };
    match activity {
        TreeActivity::IdleThroughout => None,
        TreeActivity::Active => Some(Cow::Owned(format!(
            "Go cache has file activity within the {}m idle floor{}",
            required.as_secs() / 60,
            redeletion_note(earlier_deletions, required > min_file_age)
        ))),
        TreeActivity::Unknown => Some(Cow::Borrowed(
            "Go cache idleness could not be established after an earlier deletion",
        )),
    }
}

/// Activity of an rch job TMPDIR: its own mtime (a job's temp dirs come and
/// go, leaving only that) and anything still written inside it. A project
/// without one has no evidence either way, so it does not hold the cache.
fn rch_job_tmp_activity(tmp: &Path, window: Duration, max_entries: usize) -> TreeActivity {
    let meta = match std::fs::symlink_metadata(tmp) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return TreeActivity::IdleThroughout;
        }
        Err(_) => return TreeActivity::Unknown,
    };
    if !meta.is_dir() {
        return TreeActivity::IdleThroughout;
    }
    let Some(cutoff) = std::time::SystemTime::now().checked_sub(window) else {
        return TreeActivity::Unknown;
    };
    match meta.modified() {
        Ok(modified) if modified > cutoff => TreeActivity::Active,
        Ok(_) => rch_tree_activity(tmp, window, max_entries),
        Err(_) => TreeActivity::Unknown,
    }
}

fn cleanup_rule_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    let rule = cleanup_rule_for_classification(&input.classification)?;
    match rule.reclaim_command {
        ReclaimCommand::ReportOnly => {
            return Some(report_only_cleanup_rule_reason(rule));
        }
        ReclaimCommand::Refuse => {
            return Some(Cow::Owned(format!(
                "{} cleanup rule refuses reclaim",
                rule.name
            )));
        }
        ReclaimCommand::ThinLocalSnapshots => {
            return Some(Cow::Owned(format!(
                "{} requires platform snapshot tooling, not path deletion",
                rule.name
            )));
        }
        ReclaimCommand::RemoveTree
        | ReclaimCommand::RemoveMatchingFiles
        | ReclaimCommand::PromptBeforeRemove => {}
    }

    let minimum_age = rule.age_threshold.minimum_age;
    if input.age < minimum_age {
        return Some(Cow::Owned(format!(
            "{} age {}s below {}s",
            rule.name,
            input.age.as_secs(),
            minimum_age.as_secs()
        )));
    }
    None
}

fn report_only_cleanup_rule_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    let rule = cleanup_rule_for_classification(&input.classification)?;
    if rule.reclaim_command == ReclaimCommand::ReportOnly {
        return Some(report_only_cleanup_rule_reason(rule));
    }
    None
}

fn report_only_cleanup_rule_reason(rule: &CleanupRule) -> Cow<'static, str> {
    if rule.name == "spotlight-index-report" {
        Cow::Owned(format!(
            "{} cleanup rule is report-only; deleting the Spotlight index triggers a 1-4 hour rebuild and can cripple the machine",
            rule.name
        ))
    } else {
        Cow::Owned(format!("{} cleanup rule is report-only", rule.name))
    }
}

fn cleanup_rule_allows_embedded_manifest(classification: &ArtifactClassification) -> bool {
    cleanup_rule_for_classification(classification)
        .is_some_and(|rule| rule.name == "release-work-buildroot")
}

fn cleanup_rule_for_classification(
    classification: &ArtifactClassification,
) -> Option<&'static CleanupRule> {
    macos::cleanup_catalog::find_rule(classification.pattern_name.as_ref())
        .or_else(|| linux::cleanup_catalog::find_rule(classification.pattern_name.as_ref()))
}

fn sacred_overlap_veto_reason(overlaps: &[SacredOverlap]) -> Option<Cow<'static, str>> {
    let first = overlaps.first()?;
    let extra = overlaps.len().saturating_sub(1);
    let mut reason = format!("sacred path overlap: {}", first.summary());
    if extra > 0 {
        let _ = write!(reason, "; and {extra} more sacred overlap(s)");
    }
    Some(Cow::Owned(reason))
}

fn hard_refuse_bundle_extension(path: &Path) -> Option<&'static str> {
    path.ancestors().find_map(path_bundle_extension)
}

fn path_bundle_extension(path: &Path) -> Option<&'static str> {
    let extension = path.extension()?.to_string_lossy();
    HARD_REFUSE_BUNDLE_EXTENSIONS
        .iter()
        .copied()
        .find(|protected| extension.eq_ignore_ascii_case(protected))
}

fn factor_location(path: &Path) -> f64 {
    let raw = path.to_string_lossy();
    let text = if std::path::MAIN_SEPARATOR == '\\' {
        std::borrow::Cow::Owned(raw.replace('\\', "/"))
    } else {
        raw
    };

    if text.starts_with("/tmp")
        || text.starts_with("/private/tmp")
        || text.starts_with("/var/tmp")
        || text.starts_with("/data/tmp")
        || text.starts_with("/dev/shm")
        || crate::scanner::patterns::is_darwin_user_temp_path(path)
        // A browser makes each code-sign clone as a temporary directory.
        || crate::scanner::patterns::is_browser_code_sign_clone(path)
    {
        0.95
    } else if text.contains("/data/projects/") && text.contains("/.tmp_") {
        0.90
    } else if text.contains("/data/projects/") && text.contains("/.target") {
        0.85
    } else if text.contains("/data/projects/") && text.contains("/target") {
        0.80
    } else if text.contains("/Library/Developer/Xcode/DerivedData/") {
        0.90
    } else if is_macos_application_support_cache_path(&text) {
        0.82
    } else if text.contains("/.cache/") {
        0.60
    } else if text.contains("/projects/") {
        0.40
    } else if contains_ci(&text, "/documents/") {
        0.10
    } else if is_system_path(path) {
        0.0
    } else {
        0.30
    }
}

fn is_macos_application_support_cache_path(text: &str) -> bool {
    contains_ci(text, "/Library/Application Support/")
        && (contains_ci(text, "/Cache")
            || contains_ci(text, "/Code Cache")
            || contains_ci(text, "/GPUCache")
            || contains_ci(text, "/IndexedDB")
            || contains_ci(text, "/vm_bundles")
            || (contains_ci(text, "/Service Worker/") && contains_ci(text, "/CacheStorage")))
}

/// Idle hours before a folder goes for the name that `mktemp -d` or Rust's
/// tempfile (`.tmpAb12Cd`) gave it. The name says that a program made the folder,
/// not that anybody is done with it: on one host open tasks pointed to 17 of
/// them, idle for up to five days. A week is also what `check --agent-scratch`
/// calls idle (bd-jja6). `.tmpAb12Cd` used to go after half an hour: 23,000 in
/// two and a half days on 18 hosts, for 0.5% of the space sbh freed (bd-wrhq).
pub(crate) const MKTEMP_SCRATCH_IDLE_HOURS: u64 = 168;

/// Refuses a folder that only its temp name marks as scratch while it may still
/// be in use, and for good when somebody chose part of the name or when it holds
/// a report or a patch: agents keep whole reviews in such folders (bd-jja6).
fn named_scratch_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    if !is_known_only_by_temp_name(input) {
        return None;
    }
    if has_a_chosen_name(input) {
        return Some(Cow::Borrowed(
            "temp folder that somebody gave a name, with no build output in it",
        ));
    }
    if input.age < Duration::from_hours(MKTEMP_SCRATCH_IDLE_HOURS) {
        return Some(Cow::Owned(format!(
            "temp folder known only by its name: idle {}s, needs {MKTEMP_SCRATCH_IDLE_HOURS} h",
            input.age.as_secs()
        )));
    }
    crate::scanner::protection::holds_document(&input.path).then_some(Cow::Borrowed(
        "temp folder with a document or a patch in it",
    ))
}

fn is_known_only_by_temp_name(input: &CandidateInput) -> bool {
    matches!(
        input.classification.pattern_name.as_ref(),
        // The last two are what Python's tempfile makes, one time in 37, and
        // what people call `tmp-review`.
        "mktemp-scratch"
            | "dot-tmp"
            | "generic-tmp-prefix-underscore"
            | "generic-tmp-prefix-hyphen"
    ) && !input.signals.has_strong_signal()
}

/// `mktemp -d /tmp/review-1218.XXXXXXXX`: whoever wrote that wanted to find the
/// folder again. Of about 18,900 such folders idle for a week on 18 hosts, open
/// tasks pointed to 91, and to none of 9,200 that are called `tmp.AbC123xyz`.
/// sbh had deleted five more that open tasks cite. In five days, folders with a
/// chosen name had given 0.05% of the space it freed (bd-6rz6).
fn has_a_chosen_name(input: &CandidateInput) -> bool {
    input.classification.pattern_name == "mktemp-scratch"
        && input.path.file_stem().is_none_or(|stem| stem != "tmp")
}

/// The age of a candidate comes from a sample of three levels, and people work
/// further down. No limit on the entries: a folder too large to read would stay
/// for good, and the largest one seen (2.5 million, 56 GB) took 17 seconds.
fn named_scratch_activity_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    if !is_known_only_by_temp_name(input) {
        return None;
    }
    let idle = Duration::from_hours(MKTEMP_SCRATCH_IDLE_HOURS);
    (rch_tree_activity(&input.path, idle, usize::MAX) != TreeActivity::IdleThroughout).then(|| {
        Cow::Owned(format!(
            "temp folder known only by its name: written to within {MKTEMP_SCRATCH_IDLE_HOURS} h, or not readable throughout"
        ))
    })
}

/// What npm, yarn, pnpm, bun and deno leave at the top of a `node_modules` they
/// filled. bun writes nothing there when no package has an executable; such an
/// install stays.
const PACKAGE_MANAGER_MARKS: [&str; 8] = [
    ".bin",
    ".package-lock.json",
    ".yarn-integrity",
    ".yarn-state.yml",
    ".modules.yaml",
    ".pnpm",
    ".bun",
    ".deno",
];

/// Deleting a smaller `node_modules`, `dist` or `build` breaks a checkout and
/// frees nothing.
///
/// Most such `node_modules` hold only a workspace package's links into the
/// shared install: 17,600 of them gave 19 hosts 0.5 GB (bd-gb55), and 337 small
/// build outputs 0.04 GB (bd-cqku). A large one can be all links as well: bun and
/// pnpm fill it with hard links into their own cache (bd-psam).
pub const SMALLEST_REBUILDABLE_BYTES: u64 = 1024 * 1024;

fn is_tiny_tree(input: &CandidateInput) -> bool {
    use crate::scanner::walker::{OPAQUE_CANDIDATE_SIZE_FLOOR, frees_less_than};

    // A nomination not measured yet may show its top folder's files only, and
    // one that nobody measured to its end shows the floor.
    let measured = input.size_bytes >= SMALLEST_REBUILDABLE_BYTES
        && input.size_bytes != OPAQUE_CANDIDATE_SIZE_FLOOR;
    !measured
        && input
            .path
            .symlink_metadata()
            .is_ok_and(|meta| frees_less_than(&input.path, &meta, SMALLEST_REBUILDABLE_BYTES))
}

/// Idle days before a cargo download store goes, at every pressure. Cargo's own
/// cleanup waits one month for sources and three for downloads.
pub(crate) const CARGO_STORE_IDLE_DAYS: u64 = 7;

/// Refuses a cargo download store in use, or one too small to matter.
///
/// Builds only read a filled store, so its write times say nothing about its
/// use. Cargo notes the last use in `.global-cache`, at the top of its home;
/// older versions do not, and then the newest write has to do. Without the
/// limits the same 0.6 to 2.4 MB went and came back 17 times on one build
/// server (bd-3vib).
fn cargo_store_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    if !is_cargo_cache_store(&input.path) {
        return None;
    }
    let noted = input
        .path
        .ancestors()
        .nth(2)
        .and_then(|home| home.join(".global-cache").symlink_metadata().ok())
        .and_then(|meta| meta.modified().ok())
        .map(|used| used.elapsed().unwrap_or(Duration::ZERO));
    let unused = noted.unwrap_or(input.age);
    if unused < Duration::from_hours(CARGO_STORE_IDLE_DAYS * 24) {
        return Some(Cow::Owned(format!(
            "cargo download store: last used {}s ago, needs {CARGO_STORE_IDLE_DAYS} days",
            unused.as_secs()
        )));
    }
    is_tiny_tree(input).then_some(Cow::Borrowed(
        "cargo download store too small to be worth fetching again",
    ))
}

/// Refuses build output that must stay, or that is too small to matter.
fn build_output_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    if input.classification.category != ArtifactCategory::BuildOutput {
        return None;
    }
    build_output_keep_reason(&input.path, input.age).or_else(|| {
        (matches!(input.path.file_name()?.to_str(), Some("dist" | "build")) && is_tiny_tree(input))
            .then_some(Cow::Borrowed(
                "build output too small to be worth a broken checkout",
            ))
    })
}

/// Idle hours before a `.next` goes, at every pressure. A finished build may
/// wait for somebody to start its site, and no process shows that (bd-huis).
pub(crate) const NEXT_BUILD_IDLE_HOURS: u64 = 12;

/// Why build output stays, by what lies on the disk now: the executor asks
/// again right before it deletes. `idle` is what the scan found inside it.
///
/// An npm package that somebody unpacked looks like a project, with `dist`
/// beside a `package.json` that even names a build script. But its sources were
/// never published, so `dist` is all the code there is (bd-cqku). A site copied
/// to where it runs has its `.next` without the sources, too.
pub(crate) fn build_output_keep_reason(path: &Path, idle: Duration) -> Option<Cow<'static, str>> {
    let project = path.parent();
    match path.file_name()?.to_str()? {
        "dist" | "build" if project.is_none_or(holds_no_sources) => Some(Cow::Borrowed(
            "build output with nothing beside it to build it from",
        )),
        ".next" if !project.is_some_and(holds_next_sources) => Some(Cow::Borrowed(
            "Next.js build with no app or pages folder beside it to build it from",
        )),
        ".next" => {
            let idle = idle.min(next_build_idle(path));
            (idle < Duration::from_hours(NEXT_BUILD_IDLE_HOURS)).then(|| {
                Cow::Owned(format!(
                    "Next.js build: idle {}s, needs {NEXT_BUILD_IDLE_HOURS} h",
                    idle.as_secs()
                ))
            })
        }
        _ => None,
    }
}

/// Whether `project` has what `next build` makes a site from.
pub(crate) fn holds_next_sources(project: &Path) -> bool {
    ["app", "pages", "src/app", "src/pages"]
        .iter()
        .any(|folder| project.join(folder).is_dir())
}

/// How long nothing has come, gone or changed at the top of a `.next` and of
/// its project. A new build does all three, and a move into place keeps every
/// write time. Zero when it cannot be told.
fn next_build_idle(build: &Path) -> Duration {
    let entries: std::io::Result<Vec<PathBuf>> = std::fs::read_dir(build)
        .and_then(|entries| entries.map(|entry| entry.map(|e| e.path())).collect());
    let (Ok(entries), Some(project)) = (entries, build.parent()) else {
        return Duration::ZERO;
    };
    entries
        .iter()
        .map(PathBuf::as_path)
        .chain([build, project])
        .map(candidate_arrival_age)
        .min()
        .flatten()
        .unwrap_or(Duration::ZERO)
}

#[cfg(test)]
thread_local! {
    /// How far ahead the clock of [`candidate_arrival_age`] is: a test can
    /// backdate a write, but neither a birth nor a change.
    pub(crate) static HOURS_AHEAD: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How long ago a candidate's root came to be where it is: the newer of its
/// birth time and its status-change time. A copy is born when it is copied;
/// a tree moved into place keeps its birth time and mtime but gets a new
/// ctime; an extracted archive is born when it is extracted. Writes deep
/// inside a build tree change neither. A time in the future counts as now.
pub(crate) fn candidate_arrival_age(path: &Path) -> Option<Duration> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt as _;
        u64::try_from(metadata.ctime())
            .ok()
            .map(|secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
    };
    #[cfg(not(unix))]
    let changed = None;
    let arrived = [metadata.created().ok(), changed]
        .into_iter()
        .flatten()
        .max()?;
    let now = SystemTime::now();
    #[cfg(test)]
    let now = now + Duration::from_hours(HOURS_AHEAD.get());
    Some(now.duration_since(arrived).unwrap_or(Duration::ZERO))
}

/// Minutes without a write after which build output in temporary storage may go
/// at Orange and Red, sooner than `scanner.min_file_age_minutes`.
///
/// With 2, 41 of 215 cargo target folders of 50 MB or more were rebuilt within
/// half an hour, 19 of them within 200 seconds: sbh had hit somebody between
/// two build steps (bd-ldet).
pub const TEMP_FAST_TRACK_IDLE_MINUTES: u64 = 10;
/// The same at Critical, where disk safety comes first.
pub const TEMP_FAST_TRACK_CRITICAL_IDLE_MINUTES: u64 = 2;
/// Marks a verdict on a temp folder that did not have to reach the minimum age,
/// in the summary of its decision record.
pub const TEMP_FAST_TRACK_NOTE: &str = "; temp_fast_track=";

/// Whether a candidate idle for less than the minimum age may go all the same:
/// build output or scratch in temporary storage, on a disk at Orange or worse.
/// The executor's open-file check is the real safety net for a running build;
/// the minimum age is a second guard, too slow for a disk that is nearly full.
///
/// It shortens the wait for an old tree whose contents were recently touched,
/// not for a tree that has just arrived. JE's policy (bd-macg, 2026-10-14): a
/// candidate whose root arrived less than the minimum age ago has to wait. On
/// fmd a JE-approved copy of idle tmpfs scratch into /data/tmp was deleted five
/// minutes after the copy, and hz2 lost a 1.9 GB copied `node_modules` the same
/// way. `arrival` is asked last; an unknown arrival means waiting.
fn temp_fast_track_applies(
    idle: Duration,
    min_file_age: Duration,
    level: PressureLevel,
    path: &Path,
    classification: &ArtifactClassification,
    arrival: impl FnOnce() -> Option<Duration>,
) -> bool {
    let idle_minutes = match level {
        PressureLevel::Green | PressureLevel::Yellow => return false,
        PressureLevel::Orange | PressureLevel::Red => TEMP_FAST_TRACK_IDLE_MINUTES,
        PressureLevel::Critical => TEMP_FAST_TRACK_CRITICAL_IDLE_MINUTES,
    };
    // A cache proves "regenerable", not "abandoned". Fast-tracking one gave a
    // live cargo home's stores, minutes old and being compiled from, the
    // minimum age: first the CACHEDIR.TAG'd registry/ and git/ (bd-d1kt), then,
    // in a real-build proof on macOS, a default ~/.cargo's registry/src, 174 s
    // old, under the running build. `node_modules` and Python caches in temp
    // storage can belong to a running program. A whole cargo home classifies
    // as a temp directory, so it is left out by name.
    let category = matches!(
        classification.category,
        ArtifactCategory::RustTarget
            | ArtifactCategory::BuildOutput
            | ArtifactCategory::AgentWorkspace
            | ArtifactCategory::TempDir
    ) && !matches!(
        classification.pattern_name.as_ref(),
        "cargo-home-prefix" | "tmp-cargo-home" | "rch-cargo-home" | "dot-cargo-prefix"
    );
    category
        && idle >= Duration::from_mins(idle_minutes)
        && is_tmp_like_path(path)
        && arrival().is_some_and(|arrived| arrived >= min_file_age)
}

/// Whether a folder shows only what npm publishes around the built code:
/// manifests, lockfiles, licence and readme. Stops at the first other name.
fn holds_no_sources(folder: &Path) -> bool {
    std::fs::read_dir(folder).map_or(true, |entries| {
        entries.map_while(Result::ok).all(|entry| {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            matches!(
                name.as_str(),
                "package.json"
                    | "package-lock.json"
                    | "npm-shrinkwrap.json"
                    | "yarn.lock"
                    | "pnpm-lock.yaml"
                    | "bun.lock"
                    | "bun.lockb"
                    | "deno.json"
                    | "deno.lock"
                    | "node_modules"
                    | "dist"
                    | "build"
                    | ".npmignore"
                    | ".npmrc"
                    | ".git"
                    | ".sbh"
                    | ".ds_store"
            ) || matches!(
                name.split(['.', '-', '_']).next(),
                Some(
                    "license"
                        | "licence"
                        | "copying"
                        | "notice"
                        | "readme"
                        | "changelog"
                        | "changes"
                        | "history"
                        | "authors"
                        | "contributors"
                        | "contributing"
                        | "security"
                )
            )
        })
    })
}

/// Refuses a `node_modules` that is not the install of one project, or too
/// small to matter (bd-gb55).
///
/// Tests and comparisons bring their own, a few small files that no install
/// gives back: one host had 2,003 of them on the list at once, most in folders
/// that open tasks pointed to. And in a `global` folder bun, pnpm and yarn keep
/// the programs a user installed: root lost `codex`, `vercel` and `wrangler` on
/// eight servers.
fn node_modules_veto_reason(input: &CandidateInput) -> Option<Cow<'static, str>> {
    if input.classification.category != ArtifactCategory::NodeModules {
        return None;
    }
    let path = input.path.to_string_lossy();
    let reason = if !is_volatile_temp_path(&input.path)
        && ["/install/global/", "/pnpm/global/", "/yarn/global/"]
            .iter()
            .any(|programs| path.contains(programs))
    {
        "node_modules of programs that a user installed"
    } else if crate::scanner::patterns::installed_package_content(&input.path) {
        "node_modules inside an installed or cached package is part of it"
    } else if !PACKAGE_MANAGER_MARKS
        .iter()
        .any(|mark| input.path.join(mark).symlink_metadata().is_ok())
    {
        "node_modules without a package manager's files, perhaps made by hand"
    } else if is_tiny_tree(input) {
        "node_modules too small to be worth a broken checkout"
    } else {
        return None;
    };
    Some(Cow::Borrowed(reason))
}

fn is_ambiguous_target_name_without_cargo_markers(input: &CandidateInput) -> bool {
    input.classification.category == ArtifactCategory::RustTarget
        && is_generic_target_pattern(input.classification.pattern_name.as_ref())
        && !input.signals.has_strong_signal()
        && !is_volatile_temp_path(&input.path)
}

fn is_generic_target_pattern(pattern_name: &str) -> bool {
    matches!(
        pattern_name,
        "target-prefix" | "target-underscore-prefix" | "target-suffix" | "underscore-target-suffix"
    )
}

/// Whether `path` lies under a volatile temp root.
///
/// Inside one, every recognized artifact is `definite` and the location
/// factor is at its maximum; test fixtures that need an `unclear` verdict
/// must live elsewhere.
#[must_use]
pub fn is_volatile_temp_path(path: &Path) -> bool {
    path.starts_with("/tmp")
        || path.starts_with("/private/tmp")
        || path.starts_with("/var/tmp")
        || path.starts_with("/data/tmp")
        || path.starts_with("/dev/shm")
        || crate::scanner::patterns::is_darwin_user_temp_path(path)
}

fn factor_name(path: &Path, classification: &ArtifactClassification) -> f64 {
    let name = path
        .file_name()
        .map_or_else(|| Cow::Borrowed(""), |value| value.to_string_lossy());
    let mut score = classification.combined_confidence;
    if name.contains("tmp") || name.contains("temp") || name.contains("cache") {
        score += 0.10;
    }
    if classification.category == ArtifactCategory::RustTarget {
        score += 0.15;
    }
    if contains_ci(&name, "backup") || contains_ci(&name, "save") || contains_ci(&name, "important")
    {
        score -= 0.30;
    }
    score.clamp(0.0, 1.0)
}

fn factor_age(age: Duration) -> f64 {
    let hours = age.as_secs_f64() / 3600.0;
    if hours < 0.5 {
        0.0
    } else if hours < 2.0 {
        0.20
    } else if hours < 4.0 {
        0.70
    } else {
        // Monotonically caps at 1.0 — older artifacts are always at least as
        // likely to be abandoned as younger ones. The previous curve dropped
        // back to 0.25 for 30+ day artifacts, which is backwards.
        1.0
    }
}

fn factor_size(size_bytes: u64) -> f64 {
    const MIB: u64 = 1_048_576;
    const GIB: u64 = 1_073_741_824;
    if size_bytes < MIB {
        0.05
    } else if size_bytes < 10 * MIB {
        0.20
    } else if size_bytes < 100 * MIB {
        0.40
    } else if size_bytes < GIB {
        0.70
    } else if size_bytes < 10 * GIB {
        1.0
    } else if size_bytes < 50 * GIB {
        0.90
    } else {
        0.75
    }
}

fn factor_structure(signals: StructuralSignals) -> f64 {
    if signals.has_git || signals.has_package_swift {
        return 0.0;
    }
    // A validated CACHEDIR.TAG root marker is a definitive regenerable-cache
    // signal, independent of the directory's name or nested cargo markers.
    if signals.regenerable_cache_tag() {
        return 0.95;
    }
    if signals.has_fingerprint || signals.has_incremental {
        return 0.95;
    }
    if signals.has_deps && signals.has_build {
        return 0.85;
    }
    if signals.has_cargo_toml {
        return 0.05;
    }
    if signals.mostly_object_files {
        return 0.90;
    }
    0.40
}

fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    let label = if count == 1 { singular } else { plural };
    format!("{count} {label}")
}

fn pressure_multiplier(urgency: f64) -> f64 {
    // Piecewise linear function that scales the score based on system urgency.
    // - Low urgency (0.0 - 0.3): Gentle scaling (1.0x to 1.3x).
    // - Medium urgency (0.3 - 0.5): Moderate increase (1.3x to 1.5x).
    // - High urgency (0.5 - 0.8): Aggressive ramp (1.5x to 2.0x).
    // - Critical urgency (> 0.8): Panic mode (2.0x to 3.0x), pushing marginal candidates over the threshold.
    let u = urgency.clamp(0.0, 1.0);
    if u <= 0.3 {
        1.0 + u
    } else if u <= 0.5 {
        (u - 0.3).mul_add(1.0, 1.3)
    } else if u <= 0.8 {
        (u - 0.5).mul_add(0.5 / 0.3, 1.5)
    } else {
        (u - 0.8).mul_add(5.0, 2.0)
    }
}

/// The urgency that produced a recorded `pressure_multiplier`: the exact
/// inverse of [`pressure_multiplier`] on its piecewise-linear segments, so a
/// replay can score with the pressure the original decision saw.
#[must_use]
pub fn urgency_for_pressure_multiplier(multiplier: f64) -> f64 {
    let m = multiplier.clamp(1.0, 3.0);
    let urgency = if m <= 1.3 {
        m - 1.0
    } else if m <= 1.5 {
        0.3 + (m - 1.3)
    } else if m <= 2.0 {
        (m - 1.5).mul_add(0.3 / 0.5, 0.5)
    } else {
        (m - 2.0).mul_add(0.2, 0.8)
    };
    urgency.clamp(0.0, 1.0)
}

fn posterior_from_score(total_score: f64, confidence: f64) -> f64 {
    // Converts the raw score into a probability (0.0 to 1.0) using a sigmoid function.
    // - `total_score / 1.5`: Normalizes the score (typically 0-3) to a 0-2 range, clamped to 0-1.
    // - `3.5`: Steepness of the sigmoid.
    // - `2.0 * (confidence - 0.5)`: Shifts the curve based on pattern confidence. High confidence
    //   shifts the curve left (higher probability for lower scores).
    let scaled_score = (total_score / 1.5).clamp(0.0, 1.0);
    let logit = 3.5f64.mul_add(scaled_score - 0.5, 2.0 * (confidence - 0.5));
    1.0 / (1.0 + (-logit).exp())
}

fn calibration_score(classification_confidence: f64, factors: ScoreFactors) -> f64 {
    // Heuristic for how "calibrated" the score is.
    // - Primary driver is classification confidence (0.75 weight).
    // - Secondary driver is the consistency between location and structure (0.25 weight).
    //   If location implies safety but structure implies artifact (or vice versa),
    //   calibration drops, increasing uncertainty.
    let spread = (factors.location - factors.structure).abs();
    0.75f64
        .mul_add(classification_confidence, 0.25 * (1.0 - spread))
        .clamp(0.0, 1.0)
}

fn uncertainty_adjusted_losses(
    base_keep_loss: f64,
    base_delete_loss: f64,
    posterior_abandoned: f64,
    calibration: f64,
    uncertainty: f64,
) -> (f64, f64) {
    let posterior = posterior_abandoned.clamp(0.0, 1.0);
    let calibration_penalty = 1.0 - calibration.clamp(0.0, 1.0);
    let uncertainty = uncertainty.clamp(0.0, 1.0);

    let uncertainty_discount = 0.5f64.mul_add(-uncertainty, 1.0);
    let keep_multiplier = (posterior * uncertainty_discount).mul_add(0.80, 1.0);
    let delete_slope = 0.90f64.mul_add(calibration_penalty, 0.90).max(0.90);
    let delete_multiplier = uncertainty.mul_add(delete_slope, 1.0);

    (
        base_keep_loss * keep_multiplier,
        base_delete_loss * delete_multiplier,
    )
}

#[allow(clippy::too_many_arguments)]
fn decide_action(
    total_score: f64,
    min_score: f64,
    keep_loss: f64,
    delete_loss: f64,
    posterior_abandoned: f64,
    calibration: f64,
    fallback_active: bool,
    uncertainty: f64,
) -> DecisionAction {
    if total_score < min_score || fallback_active {
        return DecisionAction::Keep;
    }
    let decision_margin = (keep_loss - delete_loss).abs();
    let review_band = (1.0 - calibration).mul_add(2.0, 5.0f64.mul_add(uncertainty, 1.0));
    if decision_margin <= review_band {
        DecisionAction::Review
    } else if delete_loss < keep_loss {
        let min_delete_posterior =
            (1.0 - calibration.clamp(0.0, 1.0)).mul_add(0.20, 0.20f64.mul_add(uncertainty, 0.60));
        let delete_advantage = delete_advantage_ratio(keep_loss, delete_loss);
        let required_advantage = min_delete_advantage(calibration, uncertainty);
        if posterior_abandoned >= min_delete_posterior.clamp(0.60, 0.95)
            && delete_advantage >= required_advantage
        {
            DecisionAction::Delete
        } else {
            DecisionAction::Review
        }
    } else {
        DecisionAction::Keep
    }
}

fn manual_review_override(
    classification: &ArtifactClassification,
    action: DecisionAction,
) -> DecisionAction {
    if action == DecisionAction::Delete
        && cleanup_rule_for_classification(classification).is_some_and(|rule| {
            rule.reclaim_command == ReclaimCommand::PromptBeforeRemove
                && rule.confidence != CleanupConfidence::Definite
        })
    {
        DecisionAction::Review
    } else {
        action
    }
}

fn delete_advantage_ratio(keep_loss: f64, delete_loss: f64) -> f64 {
    let safe_keep = keep_loss.max(0.0);
    let safe_delete = delete_loss.max(0.0);
    if safe_delete <= f64::EPSILON {
        // Cap at a large finite value to avoid f64::INFINITY flowing into
        // JSON serialization (where "inf" is not valid JSON).
        1e6
    } else {
        safe_keep / safe_delete
    }
}

fn min_delete_advantage(calibration: f64, uncertainty: f64) -> f64 {
    let calibration_penalty = 1.0 - calibration.clamp(0.0, 1.0);
    uncertainty
        .mul_add(1.6, calibration_penalty.mul_add(0.9, 1.2))
        .clamp(1.2, 4.0)
}

fn epistemic_uncertainty(posterior_abandoned: f64, calibration: f64) -> f64 {
    // Calculates uncertainty based on the entropy of the posterior probability and the calibration score.
    // - `entropy`: Measures how "unsure" the probability is (max at p=0.5).
    // - `calibration_penalty`: Adds uncertainty if the model is known to be poorly calibrated.
    // - Mix: 65% entropy, 35% calibration penalty.
    let p = posterior_abandoned.clamp(1e-6, 1.0 - 1e-6);
    let entropy = -(1.0 - p).mul_add((1.0 - p).ln(), p * p.ln()) / std::f64::consts::LN_2;
    let calibration_penalty = 1.0 - calibration.clamp(0.0, 1.0);
    0.65f64
        .mul_add(entropy, 0.35 * calibration_penalty)
        .clamp(0.0, 1.0)
}

#[allow(clippy::too_many_arguments)]
fn build_ledger(
    factors: ScoreFactors,
    weights: ScoringWeights,
    posterior_abandoned: f64,
    base_expected_loss_keep: f64,
    base_expected_loss_delete: f64,
    expected_loss_keep: f64,
    expected_loss_delete: f64,
    calibration: f64,
    uncertainty: f64,
    action: DecisionAction,
    certainty: ArtifactCertainty,
    posterior_floor: Option<f64>,
) -> EvidenceLedger {
    let terms = vec![
        EvidenceTerm {
            name: "certainty",
            weight: 1.0,
            value: f64::from(certainty.rank()),
            contribution: f64::from(certainty.rank()),
        },
        EvidenceTerm {
            name: "posterior_floor_definite",
            weight: 1.0,
            value: posterior_floor.unwrap_or(0.0),
            contribution: posterior_floor.unwrap_or(0.0),
        },
        EvidenceTerm {
            name: "location",
            weight: weights.location,
            value: factors.location,
            contribution: weights.location * factors.location,
        },
        EvidenceTerm {
            name: "name",
            weight: weights.name,
            value: factors.name,
            contribution: weights.name * factors.name,
        },
        EvidenceTerm {
            name: "age",
            weight: weights.age,
            value: factors.age,
            contribution: weights.age * factors.age,
        },
        EvidenceTerm {
            name: "size",
            weight: weights.size,
            value: factors.size,
            contribution: weights.size * factors.size,
        },
        EvidenceTerm {
            name: "structure",
            weight: weights.structure,
            value: factors.structure,
            contribution: weights.structure * factors.structure,
        },
        EvidenceTerm {
            name: "pressure_multiplier",
            weight: 1.0,
            value: factors.pressure_multiplier,
            contribution: factors.pressure_multiplier,
        },
        EvidenceTerm {
            name: "calibration",
            weight: 1.0,
            value: calibration,
            contribution: calibration,
        },
        EvidenceTerm {
            name: "uncertainty",
            weight: 1.0,
            value: uncertainty,
            contribution: uncertainty,
        },
        EvidenceTerm {
            name: "delete_advantage_ratio",
            weight: 1.0,
            value: delete_advantage_ratio(expected_loss_keep, expected_loss_delete),
            contribution: delete_advantage_ratio(expected_loss_keep, expected_loss_delete),
        },
        EvidenceTerm {
            name: "required_delete_advantage",
            weight: 1.0,
            value: min_delete_advantage(calibration, uncertainty),
            contribution: min_delete_advantage(calibration, uncertainty),
        },
    ];
    let decision_margin = expected_loss_keep - expected_loss_delete;
    let delete_advantage = delete_advantage_ratio(expected_loss_keep, expected_loss_delete);
    let required_delete_advantage = min_delete_advantage(calibration, uncertainty);
    let summary = format!(
        "posterior_abandoned={posterior_abandoned:.3}; keep_loss={expected_loss_keep:.2}; \
delete_loss={expected_loss_delete:.2}; base_keep_loss={base_expected_loss_keep:.2}; \
base_delete_loss={base_expected_loss_delete:.2}; loss_margin={decision_margin:.2}; \
uncertainty={uncertainty:.3}; calibration={calibration:.3}; delete_advantage={delete_advantage:.2}; \
required_delete_advantage={required_delete_advantage:.2}; certainty={certainty}; \
posterior_floor_applied={}; action={action:?}",
        posterior_floor.is_some()
    );
    EvidenceLedger { terms, summary }
}

/// ASCII case-insensitive substring search (zero-allocation).
fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

fn has_git_component(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(name) => name == ".git",
        _ => false,
    })
}

fn is_system_path(path: &Path) -> bool {
    // Check exact root first (never delete `/` itself).
    if path == Path::new("/") {
        return true;
    }

    // Explicitly allow specific subdirectories that would otherwise be caught
    // by parent protections.
    // Note: We must NOT allow the root itself (e.g. /var/tmp) to be deleted.
    if (path.starts_with("/var/tmp") && path != Path::new("/var/tmp"))
        || (path.starts_with("/var/folders") && path != Path::new("/var/folders"))
        || (path.starts_with("/dev/shm") && path != Path::new("/dev/shm"))
    {
        return false;
    }

    // Backstop carve-out (defense-in-depth): a proven regenerable build
    // artifact stranded directly under a worker's `/root` (e.g. a 241 GB
    // `/root/cass-ft-target` cargo target that filled the disk) must be
    // reclaimable when pressure demands it. We lift the `/root` veto ONLY for a
    // candidate whose OWN basename is an obvious build artifact (see
    // `is_obvious_build_artifact_basename`); `/root` itself and every other
    // path under it — credentials, toolchains, config — stay vetoed here.
    //
    // Sensitive root dirs (`.ssh`, `.gnupg`, `.rustup`, `.cargo`, `.config`,
    // `.local`) are ADDITIONALLY hard-guarded by absolute entries in the sacred
    // catalog, so even an artifact-named path *inside* one of them (e.g.
    // `/root/.ssh/foo-target`) is still refused by the sacred-overlap veto that
    // runs after this check. `/home` is intentionally NOT covered here (see the
    // omission below) — `/home/*/projects` protection is enforced by the
    // `is_hardcoded_source_tree` deletion preflight, WITH its own artifact
    // carve-out, and must not be turned into a blanket veto that would break
    // legitimate `target/` cleanup under user project trees.
    if path.starts_with("/root")
        && path != Path::new("/root")
        && is_obvious_build_artifact_basename(path)
    {
        return false;
    }

    // Check prefixes for protected system directories.
    [
        Path::new("/bin"),
        Path::new("/boot"),
        Path::new("/dev"),
        Path::new("/etc"),
        // /home is intentionally omitted to allow cleaning user artifacts
        Path::new("/lib"),
        Path::new("/lib64"),
        Path::new("/opt"),
        Path::new("/proc"),
        Path::new("/root"),
        Path::new("/run"),
        Path::new("/sbin"),
        Path::new("/snap"),
        Path::new("/sys"),
        Path::new("/usr"),
        Path::new("/var"),
    ]
    .iter()
    .any(|root| path == *root || path.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveReferenceSummary, ArtifactCertainty, CandidateInput, DecisionAction,
        HARD_REFUSE_BUNDLE_EXTENSIONS, HOURS_AHEAD, PACKAGE_MANAGER_MARKS,
        SMALLEST_REBUILDABLE_BYTES, ScoringEngine, classify_certainty, is_system_path,
    };
    use crate::core::config::ScoringConfig;
    use crate::platform::types::SacredPathSource;
    use crate::scanner::patterns::{ArtifactCategory, ArtifactClassification, StructuralSignals};
    use crate::scanner::protection::{SacredOverlap, SacredOverlapKind};
    use std::borrow::Cow;
    use std::collections::{HashMap, HashSet};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn default_engine() -> ScoringEngine {
        ScoringEngine::from_config(&ScoringConfig::default(), 30)
    }

    mod rch_contract {
        use super::super::{RchTargetKind, classify_rch_target, rch_target_veto_reason};
        use super::{
            ActiveReferenceSummary, ArtifactCategory, CandidateInput, DecisionAction, Duration,
            StructuralSignals, classification, default_engine,
        };
        use std::path::{Path, PathBuf};

        #[test]
        fn pooled_and_per_job_markers_are_classified() {
            for (name, want) in [
                (
                    ".rch-target-hz1-pool-e8298f7544a4b8493a8270f7ccf03bb3",
                    RchTargetKind::Pooled,
                ),
                (".rch-target-ovh-b-pool-75509f", RchTargetKind::Pooled),
                (
                    ".rch-target-vmi1264463-job-17-1787-3",
                    RchTargetKind::PerJob,
                ),
                (".rch-target-hz2-pid-2589722-0", RchTargetKind::PerJob),
            ] {
                let got = classify_rch_target(&PathBuf::from("/data/projects/p").join(name));
                assert_eq!(got, Some(want), "{name}");
            }
        }

        #[test]
        fn unrecognised_rch_marker_still_counts_as_rch_managed() {
            // A future rch naming we don't know must not fall through to
            // name/size scoring — that is exactly how the incident happened.
            let got = classify_rch_target(Path::new("/data/projects/p/.rch-target-hz1-future-x"));
            assert_eq!(got, Some(RchTargetKind::PerJob));
        }

        #[test]
        fn non_rch_paths_keep_their_existing_scoring() {
            // Notably `rch_target_*`: rch reaps those too, but they have always
            // been safe high-yield reclaims here, so the strict contract must
            // not swallow them and freeze dead space.
            for name in [
                "target",
                "rch_target_oxrc",
                "rch-target-hz1-pool-abc", // undotted: not rch's own spelling
                ".rch-tmp",
                "cargo-target",
                ".venv",
            ] {
                assert_eq!(
                    classify_rch_target(&PathBuf::from("/data/tmp").join(name)),
                    None,
                    "{name}"
                );
            }
        }

        #[test]
        fn pooled_floor_is_seven_days_and_per_job_is_twelve_hours() {
            // These mirror rch-common::remediation_config. If rch changes them,
            // this test should fail loudly rather than sbh silently drifting.
            assert_eq!(
                RchTargetKind::Pooled.required_idle(),
                Duration::from_hours(168)
            );
            assert_eq!(
                RchTargetKind::PerJob.required_idle(),
                Duration::from_hours(12)
            );
        }

        /// The hz1 incident: an 18.9 GB pool dir with a build actively writing
        /// into it was scored `age=0.2 name=1.0 size=0.9` and deleted, because
        /// directory age came from birth time rather than tree activity.
        #[test]
        fn active_pool_dir_is_vetoed_even_though_it_scores_high() {
            let tmp = tempfile::tempdir().unwrap();
            let pool = tmp
                .path()
                .join(".rch-target-hz1-pool-e8298f7544a4b8493a8270f7ccf03bb3");
            std::fs::create_dir_all(pool.join("debug/deps")).unwrap();
            age_tree(&pool, Duration::from_hours(200));
            // A fresh artifact deep in the tree — exactly what cargo leaves
            // behind mid-build, and what a top-level mtime/birth-time check misses.
            std::fs::write(pool.join("debug/deps/libfoo.rlib"), b"x").unwrap();

            for urgency in [0.0, 1.0] {
                assert!(
                    rch_target_veto_reason(&pool, urgency, 0).is_some(),
                    "active pool dir must be vetoed at urgency {urgency}"
                );
            }

            let engine = default_engine();
            let score = engine.score_candidate(
                &CandidateInput {
                    path: pool,
                    size_bytes: 18_876_190_720,
                    // Birth-time age (3 days), as the walker would have reported it.
                    age: Duration::from_hours(72),
                    classification: classification(0.92, ArtifactCategory::RustTarget),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                // Red-pressure urgency, which is when the incident happened.
                1.0,
            );
            assert!(
                score.vetoed,
                "expected veto, got score {}",
                score.total_score
            );
            assert_eq!(score.decision.action, DecisionAction::Keep);
            assert!(
                score
                    .veto_reason
                    .as_deref()
                    .is_some_and(|r| r.contains("rch pooled")),
                "unexpected reason: {:?}",
                score.veto_reason
            );
        }

        #[test]
        fn genuinely_idle_pool_dir_is_still_reclaimable() {
            // The fix must not make pool dirs immortal: rch reaps them after
            // 168h idle and so must sbh, or disk pressure never resolves.
            let tmp = tempfile::tempdir().unwrap();
            let pool = tmp.path().join(".rch-target-hz1-pool-deadbeef");
            std::fs::create_dir_all(pool.join("debug")).unwrap();
            let stale = pool.join("debug/old.rlib");
            std::fs::write(&stale, b"x").unwrap();

            let long_ago = std::time::SystemTime::now() - Duration::from_hours(200);
            let ft = filetime::FileTime::from_system_time(long_ago);
            filetime::set_file_mtime(&stale, ft).unwrap();
            filetime::set_file_mtime(pool.join("debug"), ft).unwrap();
            filetime::set_file_mtime(&pool, ft).unwrap();

            assert!(
                rch_target_veto_reason(&pool, 0.0, 0).is_none(),
                "a pool dir idle beyond rch's floor must remain reclaimable"
            );
        }

        /// At pressure urgency a pool nobody has written for longer than the
        /// short floor becomes reclaimable; below it the same pool keeps
        /// rch's 168h warm-cache floor; a pool written inside the short floor
        /// stays vetoed even at maximum urgency.
        #[test]
        fn pressure_shortens_the_pool_idle_floor_but_never_to_active_pools() {
            let tmp = tempfile::tempdir().unwrap();
            let set_age = |pool: &Path, age: Duration| {
                let stamp =
                    filetime::FileTime::from_system_time(std::time::SystemTime::now() - age);
                filetime::set_file_mtime(pool.join("debug/old.rlib"), stamp).unwrap();
                filetime::set_file_mtime(pool.join("debug"), stamp).unwrap();
                filetime::set_file_mtime(pool, stamp).unwrap();
            };
            let make = |name: &str, age: Duration| {
                let pool = tmp.path().join(name);
                std::fs::create_dir_all(pool.join("debug")).unwrap();
                std::fs::write(pool.join("debug/old.rlib"), b"x").unwrap();
                set_age(&pool, age);
                pool
            };

            // Idle two hours: past the 1h pressure floor, inside rch's 168h.
            let idle = make(".rch-target-hz1-pool-idle2h", Duration::from_hours(2));
            assert!(
                rch_target_veto_reason(&idle, 0.5, 0).is_some(),
                "below pressure urgency keeps 168h"
            );
            assert!(
                rch_target_veto_reason(&idle, 0.7, 0).is_none(),
                "pressure urgency uses 1h"
            );
            assert!(
                rch_target_veto_reason(&idle, 1.0, 0).is_none(),
                "maximum urgency uses 1h"
            );

            // Written 10 minutes ago: in use, whatever the pressure.
            let busy = make(".rch-target-hz1-pool-busy", Duration::from_mins(10));
            assert!(rch_target_veto_reason(&busy, 1.0, 0).is_some());

            // Per-job dirs: 30 minutes under pressure, 12h otherwise.
            let job = make(".rch-target-hz1-job-7-1-1", Duration::from_mins(45));
            assert!(rch_target_veto_reason(&job, 0.0, 0).is_some());
            assert!(rch_target_veto_reason(&job, 0.9, 0).is_none());
        }

        /// bd-gut4: yto deleted `<pool>/debug` ten minutes after a build that
        /// had written only below `<pool>/<triple>`; the next one had to
        /// compile it all again.
        #[test]
        fn a_part_of_an_rch_dir_waits_until_the_whole_dir_is_idle() {
            let tmp = tempfile::tempdir().unwrap();
            for (name, label, just_idle) in [
                (".rch-target-yto-pool-e4d2", "rch pooled", 90),
                (".rch-target-yto-job-7-1-1", "rch per-job", 45),
            ] {
                let root = tmp.path().join(name);
                let host = root.join("debug");
                let target = root.join("x86_64-unknown-linux-gnu/debug");
                for profile in [&host, &target] {
                    std::fs::create_dir_all(profile.join("deps")).unwrap();
                    std::fs::write(profile.join("deps/libfoo.rlib"), b"x").unwrap();
                }
                age_tree(&root, Duration::from_hours(200));
                for part in [&host, &target, &host.join("deps")] {
                    assert!(rch_target_veto_reason(part, 0.0, 0).is_none(), "{part:?}");
                }

                age_tree(&target, Duration::from_mins(12));
                for urgency in [0.0, 1.0] {
                    let score = default_engine().score_candidate(
                        &CandidateInput {
                            path: host.clone(),
                            size_bytes: 1_182_420_992,
                            age: Duration::from_hours(200),
                            classification: classification(0.95, ArtifactCategory::RustTarget),
                            signals: StructuralSignals::default(),
                            active_references: ActiveReferenceSummary::default(),
                            is_open: false,
                            excluded: false,
                        },
                        urgency,
                    );
                    let reason = score.veto_reason.as_deref().unwrap_or_default();
                    assert!(score.vetoed && reason.contains(label), "{reason:?}");
                }

                age_tree(&target, Duration::from_mins(just_idle));
                assert!(rch_target_veto_reason(&host, 0.5, 0).is_some(), "{name}");
                assert!(rch_target_veto_reason(&host, 1.0, 1).is_some(), "{name}");
                for part in [&host, &target] {
                    assert!(rch_target_veto_reason(part, 1.0, 0).is_none(), "{part:?}");
                }

                // The first part goes, and with that the folders above it are
                // new. That is sbh's own doing and must not hold the second.
                std::fs::remove_dir_all(&target).unwrap();
                assert!(rch_target_veto_reason(&host, 1.0, 0).is_none(), "{name}");
                assert!(rch_target_veto_reason(&root, 1.0, 0).is_some(), "{name}");
            }
        }

        /// bd-tz67: hz3's frankenterm pool was deleted, rebuilt by the next
        /// job, and deleted again inside the 1h pressure floor, all at
        /// Critical where the repeat-deletion dampener stands aside. Each
        /// earlier deletion of the same path doubles its pressure floor, up
        /// to rch's own warm-cache floor.
        #[test]
        fn each_earlier_deletion_doubles_the_pressure_floor_up_to_rch_s() {
            let tmp = tempfile::tempdir().unwrap();
            let make = |name: &str, age: Duration| {
                let pool = tmp.path().join(name);
                std::fs::create_dir_all(pool.join("debug")).unwrap();
                std::fs::write(pool.join("debug/old.rlib"), b"x").unwrap();
                let stamp =
                    filetime::FileTime::from_system_time(std::time::SystemTime::now() - age);
                filetime::set_file_mtime(pool.join("debug/old.rlib"), stamp).unwrap();
                filetime::set_file_mtime(pool.join("debug"), stamp).unwrap();
                filetime::set_file_mtime(&pool, stamp).unwrap();
                pool
            };

            // Idle 90 minutes: past the 1h floor, inside 2h.
            let pool = make(".rch-target-hz3-pool-rebuilt", Duration::from_mins(90));
            assert!(
                rch_target_veto_reason(&pool, 1.0, 0).is_none(),
                "no history keeps the 1h pressure floor"
            );
            let reason = rch_target_veto_reason(&pool, 1.0, 1);
            assert!(
                reason.as_deref().is_some_and(|r| r.contains("120m")
                    && r.contains("raised by 1 earlier deletion of this path")),
                "one earlier deletion raises the floor to 2h: {reason:?}"
            );

            // Idle 5 hours: two deletions (4h) let it go, three (8h) hold it.
            let pool = make(".rch-target-hz3-pool-five", Duration::from_hours(5));
            assert!(rch_target_veto_reason(&pool, 1.0, 2).is_none());
            assert!(rch_target_veto_reason(&pool, 1.0, 3).is_some());

            // The cap: however many deletions, a pool idle past rch's 168h
            // floor stays reclaimable, and the shift cannot overflow.
            let pool = make(".rch-target-hz3-pool-cold", Duration::from_hours(170));
            for earlier in [8, 31, 32, u32::MAX] {
                assert!(
                    rch_target_veto_reason(&pool, 1.0, earlier).is_none(),
                    "{earlier} earlier deletions must not exceed 168h"
                );
            }

            // Per-job dirs double from 30 minutes and cap at 12h.
            let job = make(".rch-target-hz3-job-9-1-1", Duration::from_mins(45));
            assert!(rch_target_veto_reason(&job, 0.9, 0).is_none());
            assert!(rch_target_veto_reason(&job, 0.9, 1).is_some());
            let job = make(".rch-target-hz3-job-9-1-2", Duration::from_hours(13));
            assert!(rch_target_veto_reason(&job, 0.9, 20).is_none());
        }

        /// Only rch or structurally identified Go cache paths are counted,
        /// only inside the memory window, against their own exact history.
        #[test]
        fn redeletion_counts_cover_recent_warm_caches_only() {
            use super::super::{CACHE_REDELETION_MEMORY, cache_redeletion_counts};
            let now = std::time::SystemTime::now();
            let pool = PathBuf::from("/data/projects/ft/.rch-target-hz3-pool-abc");
            let go = PathBuf::from("/data/projects/lvr/.rch-go/mod");
            let plain = PathBuf::from("/data/projects/ft/target");
            let other_pool = PathBuf::from("/data/projects/fs/.rch-target-hz3-pool-def");
            let part = other_pool.join("x86_64-unknown-linux-gnu/debug");
            let shared_go = PathBuf::from("/data/tmp/go-build");
            let named_only = PathBuf::from("/data/tmp/go-build-without-markers");
            let counts = cache_redeletion_counts(
                [
                    // A part of a pool has a history of its own (bd-gut4).
                    (
                        &part,
                        ArtifactCategory::RustTarget,
                        now - Duration::from_hours(3),
                    ),
                    (
                        &pool,
                        ArtifactCategory::RustTarget,
                        now - Duration::from_hours(2),
                    ),
                    (
                        &pool,
                        ArtifactCategory::RustTarget,
                        now - Duration::from_hours(30),
                    ),
                    // Outside the window: forgotten.
                    (
                        &pool,
                        ArtifactCategory::RustTarget,
                        now - CACHE_REDELETION_MEMORY - Duration::from_mins(1),
                    ),
                    (&go, ArtifactCategory::GoCache, now - Duration::from_mins(5)),
                    // A plain target or cache-like name is not enough.
                    (
                        &plain,
                        ArtifactCategory::RustTarget,
                        now - Duration::from_mins(5),
                    ),
                    (
                        &named_only,
                        ArtifactCategory::CacheDir,
                        now - Duration::from_mins(5),
                    ),
                    // A clock-skewed future stamp still counts as recent.
                    (
                        &other_pool,
                        ArtifactCategory::RustTarget,
                        now + Duration::from_mins(5),
                    ),
                    (
                        &shared_go,
                        ArtifactCategory::GoCache,
                        now - Duration::from_mins(5),
                    ),
                    // The inclusive boundary counts; older Go history expires.
                    (
                        &shared_go,
                        ArtifactCategory::GoCache,
                        now - CACHE_REDELETION_MEMORY,
                    ),
                    (
                        &shared_go,
                        ArtifactCategory::GoCache,
                        now - CACHE_REDELETION_MEMORY - Duration::from_secs(1),
                    ),
                ],
                now,
            );
            assert_eq!(counts.get(&pool), Some(&2));
            assert_eq!(counts.get(&go), Some(&1));
            assert_eq!(counts.get(&other_pool), Some(&1));
            assert_eq!(counts.get(&part), Some(&1));
            assert_eq!(counts.get(&shared_go), Some(&2));
            assert_eq!(counts.get(&plain), None);
            assert_eq!(counts.get(&named_only), None);
            assert_eq!(counts.len(), 5);
        }

        /// The engine applies a path's own history and nobody else's.
        #[test]
        fn engine_raises_the_floor_only_for_the_redeleted_path() {
            let tmp = tempfile::tempdir().unwrap();
            let make = |name: &str| {
                let pool = tmp.path().join(name);
                std::fs::create_dir_all(pool.join("debug")).unwrap();
                std::fs::write(pool.join("debug/old.rlib"), b"x").unwrap();
                let stamp = filetime::FileTime::from_system_time(
                    std::time::SystemTime::now() - Duration::from_mins(90),
                );
                filetime::set_file_mtime(pool.join("debug/old.rlib"), stamp).unwrap();
                filetime::set_file_mtime(pool.join("debug"), stamp).unwrap();
                filetime::set_file_mtime(&pool, stamp).unwrap();
                pool
            };
            let redeleted = make(".rch-target-hz3-pool-again");
            let fresh = make(".rch-target-hz3-pool-first");
            let input = |path: &Path| CandidateInput {
                path: path.to_path_buf(),
                size_bytes: 9_000_000_000,
                age: Duration::from_mins(90),
                classification: classification(0.92, ArtifactCategory::RustTarget),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };

            let mut engine = default_engine();
            engine.set_cache_redeletions(std::collections::HashMap::from([(redeleted.clone(), 1)]));
            let held = engine.score_candidate(&input(&redeleted), 1.0);
            assert!(held.vetoed, "redeleted pool must be held at 90m idle");
            assert_eq!(held.decision.action, DecisionAction::Keep);
            let free = engine.score_candidate(&input(&fresh), 1.0);
            assert!(
                !free.vetoed,
                "another path's history must not hold this pool: {:?}",
                free.veto_reason
            );
        }

        /// `<project>/.rch-go` with a Go build cache and module cache, and the
        /// job TMPDIR `<project>/.rch-tmp`, every entry `age` old.
        fn rch_go_project(root: &Path, name: &str, age: Duration) -> PathBuf {
            let project = root.join(name);
            let go = project.join(".rch-go");
            std::fs::create_dir_all(go.join("cache/00")).unwrap();
            std::fs::write(go.join("cache/trim.txt"), b"1").unwrap();
            std::fs::write(go.join("cache/00/00aa-d"), b"x").unwrap();
            std::fs::create_dir_all(go.join("mod/cache/download/example.com/m/@v")).unwrap();
            std::fs::write(
                go.join("mod/cache/download/example.com/m/@v/v1.0.0.zip"),
                b"z",
            )
            .unwrap();
            std::fs::create_dir_all(project.join(".rch-tmp")).unwrap();
            age_tree(&project, age);
            project
        }

        fn age_tree(root: &Path, age: Duration) {
            fn set(path: &Path, stamp: filetime::FileTime) {
                if path.is_dir() {
                    for entry in std::fs::read_dir(path).unwrap() {
                        set(&entry.unwrap().path(), stamp);
                    }
                }
                filetime::set_file_mtime(path, stamp).unwrap();
            }
            set(
                root,
                filetime::FileTime::from_system_time(std::time::SystemTime::now() - age),
            );
        }

        #[test]
        fn root_activity_obeys_normal_and_learned_rch_idle_floors() {
            let tmp = tempfile::tempdir().unwrap();
            for (name, root_age) in [
                (
                    ".rch-target-hz3-pool-root-activity",
                    Duration::from_mins(90),
                ),
                (".rch-target-hz3-job-root-activity", Duration::from_mins(45)),
            ] {
                let target = tmp.path().join(name);
                std::fs::create_dir_all(target.join("debug")).unwrap();
                std::fs::write(target.join("debug/old.rlib"), b"old output").unwrap();
                age_tree(&target, Duration::from_hours(200));

                assert!(
                    rch_target_veto_reason(&target, 0.0, 0).is_none(),
                    "a fully idle tree remains reclaimable"
                );

                let stamp =
                    filetime::FileTime::from_system_time(std::time::SystemTime::now() - root_age);
                filetime::set_file_mtime(&target, stamp).unwrap();

                assert!(
                    rch_target_veto_reason(&target, 0.0, 0).is_some(),
                    "root activity inside the normal floor must hold {name}"
                );
                assert!(
                    rch_target_veto_reason(&target, 1.0, 0).is_none(),
                    "root activity older than the pressure floor must not freeze {name}"
                );
                assert!(
                    rch_target_veto_reason(&target, 1.0, 1).is_some(),
                    "root activity inside the learned floor must hold {name}"
                );
            }
        }

        #[test]
        fn rch_go_root_activity_holds_its_old_cache_children() {
            use super::super::rch_go_veto_reason;

            let tmp = tempfile::tempdir().unwrap();
            let project = rch_go_project(tmp.path(), "root-activity", Duration::from_hours(200));
            let root = project.join(".rch-go");
            let stamp = filetime::FileTime::from_system_time(
                std::time::SystemTime::now() - Duration::from_mins(90),
            );
            filetime::set_file_mtime(&root, stamp).unwrap();

            for path in [&root, &root.join("cache"), &root.join("mod")] {
                assert!(
                    rch_go_veto_reason(path, 0.0, 0).is_some(),
                    "project root activity must protect {}",
                    path.display()
                );
                assert!(
                    rch_go_veto_reason(path, 1.0, 0).is_none(),
                    "activity older than the pressure floor remains reclaimable"
                );
                assert!(
                    rch_go_veto_reason(path, 1.0, 1).is_some(),
                    "project root activity must respect the learned floor"
                );
            }
        }

        #[test]
        fn idle_probe_requires_a_real_directory_root() {
            use super::super::{TreeActivity, rch_tree_activity};

            let tmp = tempfile::tempdir().unwrap();
            let directory = tmp.path().join("cache");
            let file = tmp.path().join("file");
            std::fs::create_dir(&directory).unwrap();
            std::fs::write(&file, b"old output").unwrap();
            age_tree(&directory, Duration::from_hours(200));

            let window = Duration::from_hours(168);
            assert_eq!(
                rch_tree_activity(&directory, window, 10),
                TreeActivity::IdleThroughout
            );
            assert_eq!(rch_tree_activity(&file, window, 10), TreeActivity::Unknown);
            assert_eq!(
                rch_tree_activity(&tmp.path().join("missing"), window, 10),
                TreeActivity::Unknown
            );
        }

        #[cfg(unix)]
        #[test]
        fn idle_probe_does_not_follow_a_symlink_root() {
            use super::super::{TreeActivity, rch_tree_activity};

            let tmp = tempfile::tempdir().unwrap();
            let directory = tmp.path().join("cache");
            let alias = tmp.path().join("alias");
            std::fs::create_dir(&directory).unwrap();
            age_tree(&directory, Duration::from_hours(200));
            std::os::unix::fs::symlink(&directory, &alias).unwrap();

            assert_eq!(
                rch_tree_activity(&alias, Duration::from_hours(168), 10),
                TreeActivity::Unknown
            );
            assert_eq!(
                rch_tree_activity(&directory, Duration::from_hours(168), 10),
                TreeActivity::IdleThroughout
            );
        }

        /// bd-q0ms: hz4 deleted `/tmp/lvr/.rch-go/mod` at 0.8 h of age and the
        /// project's next rch job fetched it again 428 s later. Neither cache
        /// is written by a job that only reads it; the job TMPDIR is.
        #[test]
        fn rch_go_caches_are_held_while_the_project_runs_jobs() {
            use super::super::rch_go_veto_reason;
            let tmp = tempfile::tempdir().unwrap();
            let project = rch_go_project(tmp.path(), "lvr", Duration::from_hours(3));
            let (cache, module) = (project.join(".rch-go/cache"), project.join(".rch-go/mod"));
            for path in [&cache, &module, &project.join(".rch-go")] {
                assert!(
                    rch_go_veto_reason(path, 1.0, 0).is_none(),
                    "idle past the pressure floor: {}",
                    path.display()
                );
                assert!(
                    rch_go_veto_reason(path, 0.5, 0).is_some(),
                    "below pressure urgency keeps the 168h pooled floor: {}",
                    path.display()
                );
            }

            // A job ran 10 minutes ago: its tool made and removed a temp dir.
            let job = std::time::SystemTime::now() - Duration::from_mins(10);
            filetime::set_file_mtime(
                project.join(".rch-tmp"),
                filetime::FileTime::from_system_time(job),
            )
            .unwrap();
            for path in [&cache, &module] {
                let reason = rch_go_veto_reason(path, 1.0, 0);
                assert!(
                    reason
                        .as_deref()
                        .is_some_and(|r| r.contains("rch project Go cache")),
                    "a job inside the floor holds {} at maximum urgency: {reason:?}",
                    path.display()
                );
            }
        }

        /// The module cache of a project whose build cache was just written is
        /// in use, however old its own files are.
        #[test]
        fn a_fresh_go_build_cache_holds_its_old_module_cache() {
            use super::super::rch_go_veto_reason;
            let tmp = tempfile::tempdir().unwrap();
            let project = rch_go_project(tmp.path(), "lrq", Duration::from_hours(3));
            std::fs::write(project.join(".rch-go/cache/00/00bb-d"), b"y").unwrap();
            assert!(rch_go_veto_reason(&project.join(".rch-go/mod"), 1.0, 0).is_some());

            let engine = default_engine();
            let score = engine.score_candidate(
                &CandidateInput {
                    path: project.join(".rch-go/mod"),
                    size_bytes: 2_700_000_000,
                    // The module files' age, as the scan measured hz2's.
                    age: Duration::from_mins(30),
                    classification: classification(0.93, ArtifactCategory::GoCache),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            );
            assert!(score.vetoed, "expected veto, got {}", score.total_score);
            assert_eq!(score.decision.action, DecisionAction::Keep);
        }

        /// Planted negative: a Go cache outside rch's `.rch-go` keeps its
        /// existing scoring, even beside a fresh `.rch-tmp`.
        #[test]
        fn go_caches_outside_rch_go_get_no_rch_hold() {
            use super::super::rch_go_veto_reason;
            let tmp = tempfile::tempdir().unwrap();
            let build = tmp.path().join("go-build");
            std::fs::create_dir_all(build.join("00")).unwrap();
            std::fs::write(build.join("trim.txt"), b"1").unwrap();
            std::fs::create_dir_all(tmp.path().join(".rch-tmp")).unwrap();
            for urgency in [0.0, 1.0] {
                assert!(rch_go_veto_reason(&build, urgency, 0).is_none());
                assert!(
                    rch_go_veto_reason(&tmp.path().join("job/go/pkg/mod"), urgency, 0).is_none()
                );
            }
        }

        fn shared_go_cache(root: &Path, name: &str, age: Duration, module: bool) -> CandidateInput {
            use crate::scanner::patterns::{OpaqueTreeContext, classify_opaque_tree};
            let path = root.join(name);
            if module {
                std::fs::create_dir_all(path.join("cache/download")).unwrap();
                std::fs::write(path.join("cache/download/module.zip"), b"module").unwrap();
            } else {
                std::fs::create_dir_all(path.join("00")).unwrap();
                std::fs::write(path.join("trim.txt"), b"1").unwrap();
                std::fs::write(path.join("00/00aa-d"), b"build output").unwrap();
            }
            age_tree(&path, age);
            let classification = classify_opaque_tree(&path, OpaqueTreeContext::default())
                .unwrap()
                .classification;
            assert_eq!(classification.category, ArtifactCategory::GoCache);
            CandidateInput {
                path,
                size_bytes: 9_000_000_000,
                age,
                classification,
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            }
        }

        /// The original churn was outside rch too: build and module caches
        /// returned after a "clean" outcome and were deleted every 30m pass.
        #[test]
        fn shared_go_cache_history_holds_only_the_recreated_path() {
            let tmp = crate::tempdir_outside_git();
            for module in [false, true] {
                let input = shared_go_cache(
                    tmp.path(),
                    &format!("reused-go-cache-{module}"),
                    Duration::from_mins(45),
                    module,
                );
                let first = shared_go_cache(
                    tmp.path(),
                    &format!("first-go-cache-{module}"),
                    Duration::from_mins(45),
                    module,
                );
                let mut engine = default_engine();
                assert_eq!(
                    engine.score_candidate(&input, 1.0).decision.action,
                    DecisionAction::Delete,
                    "first deletion retains the existing scoring"
                );
                engine.set_cache_redeletions(std::collections::HashMap::from([(
                    input.path.clone(),
                    1,
                )]));
                for urgency in [0.0, 0.7, 1.0] {
                    let held = engine.score_candidate(&input, urgency);
                    assert!(held.vetoed, "repeat must be held even at urgency {urgency}");
                    assert_eq!(held.decision.action, DecisionAction::Keep);
                    assert!(held.veto_reason.as_deref().is_some_and(|reason| {
                        reason.contains("60m") && reason.contains("1 earlier deletion of this path")
                    }));
                    assert!(
                        !engine.score_candidate(&first, urgency).vetoed,
                        "another cache's history must not hold a first deletion"
                    );
                }

                // A later tree at that path must still classify as GoCache.
                // A cache-like name alone cannot apply the Go-specific floor.
                let mut generic = input;
                generic.classification.category = ArtifactCategory::CacheDir;
                assert!(!engine.score_candidate(&generic, 1.0).vetoed);
            }
        }

        #[test]
        fn shared_go_cache_floors_double_and_cap_without_shortening_configured_age() {
            use super::super::go_cache_redeletion_veto_reason;
            let tmp = tempfile::tempdir().unwrap();
            let input = shared_go_cache(
                tmp.path(),
                "shared-go-build",
                Duration::from_hours(5),
                false,
            );
            let base = Duration::from_mins(30);
            assert!(go_cache_redeletion_veto_reason(&input, base, 1.0, 3).is_none());
            assert!(go_cache_redeletion_veto_reason(&input, base, 1.0, 4).is_some());
            assert!(
                go_cache_redeletion_veto_reason(&input, Duration::from_hours(3), 1.0, 1).is_some(),
                "the configured 3h floor doubles to 6h"
            );

            let cold = shared_go_cache(
                tmp.path(),
                "cold-go-mod-cache",
                Duration::from_hours(170),
                true,
            );
            for count in [9, 31, 32, u32::MAX] {
                assert!(
                    go_cache_redeletion_veto_reason(&cold, base, 1.0, count).is_none(),
                    "{count} earlier deletions must not raise the floor past 168h"
                );
                assert!(
                    go_cache_redeletion_veto_reason(&cold, Duration::from_hours(200), 1.0, count)
                        .is_some(),
                    "the history cap cannot shorten an explicit 200h minimum"
                );
            }

            let recent = shared_go_cache(
                tmp.path(),
                "go-zero-minimum",
                Duration::from_mins(45),
                false,
            );
            assert!(go_cache_redeletion_veto_reason(&recent, Duration::ZERO, 1.0, 0).is_none());
            assert!(
                go_cache_redeletion_veto_reason(&recent, Duration::ZERO, 1.0, 1).is_some(),
                "an explicitly short first-deletion age must not disable churn protection"
            );
        }

        #[test]
        fn shared_go_cache_backoff_rechecks_descendants_and_missing_trees() {
            let tmp = crate::tempdir_outside_git();
            let input = shared_go_cache(tmp.path(), "go-build", Duration::from_hours(3), false);
            let mut engine = default_engine();
            engine
                .set_cache_redeletions(std::collections::HashMap::from([(input.path.clone(), 2)]));
            assert!(!engine.score_candidate(&input, 1.0).vetoed);

            // Writing an existing file leaves the directory mtimes alone,
            // and the caller still holds its earlier 3h age observation.
            std::fs::write(input.path.join("00/00aa-d"), b"fresh output").unwrap();
            let active = engine.score_candidate(&input, 1.0);
            assert!(active.vetoed, "fresh nested writes must hold an old cache");
            assert!(
                active
                    .veto_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("120m"))
            );

            // A vanished or replaced cache cannot establish idleness either.
            std::fs::rename(&input.path, tmp.path().join("moved-go-build")).unwrap();
            let unknown = engine.score_candidate(&input, 1.0);
            assert!(unknown.vetoed);
            assert!(
                unknown
                    .veto_reason
                    .as_deref()
                    .is_some_and(|reason| { reason.contains("idleness could not be established") })
            );
        }

        #[test]
        fn unreadable_tree_fails_safe() {
            // If we cannot establish idleness we must refuse to delete.
            let missing = Path::new("/nonexistent-rch-root/.rch-target-hz1-pool-abc");
            for urgency in [0.0, 1.0] {
                assert!(rch_target_veto_reason(missing, urgency, 0).is_some());
            }
        }

        #[test]
        fn idle_probe_walks_a_realistically_sized_tree() {
            // Regression guard: an earlier cap of 20k entries meant any real
            // cargo target dir (easily 100k+ files) hit the runaway guard,
            // reported Unknown, and was vetoed forever — quietly making every
            // rch pool dir immortal. A tree well past the old cap must still
            // resolve to a definite verdict.
            use super::super::{RCH_IDLE_PROBE_MAX_ENTRIES, TreeActivity, rch_tree_activity};
            const {
                assert!(
                    RCH_IDLE_PROBE_MAX_ENTRIES >= 400_000,
                    "cap must stay above realistic cargo target sizes"
                );
            }

            let tmp = tempfile::tempdir().unwrap();
            let pool = tmp.path().join(".rch-target-hz1-pool-sized");
            // 25k entries: >the old cap, small enough to stay a fast unit test.
            for bucket in 0..50 {
                let dir = pool.join(format!("debug/deps/b{bucket}"));
                std::fs::create_dir_all(&dir).unwrap();
                for i in 0..500 {
                    std::fs::write(dir.join(format!("f{i}.o")), b"x").unwrap();
                }
            }
            // Keep the root old so this exercises descendant activity rather
            // than returning on the new root-activity check.
            let stamp = filetime::FileTime::from_system_time(
                std::time::SystemTime::now() - Duration::from_hours(200),
            );
            filetime::set_file_mtime(&pool, stamp).unwrap();
            // Descendants are fresh, so this must be a definite Active, reached
            // via early exit rather than by exhausting the guard.
            assert_eq!(
                rch_tree_activity(&pool, Duration::from_hours(168), RCH_IDLE_PROBE_MAX_ENTRIES),
                TreeActivity::Active
            );
        }
    }

    fn classification(confidence: f64, category: ArtifactCategory) -> ArtifactClassification {
        ArtifactClassification {
            pattern_name: Cow::Borrowed("test"),
            category,
            name_confidence: confidence,
            structural_confidence: confidence,
            combined_confidence: confidence,
        }
    }

    /// A symlinked `node_modules` is vetoed at scoring, so it is never
    /// nominated for an executor that must refuse it; the real directory it
    /// points at still scores normally.
    #[cfg(unix)]
    #[test]
    fn symlinked_candidate_is_vetoed_but_its_target_is_not() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("store/node_modules");
        std::fs::create_dir_all(&real).unwrap();
        let link = tmp.path().join("app/node_modules");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let engine = default_engine();
        let input = |path: &Path| CandidateInput {
            path: path.to_path_buf(),
            size_bytes: 2 * 1024 * 1024 * 1024,
            age: Duration::from_hours(48),
            classification: classification(0.9, ArtifactCategory::NodeModules),
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let linked = engine.score_candidate(&input(&link), 0.9);
        assert!(linked.vetoed);
        assert_eq!(
            linked.veto_reason.as_deref(),
            Some("symlink: removing it frees nothing")
        );
        let target = engine.score_candidate(&input(&real), 0.9);
        assert_ne!(
            target.veto_reason.as_deref(),
            Some("symlink: removing it frees nothing")
        );
    }

    /// bd-gb55: only an install can be repeated.
    #[test]
    fn only_a_node_modules_that_a_package_manager_made_goes() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let score = |mark: &str| {
            let modules = tmp.path().join(format!("app{mark}/node_modules"));
            std::fs::create_dir_all(modules.join("fixture")).unwrap();
            std::fs::write(modules.join("fixture/index.txt"), "by hand").unwrap();
            if !mark.is_empty() {
                std::fs::create_dir(modules.join(mark)).unwrap();
            }
            default_engine().score_candidate(
                &CandidateInput {
                    path: modules,
                    size_bytes: 2 * 1024 * 1024 * 1024,
                    age: Duration::from_hours(24 * 30),
                    classification: classification(0.94, ArtifactCategory::NodeModules),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            )
        };
        // A tool's cache in it says nothing about the rest.
        for mark in ["", ".cache"] {
            let kept = score(mark);
            assert_eq!(
                kept.veto_reason.as_deref(),
                Some("node_modules without a package manager's files, perhaps made by hand"),
                "{mark}: {kept:?}"
            );
        }
        for mark in PACKAGE_MANAGER_MARKS {
            let gone = score(mark);
            assert_eq!(
                gone.decision.action,
                DecisionAction::Delete,
                "{mark}: {gone:?}"
            );
        }
    }

    /// bd-gb55: a workspace package's folder of links frees nothing.
    #[test]
    fn a_tiny_node_modules_stays_and_a_large_one_seen_from_its_top_goes() {
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        for (name, bytes) in [("links", 16 * 1024), ("install", 2 * 1024 * 1024)] {
            let modules = tmp.path().join(name).join("node_modules");
            std::fs::create_dir_all(modules.join(".bin")).unwrap();
            std::fs::create_dir_all(modules.join("package/dist")).unwrap();
            std::fs::write(modules.join("package/dist/index.js"), vec![b'/'; bytes]).unwrap();
            for size_bytes in [0, SMALLEST_REBUILDABLE_BYTES - 1] {
                let input = CandidateInput {
                    path: modules.clone(),
                    size_bytes,
                    age: Duration::from_hours(24 * 30),
                    classification: classification(0.94, ArtifactCategory::NodeModules),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                };
                assert_eq!(
                    super::node_modules_veto_reason(&input).as_deref(),
                    (name == "links")
                        .then_some("node_modules too small to be worth a broken checkout"),
                    "{name} {size_bytes}"
                );
            }
        }
    }

    /// bd-psam: bun links an install into its cache. One of 93,882 files gave
    /// back 45 KB, and its checkout was broken.
    #[test]
    fn a_large_node_modules_of_links_stays_and_one_with_files_of_its_own_goes() {
        use crate::scanner::walker::{OPAQUE_CANDIDATE_SIZE_FLOOR, TREE_IDLE_PROBE_MAX_ENTRIES};

        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let cache = tmp.path().join("cache");
        std::fs::write(&cache, vec![b'/'; 4096]).unwrap();
        let modules = tmp.path().join("app/node_modules");
        std::fs::create_dir_all(modules.join(".bin")).unwrap();
        let package = modules.join("package/dist");
        std::fs::create_dir_all(&package).unwrap();
        for file in 0..=TREE_IDLE_PROBE_MAX_ENTRIES {
            std::fs::hard_link(&cache, package.join(file.to_string())).unwrap();
        }
        let kept = |size_bytes| {
            let input = CandidateInput {
                path: modules.clone(),
                size_bytes,
                age: Duration::from_hours(24 * 30),
                classification: classification(0.94, ArtifactCategory::NodeModules),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            super::node_modules_veto_reason(&input).is_some()
        };
        // Measured in part, and not measured to its end.
        let sizes = [0, OPAQUE_CANDIDATE_SIZE_FLOOR];
        assert_eq!(sizes.map(kept), [true; 2]);
        // It comes after all the links in the first, short look.
        let own = package.join("own");
        std::fs::create_dir(&own).unwrap();
        std::fs::write(own.join("index.js"), vec![b'/'; 2 << 20]).unwrap();
        assert_eq!(sizes.map(kept), [false; 2]);
    }

    /// bd-gb55: neither belongs to a project, whatever lies in it.
    #[test]
    fn installed_programs_and_parts_of_packages_keep_their_node_modules() {
        let programs = "node_modules of programs that a user installed";
        let part = "node_modules inside an installed or cached package is part of it";
        let by_hand = "node_modules without a package manager's files, perhaps made by hand";
        for (dir, reason) in [
            ("/root/.bun/install/global", programs),
            ("/home/u/.local/share/pnpm/global/5", programs),
            ("/home/u/.config/yarn/global", programs),
            // A home that a test made in a temp tree is no user's.
            ("/tmp/test-home/.bun/install/global", by_hand),
            ("/home/u/app/global", by_hand),
            ("/home/u/app/node_modules/npm", part),
            ("/tmp/node-v26/lib/node_modules/npm", part),
            ("/root/.bun/install/cache/@a/b@4.3.5@@@1", part),
        ] {
            let input = CandidateInput {
                path: Path::new(dir).join("node_modules"),
                size_bytes: 1024 * 1024,
                age: Duration::from_hours(24 * 30),
                classification: classification(0.94, ArtifactCategory::NodeModules),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            assert_eq!(
                super::node_modules_veto_reason(&input).as_deref(),
                Some(reason),
                "{dir}"
            );
        }
    }

    /// bd-cqku: `dist` of an unpacked npm package is its code, not its output.
    #[test]
    fn a_build_output_goes_only_if_it_can_be_built_again_and_frees_something() {
        let nothing = Some("build output with nothing beside it to build it from");
        let tiny = Some("build output too small to be worth a broken checkout");
        let published = ["package.json", "LICENSE", "README.md", "CHANGELOG-2.md"];
        let cases: &[(&[&str], &str, usize, Option<&str>)] = &[
            (&[], "dist", 2 << 20, nothing),
            (&["node_modules/x", "yarn.lock"], "dist", 2 << 20, nothing),
            (&["build/other.js"], "dist", 2 << 20, nothing),
            (&["src/index.ts"], "dist", 2 << 20, None),
            (&["index.ts"], "build", 2 << 20, None),
            (&["CMakeLists.txt"], "build", 2 << 20, None),
            (&["src/index.ts"], "dist", 16 << 10, tiny),
            // Other names keep their own rules.
            (&[], ".output", 2 << 20, None),
        ];
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, &(beside, output, bytes, reason)) in cases.iter().enumerate() {
            let package = tmp.path().join(index.to_string());
            for name in published.iter().chain(beside) {
                let file = package.join(name);
                std::fs::create_dir_all(file.parent().unwrap()).unwrap();
                std::fs::write(file, "{}").unwrap();
            }
            let path = package.join(output);
            // One level down: a script at the top is kept as source code anyway.
            std::fs::create_dir_all(path.join("esm")).unwrap();
            std::fs::write(path.join("esm/index.js"), vec![b'/'; bytes]).unwrap();
            let score = default_engine().score_candidate(
                &CandidateInput {
                    path,
                    size_bytes: 0,
                    age: Duration::from_hours(24 * 30),
                    classification: classification(0.94, ArtifactCategory::BuildOutput),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            );
            assert_eq!(
                score.veto_reason.as_deref(),
                reason,
                "{beside:?} {output} {bytes}"
            );
        }
    }

    /// bd-huis: the two files `next build` writes at the top of every `.next`
    /// kept 78 GB of idle builds on six hosts.
    #[test]
    fn a_finished_next_build_goes_after_twelve_idle_hours() {
        let source = Some("contains source-code marker files");
        let commonjs = r#"{"type": "commonjs"}"#;
        let written = [
            ("package.json", commonjs),
            (
                "required-server-files.js",
                "self.__SERVER_FILES_MANIFEST={}",
            ),
        ];
        let young = Some("Next.js build: idle 396");
        let deployed = Some("Next.js build with no app or pages folder beside it");
        let named = Some(("package.json", r#"{"name": "a"}"#));
        let more = Some(("package.json", r#"{"type": "commonjs", "main": "a"}"#));
        // The build, what is beside it and in it, and hours since the last write
        // that the scan found and since the last change of the folders.
        let cases = [
            (".next", "app", None, 13, 13, None),
            (".next", "src/pages", None, 13, 13, None),
            (".next", "app", None, 11, 13, young),
            // Moved here or built again: the scan may have seen neither.
            (".next", "app", None, 13, 11, young),
            // A site copied to where it runs.
            (".next", "public", None, 900, 900, deployed),
            (".next", "app", Some(("server.js", "")), 13, 13, source),
            (".next", "app", named, 13, 13, source),
            (".next", "app", more, 13, 13, source),
            // Written by somebody, wherever the build is not Next's.
            ("dist", "app", None, 13, 13, source),
        ];
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, case) in cases.into_iter().enumerate() {
            let (output, sources, beside, hours, unchanged, reason) = case;
            HOURS_AHEAD.set(unchanged);
            let project = tmp.path().join(index.to_string());
            let path = project.join(output);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::create_dir_all(project.join(sources)).unwrap();
            std::fs::write(project.join("next.config.ts"), "").unwrap();
            std::fs::write(path.join("BUILD_ID"), vec![b'x'; 2 << 20]).unwrap();
            for (name, text) in written.into_iter().chain(beside) {
                std::fs::write(path.join(name), text).unwrap();
            }
            let score = default_engine().score_candidate(
                &CandidateInput {
                    path,
                    size_bytes: 2 << 20,
                    age: Duration::from_hours(hours),
                    classification: classification(0.94, ArtifactCategory::BuildOutput),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            );
            match (score.veto_reason.as_deref(), reason) {
                (None, None) => {
                    assert_eq!(score.decision.action, DecisionAction::Delete, "{case:?}");
                }
                (Some(kept), Some(reason)) => {
                    assert!(kept.starts_with(reason), "{case:?}: {kept}");
                }
                (kept, _) => panic!("{case:?}: {kept:?}"),
            }
        }
    }

    /// Cargo only reads a filled store. One that builds used every day looked
    /// as old as its last download and went (bd-3vib).
    #[test]
    fn a_cargo_store_goes_a_week_after_cargo_last_used_it() {
        let used = Some("cargo download store: last used");
        let small = Some("cargo download store too small");
        // Hours since cargo noted a use, hours since the last write, and MiB.
        let cases = [
            ("registry/src", Some(1), 900, 2, used),
            ("registry/cache", Some(167), 900, 2, used),
            ("registry/index", Some(169), 900, 2, None),
            ("git/db", Some(169), 1, 2, None),
            ("git/checkouts", None, 167, 2, used),
            ("git/checkouts", None, 169, 2, None),
            ("registry/src", Some(169), 900, 0, small),
        ];
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, case) in cases.into_iter().enumerate() {
            let (folder, noted, written, mebibytes, reason) = case;
            let home = tmp.path().join(index.to_string()).join(".cargo");
            let path = home.join(folder);
            std::fs::create_dir_all(&path).unwrap();
            std::fs::write(path.join("a"), vec![b'x'; mebibytes << 20]).unwrap();
            if let Some(hours) = noted {
                std::fs::File::create(home.join(".global-cache"))
                    .unwrap()
                    .set_modified(std::time::SystemTime::now() - Duration::from_hours(hours))
                    .unwrap();
            }
            let score = default_engine().score_candidate(
                &CandidateInput {
                    path,
                    size_bytes: u64::try_from(mebibytes).unwrap() << 20,
                    age: Duration::from_hours(written),
                    classification: classification(0.92, ArtifactCategory::CacheDir),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            );
            match (score.veto_reason.as_deref(), reason) {
                (None, None) => {
                    assert_eq!(score.decision.action, DecisionAction::Delete, "{case:?}");
                }
                (Some(kept), Some(reason)) => {
                    assert!(kept.starts_with(reason), "{case:?}: {kept}");
                }
                (kept, _) => panic!("{case:?}: {kept:?}"),
            }
        }
    }

    #[test]
    fn crate_source_inside_cargo_stores_is_hard_vetoed_whatever_the_classifier_says() {
        // Regression: an unpacked `target-triple-1.0.0` crate reached the
        // Review queue as a 0.93 RustTarget. Even if an upstream classifier
        // (or a custom pattern) nominates it, the scorer must veto it.
        let engine = default_engine();
        for p in [
            "/data/tmp/rch-cargo-home-abc/registry/src/index.crates.io-1949cf8c6b5b557f/target-triple-1.0.0",
            "/home/u/.cargo/git/checkouts/foo-1234abcd/deadbeef/target",
        ] {
            let score = engine.score_candidate(
                &CandidateInput {
                    path: PathBuf::from(p),
                    size_bytes: 50 * 1024 * 1024,
                    age: Duration::from_hours(24 * 30),
                    classification: classification(0.93, ArtifactCategory::RustTarget),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                0.8,
            );
            assert!(score.vetoed, "{p}");
            assert_eq!(
                score.veto_reason.as_deref(),
                Some("inside a cargo registry/git store: crate source, not build output"),
                "{p}"
            );
            assert_eq!(score.decision.action, DecisionAction::Keep, "{p}");
        }
    }

    #[test]
    fn git_paths_are_hard_vetoed() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/data/projects/repo/.git/objects"),
                size_bytes: 1024,
                age: Duration::from_hours(1),
                classification: classification(0.9, ArtifactCategory::RustTarget),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            0.8,
        );
        assert!(score.vetoed);
        assert!(score.total_score.abs() < f64::EPSILON);
        assert_eq!(score.decision.action, DecisionAction::Keep);
    }

    #[test]
    fn system_paths_are_vetoed() {
        let engine = default_engine();
        for system_dir in [
            "/lib/x86_64-linux-gnu/libc.so",
            "/lib64/ld-linux.so",
            "/var/lib/dpkg/status",
            "/run/systemd/private",
            "/root/.bashrc",
            "/opt/myapp/bin",
            "/snap/core/current",
        ] {
            let score = engine.score_candidate(
                &CandidateInput {
                    path: PathBuf::from(system_dir),
                    size_bytes: 1_073_741_824,
                    age: Duration::from_hours(6),
                    classification: classification(0.95, ArtifactCategory::RustTarget),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                0.9,
            );
            assert!(
                score.vetoed,
                "system path {system_dir} should be hard-vetoed"
            );
        }
    }

    #[test]
    fn is_system_path_lifts_only_root_build_artifacts() {
        // THE fix: a proven regenerable build artifact stranded under /root is
        // no longer a system path, so it can be scored + reclaimed.
        assert!(!is_system_path(Path::new("/root/target")));
        // A descriptive suffix name lifts only with cargo's root markers
        // readable (issue #34); nothing is readable at these test paths.
        assert!(is_system_path(Path::new("/root/cass-ft-target")));
        assert!(is_system_path(Path::new("/root/foo_target")));
        // A cargo target nested a level under a non-artifact dir is also
        // liftable (only its own basename matters); the parent stays vetoed.
        assert!(!is_system_path(Path::new("/root/build-area/target")));
        assert!(is_system_path(Path::new("/root/build-area")));
    }

    #[test]
    fn is_system_path_still_vetoes_root_and_sensitive_dirs() {
        // /root itself is never liftable, and every non-artifact path under it
        // (credentials, toolchains, config) stays a hard system path.
        for p in [
            "/root",
            "/root/.ssh",
            "/root/.gnupg",
            "/root/.rustup",
            "/root/.cargo",
            "/root/.cargo/registry",
            "/root/.config",
            "/root/.local",
            "/root/.bashrc",
        ] {
            assert!(is_system_path(Path::new(p)), "{p} must stay a system path");
        }
        // Classic system roots are unaffected.
        for p in ["/", "/etc", "/usr", "/bin", "/boot", "/lib", "/opt", "/sys"] {
            assert!(is_system_path(Path::new(p)), "{p} must stay a system path");
        }
        // Guard against a `/rootxyz` false lift (component-based starts_with).
        assert!(!is_system_path(Path::new("/rootxyz/target")));
    }

    #[test]
    fn is_system_path_leaves_home_to_the_source_tree_preflight() {
        // /home is intentionally NOT a system path so user artifacts stay
        // cleanable; the "projects always vetoed" guarantee for
        // /home/<user>/projects is enforced by the is_hardcoded_source_tree
        // deletion preflight (see deletion.rs), NOT by is_system_path.
        assert!(!is_system_path(Path::new("/home/alice/projects/foo")));
        assert!(!is_system_path(Path::new("/home/alice/.cache/build")));
    }

    #[test]
    fn var_tmp_root_is_vetoed() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/var/tmp"),
                size_bytes: 4096,
                age: Duration::from_hours(720), // Old
                classification: classification(0.0, ArtifactCategory::Unknown), // No pattern
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            0.5,
        );
        // This assertion expects the BUG to be present (i.e. we expect it NOT to be vetoed currently)
        // enabling us to confirm the behavior before fixing it.
        // Wait, I should write the assertion for the DESIRED behavior, run it, see it fail.
        assert!(score.vetoed, "root /var/tmp should be hard-vetoed");
    }

    #[test]
    fn user_paths_are_not_vetoed() {
        let engine = default_engine();
        for user_dir in [
            "/home/user/Documents",
            "/dev/shm/test",
            "/var/tmp/test_build",
            "/var/folders/zz/zyxvpxvq6csfxvn_n0000000000000/T/sbh-build",
        ] {
            let score = engine.score_candidate(
                &CandidateInput {
                    path: PathBuf::from(user_dir),
                    size_bytes: 1_073_741_824,
                    age: Duration::from_hours(6),
                    classification: classification(0.95, ArtifactCategory::RustTarget),
                    signals: StructuralSignals::default(),
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                0.9,
            );
            assert!(
                !score.vetoed,
                "user path {user_dir} should NOT be hard-vetoed"
            );
        }
    }

    #[test]
    fn indexed_references_match_public_aggregation_with_repeated_and_late_names() {
        let mut indexed = ActiveReferenceSummary::default();
        let mut ordinary = ActiveReferenceSummary::default();
        for round in 0..8 {
            for pid in (0..128).rev() {
                let name = match round {
                    0 => None,
                    1 => Some(""),
                    2 => Some("builder"),
                    _ => Some("later"),
                };
                indexed.indexed_process_mut(pid, name).mmap_regions += 1;
                ordinary.add_mmap_region(pid, name.map(str::to_owned));
                indexed.indexed_process_mut(pid, None).open_file_descriptors += 1;
                ordinary.add_open_file_descriptor(pid, None);
            }
        }
        assert_eq!(indexed, ordinary);
        assert_eq!(
            indexed.safe_reclaim_reason(),
            ordinary.safe_reclaim_reason()
        );
    }

    #[test]
    fn active_references_are_hard_vetoed_with_structured_reason() {
        let engine = default_engine();
        let mut active_references = ActiveReferenceSummary::default();
        active_references.add_open_file_descriptor(12345, Some("rustc".to_string()));
        active_references.add_open_file_descriptor(12345, Some("rustc".to_string()));
        active_references.add_running_executable(12345, Some("rustc".to_string()));
        active_references.add_mmap_region(12345, Some("rustc".to_string()));

        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/tmp/cargo-target-active"),
                size_bytes: 1_073_741_824,
                age: Duration::from_hours(6),
                classification: classification(0.95, ArtifactCategory::RustTarget),
                signals: StructuralSignals::default(),
                active_references,
                is_open: false,
                excluded: false,
            },
            0.9,
        );

        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some(
                "Cannot reclaim safely: pid 12345 (rustc) has 2 open file descriptors, 1 running executable, 1 mmap region"
            )
        );
    }

    #[test]
    fn incomplete_active_reference_visibility_is_reported_as_safety_reason() {
        let engine = default_engine();
        let mut active_references = ActiveReferenceSummary::default();
        active_references.mark_incomplete("fd check incomplete: other-user processes not visible");

        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/tmp/cargo-target-active"),
                size_bytes: 1_073_741_824,
                age: Duration::from_hours(6),
                classification: classification(0.95, ArtifactCategory::RustTarget),
                signals: StructuralSignals::default(),
                active_references,
                is_open: false,
                excluded: false,
            },
            0.9,
        );

        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("fd check incomplete: other-user processes not visible")
        );
    }

    #[test]
    fn each_active_reference_kind_vetoes_reclaim() {
        let engine = default_engine();
        let cases = [
            ("open file descriptor", {
                let mut summary = ActiveReferenceSummary::default();
                summary.add_open_file_descriptor(7, Some("rustc".to_string()));
                summary
            }),
            ("running executable", {
                let mut summary = ActiveReferenceSummary::default();
                summary.add_running_executable(7, Some("rustc".to_string()));
                summary
            }),
            ("mmap region", {
                let mut summary = ActiveReferenceSummary::default();
                summary.add_mmap_region(7, Some("rustc".to_string()));
                summary
            }),
        ];

        for (expected_reason, active_references) in cases {
            let score = engine.score_candidate(
                &CandidateInput {
                    path: PathBuf::from("/tmp/cargo-target-active"),
                    size_bytes: 1_073_741_824,
                    age: Duration::from_hours(6),
                    classification: classification(0.95, ArtifactCategory::RustTarget),
                    signals: StructuralSignals::default(),
                    active_references,
                    is_open: false,
                    excluded: false,
                },
                0.9,
            );

            assert!(score.vetoed, "{expected_reason} should veto reclaim");
            assert_eq!(score.decision.action, DecisionAction::Keep);
            assert!(
                score
                    .veto_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains(expected_reason)),
                "{expected_reason} missing from veto reason: {:?}",
                score.veto_reason,
            );
        }
    }

    #[test]
    fn high_confidence_old_target_gets_actionable_recommendation() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/tmp/cargo-target-quietwillow"),
                size_bytes: 5 * 1_073_741_824,
                age: Duration::from_hours(6),
                classification: classification(0.95, ArtifactCategory::RustTarget),
                signals: StructuralSignals {
                    has_incremental: true,
                    has_deps: true,
                    has_build: true,
                    has_fingerprint: true,
                    has_git: false,
                    has_cargo_toml: false,
                    has_package_swift: false,
                    mostly_object_files: true,
                    has_cachedir_tag: false,
                    has_pyvenv_cfg: false,
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            0.7,
        );
        assert!(!score.vetoed);
        assert!(score.total_score > 1.0);
        // Decision-theoretic engine may produce Delete or Review depending
        // on calibration/loss balance — both are actionable for high-confidence targets.
        assert_ne!(
            score.decision.action,
            DecisionAction::Keep,
            "high-confidence target should not be kept"
        );
    }

    /// The sandbox fixture from the 2026-09-02 reality check: a 64 MiB cargo
    /// target with a validated `CACHEDIR.TAG`, `deps/`, `incremental/` and
    /// `.fingerprint/`, five hours idle, in a temp root, nothing open. Under
    /// the score-only decision it landed in `Review` (posterior ~0.5) and the
    /// daemon never dispatched it.
    fn stale_definite_target(path: &str) -> CandidateInput {
        CandidateInput {
            path: PathBuf::from(path),
            size_bytes: 64 * 1_048_576,
            age: Duration::from_hours(24),
            classification: ArtifactClassification {
                pattern_name: Cow::Borrowed("opaque-cargo-target"),
                category: ArtifactCategory::RustTarget,
                name_confidence: 0.65,
                structural_confidence: 0.95,
                combined_confidence: 0.65,
            },
            signals: StructuralSignals {
                has_cachedir_tag: true,
                has_fingerprint: true,
                has_incremental: true,
                has_deps: true,
                ..StructuralSignals::default()
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        }
    }

    #[test]
    fn scan_preview_preserves_decisions_and_vetoes_without_ledger_allocations() {
        let compare = |engine: &ScoringEngine, input: &CandidateInput, urgency: f64| {
            let mut recorded = engine.score_candidate(input, urgency);
            let preview = engine
                .clone()
                .without_evidence_ledger()
                .score_candidate(input, urgency);

            let ledger = std::mem::take(&mut recorded.ledger);
            assert!(!ledger.summary.is_empty());
            assert_eq!(ledger.terms.is_empty(), recorded.vetoed);
            assert_eq!(preview.ledger.terms.capacity(), 0);
            assert_eq!(preview.ledger.summary.capacity(), 0);
            assert_eq!(recorded, preview);
            preview
        };

        let engine = default_engine();
        let target = stale_definite_target("/data/tmp/stale/target");
        let definite = compare(&engine, &target, 0.2);
        assert!(definite.decision.posterior_floor_applied);
        assert_eq!(definite.decision.action, DecisionAction::Delete);

        let ordinary = CandidateInput {
            path: PathBuf::from("/data/tmp/sbh-unclassified"),
            size_bytes: 0,
            age: Duration::from_hours(1),
            classification: ArtifactClassification::unknown(),
            signals: StructuralSignals::default(),
            ..target.clone()
        };
        let unknown = compare(&engine, &ordinary, 0.0);
        assert!(!unknown.vetoed);
        assert_eq!(unknown.decision.certainty, ArtifactCertainty::Unclear);

        let mut active = target.clone();
        active
            .active_references
            .mark_incomplete("incomplete survey");
        let veto = compare(&engine, &active, 1.0);
        assert!(veto.vetoed);
        assert_eq!(veto.veto_reason.as_deref(), Some("incomplete survey"));

        let mut suspended = engine.clone();
        let key = format!("{:?}", target.classification.category);
        suspended.set_regret(HashMap::new(), HashSet::from([key]));
        let review = compare(&suspended, &target, 0.2);
        assert!(review.decision.category_suspended);
        assert_eq!(review.decision.action, DecisionAction::Review);

        // Maintenance annotations must not allocate a summary on an empty ledger.
        let mut maintenance = engine;
        maintenance.set_maintenance_pass(true);
        let mut young = target;
        young.age = Duration::from_hours(1);
        let held = compare(&maintenance, &young, 0.0);
        assert!(!held.decision.posterior_floor_applied);
        assert_ne!(held.decision.action, DecisionAction::Delete);
    }

    #[test]
    fn definite_stale_cargo_target_reaches_delete_at_every_pressure() {
        // At high urgency the pressure multiplier already lifts the posterior
        // past the floor; the floor is what makes the Green/Yellow maintenance
        // and predictive paths (urgency well below 0.6) reach `Delete` too.
        let engine = default_engine();
        for urgency in [0.0, 0.05, 0.1, 0.2, 0.55, 0.93] {
            let score =
                engine.score_candidate(&stale_definite_target("/data/tmp/stale/target"), urgency);
            assert!(!score.vetoed, "urgency={urgency}: {:?}", score.veto_reason);
            assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
            assert!(
                score.decision.posterior_abandoned >= 0.85 - 1e-9,
                "urgency={urgency}: posterior {} below the definite floor",
                score.decision.posterior_abandoned
            );
            assert_eq!(
                score.decision.action,
                DecisionAction::Delete,
                "urgency={urgency}: {}",
                score.ledger.summary
            );
        }
        let low = engine.score_candidate(&stale_definite_target("/data/tmp/stale/target"), 0.2);
        assert!(
            low.decision.posterior_floor_applied,
            "at low urgency the score-derived posterior must have been below the floor: {}",
            low.ledger.summary
        );
        assert!(low.ledger.summary.contains("certainty=definite"));
        assert!(low.ledger.summary.contains("posterior_floor_applied=true"));
    }

    #[test]
    fn regret_calibration_raises_the_bar_only_for_its_category_and_suspension_reviews() {
        let mut engine = default_engine();
        let target = stale_definite_target("/data/tmp/stale/target");
        let baseline = engine.score_candidate(&target, 0.2);
        assert_eq!(baseline.decision.action, DecisionAction::Delete);
        assert_eq!(baseline.decision.regret_calibration, 1.0);
        assert!(!baseline.decision.category_suspended);

        // Regret evidence in another category changes nothing here.
        engine.set_regret(
            HashMap::from([("NodeModules".to_string(), 0.2)]),
            HashSet::from(["NodeModules".to_string()]),
        );
        let other = engine.score_candidate(&target, 0.2);
        assert_eq!(other.decision.action, DecisionAction::Delete);
        assert_eq!(other.decision.regret_calibration, 1.0);
        assert!(
            (other.decision.calibration_score - baseline.decision.calibration_score).abs() < 1e-12
        );

        // Evidence in this category scales the calibration the decision
        // layer sees; a heavy factor drops it under the floor (fallback).
        let key = format!("{:?}", target.classification.category);
        engine.set_regret(HashMap::from([(key.clone(), 0.5)]), HashSet::new());
        let tightened = engine.score_candidate(&target, 0.2);
        assert!((tightened.decision.regret_calibration - 0.5).abs() < 1e-12);
        assert!(
            baseline
                .decision
                .calibration_score
                .mul_add(-0.5, tightened.decision.calibration_score)
                .abs()
                < 1e-12
        );
        assert_ne!(
            tightened.decision.action,
            DecisionAction::Delete,
            "{}",
            tightened.ledger.summary
        );
        engine.set_regret(HashMap::from([(key.clone(), 0.0)]), HashSet::new());
        let floored = engine.score_candidate(&target, 0.2);
        assert!(floored.decision.fallback_active);
        assert_eq!(floored.decision.action, DecisionAction::Keep);

        // A suspended category keeps its evidence but reviews instead of deleting.
        engine.set_regret(HashMap::new(), HashSet::from([key]));
        let suspended = engine.score_candidate(&target, 0.2);
        assert!(suspended.decision.category_suspended);
        assert_eq!(suspended.decision.action, DecisionAction::Review);
        assert!(
            (suspended.decision.posterior_abandoned - baseline.decision.posterior_abandoned).abs()
                < 1e-9
        );
    }

    #[test]
    fn definite_floor_is_disabled_by_config_and_never_overrides_a_veto() {
        // Without the floor, the same definite target at maintenance urgency is
        // the 2026-09-02 sandbox result: a verdict the daemon never dispatches.
        let config = ScoringConfig {
            posterior_floor_definite: 0.0,
            ..ScoringConfig::default()
        };
        let engine = ScoringEngine::from_config(&config, 30);
        let score = engine.score_candidate(&stale_definite_target("/data/tmp/stale/target"), 0.2);
        assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
        assert!(!score.decision.posterior_floor_applied);
        assert_ne!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );

        // Same fixture held open by a build: the open-file veto wins.
        let engine = default_engine();
        let mut open = stale_definite_target("/data/tmp/stale/target");
        open.is_open = true;
        let score = engine.score_candidate(&open, 0.93);
        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(score.decision.certainty, ArtifactCertainty::Unclear);
        assert!(!score.decision.posterior_floor_applied);

        // Too young: the age floor is a veto that runs before the fast lane.
        let mut fresh = stale_definite_target("/data/tmp/fresh/target");
        fresh.age = Duration::from_mins(5);
        let score = engine.score_candidate(&fresh, 0.93);
        assert!(score.vetoed, "{:?}", score.veto_reason);
        assert!(!score.decision.posterior_floor_applied);
    }

    /// Which folders may go before the minimum age, at which level and after
    /// how long without a write (bd-ldet).
    #[test]
    fn the_temp_fast_track_covers_build_output_in_temp_storage_only() {
        use crate::monitor::pid::PressureLevel::{Critical, Green, Orange, Red, Yellow};
        use ArtifactCategory::{
            AgentWorkspace, BuildOutput, CacheDir, GoCache, NodeModules, PythonCache, RustTarget,
            TempDir, Unknown,
        };
        const NEVER: [Option<u64>; 5] = [None; 5];
        // Seconds without a write from which it applies, per level.
        const APPLIES: [Option<u64>; 5] = [None, None, Some(600), Some(600), Some(120)];
        let old = Some(Duration::from_hours(48));
        let opaque = "opaque-cargo-target";
        let cases = [
            ("/tmp/green-ft", "agent-ft-suffix", AgentWorkspace, APPLIES),
            ("/data/tmp/job/target", "target", RustTarget, APPLIES),
            ("/var/tmp/job/dist", "dist", BuildOutput, APPLIES),
            ("/private/tmp/x", "mktemp-scratch", TempDir, APPLIES),
            // macOS scanner roots spell /var/tmp this way.
            ("/private/var/tmp/a-ft", "a", AgentWorkspace, APPLIES),
            ("/private/var/tmpx/a-ft", "a", AgentWorkspace, NEVER),
            ("/private/var/db/a-ft", "a", AgentWorkspace, NEVER),
            ("/tmp/job/.rch-target", opaque, RustTarget, APPLIES),
            // Outside temp storage nothing, rch's own target dirs included.
            ("/data/projects/a/.rch-target", opaque, RustTarget, NEVER),
            ("/data/projects/a/target", "target", RustTarget, NEVER),
            ("/data/projects/a-ft", "a", AgentWorkspace, NEVER),
            // Caches and dependencies can be in use without being written to:
            // the registry under a running build was 174 s old (bd-d1kt).
            ("/data/tmp/c/registry", "cachedir", CacheDir, NEVER),
            ("/data/tmp/job/go-build", "go-build", GoCache, NEVER),
            ("/tmp/node_modules", "node-modules", NodeModules, NEVER),
            ("/tmp/__pycache__", "python-pycache", PythonCache, NEVER),
            ("/tmp/whatever", "whatever", Unknown, NEVER),
            // Whole cargo homes classify as temp directories.
            ("/data/tmp/h1", "cargo-home-prefix", TempDir, NEVER),
            ("/data/tmp/h2", "tmp-cargo-home", TempDir, NEVER),
            ("/tmp/h3", "rch-cargo-home", TempDir, NEVER),
            ("/tmp/h4", "dot-cargo-prefix", TempDir, NEVER),
        ];
        for (path, pattern, category, limits) in cases {
            let class = ArtifactClassification {
                pattern_name: Cow::Borrowed(pattern),
                ..classification(0.9, category)
            };
            let applies = |seconds, level, arrival| {
                super::temp_fast_track_applies(
                    Duration::from_secs(seconds),
                    Duration::from_mins(30),
                    level,
                    Path::new(path),
                    &class,
                    || arrival,
                )
            };
            for (level, limit) in [Green, Yellow, Orange, Red, Critical]
                .into_iter()
                .zip(limits)
            {
                for seconds in [30, 119, 120, 599, 600, 1799] {
                    let want = limit.is_some_and(|limit| seconds >= limit);
                    let got = applies(seconds, level, old);
                    assert_eq!(got, want, "{path} idle {seconds}s at {level:?}");
                    // A tree that has just arrived waits, and so does one
                    // whose arrival nobody can tell (bd-macg).
                    for arrival in [None, Some(Duration::from_secs(1799))] {
                        let got = applies(seconds, level, arrival);
                        assert!(!got, "{path} arrived {arrival:?} ago at {level:?}");
                    }
                }
            }
        }
    }

    /// The shortcut lifts the minimum age and nothing else, and the verdict
    /// shows the real idle time: `age_secs` said 1800 even when the folder had
    /// been written to two minutes earlier (bd-ldet).
    #[test]
    fn a_fast_tracked_folder_keeps_its_real_idle_time() {
        use crate::monitor::pid::PressureLevel::{Critical, Green, Orange, Red};
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let mut input = stale_definite_target(tmp.path().join("target").to_str().unwrap());
        std::fs::create_dir(&input.path).unwrap();
        let mut score = |minutes, level| {
            let mut engine = default_engine();
            engine.set_pass_level(level);
            input.age = Duration::from_mins(minutes);
            let score = engine.score_candidate(&input, 0.75);
            assert_eq!(score.age, input.age, "{minutes} min at {level:?}");
            score
        };

        HOURS_AHEAD.set(1);
        for (minutes, level) in [(12, Orange), (12, Red), (3, Critical)] {
            let short = score(minutes, level);
            assert!(!short.vetoed, "{:?}", short.veto_reason);
            assert_eq!(short.decision.action, DecisionAction::Delete);
            // Scored by its real idle time: a folder without clear proof does
            // not go sooner because it counted as half an hour old.
            assert!(short.factors.age.abs() < f64::EPSILON, "{level:?}");
            let note = format!(
                "{}idle {}s instead of 30m in temp storage at {level:?}",
                super::TEMP_FAST_TRACK_NOTE,
                minutes * 60
            );
            assert!(
                short.ledger.summary.ends_with(&note),
                "{}",
                short.ledger.summary
            );
            let full = score(30, level);
            assert!((full.factors.age - 0.20).abs() < f64::EPSILON, "{level:?}");
            assert!(!full.ledger.summary.contains(super::TEMP_FAST_TRACK_NOTE));
        }
        let held = |score: super::CandidacyScore, seconds: u64| {
            let want = format!("age {seconds}s below minimum 1800s");
            assert_eq!(score.veto_reason.as_deref(), Some(want.as_str()));
        };
        held(score(9, Orange), 540);
        held(score(9, Red), 540);
        held(score(1, Critical), 60);
        held(score(29, Green), 1740);
        // The folder itself is only seconds old.
        HOURS_AHEAD.set(0);
        held(score(12, Red), 720);
        held(score(3, Critical), 180);
    }

    /// bd-i9uh: at Green (urgency 0.0) trj decided DELETE on a 76 GB shared
    /// cargo target (`/scratch/cargo-targets/inatd-receipts`) last written 45
    /// minutes earlier, with `/scratch` 70% full; only the unit's sandbox
    /// stopped it. csd deleted a shared `cargo-target` at 35 minutes idle on
    /// two days running and it was rebuilt each time. In a Green or Yellow
    /// daemon pass the fast lane now waits for a half-day-idle candidate.
    #[test]
    fn definite_floor_waits_for_a_half_day_idle_target_in_a_maintenance_pass() {
        let mut maintenance = default_engine();
        maintenance.set_maintenance_pass(true);
        let mut young = stale_definite_target("/scratch/cargo-targets/inatd-receipts");
        young.age = Duration::from_secs(2677);
        young.size_bytes = 76 * 1_073_741_824;
        for urgency in [0.0, 0.05, 0.25] {
            let score = maintenance.score_candidate(&young, urgency);
            assert!(!score.vetoed, "urgency={urgency}: {:?}", score.veto_reason);
            assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
            assert!(
                !score.decision.posterior_floor_applied,
                "urgency={urgency}: {}",
                score.ledger.summary
            );
            assert_ne!(
                score.decision.action,
                DecisionAction::Delete,
                "urgency={urgency}: {}",
                score.ledger.summary
            );
            assert!(
                score
                    .ledger
                    .summary
                    .contains("posterior_floor_withheld=idle 44m below 12h"),
                "urgency={urgency}: {}",
                score.ledger.summary
            );
        }

        // Not a maintenance pass (Orange and above, an operator's scan or
        // clean): the same young target is still reclaimed at any urgency.
        let pressured = default_engine();
        for urgency in [0.0, 0.3, 0.75, 0.93] {
            let score = pressured.score_candidate(&young, urgency);
            assert_eq!(
                score.decision.action,
                DecisionAction::Delete,
                "urgency={urgency}: {}",
                score.ledger.summary
            );
            assert!(!score.ledger.summary.contains("posterior_floor_withheld"));
        }

        // The boundary: half a day idle qualifies, a minute less does not.
        let mut idle = young;
        idle.age = Duration::from_hours(12);
        let score = maintenance.score_candidate(&idle, 0.0);
        assert!(
            score.decision.posterior_floor_applied,
            "{}",
            score.ledger.summary
        );
        assert_eq!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );
        idle.age = Duration::from_hours(12) - Duration::from_mins(1);
        let score = maintenance.score_candidate(&idle, 0.0);
        assert!(
            !score.decision.posterior_floor_applied,
            "{}",
            score.ledger.summary
        );
        assert_ne!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );

        // 0 hours turns the requirement off.
        let mut disabled = ScoringEngine::from_config(
            &ScoringConfig {
                definite_floor_maintenance_idle_hours: 0,
                ..ScoringConfig::default()
            },
            30,
        );
        disabled.set_maintenance_pass(true);
        let score = disabled.score_candidate(&idle, 0.0);
        assert_eq!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );
    }

    /// bd-i9uh under v0.7.14 in the field: in Yellow passes whose controller
    /// urgency was near 1, one host deleted 1,204 cargo targets idle under 12 h,
    /// among them a 2-hour-idle rch pool target it had deleted at 80 minutes
    /// idle that morning. The pressure multiplier (2.9992 in the records)
    /// saturated the posterior at the pattern's confidence (0.932), above the
    /// 0.85 floor, so withholding the floor changed nothing. One record's
    /// inputs, replayed: a 30-minute-idle target under `/data/tmp`.
    #[test]
    fn a_maintenance_pass_holds_a_young_target_whose_own_posterior_clears_the_floor() {
        let mut field = stale_definite_target("/data/tmp/.tmpiSp7tU/root/proj-0070/target");
        field.age = Duration::from_secs(1835);
        field.size_bytes = 204_800;
        field.classification.name_confidence = 0.93;
        field.classification.structural_confidence = 1.0;
        field.classification.combined_confidence = 0.93;
        let urgency = 0.9999;

        // Outside a maintenance pass the verdict is the field's: Delete on
        // the candidate's own posterior, no floor involved.
        let score = default_engine().score_candidate(&field, urgency);
        assert!(
            !score.decision.posterior_floor_applied,
            "{}",
            score.ledger.summary
        );
        assert!(
            score.decision.posterior_abandoned > 0.85,
            "{}",
            score.ledger.summary
        );
        assert_eq!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );

        // A Yellow pass holds it, whatever the urgency: the level decides.
        let mut maintenance = default_engine();
        maintenance.set_maintenance_pass(true);
        for urgency in [urgency, 0.75, 0.5] {
            let score = maintenance.score_candidate(&field, urgency);
            assert!(!score.vetoed, "urgency={urgency}: {:?}", score.veto_reason);
            assert_eq!(
                score.decision.action,
                DecisionAction::Review,
                "urgency={urgency}: {}",
                score.ledger.summary
            );
            assert!(
                score
                    .ledger
                    .summary
                    .contains("maintenance_idle_wait=Delete held: idle 30m below 12h"),
                "urgency={urgency}: {}",
                score.ledger.summary
            );
        }
        let held = maintenance.score_candidate(&field, urgency);
        assert!(
            held.decision.posterior_abandoned > 0.85,
            "same evidence: {}",
            held.ledger.summary
        );
        assert!(!held.ledger.summary.contains("posterior_floor_withheld"));

        // Half a day idle, the same pass deletes it, with no hold noted.
        field.age = Duration::from_hours(12);
        let score = maintenance.score_candidate(&field, urgency);
        assert_eq!(
            score.decision.action,
            DecisionAction::Delete,
            "{}",
            score.ledger.summary
        );
        assert!(!score.ledger.summary.contains("maintenance_idle_wait"));
    }

    /// A browser's per-launch app clone sits in the temp location band and is
    /// definitely regenerable; whether it is in use is the vetoes' call
    /// (bd-39da).
    #[test]
    fn browser_code_sign_clones_are_definite_temp_output() {
        let clone = Path::new(
            "/private/var/folders/vt/n2xy/X/com.google.Chrome.code_sign_clone/code_sign_clone.R3PMRk",
        );
        let location = super::factor_location(clone);
        assert!((location - 0.95).abs() < f64::EPSILON, "{location}");
        let classification = ArtifactClassification {
            pattern_name: Cow::Borrowed("opaque-browser-code-sign-clone"),
            category: ArtifactCategory::TempDir,
            name_confidence: 0.93,
            structural_confidence: 1.0,
            combined_confidence: 0.93,
        };
        assert_eq!(
            classify_certainty(&classification, StructuralSignals::default(), location),
            ArtifactCertainty::Definite
        );
    }

    #[test]
    fn certainty_classifier_follows_structural_evidence_not_names() {
        fn classification(
            category: ArtifactCategory,
            pattern: &'static str,
            name_confidence: f64,
            structural_confidence: f64,
        ) -> ArtifactClassification {
            ArtifactClassification {
                pattern_name: Cow::Borrowed(pattern),
                category,
                name_confidence,
                structural_confidence,
                combined_confidence: name_confidence.max(structural_confidence),
            }
        }
        let temp_root = 0.95;
        let projects = 0.40;

        // Definite: validated tag alone, under any name and location.
        let tagged = StructuralSignals {
            has_cachedir_tag: true,
            ..StructuralSignals::default()
        };
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::Unknown, "unknown", 0.0, 0.95),
                tagged,
                projects
            ),
            ArtifactCertainty::Definite
        );
        // Definite: two Rust markers.
        let two_markers = StructuralSignals {
            has_fingerprint: true,
            has_deps: true,
            ..StructuralSignals::default()
        };
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::RustTarget, "target", 0.5, 0.9),
                two_markers,
                projects
            ),
            ArtifactCertainty::Definite
        );
        // Definite: Go build cache layout; node_modules under a temp root.
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::GoCache, "go-build-cache", 0.0, 0.95),
                StructuralSignals::default(),
                projects
            ),
            ArtifactCertainty::Definite
        );
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::NodeModules, "node_modules", 0.9, 0.5),
                StructuralSignals::default(),
                temp_root
            ),
            ArtifactCertainty::Definite
        );
        // Likely: confident name plus one marker; recognized category in a temp root.
        let one_marker = StructuralSignals {
            has_build: true,
            ..StructuralSignals::default()
        };
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::BuildOutput, "build", 0.9, 0.4),
                one_marker,
                projects
            ),
            ArtifactCertainty::Likely
        );
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::TempDir, "tmp-codex", 0.64, 0.0),
                StructuralSignals::default(),
                temp_root
            ),
            ArtifactCertainty::Likely
        );
        // Unclear: node_modules outside a temp root with no marker; unknown dirs.
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::NodeModules, "node_modules", 0.9, 0.5),
                StructuralSignals::default(),
                projects
            ),
            ArtifactCertainty::Unclear
        );
        assert_eq!(
            classify_certainty(
                &classification(ArtifactCategory::Unknown, "unknown", 0.0, 0.0),
                StructuralSignals::default(),
                projects
            ),
            ArtifactCertainty::Unclear
        );
        assert!(ArtifactCertainty::Unclear < ArtifactCertainty::Likely);
        assert!(ArtifactCertainty::Likely < ArtifactCertainty::Definite);
        assert_eq!(
            ArtifactCertainty::from_rank(ArtifactCertainty::Likely.rank()),
            ArtifactCertainty::Likely
        );
    }

    #[test]
    fn standalone_incremental_certainty_requires_structural_proof() {
        // A standalone rustc cache has no Cargo target markers. Its complete
        // layout/header proof supplies the structural evidence instead.
        let mut classification = ArtifactClassification {
            pattern_name: Cow::Borrowed(crate::scanner::rustc_incremental::PATTERN_NAME),
            category: ArtifactCategory::RustTarget,
            name_confidence: 0.95,
            structural_confidence: 1.0,
            combined_confidence: 1.0,
        };
        assert_eq!(
            classify_certainty(&classification, StructuralSignals::default(), 0.40),
            ArtifactCertainty::Definite
        );
        // A name-only/custom label cannot claim that structural proof.
        classification.structural_confidence = 0.0;
        classification.combined_confidence = 0.95;
        assert_eq!(
            classify_certainty(&classification, StructuralSignals::default(), 0.40),
            ArtifactCertainty::Unclear
        );
    }

    #[test]
    fn cargo_unit_profile_certainty_enables_default_reclaim_and_preserves_vetoes() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("custom-profile");
        let unit = root.join("build/example/0123456789abcdef");
        std::fs::create_dir_all(unit.join("out")).unwrap();
        std::fs::create_dir_all(unit.join("fingerprint")).unwrap();
        std::fs::write(root.join(".cargo-build-lock"), "").unwrap();
        std::fs::write(unit.join("fingerprint/lib-example"), "0123456789abcdef").unwrap();
        std::fs::write(unit.join("fingerprint/lib-example.json"), "{}").unwrap();
        let signals = crate::scanner::walker::structural_signals_for_path(&root);
        let classification =
            crate::scanner::patterns::ArtifactPatternRegistry::default().classify(&root, signals);
        let input = CandidateInput {
            path: root,
            size_bytes: 4096,
            age: Duration::from_hours(24),
            classification,
            signals,
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        for maintenance in [false, true] {
            let mut engine = default_engine();
            engine.set_maintenance_pass(maintenance);
            for urgency in [0.0, 0.99] {
                let score = engine.score_candidate(&input, urgency);
                assert!(!score.vetoed, "{:?}", score.veto_reason);
                assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
                assert_eq!(score.decision.action, DecisionAction::Delete);
            }
        }
        let mut fresh = input.clone();
        fresh.age = Duration::from_mins(5);
        let mut excluded = input.clone();
        excluded.excluded = true;
        let mut incomplete = input.clone();
        incomplete
            .active_references
            .mark_incomplete("other-user processes not visible");
        let mut active = input.clone();
        active
            .active_references
            .add_mmap_region(7, Some("rustc".into()));
        for held in [fresh, excluded, incomplete, active] {
            let score = default_engine().score_candidate(&held, 0.99);
            assert!(score.vetoed);
            assert_eq!(score.decision.action, DecisionAction::Keep);
        }
        for variant in 0..3 {
            let mut classification = input.classification.clone();
            match variant {
                0 => classification.pattern_name = Cow::Borrowed("build"),
                1 => classification.structural_confidence = 0.89,
                _ => classification.category = ArtifactCategory::Unknown,
            }
            assert_ne!(
                classify_certainty(&classification, signals, 0.4),
                ArtifactCertainty::Definite
            );
        }
    }

    fn swiftpm_product_candidate(profile: &str) -> (tempfile::TempDir, CandidateInput) {
        use std::fs;

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let workspace = temp.path().join(".build");
        let products = workspace.join("arm64-apple-macosx").join(profile);
        fs::create_dir_all(products.join("Modules")).unwrap();
        fs::write(
            temp.path().join("Package.swift"),
            "// swift-tools-version: 6.0",
        )
        .unwrap();
        fs::write(workspace.join(format!("{profile}.yaml")), "").unwrap();
        fs::write(workspace.join("plugin-tools.db"), "workspace state").unwrap();
        fs::write(products.join("description.json"), "{}").unwrap();
        fs::write(
            products.join("Modules/Example.swiftmodule"),
            "compiled module",
        )
        .unwrap();
        let signals = crate::scanner::walker::structural_signals_for_path(&products);
        let (classification, _) = crate::scanner::walker::classify_dir_as_walked(
            &crate::scanner::patterns::ArtifactPatternRegistry::default(),
            &products,
            signals,
        )
        .expect("verified SwiftPM products must be a walker candidate");
        let input = CandidateInput {
            path: products,
            size_bytes: 4096,
            age: Duration::from_hours(24),
            classification,
            signals,
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        (temp, input)
    }

    #[test]
    fn verified_swiftpm_products_are_actionable_with_default_policy() {
        for profile in ["debug", "release"] {
            let (_temp, input) = swiftpm_product_candidate(profile);
            for location in [0.40, 0.95] {
                assert_eq!(
                    classify_certainty(&input.classification, input.signals, location),
                    ArtifactCertainty::Definite,
                );
            }
            for maintenance in [false, true] {
                let mut engine = default_engine();
                engine.set_maintenance_pass(maintenance);
                for urgency in [0.0, 0.05, 0.55, 0.93] {
                    let score = engine.score_candidate(&input, urgency);
                    assert!(!score.vetoed, "{profile}: {:?}", score.veto_reason);
                    assert_eq!(score.decision.certainty, ArtifactCertainty::Definite);
                    assert_eq!(
                        score.decision.action,
                        DecisionAction::Delete,
                        "{profile}, maintenance={maintenance}, urgency={urgency}: {}",
                        score.ledger.summary,
                    );
                }
            }
        }
    }

    #[test]
    fn swiftpm_definite_certainty_requires_specific_structural_proof() {
        let (_temp, input) = swiftpm_product_candidate("debug");
        for location in [0.40, 0.95] {
            for confidence in [0.0, 0.89] {
                let mut classification = input.classification.clone();
                classification.structural_confidence = confidence;
                assert_ne!(
                    classify_certainty(&classification, input.signals, location),
                    ArtifactCertainty::Definite,
                );
            }
            for category in [ArtifactCategory::Unknown, ArtifactCategory::CacheDir] {
                let mut classification = input.classification.clone();
                classification.category = category;
                assert_ne!(
                    classify_certainty(&classification, input.signals, location),
                    ArtifactCertainty::Definite,
                );
            }
            let mut classification = input.classification.clone();
            classification.pattern_name = Cow::Borrowed("build");
            assert_ne!(
                classify_certainty(&classification, input.signals, location),
                ArtifactCertainty::Definite,
            );
        }
    }

    #[test]
    fn swiftpm_dependency_storage_vetoes_stale_product_scores() {
        let (_temp, input) = swiftpm_product_candidate("debug");
        let engine = default_engine();
        assert_eq!(
            engine.score_candidate(&input, 0.99).decision.action,
            DecisionAction::Delete
        );
        let workspace = input.path.parent().unwrap().parent().unwrap();
        for name in ["checkouts", "repositories", "artifacts", "plugins"] {
            let mut stale = input.clone();
            stale.path = workspace.join(name).join("Dependency/target");
            std::fs::create_dir_all(&stale.path).unwrap();
            // Keep all previously definite evidence: storage ancestry wins
            // before any posterior floor, score or pressure policy.
            let score = engine.score_candidate(&stale, 0.99);
            assert!(score.vetoed);
            assert_eq!(score.decision.action, DecisionAction::Keep);
            assert!(!score.decision.posterior_floor_applied);
            assert!(
                score
                    .veto_reason
                    .unwrap()
                    .contains("SwiftPM dependency storage")
            );
        }
    }

    #[test]
    fn swiftpm_product_certainty_preserves_independent_safety_vetoes() {
        let (_temp, input) = swiftpm_product_candidate("debug");
        let engine = default_engine();
        let mut fresh = input.clone();
        fresh.age = Duration::from_mins(5);
        let mut excluded = input.clone();
        excluded.excluded = true;
        let mut incomplete = input.clone();
        incomplete
            .active_references
            .mark_incomplete("other-user processes are not visible");
        let mut in_use = input.clone();
        in_use
            .active_references
            .add_mmap_region(7, Some("swift-frontend".into()));
        for held in [fresh, excluded, incomplete, in_use] {
            let score = engine.score_candidate(&held, 0.99);
            assert!(score.vetoed, "{}", score.ledger.summary);
            assert_eq!(score.decision.action, DecisionAction::Keep);
            assert!(!score.decision.posterior_floor_applied);
        }
        let mut maintenance = default_engine();
        maintenance.set_maintenance_pass(true);
        let mut recent = input.clone();
        recent.age = Duration::from_hours(2);
        assert_eq!(
            maintenance.score_candidate(&recent, 0.99).decision.action,
            DecisionAction::Review,
        );

        let catalog = crate::platform::sacred_catalog::cross_platform_sacred_paths();
        assert!(
            crate::scanner::protection::find_sacred_overlaps(&input.path, catalog)
                .unwrap()
                .is_empty(),
        );
        std::fs::write(input.path.join("customer.db"), "user database").unwrap();
        let overlaps =
            crate::scanner::protection::find_sacred_overlaps(&input.path, catalog).unwrap();
        let score = engine.score_candidate_with_sacred_overlaps(&input, 0.99, &overlaps);
        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        std::fs::write(input.path.join("Customer.swift"), "struct Customer {}").unwrap();
        assert!(engine.score_candidate(&input, 0.99).vetoed);
    }

    fn cachedir_tagged_candidate(path: &str, is_open: bool, age: Duration) -> CandidateInput {
        CandidateInput {
            path: PathBuf::from(path),
            size_bytes: 34 * 1_073_741_824,
            age,
            classification: ArtifactClassification {
                pattern_name: Cow::Borrowed("cachedir-tagged-cache"),
                category: ArtifactCategory::CacheDir,
                name_confidence: 0.75,
                structural_confidence: 0.95,
                combined_confidence: 0.75,
            },
            signals: StructuralSignals {
                has_cachedir_tag: true,
                ..StructuralSignals::default()
            },
            active_references: ActiveReferenceSummary::default(),
            is_open,
            excluded: false,
        }
    }

    #[test]
    fn cachedir_tagged_cache_without_name_match_is_actionable() {
        // bd-k0t3r: a 34 GB build cache under an arbitrary name ("srw") that
        // matched no `rch_target_*`/target pattern, but carries a validated root
        // CACHEDIR.TAG. Stale and unopened, it must be reclaimable.
        let engine = default_engine();
        let score = engine.score_candidate(
            &cachedir_tagged_candidate("/data/tmp/srw", false, Duration::from_hours(48)),
            0.7,
        );
        assert!(
            !score.vetoed,
            "a stale, unopened, cachedir-tagged cache must not be vetoed: {:?}",
            score.veto_reason
        );
        assert!(score.total_score > 1.0);
        assert_ne!(
            score.decision.action,
            DecisionAction::Keep,
            "an arbitrarily-named tagged cache should be actionable"
        );
    }

    #[test]
    fn cachedir_tagged_cache_held_open_is_spared() {
        // A live build holds an fd into its target — the open-file veto must
        // still protect it even though the CACHEDIR.TAG makes it look reclaimable.
        let engine = default_engine();
        let score = engine.score_candidate(
            &cachedir_tagged_candidate("/data/tmp/srw", true, Duration::from_hours(48)),
            0.9,
        );
        assert!(score.vetoed, "an open cachedir-tagged cache must be spared");
        assert_eq!(score.decision.action, DecisionAction::Keep);
    }

    #[test]
    fn fresh_cachedir_tagged_cache_is_spared_by_min_age() {
        // A build that just wrote its CACHEDIR.TAG must not be reaped mid-flight;
        // the minimum-age veto is the brake.
        let engine = default_engine();
        let score = engine.score_candidate(
            &cachedir_tagged_candidate("/data/tmp/srw", false, Duration::from_secs(30)),
            0.9,
        );
        assert!(
            score.vetoed,
            "a freshly-written tagged cache must be spared"
        );
        assert_eq!(score.decision.action, DecisionAction::Keep);
    }

    #[test]
    fn cargo_toml_target_suffix_source_root_is_hard_vetoed() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/data/projects/asupersync_ansi_c/tools/rust_fuzz_target"),
                size_bytes: 5 * 1_073_741_824,
                age: Duration::from_hours(336),
                classification: ArtifactClassification {
                    pattern_name: Cow::Borrowed("underscore-target-suffix"),
                    category: ArtifactCategory::RustTarget,
                    name_confidence: 0.92,
                    structural_confidence: 0.05,
                    combined_confidence: 0.0659,
                },
                signals: StructuralSignals {
                    has_cargo_toml: true,
                    ..StructuralSignals::default()
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            0.95,
        );

        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("contains Cargo.toml without build-artifact markers")
        );
    }

    #[test]
    fn protected_bundle_extensions_are_hard_vetoed_even_when_artifact_like() {
        let engine = default_engine();

        for extension in HARD_REFUSE_BUNDLE_EXTENSIONS {
            let path = PathBuf::from(format!("/private/tmp/sbh-old-trash/Important.{extension}"));
            let score = engine.score_candidate(
                &CandidateInput {
                    path,
                    size_bytes: 80 * 1_073_741_824,
                    age: Duration::from_hours(24 * 90),
                    classification: classification(0.98, ArtifactCategory::RustTarget),
                    signals: StructuralSignals {
                        has_incremental: true,
                        has_deps: true,
                        has_build: true,
                        has_fingerprint: true,
                        mostly_object_files: true,
                        ..StructuralSignals::default()
                    },
                    active_references: ActiveReferenceSummary::default(),
                    is_open: false,
                    excluded: false,
                },
                1.0,
            );

            assert!(score.vetoed, ".{extension} should be hard-refused");
            assert!(score.total_score.abs() <= f64::EPSILON);
            assert_eq!(score.decision.action, DecisionAction::Keep);
            let expected_reason = format!("protected bundle/project extension .{extension}");
            assert_eq!(score.veto_reason.as_deref(), Some(expected_reason.as_str()));
        }
    }

    #[test]
    fn protected_bundle_extension_match_is_case_insensitive() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from("/private/tmp/sbh-old-trash/Runner.APP"),
                size_bytes: 5 * 1_073_741_824,
                age: Duration::from_hours(24 * 30),
                classification: classification(0.98, ArtifactCategory::RustTarget),
                signals: StructuralSignals {
                    has_incremental: true,
                    has_deps: true,
                    has_build: true,
                    has_fingerprint: true,
                    mostly_object_files: true,
                    ..StructuralSignals::default()
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            1.0,
        );

        assert!(score.vetoed);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("protected bundle/project extension .app")
        );
    }

    #[test]
    fn protected_bundle_extension_vetoes_descendants() {
        let engine = default_engine();
        let score = engine.score_candidate(
            &CandidateInput {
                path: PathBuf::from(
                    "/private/tmp/sbh-old-trash/Runner.app/Contents/MacOS/cache-target",
                ),
                size_bytes: 5 * 1_073_741_824,
                age: Duration::from_hours(24 * 30),
                classification: classification(0.98, ArtifactCategory::RustTarget),
                signals: StructuralSignals {
                    has_incremental: true,
                    has_deps: true,
                    has_build: true,
                    has_fingerprint: true,
                    mostly_object_files: true,
                    ..StructuralSignals::default()
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            },
            1.0,
        );

        assert!(score.vetoed);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("protected bundle/project extension .app")
        );
    }

    #[test]
    fn sacred_overlap_hard_vetoes_candidate() {
        let engine = default_engine();
        let path = PathBuf::from("/tmp/old-cache");
        let input = CandidateInput {
            path: path.clone(),
            size_bytes: 5 * 1_073_741_824,
            age: Duration::from_hours(336),
            classification: classification(0.95, ArtifactCategory::RustTarget),
            signals: StructuralSignals {
                has_incremental: true,
                has_deps: true,
                has_build: true,
                has_fingerprint: true,
                mostly_object_files: true,
                ..StructuralSignals::default()
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let overlap = SacredOverlap {
            candidate_path: path.clone(),
            matched_path: path.join(".beads"),
            pattern: ".beads/".to_string(),
            kind: SacredOverlapKind::ContainsSacred,
            source: SacredPathSource::Builtin,
            reason: "Beads issue state is project data".to_string(),
        };

        let score = engine.score_candidate_with_sacred_overlaps(&input, 0.95, &[overlap]);

        assert!(score.vetoed);
        assert!(score.total_score.abs() <= f64::EPSILON);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert!(score.decision.calibration_score.abs() <= f64::EPSILON);
        assert!(score.decision.fallback_active);
        assert!(
            score
                .veto_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("sacred path overlap"))
        );
    }

    #[test]
    fn scoring_is_deterministic() {
        let engine = default_engine();
        let input = CandidateInput {
            path: PathBuf::from("/tmp/cargo-target-same"),
            size_bytes: 2 * 1_073_741_824,
            age: Duration::from_hours(5),
            classification: classification(0.9, ArtifactCategory::RustTarget),
            signals: StructuralSignals {
                has_incremental: true,
                has_deps: true,
                has_build: true,
                has_fingerprint: false,
                has_git: false,
                has_cargo_toml: false,
                has_package_swift: false,
                mostly_object_files: true,
                has_cachedir_tag: false,
                has_pyvenv_cfg: false,
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let a = engine.score_candidate(&input, 0.5);
        let b = engine.score_candidate(&input, 0.5);
        assert!((a.total_score - b.total_score).abs() < f64::EPSILON);
        assert_eq!(a.decision, b.decision);
        assert_eq!(a.ledger.summary, b.ledger.summary);
    }

    #[test]
    fn urgency_inverts_pressure_multiplier_on_every_segment() {
        for urgency in [0.0, 0.15, 0.3, 0.4, 0.5, 0.65, 0.8, 0.9, 1.0] {
            let multiplier = super::pressure_multiplier(urgency);
            let recovered = super::urgency_for_pressure_multiplier(multiplier);
            assert!(
                (recovered - urgency).abs() < 1e-9,
                "urgency {urgency} -> multiplier {multiplier} -> {recovered}"
            );
        }
        assert!((super::urgency_for_pressure_multiplier(0.5) - 0.0).abs() < f64::EPSILON);
        assert!((super::urgency_for_pressure_multiplier(9.0) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn pressure_multiplier_increases_total_score() {
        let engine = default_engine();
        let input = CandidateInput {
            path: PathBuf::from("/tmp/cargo-target-pressure"),
            size_bytes: 1_073_741_824,
            age: Duration::from_hours(4),
            classification: classification(0.9, ArtifactCategory::RustTarget),
            signals: StructuralSignals {
                has_incremental: true,
                has_deps: true,
                has_build: true,
                has_fingerprint: true,
                has_git: false,
                has_cargo_toml: false,
                has_package_swift: false,
                mostly_object_files: false,
                has_cachedir_tag: false,
                has_pyvenv_cfg: false,
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };
        let low = engine.score_candidate(&input, 0.0);
        let high = engine.score_candidate(&input, 1.0);
        assert!(high.total_score >= low.total_score);
    }

    #[test]
    fn pressure_multiplier_scales_aggressively_at_critical() {
        // Verify the "panic mode" scaling (2.0x to 3.0x) for urgency > 0.8
        let critical_low = super::pressure_multiplier(0.8);
        let critical_high = super::pressure_multiplier(1.0);

        // At 0.8, it should be exactly 1.5 + (0.8 - 0.5) * (0.5/0.3) = 1.5 + 0.3 * 1.666 = 2.0
        assert!(
            (critical_low - 2.0).abs() < 1e-6,
            "multiplier at 0.8 should be 2.0"
        );

        // At 1.0, it should be 2.0 + (1.0 - 0.8) * 5.0 = 2.0 + 0.2 * 5.0 = 3.0
        assert!(
            (critical_high - 3.0).abs() < 1e-6,
            "multiplier at 1.0 should be 3.0"
        );
    }

    #[test]
    fn epistemic_uncertainty_penalizes_mid_probability_and_low_calibration() {
        let edge_high_cal = super::epistemic_uncertainty(0.95, 0.95);
        let mid_high_cal = super::epistemic_uncertainty(0.50, 0.95);
        let mid_low_cal = super::epistemic_uncertainty(0.50, 0.55);

        assert!(mid_high_cal > edge_high_cal);
        assert!(mid_low_cal > mid_high_cal);
    }

    #[test]
    fn decision_boundary_prefers_review_when_margin_is_thin_and_uncertain() {
        let u = super::epistemic_uncertainty(0.78, 0.56);
        let action = super::decide_action(1.2, 0.45, 24.0, 22.5, 0.78, 0.56, false, u);
        assert_eq!(action, DecisionAction::Review);
    }

    #[test]
    fn decision_boundary_allows_delete_when_margin_and_confidence_are_strong() {
        let u = super::epistemic_uncertainty(0.93, 0.90);
        let action = super::decide_action(1.6, 0.45, 28.0, 4.0, 0.93, 0.90, false, u);
        assert_eq!(action, DecisionAction::Delete);
    }

    #[test]
    fn decision_boundary_reviews_when_advantage_ratio_is_too_weak_for_risk() {
        let u = super::epistemic_uncertainty(0.90, 0.55);
        let action = super::decide_action(1.6, 0.45, 30.0, 20.0, 0.90, 0.55, false, u);
        assert_eq!(action, DecisionAction::Review);
    }

    #[test]
    fn user_named_trash_requires_manual_review_even_when_score_is_high() {
        let action = super::manual_review_override(
            &ArtifactClassification {
                pattern_name: Cow::Borrowed("user-named-trash"),
                category: ArtifactCategory::TempDir,
                name_confidence: 0.56,
                structural_confidence: 0.40,
                combined_confidence: 0.51,
            },
            DecisionAction::Delete,
        );

        assert_eq!(action, DecisionAction::Review);
    }

    #[test]
    fn release_work_buildroot_younger_than_seven_days_is_kept() {
        let engine = default_engine();
        let input = CandidateInput {
            path: PathBuf::from("/Users/operator/release-work/tool-buildroot"),
            size_bytes: 39 * 1_073_741_824,
            age: Duration::from_hours(24 * 6),
            classification: ArtifactClassification {
                pattern_name: Cow::Borrowed("release-work-buildroot"),
                category: ArtifactCategory::BuildOutput,
                name_confidence: 0.88,
                structural_confidence: 0.40,
                combined_confidence: 0.736,
            },
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };

        let score = engine.score_candidate(&input, 0.95);

        assert!(score.vetoed);
        assert_eq!(score.decision.action, DecisionAction::Keep);
        assert_eq!(
            score.veto_reason.as_deref(),
            Some("release-work-buildroot age 518400s below 604800s")
        );
    }

    #[test]
    fn decision_boundary_deletes_when_advantage_ratio_clears_risk_threshold() {
        let u = super::epistemic_uncertainty(0.92, 0.75);
        let action = super::decide_action(1.6, 0.45, 30.0, 4.0, 0.92, 0.75, false, u);
        assert_eq!(action, DecisionAction::Delete);
    }

    #[test]
    fn uncertainty_adjustment_penalizes_delete_loss_more_than_keep_loss() {
        let (keep_loss, delete_loss) =
            super::uncertainty_adjusted_losses(24.0, 10.0, 0.80, 0.50, 0.90);
        assert!(keep_loss > 24.0);
        assert!(delete_loss > 10.0);
        assert!(delete_loss - 10.0 > keep_loss - 24.0);
    }

    /// Regression test: verifies the full scoring pipeline produces Delete decisions
    /// for realistic build artifacts at various pressure levels. This catches the
    /// production bug where /3.0 scaling + 100:30 loss asymmetry made Delete
    /// mathematically impossible at non-Critical pressure.
    #[test]
    fn realistic_artifacts_get_delete_at_red_pressure() {
        let engine = default_engine();

        // Realistic Rust target directory: 4 hours old, 2 GiB, high-confidence
        // structural markers, located in /data/projects.
        let input = CandidateInput {
            path: PathBuf::from("/data/projects/myapp/target"),
            size_bytes: 2 * 1_073_741_824,
            age: Duration::from_hours(4),
            classification: classification(0.85, ArtifactCategory::RustTarget),
            signals: StructuralSignals {
                has_incremental: true,
                has_deps: true,
                has_build: true,
                has_fingerprint: true,
                has_git: false,
                has_cargo_toml: false,
                has_package_swift: false,
                mostly_object_files: false,
                has_cachedir_tag: false,
                has_pyvenv_cfg: false,
            },
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };

        // At Red pressure (urgency ~0.7), must produce Delete.
        let red = engine.score_candidate(&input, 0.7);
        assert!(!red.vetoed, "realistic target should not be vetoed");
        assert!(red.total_score > 0.45, "score should exceed min_score");
        assert_eq!(
            red.decision.action,
            DecisionAction::Delete,
            "realistic artifact at Red pressure must get Delete, not {:?} (score={:.3}, posterior={:.3})",
            red.decision.action,
            red.total_score,
            red.decision.posterior_abandoned,
        );

        // At Yellow pressure (urgency ~0.4), should still produce Delete or Review.
        let yellow = engine.score_candidate(&input, 0.4);
        assert_ne!(
            yellow.decision.action,
            DecisionAction::Keep,
            "realistic artifact at Yellow pressure should not be kept (score={:.3}, posterior={:.3})",
            yellow.total_score,
            yellow.decision.posterior_abandoned,
        );
    }

    /// Verify that a range of typical agent swarm artifacts all produce Delete
    /// at Critical pressure. This is the absolute minimum bar for the scoring
    /// engine to be useful in production.
    #[test]
    fn candidates_the_executor_always_refuses_are_vetoed_at_nomination() {
        let engine = default_engine();
        let candidate = |path: PathBuf| CandidateInput {
            path,
            size_bytes: 1_073_741_824,
            age: Duration::from_hours(48),
            classification: classification(0.9, ArtifactCategory::TempDir),
            signals: StructuralSignals::default(),
            active_references: ActiveReferenceSummary::default(),
            is_open: false,
            excluded: false,
        };

        // hz1 2026-09-30: dispatched and refused (hardcoded_source_tree) on
        // every pass at Critical.
        let in_project = PathBuf::from(
            "/data/projects/mcp_agent_mail_rust/crates/mcp-agent-mail-server/data/tmp/.tmpJ2e45Z",
        );
        let score = engine.score_candidate(&candidate(in_project), 0.95);
        assert!(score.vetoed, "{score:?}");

        // fmd 2026-09-30: 902 plans an hour refused as looks_like_source_code.
        // In /tmp: rch runs tests with TMPDIR under /data/projects, where the
        // source-tree floor alone would veto it.
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let scratch_crate = tmp.path().join(".tmpAb3dEf");
        std::fs::create_dir_all(&scratch_crate).unwrap();
        std::fs::write(scratch_crate.join("Cargo.toml"), "[package]\n").unwrap();
        let score = engine.score_candidate(&candidate(scratch_crate.clone()), 0.95);
        assert!(score.vetoed, "{score:?}");

        // Without the source marker the same scratch dir stays deletable.
        std::fs::remove_file(scratch_crate.join("Cargo.toml")).unwrap();
        let score = engine.score_candidate(&candidate(scratch_crate), 0.95);
        assert!(!score.vetoed, "{score:?}");
        assert_eq!(score.decision.action, DecisionAction::Delete);
    }

    #[test]
    fn suffix_named_evidence_without_cargo_structure_is_vetoed_in_a_project_tree() {
        // Issue #34 (ts2, 2026-09-25): these scored name=1.0, structure=0.4 and
        // were deleted on the `*_target` / `*-target` suffix alone.
        let engine = default_engine();
        for path in [
            "/data/projects/hfdt-release-v0.3.15/publish-gates-v1/sanitizer-wrapper-controls-v1/invalid_target",
            "/data/projects/hfdt-fon4nq/baseline/ambient-target",
        ] {
            let input = CandidateInput {
                path: PathBuf::from(path),
                size_bytes: 28_672,
                age: Duration::from_hours(400),
                classification: classification(0.93, ArtifactCategory::RustTarget),
                signals: StructuralSignals::default(),
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            let score = engine.score_candidate(&input, 0.95);
            assert!(score.vetoed, "{path}");
            assert!(
                score
                    .veto_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("project source tree")),
                "{path}: {:?}",
                score.veto_reason
            );
        }
    }

    #[test]
    fn swarm_artifacts_delete_at_critical_pressure() {
        let engine = default_engine();
        let urgency = 0.95; // Critical pressure

        let artifacts = vec![
            // Rust target in /tmp
            (
                "/tmp/cargo-target-quietwillow",
                5 * 1_073_741_824u64,
                2 * 3600u64,
                0.90,
            ),
            // Rust target in /data/projects
            (
                "/data/projects/foo/target-opus-42",
                3 * 1_073_741_824,
                3 * 3600,
                0.80,
            ),
            // Agent build artifact
            (
                "/data/projects/bar/pi_agent_rust_target",
                1_073_741_824,
                4 * 3600,
                0.75,
            ),
            // Hidden target dir
            (
                "/data/projects/baz/.rch_target_rch",
                2 * 1_073_741_824,
                6 * 3600,
                0.85,
            ),
        ];

        // Under a project tree the executor only removes obvious artifact
        // names, so the scorer now vetoes the rest instead of approving
        // candidates that are refused on every pass.
        for path in [
            "/data/projects/foo/.target_opus_42",
            "/data/projects/baz/.tmp_target_rch",
        ] {
            let input = CandidateInput {
                path: PathBuf::from(path),
                size_bytes: 1_073_741_824,
                age: Duration::from_hours(6),
                classification: classification(0.85, ArtifactCategory::RustTarget),
                signals: StructuralSignals {
                    has_fingerprint: true,
                    ..StructuralSignals::default()
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };
            let score = engine.score_candidate(&input, urgency);
            assert!(score.vetoed, "{path}: the executor would refuse it");
        }

        for (path, size, age_secs, confidence) in &artifacts {
            let input = CandidateInput {
                path: PathBuf::from(path),
                size_bytes: *size,
                age: Duration::from_secs(*age_secs),
                classification: classification(*confidence, ArtifactCategory::RustTarget),
                signals: StructuralSignals {
                    has_incremental: true,
                    has_deps: true,
                    has_build: false,
                    has_fingerprint: true,
                    has_git: false,
                    has_cargo_toml: false,
                    has_package_swift: false,
                    mostly_object_files: false,
                    has_cachedir_tag: false,
                    has_pyvenv_cfg: false,
                },
                active_references: ActiveReferenceSummary::default(),
                is_open: false,
                excluded: false,
            };

            let score = engine.score_candidate(&input, urgency);
            assert!(!score.vetoed, "{path}: should not be vetoed");
            assert_eq!(
                score.decision.action,
                DecisionAction::Delete,
                "{path}: must get Delete at critical pressure (score={:.3}, posterior={:.3})",
                score.total_score,
                score.decision.posterior_abandoned,
            );
        }
    }
}
