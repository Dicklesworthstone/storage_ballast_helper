//! Risk-budgeted batch planning (W1, G16).
//!
//! The executor used to take the top-N candidates by composite score. When
//! a byte target is known (`clean --target-free`, the bytes a pressured
//! mount needs to return to Green), "highest score first" is not "least
//! risk for the bytes we need": a large candidate at posterior 0.85 is
//! often a better first choice than a small one at 0.95. The decision
//! layer already prices every candidate's loss; this module chooses the
//! *set*.
//!
//! The planner is the fractional-knapsack greedy: order candidates by
//! expected reclaim per unit of expected loss, take them while the level's
//! batch size, the risk budget and the byte target allow, and stop as soon
//! as the target is met. A best-single fallback also considers large items
//! crowded out by the greedy prefix. Overlapping paths are alternatives,
//! never additive space: selecting a directory consumes its descendants.
//! Observations with the same filesystem identity are alternatives too, even
//! at unrelated paths. A hard veto on any such observation rejects its aliases.
//! For a byte target, also compare target-capped value, cheapest-first and
//! largest-useful-item covers with sufficient single items. Remove redundant
//! choices and prefer lower expected loss once coverage is sufficient; excess bytes do not
//! justify a riskier deletion. Keep the original maximum-reclaim result if
//! no cover is found. These bounded greedy alternatives are not an exact
//! minimum-risk solver.
//! The approximation bound for ordinary knapsack does not extend to these
//! overlap and batch-size constraints.
//!
//! Inode relief instead ranks artifact removals per unit of expected loss,
//! retaining the same risk, item and overlap limits. Its byte accounting is
//! unchanged; filesystem inode counters remain the executor's stopping goal.
//!
//! Determinism: byte plans break ties on bytes descending, then path ascending;
//! artifact plans use path ascending. Identical inputs plan identically whatever
//! order the walker found them in (design principle 3).

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::monitor::pid::PressureLevel;
use crate::scanner::decision_record::stable_decision_id;
use crate::scanner::scoring::{CandidacyScore, DecisionAction};
use crate::scanner::walker::{FsEntryKind, FsIdentity};

/// The risk budget per pressure level as a multiple of one false-positive
/// loss (`scoring.false_positive_loss`): how many "average mistakes" one
/// batch may risk. `None` is unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RiskBudgetByLevel {
    /// Green: at most one average mistake.
    pub green: f64,
    /// Yellow.
    pub yellow: f64,
    /// Orange.
    pub orange: f64,
    /// Red.
    pub red: f64,
    /// Critical defaults to unbounded; an explicit value still limits risk.
    pub critical: Option<f64>,
}

impl Default for RiskBudgetByLevel {
    fn default() -> Self {
        Self {
            green: 1.0,
            yellow: 2.0,
            orange: 5.0,
            red: 10.0,
            critical: None,
        }
    }
}

impl RiskBudgetByLevel {
    /// The budget for `level` in loss units, given one false-positive loss.
    #[must_use]
    pub fn budget(&self, level: PressureLevel, false_positive_loss: f64) -> Option<f64> {
        if !valid_loss_unit(false_positive_loss) {
            return Some(0.0);
        }
        let multiple = match level {
            PressureLevel::Green => Some(self.green),
            PressureLevel::Yellow => Some(self.yellow),
            PressureLevel::Orange => Some(self.orange),
            PressureLevel::Red => Some(self.red),
            PressureLevel::Critical => self.critical,
        };
        multiple.map(|m| finite_budget_or_zero(m * false_positive_loss))
    }
}

fn valid_loss_unit(loss: f64) -> bool {
    loss.is_finite() && loss > 0.0
}

// An invalid bound must not become an unbounded budget: comparisons with
// NaN otherwise silently accept every candidate. Overflow also fails closed.
fn finite_budget_or_zero(budget: f64) -> f64 {
    if budget.is_finite() && budget >= 0.0 {
        budget
    } else {
        0.0
    }
}

/// The resource objective used to rank independently eligible cleanup units.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanObjective {
    /// Reclaim allocated bytes, optionally toward a byte target.
    #[default]
    Bytes,
    /// Remove artifacts within the risk and item budgets. Inode relief uses
    /// this objective and measures actual filesystem recovery before each
    /// unlink; one artifact is not an estimate of its descendant inode count.
    ArtifactRemovals,
}

impl PlanObjective {
    fn label(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::ArtifactRemovals => "artifact_removals",
        }
    }

    fn has_gain(self, candidate: &CandidacyScore) -> bool {
        candidate.size_bytes > 0
            || (self == Self::ArtifactRemovals
                && candidate
                    .identity
                    .is_some_and(|identity| identity.kind == FsEntryKind::Directory))
    }
}

/// What the planner was asked to do.
#[derive(Debug, Clone, PartialEq)]
pub struct PlanRequest {
    /// The pressure level the batch runs at.
    pub level: PressureLevel,
    /// Bytes or independently eligible artifact removals per unit of risk.
    pub objective: PlanObjective,
    /// Bytes the batch should reach; `None` means "as much as the batch
    /// size and budget allow". Artifact-removal requests must use `None`;
    /// mixing an artifact objective with a byte target fails closed.
    pub target_bytes: Option<u64>,
    /// The level's batch size (0 plans nothing).
    pub max_items: usize,
    /// Risk budget in loss units; `None` is unbounded.
    pub risk_budget: Option<f64>,
    /// One false-positive loss, the unit of `risk_budget`.
    pub false_positive_loss: f64,
    /// Whether `Review` candidates may be planned (emergency only).
    pub include_review: bool,
}

/// One planned or skipped candidate, as the record and `explain` show it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedItem {
    /// The candidate's path.
    pub path: PathBuf,
    /// The candidate's stable decision id (`sbh explain --id`).
    pub decision_id: String,
    /// 1-based position in the batch (0 for a skipped candidate).
    pub rank: usize,
    /// Expected reclaim (the candidate's size estimate).
    pub bytes: u64,
    /// Posterior that the candidate is abandoned.
    pub posterior: f64,
    /// `(1 - posterior) * false_positive_loss`.
    pub expected_loss: f64,
    /// Reclaim per loss unit under the batch's objective: bytes or artifacts.
    pub value: f64,
}

/// The planned batch and its accounting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatchPlan {
    /// Pressure level the plan was made for.
    pub level: String,
    /// The resource objective; byte totals remain byte estimates in either mode.
    #[serde(default)]
    pub objective: PlanObjective,
    /// The byte target, if any.
    pub target_bytes: Option<u64>,
    /// Bytes the chosen set is expected to reclaim.
    pub planned_bytes: u64,
    /// Risk budget in loss units, if bounded.
    pub risk_budget: Option<f64>,
    /// Expected loss of the chosen set.
    pub risk_used: f64,
    /// Chosen candidates in execution order.
    pub chosen: Vec<PlannedItem>,
    /// Plannable candidates the budget or batch size left out.
    pub skipped_for_budget: Vec<PlannedItem>,
    /// Eligible observations which cannot advance this objective. A larger
    /// budget or a later batch cannot make the same observation useful.
    #[serde(default)]
    pub skipped_for_no_gain: Vec<PlannedItem>,
    /// Alternatives overlapping a chosen path or observed filesystem identity.
    /// Their bytes are not additional reclaimable space. Older persisted
    /// plans did not distinguish these from budget skips.
    #[serde(default)]
    pub skipped_for_overlap: Vec<PlannedItem>,
    /// Expected loss the top-N-by-score set for the same target would have
    /// carried; what the explanation compares against.
    pub top_n_risk: f64,
    /// Bytes the top-N-by-score set would have reclaimed.
    pub top_n_bytes: u64,
    /// Whether the target was met by the chosen set.
    pub target_met: bool,
}

impl BatchPlan {
    /// Include plans that explain only skipped observations in the ledger.
    #[must_use]
    pub fn has_decisions(&self) -> bool {
        !self.chosen.is_empty()
            || !self.skipped_for_budget.is_empty()
            || !self.skipped_for_overlap.is_empty()
            || !self.skipped_for_no_gain.is_empty()
    }

    /// One line for the log: `level=.. target_bytes=.. planned_bytes=..
    /// risk_budget=.. risk_used=.. chosen=n skipped_for_budget=m`.
    #[must_use]
    pub fn summary_line(&self) -> String {
        format!(
            "level={} target_bytes={} planned_bytes={} risk_budget={} risk_used={:.2} chosen={} skipped_for_budget={} top_n_risk={:.2} skipped_for_overlap={} objective={} skipped_for_no_gain={}",
            self.level,
            self.target_bytes
                .map_or_else(|| "none".to_string(), |b| b.to_string()),
            self.planned_bytes,
            self.risk_budget
                .map_or_else(|| "unbounded".to_string(), |b| format!("{b:.2}")),
            self.risk_used,
            self.chosen.len(),
            self.skipped_for_budget.len(),
            self.top_n_risk,
            self.skipped_for_overlap.len(),
            self.objective.label(),
            self.skipped_for_no_gain.len()
        )
    }

    /// Explain one decision using the issued plan, including skip-only batches.
    #[must_use]
    pub fn explain_decision(&self, decision_id: &str) -> Option<String> {
        let matches = |item: &PlannedItem| item.decision_id == decision_id;
        if let Some(item) = self.chosen.iter().find(|item| matches(item)) {
            return self.explain_choice(item.rank);
        }
        if self.skipped_for_overlap.iter().any(matches) {
            return Some("skipped: overlaps a selected path or filesystem identity".to_owned());
        }
        let item = self
            .skipped_for_no_gain
            .iter()
            .chain(&self.skipped_for_budget)
            .find(|item| matches(item))?;
        // Older records put zero-gain observations in the budget list.
        // A verified zero-byte directory still has value for inode relief.
        if item.bytes == 0 && (self.objective == PlanObjective::Bytes || item.value == 0.0) {
            let reason = match self.objective {
                PlanObjective::Bytes => "skipped: no reclaimable bytes estimated",
                PlanObjective::ArtifactRemovals => {
                    "skipped: zero bytes and no verified directory for inode relief"
                }
            };
            return Some(reason.to_owned());
        }
        let reason = match self.risk_budget {
            Some(budget) if self.risk_used + item.expected_loss > budget + 1e-9 => {
                format!("risk budget ({:.2} of {budget:.2} used)", self.risk_used)
            }
            _ => "batch limit".to_owned(),
        };
        Some(format!(
            "skipped for {reason}: {} at posterior {:.2} (loss {:.1}) at {}",
            format_bytes(item.bytes),
            item.posterior,
            item.expected_loss,
            self.level
        ))
    }

    /// Why the item at `rank` was chosen, for `explain`.
    #[must_use]
    pub fn explain_choice(&self, rank: usize) -> Option<String> {
        let item = self.chosen.iter().find(|item| item.rank == rank)?;
        let share = if self.top_n_risk > 0.0 {
            format!(
                " with {:.0}% of the risk the top-scored set would use",
                self.risk_used / self.top_n_risk * 100.0
            )
        } else {
            String::new()
        };
        Some(format!(
            "chosen {}: {} at posterior {:.2} (loss {:.1} of budget {}) because it {}{share}",
            ordinal(rank),
            format_bytes(item.bytes),
            item.posterior,
            item.expected_loss,
            self.risk_budget
                .map_or_else(|| "unbounded".to_string(), |b| format!("{b:.1}")),
            if self.objective == PlanObjective::ArtifactRemovals {
                "removes an eligible artifact at low expected loss"
            } else if self.target_bytes.is_some() {
                if self.target_met {
                    "reaches the target"
                } else {
                    "moves toward the target"
                }
            } else {
                "reclaims the most per unit of risk"
            }
        ))
    }
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * 1024;
    const GIB: u64 = MIB * 1024;
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn ordinal(n: usize) -> String {
    let suffix = match (n % 10, n % 100) {
        (1, 11) | (2, 12) | (3, 13) => "th",
        (1, _) => "st",
        (2, _) => "nd",
        (3, _) => "rd",
        _ => "th",
    };
    format!("{n}{suffix}")
}

/// No selected path contains another selected path, and no selected identity
/// appears twice. Device, inode and entry kind come from scanner observations;
/// the planner never resolves or rewrites paths while choosing a batch.
/// Remembering ancestors makes both directions of containment checks depend
/// on path depth rather than the number of candidates in a scan. These are
/// planning checks, not a replacement for executor identity/lease preflight or
/// a proof that different trees share no hard-linked, reflinked or mounted data.
#[derive(Default)]
struct SelectedPaths {
    paths: BTreeSet<PathBuf>,
    ancestors: BTreeSet<PathBuf>,
    identities: HashSet<FsIdentity>,
}

impl SelectedPaths {
    fn overlaps(&self, candidate: &CandidacyScore) -> bool {
        candidate
            .identity
            .is_some_and(|identity| self.identities.contains(&identity))
            || self.ancestors.contains(&candidate.path)
            || candidate
                .path
                .ancestors()
                .any(|ancestor| self.paths.contains(ancestor))
    }

    fn insert(&mut self, candidate: &CandidacyScore) {
        self.paths.insert(candidate.path.clone());
        self.ancestors
            .extend(candidate.path.ancestors().map(Path::to_path_buf));
        if let Some(identity) = candidate.identity {
            self.identities.insert(identity);
        }
    }
}

fn plannable(candidate: &CandidacyScore, include_review: bool) -> bool {
    !candidate.vetoed
        && !candidate.decision.category_suspended
        && candidate.total_score.is_finite()
        && (0.0..=1.0).contains(&candidate.decision.posterior_abandoned)
        && match candidate.decision.action {
            DecisionAction::Delete => true,
            DecisionAction::Review => include_review,
            DecisionAction::Keep => false,
        }
}

#[allow(clippy::cast_precision_loss)]
fn item(
    candidate: &CandidacyScore,
    false_positive_loss: f64,
    objective: PlanObjective,
) -> PlannedItem {
    // The eligibility gate validates this probability; clamping malformed
    // evidence here would turn infinity into certainty (or NaN into tiny loss).
    let posterior = candidate.decision.posterior_abandoned;
    // A candidate the model is certain about still carries a floor of loss,
    // so the greedy key stays finite and a huge certain candidate does not
    // drown every other consideration.
    let expected_loss = ((1.0 - posterior) * false_positive_loss).max(1e-6);
    PlannedItem {
        path: candidate.path.clone(),
        decision_id: stable_decision_id(&candidate.path, candidate.identity, candidate.size_bytes),
        rank: 0,
        bytes: candidate.size_bytes,
        posterior,
        expected_loss,
        value: match objective {
            PlanObjective::Bytes => candidate.size_bytes as f64 / expected_loss,
            PlanObjective::ArtifactRemovals => {
                f64::from(u8::from(objective.has_gain(candidate))) / expected_loss
            }
        },
    }
}

/// A disjoint set that reaches the target. Use a wider byte accumulator:
/// subtracting from a saturated u64 total could discard a necessary item.
struct TargetCover {
    indices: Vec<usize>,
    bytes: u128,
    risk: f64,
}

impl TargetCover {
    fn preferred_to(&self, other: &Self) -> bool {
        self.risk
            .total_cmp(&other.risk)
            .then_with(|| self.bytes.cmp(&other.bytes))
            .then_with(|| self.indices.len().cmp(&other.indices.len()))
            .then_with(|| self.indices.cmp(&other.indices))
            .is_lt()
    }
}

/// Trim an already-disjoint proposal, most expensive redundant items first.
/// Recompute loss in canonical execution order, never by floating subtraction.
fn trim_cover(
    items: &[(PlannedItem, CandidacyScore)],
    mut indices: Vec<usize>,
    target: u64,
    risk_budget: Option<f64>,
) -> Option<TargetCover> {
    // Every proposal must use distinct cleanup units, not just enough bytes.
    // Check before trimming: removing a duplicate later could otherwise make
    // an initially fictitious cover look like an admissible incumbent.
    let mut selected = SelectedPaths::default();
    for &index in &indices {
        let score = &items[index].1;
        if selected.overlaps(score) {
            return None;
        }
        selected.insert(score);
    }
    let mut bytes = indices.iter().try_fold(0u128, |total, &index| {
        total.checked_add(u128::from(items[index].0.bytes))
    })?;
    if bytes < u128::from(target) {
        return None;
    }
    indices.sort_unstable();
    let mut removable = indices.clone();
    removable.sort_by(|&a, &b| {
        items[b]
            .0
            .expected_loss
            .total_cmp(&items[a].0.expected_loss)
            .then_with(|| items[b].0.bytes.cmp(&items[a].0.bytes))
            .then_with(|| a.cmp(&b))
    });
    let mut removed = BTreeSet::new();
    for index in removable {
        let without = bytes - u128::from(items[index].0.bytes);
        if without >= u128::from(target) {
            bytes = without;
            removed.insert(index);
        }
    }
    indices.retain(|index| !removed.contains(index));
    let risk = indices
        .iter()
        .map(|&index| items[index].0.expected_loss)
        .sum::<f64>();
    if !risk.is_finite() || risk_budget.is_some_and(|budget| risk > budget + 1e-9) {
        return None;
    }
    Some(TargetCover {
        indices,
        bytes,
        risk,
    })
}

fn cover_in_order(
    items: &[(PlannedItem, CandidacyScore)],
    order: &[usize],
    target: u64,
    max_items: usize,
    risk_budget: Option<f64>,
) -> Option<TargetCover> {
    let mut indices = Vec::new();
    let mut selected = SelectedPaths::default();
    let mut bytes = 0u64;
    let mut risk = 0.0;
    for &index in order {
        if bytes >= target || indices.len() >= max_items {
            break;
        }
        let planned = &items[index].0;
        let next_risk = risk + planned.expected_loss;
        if planned.bytes == 0
            || !next_risk.is_finite()
            || risk_budget.is_some_and(|budget| next_risk > budget + 1e-9)
            || selected.overlaps(&items[index].1)
        {
            continue;
        }
        selected.insert(&items[index].1);
        indices.push(index);
        bytes = bytes.saturating_add(planned.bytes);
        risk = next_risk;
    }
    trim_cover(items, indices, target, risk_budget)
}

/// Search a fixed number of O(n log n) alternatives using indices, not cloned
/// scores. All candidates already passed admission; every proposal retains
/// the same overlap, item-count and loss limits. An existing sufficient set
/// is always a competitor, so finding another cover cannot increase its risk.
#[allow(clippy::cast_precision_loss)]
fn lower_risk_cover(
    items: &[(PlannedItem, CandidacyScore)],
    incumbent: &[usize],
    request: &PlanRequest,
    risk_budget: Option<f64>,
) -> Option<TargetCover> {
    let target = request.target_bytes.filter(|&target| target > 0)?;
    if request.max_items == 0 || items.is_empty() {
        return None;
    }
    let mut best = trim_cover(items, incumbent.to_vec(), target, risk_budget);
    let mut consider = |candidate: Option<TargetCover>| {
        if let Some(candidate) = candidate
            && best
                .as_ref()
                .is_none_or(|current| candidate.preferred_to(current))
        {
            best = Some(candidate);
        }
    };

    // Check sufficient singletons even when the original greedy set met the
    // target. Its raw bytes/loss ordering can prefer a much riskier overshoot.
    let single = items
        .iter()
        .enumerate()
        .filter(|(_, (item, _))| {
            item.bytes >= target
                && item.expected_loss.is_finite()
                && risk_budget.is_none_or(|budget| item.expected_loss <= budget + 1e-9)
        })
        .min_by(|(a, (left, _)), (b, (right, _))| {
            left.expected_loss
                .total_cmp(&right.expected_loss)
                .then_with(|| left.bytes.cmp(&right.bytes))
                .then_with(|| a.cmp(b))
        });
    if let Some((index, _)) = single {
        consider(trim_cover(items, vec![index], target, risk_budget));
    }

    let mut order: Vec<usize> = (0..items.len()).collect();
    let useful_value =
        |index: usize| items[index].0.bytes.min(target) as f64 / items[index].0.expected_loss;
    order.sort_by(|&a, &b| {
        useful_value(b)
            .total_cmp(&useful_value(a))
            .then_with(|| {
                items[a]
                    .0
                    .expected_loss
                    .total_cmp(&items[b].0.expected_loss)
            })
            .then_with(|| items[a].0.bytes.cmp(&items[b].0.bytes))
            .then_with(|| a.cmp(&b))
    });
    consider(cover_in_order(
        items,
        &order,
        target,
        request.max_items,
        risk_budget,
    ));
    order.sort_by(|&a, &b| {
        items[a]
            .0
            .expected_loss
            .total_cmp(&items[b].0.expected_loss)
            .then_with(|| {
                items[b]
                    .0
                    .bytes
                    .min(target)
                    .cmp(&items[a].0.bytes.min(target))
            })
            .then_with(|| items[a].0.bytes.cmp(&items[b].0.bytes))
            .then_with(|| a.cmp(&b))
    });
    consider(cover_in_order(
        items,
        &order,
        target,
        request.max_items,
        risk_budget,
    ));
    // Small high-value children can block their parents, or fill every item
    // slot without reaching the target. Try a space-first cover as well; it
    // only wins over a sufficient incumbent if its total risk is no greater.
    order.sort_by(|&a, &b| {
        items[b]
            .0
            .bytes
            .min(target)
            .cmp(&items[a].0.bytes.min(target))
            .then_with(|| {
                items[a]
                    .0
                    .expected_loss
                    .total_cmp(&items[b].0.expected_loss)
            })
            .then_with(|| items[a].0.bytes.cmp(&items[b].0.bytes))
            .then_with(|| a.cmp(&b))
    });
    consider(cover_in_order(
        items,
        &order,
        target,
        request.max_items,
        risk_budget,
    ));
    best
}

/// Plan a batch: the chosen candidates in execution order, plus the plan.
///
/// Candidates that are not plannable (vetoed, suspended, invalid evidence,
/// `Keep`, or `Review` outside Critical) are dropped silently; the rest are
/// chosen or explained by gain, budget or overlap, unless the target is met.
/// Byte totals exclude lexical overlaps and repeated observed identities.
/// A hard-vetoed or suspended observation blocks other spellings of its
/// identity before optimization. Invalid loss units or risk bounds fail
/// closed, even at Critical pressure.
#[must_use]
pub fn plan_batch(
    candidates: Vec<CandidacyScore>,
    request: &PlanRequest,
) -> (Vec<CandidacyScore>, BatchPlan) {
    let (chosen, _, plan) = partition_batch(candidates, request);
    (chosen, plan)
}

/// Preserve admissible alternatives for a later streaming dispatch. The
/// public entry point applies the same hard-veto admission as `plan_batch`.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub(super) fn partition_batch(
    candidates: Vec<CandidacyScore>,
    request: &PlanRequest,
) -> (Vec<CandidacyScore>, Vec<CandidacyScore>, BatchPlan) {
    let valid_loss = valid_loss_unit(request.false_positive_loss)
        && (request.objective == PlanObjective::Bytes || request.target_bytes.is_none());
    let risk_budget = if valid_loss {
        request.risk_budget.map(finite_budget_or_zero)
    } else {
        Some(0.0)
    };
    let include_review = request.include_review && request.level == PressureLevel::Critical;
    // Classify all observations before discarding inadmissible ones. Filtering
    // first would let a higher-scored alias evade an existing hard safety veto.
    // Unknown identities are not a shared sentinel: they remain independent.
    let blocked_identities: HashSet<FsIdentity> = candidates
        .iter()
        .filter(|candidate| candidate.vetoed || candidate.decision.category_suspended)
        .filter_map(|candidate| candidate.identity)
        .collect();
    // Admission above must see even a zero-byte veto or identity alias.
    // Once admitted, keep zero-gain observations out of both rankings and
    // out of the streaming retry buffer. Inode relief can still use an
    // observed directory even when no allocated bytes would be released.
    let mut no_gain = Vec::new();
    let mut plannable: Vec<(PlannedItem, CandidacyScore)> = candidates
        .into_iter()
        .filter(|c| valid_loss && plannable(c, include_review))
        .filter(|c| {
            c.identity
                .is_none_or(|identity| !blocked_identities.contains(&identity))
        })
        .filter_map(|c| {
            let planned = item(&c, request.false_positive_loss, request.objective);
            if request.objective.has_gain(&c) {
                Some((planned, c))
            } else {
                no_gain.push(planned);
                None
            }
        })
        .collect();
    no_gain.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.decision_id.cmp(&b.decision_id))
            .then_with(|| a.posterior.total_cmp(&b.posterior))
    });

    // The comparison set: top-N by score for the same target.
    let (top_n_bytes, top_n_risk) = {
        let mut by_score: Vec<&(PlannedItem, CandidacyScore)> = plannable.iter().collect();
        by_score.sort_by(|a, b| {
            b.1.total_score
                .partial_cmp(&a.1.total_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    if request.objective == PlanObjective::Bytes {
                        b.0.bytes.cmp(&a.0.bytes)
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| a.0.path.cmp(&b.0.path))
                .then_with(|| a.0.decision_id.cmp(&b.0.decision_id))
        });
        let mut bytes = 0u64;
        let mut risk = 0.0;
        let mut selected = SelectedPaths::default();
        for (planned, score) in by_score {
            if selected.paths.len() >= request.max_items
                || request.target_bytes.is_some_and(|target| bytes >= target)
            {
                break;
            }
            // A duplicate or descendant must not consume a comparison slot
            // or count the same resource toward the objective twice.
            if selected.overlaps(score) {
                continue;
            }
            selected.insert(score);
            bytes = bytes.saturating_add(planned.bytes);
            // Keep the counterfactual diagnostic serializable even when
            // individually finite losses overflow their aggregate.
            risk = (risk + planned.expected_loss).min(f64::MAX);
        }
        (bytes, risk)
    };

    // Greedy by value; deterministic tie-breaks.
    plannable.sort_by(|a, b| {
        b.0.value
            .partial_cmp(&a.0.value)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                if request.objective == PlanObjective::Bytes {
                    b.0.bytes.cmp(&a.0.bytes)
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.0.path.cmp(&b.0.path))
            .then_with(|| a.0.decision_id.cmp(&b.0.decision_id))
    });

    // Greedy pass: take in value order whatever the budget, batch size and
    // target still allow. Skipping past an item that does not fit is what
    // makes this a set choice rather than a prefix.
    let mut chosen_idx: Vec<usize> = Vec::new();
    let mut planned_bytes = 0u64;
    let mut risk_used = 0.0f64;
    let mut selected = SelectedPaths::default();
    for (index, (planned, score)) in plannable.iter().enumerate() {
        let target_met = request
            .target_bytes
            .is_some_and(|target| planned_bytes >= target);
        let next_risk = risk_used + planned.expected_loss;
        let over_budget =
            !next_risk.is_finite() || risk_budget.is_some_and(|budget| next_risk > budget + 1e-9);
        if target_met
            || chosen_idx.len() >= request.max_items
            || over_budget
            || selected.overlaps(score)
        {
            continue;
        }
        selected.insert(score);
        planned_bytes = planned_bytes.saturating_add(planned.bytes);
        risk_used = next_risk;
        chosen_idx.push(index);
    }
    let mut target_met = request
        .target_bytes
        .is_some_and(|target| planned_bytes >= target);
    // Best-single fallback: when the greedy set falls short of the target
    // (or has none), the single largest candidate that fits the budget on
    // its own beats a bundle of small safe ones if it reclaims more.
    if request.objective == PlanObjective::Bytes && !target_met && request.max_items >= 1 {
        let best_single = plannable
            .iter()
            .enumerate()
            .filter(|(_, (planned, _))| {
                risk_budget.is_none_or(|budget| planned.expected_loss <= budget + 1e-9)
            })
            .max_by(|(_, (a, _)), (_, (b, _))| {
                a.bytes.cmp(&b.bytes).then_with(|| b.path.cmp(&a.path))
            });
        if let Some((index, (planned, _))) = best_single
            && planned.bytes > planned_bytes
        {
            chosen_idx = vec![index];
            planned_bytes = planned.bytes;
            risk_used = planned.expected_loss;
            target_met = request
                .target_bytes
                .is_some_and(|target| planned_bytes >= target);
        }
    }

    if request.objective == PlanObjective::Bytes
        && let Some(cover) = lower_risk_cover(&plannable, &chosen_idx, request, risk_budget)
    {
        chosen_idx = cover.indices;
        planned_bytes = u64::try_from(cover.bytes).unwrap_or(u64::MAX);
        risk_used = cover.risk;
        target_met = true;
    }

    // Rebuild from the final set, including target-cover replacements, so
    // overlap explanations never retain discarded choices.
    let mut selected = SelectedPaths::default();
    for &index in &chosen_idx {
        selected.insert(&plannable[index].1);
    }
    let mut chosen = Vec::with_capacity(chosen_idx.len());
    let mut chosen_scores = Vec::with_capacity(chosen_idx.len());
    let mut deferred_scores = Vec::new();
    let mut skipped = Vec::new();
    let mut overlapping = Vec::new();
    for (index, (mut planned, score)) in plannable.into_iter().enumerate() {
        if let Some(rank) = chosen_idx
            .iter()
            .position(|&chosen_index| chosen_index == index)
        {
            planned.rank = rank + 1;
            chosen.push(planned);
            chosen_scores.push(score);
        } else if selected.overlaps(&score) {
            overlapping.push(planned);
            deferred_scores.push(score);
        } else {
            skipped.push(planned);
            deferred_scores.push(score);
        }
    }
    // Only budget/size skips are worth listing; a target already met is a
    // success, not a skip.
    if target_met {
        skipped.clear();
    }
    let plan = BatchPlan {
        level: format!("{:?}", request.level).to_lowercase(),
        objective: request.objective,
        target_bytes: request.target_bytes,
        planned_bytes,
        risk_budget,
        risk_used,
        chosen,
        skipped_for_budget: skipped,
        skipped_for_no_gain: no_gain,
        skipped_for_overlap: overlapping,
        top_n_risk,
        top_n_bytes,
        target_met,
    };
    (chosen_scores, deferred_scores, plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::patterns::ArtifactClassification;
    use crate::scanner::scoring::{
        ArtifactCertainty, DecisionOutcome, EvidenceLedger, ScoreFactors,
    };
    use std::time::Duration;

    fn candidate(
        path: &str,
        bytes: u64,
        posterior: f64,
        score: f64,
        action: DecisionAction,
    ) -> CandidacyScore {
        CandidacyScore {
            path: PathBuf::from(path),
            identity: None,
            total_score: score,
            factors: ScoreFactors {
                location: 0.9,
                name: 0.9,
                age: 1.0,
                size: 0.5,
                structure: 0.5,
                pressure_multiplier: 1.0,
            },
            vetoed: false,
            veto_reason: None,
            classification: ArtifactClassification::unknown(),
            size_bytes: bytes,
            age: Duration::from_hours(3),
            decision: DecisionOutcome {
                action,
                posterior_abandoned: posterior,
                expected_loss_keep: 0.0,
                expected_loss_delete: 0.0,
                calibration_score: 1.0,
                fallback_active: false,
                certainty: ArtifactCertainty::Likely,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: String::new(),
            },
        }
    }

    fn request(level: PressureLevel, target: Option<u64>, budget: Option<f64>) -> PlanRequest {
        PlanRequest {
            level,
            objective: PlanObjective::Bytes,
            target_bytes: target,
            max_items: 10,
            risk_budget: budget,
            false_positive_loss: 50.0,
            include_review: false,
        }
    }

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    #[test]
    fn artifact_objective_prefers_low_loss_removals_without_fabricating_bytes() {
        let zero = identified("/cache/zero", 0, 7, 1);
        let mut small = identified("/cache/small", 4096, 7, 2);
        small.decision.posterior_abandoned = 0.98;
        let mut huge = identified("/cache/huge", 100 * GIB, 7, 3);
        huge.decision.posterior_abandoned = 0.90;
        huge.total_score = 3.0;
        let candidates = vec![huge, small, zero];
        let mut req = request(PressureLevel::Critical, None, None);
        req.max_items = 1;

        let (byte_chosen, byte_plan) = plan_batch(candidates.clone(), &req);
        assert_eq!(byte_chosen[0].path, Path::new("/cache/huge"));
        assert_eq!(byte_plan.planned_bytes, 100 * GIB);
        assert_eq!(byte_plan.objective, PlanObjective::Bytes);

        req.objective = PlanObjective::ArtifactRemovals;
        let (chosen, plan) = plan_batch(candidates.clone(), &req);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/cache/zero"));
        assert_eq!(plan.planned_bytes, 0);
        assert_eq!(plan.chosen[0].bytes, 0);
        assert_eq!(plan.objective, PlanObjective::ArtifactRemovals);
        assert!(!plan.target_met);
        assert!(plan.summary_line().contains("objective=artifact_removals"));
        assert!(
            plan.explain_choice(1)
                .unwrap()
                .contains("removes an eligible artifact")
        );
        assert_eq!(
            serde_json::to_value(&plan).unwrap()["objective"],
            "artifact_removals"
        );

        req.max_items = 2;
        req.risk_budget = Some(1.5);
        let (chosen, plan) = plan_batch(candidates, &req);
        assert_eq!(
            chosen.iter().map(|c| c.path.as_path()).collect::<Vec<_>>(),
            [Path::new("/cache/zero"), Path::new("/cache/small")]
        );
        assert_eq!(plan.planned_bytes, 4096);
        assert!(plan.risk_used <= 1.5 + 1e-9);
        assert_eq!(plan.skipped_for_budget.len(), 1);
        assert_finite_plan(&plan);
    }

    #[test]
    fn zero_byte_artifact_gain_requires_an_observed_directory() {
        let mut candidates = vec![
            identified("/cache/directory", 0, 7, 1),
            candidate("/cache/unknown", 0, 1.0, 2.0, DecisionAction::Delete),
        ];
        for (path, kind, inode) in [
            ("/cache/file", FsEntryKind::File, 2),
            ("/cache/link", FsEntryKind::Symlink, 3),
            ("/cache/other", FsEntryKind::Other, 4),
        ] {
            let mut score = identified(path, 0, 7, inode);
            score.identity.as_mut().unwrap().kind = kind;
            score.decision.posterior_abandoned = 1.0;
            candidates.push(score);
        }
        let mut req = request(PressureLevel::Critical, None, None);
        let (byte_chosen, byte_plan) = plan_batch(candidates.clone(), &req);
        assert!(byte_chosen.is_empty());
        assert_eq!(byte_plan.planned_bytes, 0);

        req.objective = PlanObjective::ArtifactRemovals;
        let (chosen, plan) = plan_batch(candidates, &req);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/cache/directory"));
        assert_eq!(plan.planned_bytes, 0);
        assert!(plan.risk_used > 0.0);
        assert_finite_plan(&plan);
    }

    #[test]
    fn artifact_objective_preserves_risk_and_item_limits_and_rejects_byte_targets() {
        let candidates = vec![
            identified("/cache/zero", 0, 7, 1),
            identified("/cache/large", GIB, 7, 2),
        ];
        let mut req = request(PressureLevel::Critical, None, None);
        req.objective = PlanObjective::ArtifactRemovals;
        for target in [Some(0), Some(1), Some(GIB)] {
            req.target_bytes = target;
            let (chosen, plan) = plan_batch(candidates.clone(), &req);
            assert!(chosen.is_empty(), "{plan:?}");
            assert_eq!(plan.planned_bytes, 0);
            assert_eq!(plan.risk_used, 0.0);
        }
        req.target_bytes = None;
        req.risk_budget = Some(0.0);
        assert!(plan_batch(candidates.clone(), &req).0.is_empty());
        req.risk_budget = None;
        req.max_items = 0;
        assert!(plan_batch(candidates.clone(), &req).0.is_empty());
        req.max_items = 1;
        let (chosen, plan) = plan_batch(candidates.clone(), &req);
        assert_eq!(chosen.len(), 1);
        assert!(plan.risk_used > 0.0);

        req.objective = PlanObjective::Bytes;
        req.target_bytes = Some(0);
        assert!(plan_batch(candidates, &req).0.is_empty());
    }

    #[test]
    fn a_parent_and_child_cannot_satisfy_a_target_with_the_same_bytes() {
        let candidates = vec![
            candidate("/p/target", 6 * GIB, 0.9, 3.0, DecisionAction::Delete),
            candidate("/p/target/debug", 5 * GIB, 0.9, 2.0, DecisionAction::Delete),
            candidate("/p/cache", 4 * GIB, 0.9, 1.0, DecisionAction::Delete),
        ];
        let mut req = request(PressureLevel::Orange, Some(10 * GIB), None);
        req.max_items = 2;
        let (chosen, plan) = plan_batch(candidates, &req);
        assert_eq!(
            chosen.iter().map(|c| c.path.as_path()).collect::<Vec<_>>(),
            vec![Path::new("/p/target"), Path::new("/p/cache")]
        );
        assert!(plan.target_met);
        assert_eq!(plan.planned_bytes, 10 * GIB);
        // The counterfactual must also skip overlaps BEFORE its slot limit.
        assert_eq!(plan.top_n_bytes, 10 * GIB);
        assert_eq!(plan.skipped_for_overlap.len(), 1);
        assert_eq!(
            plan.skipped_for_overlap[0].path,
            Path::new("/p/target/debug")
        );
        assert!(plan.skipped_for_budget.is_empty());
        assert_finite_plan(&plan);
    }

    #[test]
    fn a_safer_child_excludes_its_parent_without_excluding_other_roots() {
        let candidates = vec![
            candidate("/p/target", 6 * GIB, 0.8, 3.0, DecisionAction::Delete),
            candidate(
                "/p/target/debug",
                5 * GIB,
                0.99,
                2.0,
                DecisionAction::Delete,
            ),
            candidate("/p/cache", GIB, 0.9, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(
            candidates,
            &request(PressureLevel::Orange, Some(6 * GIB), None),
        );
        assert_eq!(
            chosen.iter().map(|c| c.path.as_path()).collect::<Vec<_>>(),
            vec![Path::new("/p/target/debug"), Path::new("/p/cache")]
        );
        assert_eq!(plan.planned_bytes, 6 * GIB);
        assert!(plan.target_met);
        assert_eq!(plan.skipped_for_overlap[0].path, Path::new("/p/target"));
    }

    #[test]
    fn duplicate_paths_are_one_cleanup_unit_not_extra_capacity() {
        let item = candidate("/p/target", 5 * GIB, 0.9, 1.0, DecisionAction::Delete);
        let (chosen, plan) = plan_batch(
            vec![item.clone(), item.clone(), item],
            &request(PressureLevel::Critical, Some(8 * GIB), None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(plan.planned_bytes, 5 * GIB);
        assert_eq!(plan.top_n_bytes, 5 * GIB);
        assert!(!plan.target_met);
        assert_eq!(plan.skipped_for_overlap.len(), 2);
        assert!(plan.skipped_for_budget.is_empty());
        assert!(plan.summary_line().contains("skipped_for_overlap=2"));
    }

    #[test]
    fn path_components_not_string_prefixes_determine_overlap() {
        let candidates = vec![
            candidate("/p/cache", 6 * GIB, 0.9, 1.0, DecisionAction::Delete),
            candidate("/p/cache-other", 5 * GIB, 0.9, 1.0, DecisionAction::Delete),
            candidate("/p/target/a", GIB, 0.9, 1.0, DecisionAction::Delete),
            candidate("/p/target/b", GIB, 0.9, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(candidates, &request(PressureLevel::Orange, None, None));
        assert_eq!(chosen.len(), 4);
        assert_eq!(plan.planned_bytes, 13 * GIB);
        assert!(plan.skipped_for_overlap.is_empty());
    }

    #[test]
    fn overlap_explanations_follow_the_final_single_item_replacement() {
        let candidates = vec![
            candidate("/p/target", 100 * GIB, 0.0, 1.0, DecisionAction::Delete),
            candidate("/p/target/a", 40 * GIB, 0.99, 1.0, DecisionAction::Delete),
            candidate("/p/target/b", 40 * GIB, 0.99, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(
            candidates,
            &request(PressureLevel::Orange, None, Some(50.0)),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/target"));
        assert_eq!(plan.planned_bytes, 100 * GIB);
        assert_eq!(plan.skipped_for_overlap.len(), 2);
        assert!(plan.skipped_for_budget.is_empty());
        assert!(plan.skipped_for_overlap.iter().all(|item| item.rank == 0));
    }

    #[test]
    fn overlap_plans_are_disjoint_and_deterministic_under_permutation() {
        let candidates = vec![
            candidate("/p/a", 12 * GIB, 0.85, 1.0, DecisionAction::Delete),
            candidate("/p/a/target", 8 * GIB, 0.95, 1.0, DecisionAction::Delete),
            candidate(
                "/p/a/target/debug",
                7 * GIB,
                0.99,
                1.0,
                DecisionAction::Delete,
            ),
            candidate("/p/a/cache", 3 * GIB, 0.95, 1.0, DecisionAction::Delete),
            candidate("/p/b", 4 * GIB, 0.95, 1.0, DecisionAction::Delete),
        ];
        let req = request(PressureLevel::Orange, Some(15 * GIB), Some(20.0));
        let (_, reference) = plan_batch(candidates.clone(), &req);
        let mut seed = 0x1234_5678u64;
        for _ in 0..100 {
            let mut shuffled = candidates.clone();
            for i in (1..shuffled.len()).rev() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let j = usize::try_from(seed % (i as u64 + 1)).unwrap();
                shuffled.swap(i, j);
            }
            let (chosen, plan) = plan_batch(shuffled, &req);
            assert_eq!(plan, reference);
            for (i, first) in chosen.iter().enumerate() {
                for second in chosen.iter().skip(i + 1) {
                    assert!(!first.path.starts_with(&second.path));
                    assert!(!second.path.starts_with(&first.path));
                }
            }
            assert_eq!(
                plan.planned_bytes,
                chosen.iter().map(|c| c.size_bytes).sum::<u64>()
            );
            assert_finite_plan(&plan);
        }
    }

    #[test]
    fn old_persisted_plans_default_to_bytes_and_no_overlap_explanations() {
        let (_, plan) = plan_batch(Vec::new(), &request(PressureLevel::Green, None, None));
        let mut value = serde_json::to_value(&plan).unwrap();
        value.as_object_mut().unwrap().remove("skipped_for_overlap");
        value.as_object_mut().unwrap().remove("skipped_for_no_gain");
        value.as_object_mut().unwrap().remove("objective");
        let decoded: BatchPlan = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.objective, PlanObjective::Bytes);
        assert_eq!(decoded, plan);
    }

    #[test]
    fn the_large_mid_posterior_candidate_goes_first_for_a_byte_target() {
        let candidates = vec![
            candidate("/p/small", 200 * MIB, 0.95, 2.0, DecisionAction::Delete),
            candidate("/p/large", 40 * GIB, 0.85, 1.6, DecisionAction::Delete),
            candidate("/p/medium", 2 * GIB, 0.90, 1.8, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(
            candidates,
            &request(PressureLevel::Orange, Some(30 * GIB), Some(250.0)),
        );
        assert_eq!(chosen.len(), 1, "{plan:?}");
        assert_eq!(chosen[0].path, Path::new("/p/large"));
        assert!(plan.target_met);
        assert_eq!(plan.planned_bytes, 40 * GIB);
        assert!((plan.risk_used - 7.5).abs() < 1e-9, "{}", plan.risk_used);
        // Top-N by score would have taken small, medium, large: 2.5 + 5 + 7.5.
        assert!((plan.top_n_risk - 15.0).abs() < 1e-9, "{}", plan.top_n_risk);
        assert!(plan.risk_used < plan.top_n_risk);
        assert!(
            plan.skipped_for_budget.is_empty(),
            "a met target is not a skip"
        );
        let why = plan.explain_choice(1).unwrap();
        assert!(why.contains("chosen 1st"), "{why}");
        assert!(why.contains("posterior 0.85"), "{why}");
        assert!(why.contains("reaches the target"), "{why}");
        assert!(why.contains("50% of the risk"), "{why}");
        assert!(
            plan.summary_line()
                .starts_with("level=orange target_bytes=")
        );
    }

    #[test]
    fn budget_and_batch_size_bound_the_set_and_list_the_skipped() {
        let candidates = vec![
            candidate("/p/a", 10 * GIB, 0.60, 1.0, DecisionAction::Delete), // loss 20
            candidate("/p/b", 10 * GIB, 0.70, 1.0, DecisionAction::Delete), // loss 15
            candidate("/p/c", 10 * GIB, 0.90, 1.0, DecisionAction::Delete), // loss 5
            candidate("/p/d", GIB, 0.99, 1.0, DecisionAction::Delete),      // loss 0.5
        ];
        let (chosen, plan) = plan_batch(
            candidates.clone(),
            &request(PressureLevel::Green, None, Some(21.0)),
        );
        let paths: Vec<_> = chosen
            .iter()
            .map(|c| c.path.to_string_lossy().into_owned())
            .collect();
        // Greedy by bytes/loss: c (2 GiB/unit), d (2 GiB/unit, fewer bytes), b, a.
        // c (5) + d (0.5) + b (15) = 20.5 fits; a (20) does not.
        assert_eq!(paths, vec!["/p/c", "/p/d", "/p/b"], "{plan:?}");
        assert_eq!(plan.skipped_for_budget.len(), 1);
        assert_eq!(plan.skipped_for_budget[0].path, Path::new("/p/a"));
        assert!(!plan.target_met);
        assert!(plan.risk_used <= 21.0);
        let mut small = request(PressureLevel::Green, None, None);
        small.max_items = 2;
        let (chosen, plan) = plan_batch(candidates, &small);
        assert_eq!(chosen.len(), 2);
        assert_eq!(plan.skipped_for_budget.len(), 2);
    }

    #[test]
    fn review_is_planned_only_in_emergency_and_keep_never() {
        let candidates = vec![
            candidate("/p/review", 5 * GIB, 0.9, 1.0, DecisionAction::Review),
            candidate("/p/keep", 5 * GIB, 0.9, 1.0, DecisionAction::Keep),
            candidate("/p/delete", GIB, 0.9, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) =
            plan_batch(candidates.clone(), &request(PressureLevel::Red, None, None));
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/delete"));
        assert!(
            plan.skipped_for_budget.is_empty(),
            "unplannable candidates are not skips"
        );
        let mut emergency = request(PressureLevel::Critical, None, None);
        emergency.include_review = true;
        let (chosen, _) = plan_batch(candidates, &emergency);
        assert_eq!(chosen.len(), 2);
        assert!(
            chosen
                .iter()
                .all(|c| c.decision.action != DecisionAction::Keep)
        );
    }

    #[test]
    fn level_budgets_scale_and_critical_is_unbounded() {
        let table = RiskBudgetByLevel::default();
        assert_eq!(table.budget(PressureLevel::Green, 50.0), Some(50.0));
        assert_eq!(table.budget(PressureLevel::Yellow, 50.0), Some(100.0));
        assert_eq!(table.budget(PressureLevel::Orange, 50.0), Some(250.0));
        assert_eq!(table.budget(PressureLevel::Red, 50.0), Some(500.0));
        assert_eq!(table.budget(PressureLevel::Critical, 50.0), None);
        let bounded = RiskBudgetByLevel {
            critical: Some(20.0),
            ..RiskBudgetByLevel::default()
        };
        assert_eq!(bounded.budget(PressureLevel::Critical, 50.0), Some(1000.0));
    }

    #[test]
    fn plans_are_deterministic_under_permutation() {
        let base = vec![
            candidate("/p/a", 3 * GIB, 0.80, 1.0, DecisionAction::Delete),
            candidate("/p/b", 3 * GIB, 0.80, 1.2, DecisionAction::Delete),
            candidate("/p/c", 6 * GIB, 0.60, 1.4, DecisionAction::Delete),
            candidate("/p/d", 512 * MIB, 0.99, 1.1, DecisionAction::Delete),
            candidate("/p/e", 3 * GIB, 0.80, 0.9, DecisionAction::Delete),
        ];
        let req = request(PressureLevel::Yellow, Some(7 * GIB), Some(100.0));
        let (reference, reference_plan) = plan_batch(base.clone(), &req);
        let reference_paths: Vec<_> = reference.iter().map(|c| c.path.clone()).collect();
        let mut seed = 0x1234_5678u64;
        for _ in 0..50 {
            let mut shuffled = base.clone();
            for i in (1..shuffled.len()).rev() {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let j = usize::try_from(seed % (i as u64 + 1)).unwrap_or(0);
                shuffled.swap(i, j);
            }
            let (chosen, plan) = plan_batch(shuffled, &req);
            let paths: Vec<_> = chosen.iter().map(|c| c.path.clone()).collect();
            assert_eq!(paths, reference_paths);
            assert_eq!(plan, reference_plan);
        }
        // The high-value half-GiB item is redundant in a sufficient cover.
        assert!(!reference_paths.contains(&PathBuf::from("/p/d")));
        assert!(reference_plan.target_met);
        assert!(reference_plan.risk_used < 30.5);
        // Untargeted requests still retain ordinary value-first ordering.
        let (untargeted, _) = plan_batch(base, &request(PressureLevel::Yellow, None, Some(100.0)));
        assert_eq!(untargeted[0].path, Path::new("/p/d"));
    }

    /// The greedy set is never over budget and reclaims at least half of
    /// what the best 0/1 subset within the same budget would, on random
    /// small instances.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn greedy_is_within_factor_two_of_the_brute_force_optimum() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _case in 0..300 {
            let n = 2 + (next() % 7) as usize;
            let candidates: Vec<CandidacyScore> = (0..n)
                .map(|i| {
                    let bytes = (1 + next() % 64) * MIB;
                    let posterior = 0.5 + (next() % 50) as f64 / 100.0;
                    candidate(
                        &format!("/p/{i}"),
                        bytes,
                        posterior,
                        1.0,
                        DecisionAction::Delete,
                    )
                })
                .collect();
            let losses: Vec<f64> = candidates
                .iter()
                .map(|c| ((1.0 - c.decision.posterior_abandoned) * 50.0).max(1e-6))
                .collect();
            let total_loss: f64 = losses.iter().sum();
            let budget = total_loss * (0.2 + (next() % 60) as f64 / 100.0);
            let mut req = request(PressureLevel::Orange, None, Some(budget));
            req.max_items = n;
            let (chosen, plan) = plan_batch(candidates.clone(), &req);
            assert!(plan.risk_used <= budget + 1e-6, "over budget: {plan:?}");
            let greedy_bytes: u64 = chosen.iter().map(|c| c.size_bytes).sum();
            assert_eq!(greedy_bytes, plan.planned_bytes);
            // Brute force over all subsets.
            let mut best = 0u64;
            for mask in 0u32..(1 << n) {
                let mut loss = 0.0;
                let mut bytes = 0u64;
                for (i, c) in candidates.iter().enumerate() {
                    if mask & (1 << i) != 0 {
                        loss += losses[i];
                        bytes += c.size_bytes;
                    }
                }
                if loss <= budget + 1e-9 {
                    best = best.max(bytes);
                }
            }
            // Greedy plus the first skipped item exceeds the optimum for a
            // fractional knapsack, so greedy alone is at least half of it
            // whenever the optimum is nonzero.
            assert!(
                greedy_bytes * 2 >= best || best == 0,
                "greedy {greedy_bytes} vs optimum {best}: {plan:?}"
            );
        }
    }

    fn assert_finite_plan(plan: &BatchPlan) {
        assert!(plan.risk_budget.is_none_or(f64::is_finite));
        assert!(plan.risk_used.is_finite());
        assert!(plan.top_n_risk.is_finite());
        for item in plan
            .chosen
            .iter()
            .chain(&plan.skipped_for_budget)
            .chain(&plan.skipped_for_no_gain)
            .chain(&plan.skipped_for_overlap)
        {
            assert!(item.posterior.is_finite());
            assert!(item.expected_loss.is_finite());
            assert!(item.value.is_finite());
        }
        // Non-finite JSON numbers serialize as null and cannot round-trip
        // into required f64 fields, so validate the actual persisted shape.
        let encoded = serde_json::to_string(plan).unwrap();
        let decoded: BatchPlan = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.chosen.len(), plan.chosen.len());
        assert_eq!(decoded.risk_budget, plan.risk_budget);
    }

    #[test]
    fn malformed_posterior_never_becomes_a_cheap_deletion() {
        for posterior in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.1] {
            for level in [PressureLevel::Green, PressureLevel::Critical] {
                let candidates = vec![
                    candidate(
                        "/p/invalid",
                        40 * GIB,
                        posterior,
                        2.0,
                        DecisionAction::Delete,
                    ),
                    candidate("/p/valid", GIB, 0.9, 1.0, DecisionAction::Delete),
                ];
                let mut req = request(level, None, None);
                req.include_review = true;
                let (chosen, plan) = plan_batch(candidates, &req);
                assert_eq!(chosen.len(), 1, "posterior={posterior}, {plan:?}");
                assert_eq!(chosen[0].path, Path::new("/p/valid"));
                assert_eq!(plan.top_n_bytes, GIB);
                assert!(plan.skipped_for_budget.is_empty());
                assert_finite_plan(&plan);
            }
        }
    }

    #[test]
    fn invalid_scores_are_not_eligible_for_planning() {
        for score in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let candidates = vec![candidate("/p/a", GIB, 0.99, score, DecisionAction::Delete)];
            let (chosen, plan) =
                plan_batch(candidates, &request(PressureLevel::Critical, None, None));
            assert!(chosen.is_empty());
            assert_finite_plan(&plan);
        }
    }

    #[test]
    fn malformed_direct_budgets_fail_closed_even_in_emergency() {
        for budget in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let candidates = vec![candidate("/p/a", GIB, 1.0, 1.0, DecisionAction::Delete)];
            let (chosen, plan) = plan_batch(
                candidates,
                &request(PressureLevel::Critical, Some(GIB), Some(budget)),
            );
            assert!(chosen.is_empty(), "budget={budget}, {plan:?}");
            assert!(!plan.target_met);
            assert_eq!(plan.risk_budget, Some(0.0));
            assert_eq!(plan.risk_used, 0.0);
            assert_eq!(plan.skipped_for_budget.len(), 1);
            assert_finite_plan(&plan);
        }
    }

    #[test]
    fn malformed_loss_units_cannot_disable_the_risk_limit() {
        for loss in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -50.0, 0.0] {
            for budget in [None, Some(100.0)] {
                let candidates = vec![candidate("/p/a", GIB, 0.99, 1.0, DecisionAction::Delete)];
                let mut req = request(PressureLevel::Critical, None, budget);
                req.false_positive_loss = loss;
                let (chosen, plan) = plan_batch(candidates, &req);
                assert!(chosen.is_empty(), "loss={loss}, {plan:?}");
                assert_eq!(plan.risk_budget, Some(0.0));
                assert_eq!(plan.risk_used, 0.0);
                assert_finite_plan(&plan);
                assert_eq!(
                    RiskBudgetByLevel::default().budget(PressureLevel::Critical, loss),
                    Some(0.0)
                );
            }
        }
    }

    #[test]
    fn malformed_and_overflowing_level_budgets_fail_closed() {
        for multiple in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, f64::MAX] {
            let table = RiskBudgetByLevel {
                green: multiple,
                yellow: multiple,
                orange: multiple,
                red: multiple,
                critical: Some(multiple),
            };
            for level in [
                PressureLevel::Green,
                PressureLevel::Yellow,
                PressureLevel::Orange,
                PressureLevel::Red,
                PressureLevel::Critical,
            ] {
                assert_eq!(table.budget(level, 50.0), Some(0.0));
            }
        }
    }

    #[test]
    fn review_opt_in_cannot_bypass_the_emergency_requirement() {
        for level in [
            PressureLevel::Green,
            PressureLevel::Yellow,
            PressureLevel::Orange,
            PressureLevel::Red,
        ] {
            let candidates = vec![candidate("/p/a", GIB, 0.99, 1.0, DecisionAction::Review)];
            let mut req = request(level, None, None);
            req.include_review = true;
            let (chosen, plan) = plan_batch(candidates, &req);
            assert!(chosen.is_empty(), "{level:?}: {plan:?}");
        }
    }

    #[test]
    fn suspended_categories_and_vetoes_survive_emergency_planning() {
        for action in [DecisionAction::Delete, DecisionAction::Review] {
            let mut suspended = candidate("/p/suspended", GIB, 0.99, 1.0, action);
            suspended.decision.category_suspended = true;
            let mut vetoed = candidate("/p/vetoed", GIB, 0.99, 1.0, action);
            vetoed.vetoed = true;
            let candidates = vec![suspended, vetoed];
            let mut req = request(PressureLevel::Critical, None, None);
            req.include_review = true;
            let (chosen, plan) = plan_batch(candidates, &req);
            assert!(chosen.is_empty());
            assert!(plan.skipped_for_budget.is_empty());
            assert_finite_plan(&plan);
        }
    }

    #[test]
    fn unbounded_budget_does_not_allow_risk_accounting_to_overflow() {
        let candidates = vec![
            candidate("/p/a", GIB, 0.0, 1.0, DecisionAction::Delete),
            candidate("/p/b", GIB, 0.0, 1.0, DecisionAction::Delete),
        ];
        let mut req = request(PressureLevel::Critical, None, None);
        req.false_positive_loss = f64::MAX;
        let (chosen, plan) = plan_batch(candidates, &req);
        assert_eq!(chosen.len(), 1);
        assert_eq!(plan.skipped_for_budget.len(), 1);
        assert_eq!(plan.risk_used, f64::MAX);
        assert_eq!(plan.top_n_risk, f64::MAX);
        assert_finite_plan(&plan);
    }

    #[test]
    fn meeting_a_small_target_does_not_justify_a_riskier_oversized_deletion() {
        let (chosen, plan) = plan_batch(
            vec![
                candidate("/p/oversized", 100 * GIB, 0.8, 1.0, DecisionAction::Delete),
                candidate("/p/sufficient", GIB, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Orange, Some(GIB), None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/sufficient"));
        assert_eq!(plan.planned_bytes, GIB);
        assert!((plan.risk_used - 0.5).abs() < 1e-9);
        assert!(plan.target_met);
        assert_finite_plan(&plan);
    }

    #[test]
    fn two_safer_items_can_replace_a_single_greedy_overshoot() {
        let (chosen, plan) = plan_batch(
            vec![
                candidate("/p/huge", 1000 * GIB, 0.6, 1.0, DecisionAction::Delete),
                candidate("/p/a", 6 * GIB, 0.99, 1.0, DecisionAction::Delete),
                candidate("/p/b", 4 * GIB, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Orange, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0].path, Path::new("/p/a"));
        assert_eq!(chosen[1].path, Path::new("/p/b"));
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!((plan.risk_used - 1.0).abs() < 1e-9);
        assert!(plan.target_met);
    }

    #[test]
    fn sufficient_later_item_removes_a_redundant_greedy_prefix() {
        let (chosen, plan) = plan_batch(
            vec![
                candidate("/p/tiny", MIB, 1.0, 1.0, DecisionAction::Delete),
                candidate("/p/enough", 10 * GIB, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Yellow, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/enough"));
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!((plan.risk_used - 0.5).abs() < 1e-9);
    }

    #[test]
    fn sufficient_singletons_are_considered_despite_a_tiny_item_slot_trap() {
        let candidates = vec![
            candidate("/p/tiny-a", MIB, 1.0, 1.0, DecisionAction::Delete),
            candidate("/p/tiny-b", MIB, 1.0, 1.0, DecisionAction::Delete),
            candidate("/p/huge", 100 * GIB, 0.5, 1.0, DecisionAction::Delete),
            candidate("/p/enough", 10 * GIB, 0.99, 1.0, DecisionAction::Delete),
        ];
        let mut req = request(PressureLevel::Orange, Some(10 * GIB), None);
        req.max_items = 2;
        let (chosen, plan) = plan_batch(candidates, &req);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/enough"));
        assert!(plan.target_met);
        assert!((plan.risk_used - 0.5).abs() < 1e-9);
    }

    #[test]
    fn cover_search_does_not_override_risk_or_item_limits() {
        let candidates = vec![
            candidate("/p/huge", 1000 * GIB, 0.6, 1.0, DecisionAction::Delete),
            candidate("/p/a", 6 * GIB, 0.99, 1.0, DecisionAction::Delete),
            candidate("/p/b", 4 * GIB, 0.99, 1.0, DecisionAction::Delete),
        ];
        let mut req = request(PressureLevel::Orange, Some(10 * GIB), Some(1.1));
        req.max_items = 1;
        let (chosen, plan) = plan_batch(candidates.clone(), &req);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/a"));
        assert!(!plan.target_met);
        assert!(plan.risk_used <= 1.1);
        req.max_items = 2;
        let (_, plan) = plan_batch(candidates, &req);
        assert!(plan.target_met);
        assert!(plan.risk_used <= 1.1);
    }

    #[test]
    fn target_alternatives_do_not_add_overlapping_capacity() {
        let candidates = vec![
            candidate("/p/cache", 6 * GIB, 0.99, 1.0, DecisionAction::Delete),
            candidate("/p/cache/sub", 5 * GIB, 1.0, 1.0, DecisionAction::Delete),
            candidate("/p/other", 4 * GIB, 0.99, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(
            candidates,
            &request(PressureLevel::Orange, Some(10 * GIB), Some(2.0)),
        );
        // The old greedy set picked child+other (9 GiB), then stopped short.
        // Parent+other reaches the target without double-counting the child.
        assert!(plan.target_met);
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0].path, Path::new("/p/cache"));
        assert_eq!(chosen[1].path, Path::new("/p/other"));
        assert_eq!(plan.skipped_for_overlap.len(), 1);
        assert_eq!(plan.skipped_for_overlap[0].path, Path::new("/p/cache/sub"));
        for (index, planned) in plan.chosen.iter().enumerate() {
            assert_eq!(planned.rank, index + 1);
            assert_eq!(planned.path, chosen[index].path);
        }
    }

    #[test]
    fn target_cover_trimming_uses_unsaturated_bytes() {
        let (chosen, plan) = plan_batch(
            vec![
                candidate("/p/almost", u64::MAX - 5, 0.99, 1.0, DecisionAction::Delete),
                candidate("/p/necessary-tail", 10, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Critical, Some(u64::MAX), None),
        );
        assert_eq!(chosen.len(), 2);
        assert!(plan.target_met);
        assert_eq!(plan.planned_bytes, u64::MAX);
        assert!((plan.risk_used - 1.0).abs() < 1e-9);
        assert_finite_plan(&plan);
    }

    #[test]
    fn absent_unreachable_and_zero_targets_preserve_their_contracts() {
        let candidates = vec![
            candidate("/p/large", 100 * GIB, 0.8, 1.0, DecisionAction::Delete),
            candidate("/p/small", GIB, 0.99, 1.0, DecisionAction::Delete),
        ];
        let (chosen, plan) = plan_batch(
            candidates.clone(),
            &request(PressureLevel::Orange, None, None),
        );
        assert_eq!(chosen.len(), 2);
        assert_eq!(chosen[0].path, Path::new("/p/large"));
        assert_eq!(plan.planned_bytes, 101 * GIB);
        let (_, unreachable) = plan_batch(
            candidates.clone(),
            &request(PressureLevel::Orange, Some(200 * GIB), None),
        );
        assert!(!unreachable.target_met);
        assert_eq!(unreachable.planned_bytes, plan.planned_bytes);
        assert_eq!(unreachable.risk_used, plan.risk_used);
        let (chosen, zero) = plan_batch(
            candidates.clone(),
            &request(PressureLevel::Orange, Some(0), None),
        );
        assert!(chosen.is_empty());
        assert!(zero.target_met);
        let mut req = request(PressureLevel::Orange, Some(GIB), None);
        req.max_items = 0;
        assert!(plan_batch(candidates, &req).0.is_empty());
    }

    /// ts2 2026-10-15: at Critical with no risk budget and an unreachable
    /// target, a 0-byte target dir was chosen (value 0, expected loss 3.4).
    #[test]
    fn an_empty_candidate_is_never_chosen_even_at_critical() {
        for (target, budget) in [
            (Some(600 * GIB), None),
            (None, None),
            (Some(GIB), Some(100.0)),
        ] {
            let (chosen, plan) = plan_batch(
                vec![
                    candidate("/tmp/empty-target", 0, 0.93, 1.6, DecisionAction::Delete),
                    candidate(
                        "/tmp/old-target",
                        20 * MIB,
                        0.93,
                        1.5,
                        DecisionAction::Delete,
                    ),
                ],
                &request(PressureLevel::Critical, target, budget),
            );
            let paths: Vec<_> = chosen.iter().map(|c| c.path.as_path()).collect();
            assert_eq!(
                paths,
                vec![Path::new("/tmp/old-target")],
                "{target:?} {budget:?}"
            );
            assert_eq!(plan.planned_bytes, 20 * MIB);
        }
        let (chosen, plan) = plan_batch(
            vec![candidate(
                "/tmp/empty",
                0,
                0.99,
                1.0,
                DecisionAction::Delete,
            )],
            &request(PressureLevel::Critical, Some(GIB), None),
        );
        assert!(chosen.is_empty());
        assert!(plan.risk_used.abs() < f64::EPSILON);
    }

    #[test]
    fn equal_risk_covers_prefer_less_excess_then_stable_paths() {
        let (chosen, plan) = plan_batch(
            vec![
                candidate("/p/huge", 100 * GIB, 0.99, 1.0, DecisionAction::Delete),
                candidate("/p/z", 2 * GIB, 0.99, 1.0, DecisionAction::Delete),
                candidate("/p/a", 2 * GIB, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Orange, Some(GIB), None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/a"));
        assert_eq!(plan.chosen[0].rank, 1);
        assert_eq!(plan.chosen[0].path, chosen[0].path);
        assert_eq!(plan.planned_bytes, 2 * GIB);
    }

    #[test]
    fn safety_vetoes_and_review_rules_survive_target_optimization() {
        let mut vetoed = candidate("/p/vetoed", GIB, 1.0, 1.0, DecisionAction::Delete);
        vetoed.vetoed = true;
        let mut suspended = candidate("/p/suspended", GIB, 1.0, 1.0, DecisionAction::Delete);
        suspended.decision.category_suspended = true;
        let candidates = vec![
            vetoed,
            suspended,
            candidate("/p/keep", GIB, 1.0, 1.0, DecisionAction::Keep),
            candidate("/p/review", GIB, 1.0, 1.0, DecisionAction::Review),
            candidate("/p/invalid", GIB, f64::NAN, 1.0, DecisionAction::Delete),
            candidate("/p/valid", 2 * GIB, 0.9, 1.0, DecisionAction::Delete),
        ];
        for level in [
            PressureLevel::Green,
            PressureLevel::Red,
            PressureLevel::Critical,
        ] {
            let req = request(level, Some(GIB), None);
            let (chosen, plan) = plan_batch(candidates.clone(), &req);
            assert_eq!(chosen.len(), 1);
            assert_eq!(chosen[0].path, Path::new("/p/valid"));
            assert!(plan.target_met);
            assert_finite_plan(&plan);
        }
        let mut emergency = request(PressureLevel::Critical, Some(GIB), None);
        emergency.include_review = true;
        let (chosen, _) = plan_batch(candidates, &emergency);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/review"));
    }

    #[test]
    fn sufficient_singletons_match_the_exhaustive_minimum_loss() {
        for trial in 0u32..64 {
            let candidates: Vec<_> = (0u32..6)
                .map(|i| {
                    candidate(
                        &format!("/p/{i}"),
                        u64::from(1 + (trial * 19 + i * 17) % 100) * GIB,
                        0.5 + f64::from((trial * 7 + i * 11) % 50) / 100.0,
                        1.0,
                        DecisionAction::Delete,
                    )
                })
                .collect();
            let req = request(PressureLevel::Orange, Some(GIB), Some(12.5));
            // Every item covers the target. Any multi-item set costs at least
            // its cheapest member, so the optimum is the cheapest fitting one.
            let optimum = candidates
                .iter()
                .map(|c| ((1.0 - c.decision.posterior_abandoned) * 50.0).max(1e-6))
                .filter(|&loss| loss <= 12.5 + 1e-9)
                .min_by(f64::total_cmp);
            let (chosen, plan) = plan_batch(candidates, &req);
            assert_eq!(plan.target_met, optimum.is_some());
            if let Some(optimum) = optimum {
                assert_eq!(chosen.len(), 1);
                assert_eq!(plan.risk_used, optimum);
            } else {
                assert!(chosen.is_empty());
            }
            assert_finite_plan(&plan);
        }
    }

    #[test]
    fn every_supplied_sufficient_incumbent_bounds_the_cover_search_risk() {
        let target = 50 * MIB;
        let req = request(PressureLevel::Orange, Some(target), Some(30.0));
        for trial in 0u32..32 {
            let items: Vec<_> = (0u32..6)
                .map(|i| {
                    let score = candidate(
                        &format!("/p/{i}"),
                        u64::from(1 + (trial * 19 + i * 17) % 100) * MIB,
                        0.5 + f64::from((trial * 7 + i * 11) % 50) / 100.0,
                        1.0,
                        DecisionAction::Delete,
                    );
                    (item(&score, req.false_positive_loss, req.objective), score)
                })
                .collect();
            // Feed every feasible subset as an incumbent, not only a subset
            // selected by this implementation's greedy policy.
            for mask in 1u32..64 {
                let incumbent: Vec<_> = (0..6).filter(|&i| mask & (1 << i) != 0).collect();
                let bytes: u64 = incumbent.iter().map(|&i| items[i].0.bytes).sum();
                let loss: f64 = incumbent.iter().map(|&i| items[i].0.expected_loss).sum();
                if bytes < target || loss > 30.0 + 1e-9 {
                    continue;
                }
                let cover = lower_risk_cover(&items, &incumbent, &req, req.risk_budget).unwrap();
                assert!(cover.risk <= loss);
                assert!(cover.bytes >= u128::from(target));
                assert!(cover.indices.len() <= req.max_items);
                assert_eq!(
                    cover.bytes,
                    cover
                        .indices
                        .iter()
                        .map(|&i| u128::from(items[i].0.bytes))
                        .sum::<u128>()
                );
                assert_eq!(
                    cover.risk,
                    cover
                        .indices
                        .iter()
                        .map(|&i| items[i].0.expected_loss)
                        .sum::<f64>()
                );
            }
        }
    }

    fn identified(path: &str, bytes: u64, device: u64, inode: u64) -> CandidacyScore {
        let mut score = candidate(path, bytes, 0.99, 1.0, DecisionAction::Delete);
        score.identity = Some(FsIdentity {
            device_id: device,
            inode,
            kind: crate::scanner::walker::FsEntryKind::Directory,
        });
        score
    }

    #[test]
    fn physical_aliases_cannot_manufacture_a_sufficient_byte_target() {
        let (chosen, plan) = plan_batch(
            vec![
                identified("/p/real/target", 6 * GIB, 7, 10),
                identified("/different/alias/target", 6 * GIB, 7, 10),
            ],
            &request(PressureLevel::Orange, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(plan.planned_bytes, 6 * GIB);
        assert_eq!(plan.top_n_bytes, 6 * GIB);
        assert!(!plan.target_met);
        assert_eq!(plan.skipped_for_overlap.len(), 1);
        assert!(plan.skipped_for_budget.is_empty());
        assert!((plan.risk_used - 0.5).abs() < 1e-9);
        assert!((plan.top_n_risk - 0.5).abs() < 1e-9);
        assert_finite_plan(&plan);
    }

    #[test]
    fn alias_duplicates_do_not_consume_slots_needed_for_independent_capacity() {
        let mut req = request(PressureLevel::Orange, Some(10 * GIB), Some(1.1));
        req.max_items = 2;
        let (chosen, plan) = plan_batch(
            vec![
                identified("/p/target", 6 * GIB, 7, 10),
                identified("/alias/target", 6 * GIB, 7, 10),
                identified("/p/independent", 4 * GIB, 7, 11),
            ],
            &req,
        );
        assert_eq!(chosen.len(), 2);
        assert!(chosen.iter().any(|c| c.path == Path::new("/p/independent")));
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert_eq!(plan.top_n_bytes, 10 * GIB);
        assert!(plan.target_met);
        assert_eq!(plan.skipped_for_overlap.len(), 1);
        assert!(plan.risk_used <= 1.1);
        for (index, planned) in plan.chosen.iter().enumerate() {
            assert_eq!(planned.rank, index + 1);
            assert_eq!(planned.path, chosen[index].path);
        }
    }

    #[test]
    fn target_cover_search_cannot_replace_real_capacity_with_cheap_aliases() {
        let mut real = identified("/p/sufficient", 10 * GIB, 7, 20);
        real.decision.posterior_abandoned = 0.8;
        let candidates = vec![
            identified("/p/first", 6 * GIB, 7, 10),
            identified("/alias/second", 6 * GIB, 7, 10),
            real,
        ];
        let (chosen, plan) = plan_batch(
            candidates.clone(),
            &request(PressureLevel::Red, Some(10 * GIB), Some(20.0)),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/p/sufficient"));
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!((plan.risk_used - 10.0).abs() < 1e-9);
        assert!(plan.target_met);
        // No affordable real cover: do not claim that two aliases suffice.
        let (chosen, limited) = plan_batch(
            candidates,
            &request(PressureLevel::Red, Some(10 * GIB), Some(2.0)),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(limited.planned_bytes, 6 * GIB);
        assert!(!limited.target_met);
    }

    #[test]
    fn cover_trimming_rejects_a_duplicate_identity_incumbent() {
        let req = request(PressureLevel::Orange, Some(10 * GIB), None);
        let items: Vec<_> = [
            identified("/p/a", 6 * GIB, 7, 10),
            identified("/alias/b", 6 * GIB, 7, 10),
            identified("/p/sufficient", 10 * GIB, 7, 20),
        ]
        .into_iter()
        .map(|score| (item(&score, req.false_positive_loss, req.objective), score))
        .collect();
        assert!(trim_cover(&items, vec![0, 1], 10 * GIB, None).is_none());
        let cover = lower_risk_cover(&items, &[0, 1], &req, None).unwrap();
        assert_eq!(cover.indices, vec![2]);
        assert_eq!(cover.bytes, u128::from(10 * GIB));
    }

    #[test]
    fn identical_inode_numbers_on_different_devices_are_independent() {
        let (chosen, plan) = plan_batch(
            vec![
                identified("/first/cache", 6 * GIB, 7, 10),
                identified("/second/cache", 4 * GIB, 8, 10),
            ],
            &request(PressureLevel::Orange, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 2);
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!(plan.target_met);
        assert!(plan.skipped_for_overlap.is_empty());
    }

    #[test]
    fn unknown_identities_are_not_a_shared_cleanup_unit_or_veto() {
        let mut vetoed = candidate("/p/vetoed", GIB, 1.0, 1.0, DecisionAction::Delete);
        vetoed.vetoed = true;
        let (chosen, plan) = plan_batch(
            vec![
                vetoed,
                candidate("/p/a", 6 * GIB, 0.99, 1.0, DecisionAction::Delete),
                candidate("/p/b", 4 * GIB, 0.99, 1.0, DecisionAction::Delete),
            ],
            &request(PressureLevel::Orange, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 2);
        assert!(plan.target_met);
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!(plan.skipped_for_overlap.is_empty());
    }

    #[test]
    fn hard_vetoes_and_suspensions_follow_identity_across_aliases() {
        for suspended in [false, true] {
            let mut blocked = identified("/protected/target", 6 * GIB, 7, 10);
            blocked.vetoed = !suspended;
            blocked.decision.category_suspended = suspended;
            let mut alias = identified("/other/spelling", 6 * GIB, 7, 10);
            alias.decision.action = DecisionAction::Review;
            let mut req = request(PressureLevel::Critical, Some(10 * GIB), None);
            req.include_review = true;
            let (chosen, plan) = plan_batch(
                vec![blocked, alias, identified("/p/independent", 4 * GIB, 7, 11)],
                &req,
            );
            assert_eq!(chosen.len(), 1);
            assert_eq!(chosen[0].path, Path::new("/p/independent"));
            assert_eq!(plan.planned_bytes, 4 * GIB);
            assert_eq!(plan.top_n_bytes, 4 * GIB);
            assert!(!plan.target_met);
            assert!(plan.skipped_for_overlap.is_empty());
            assert!(plan.skipped_for_budget.is_empty());
        }
    }

    #[test]
    fn ineligible_aliases_do_not_spend_a_selection_slot() {
        let mut ineligible = identified("/p/review", 6 * GIB, 7, 10);
        ineligible.decision.action = DecisionAction::Review;
        let (chosen, plan) = plan_batch(
            vec![ineligible, identified("/alias/eligible", 6 * GIB, 7, 10)],
            &request(PressureLevel::Orange, None, None),
        );
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].path, Path::new("/alias/eligible"));
        assert_eq!(plan.planned_bytes, 6 * GIB);
        assert!(plan.skipped_for_overlap.is_empty());
    }

    #[test]
    fn identity_checks_do_not_replace_lexical_parent_child_exclusion() {
        let (chosen, plan) = plan_batch(
            vec![
                identified("/p/target", 6 * GIB, 7, 10),
                identified("/p/target/debug", 5 * GIB, 7, 11),
                identified("/p/cache", 4 * GIB, 7, 12),
            ],
            &request(PressureLevel::Orange, Some(10 * GIB), None),
        );
        assert_eq!(chosen.len(), 2);
        assert_eq!(plan.planned_bytes, 10 * GIB);
        assert!(plan.target_met);
        assert_eq!(
            plan.skipped_for_overlap[0].path,
            Path::new("/p/target/debug")
        );
    }

    #[test]
    fn physical_overlap_plans_are_permutation_invariant_and_preserve_limits() {
        let base = vec![
            identified("/p/a", 6 * GIB, 7, 10),
            identified("/alias/a", 6 * GIB, 7, 10),
            identified("/p/b", 4 * GIB, 7, 11),
            identified("/alias/b", 4 * GIB, 7, 11),
            identified("/other/c", 3 * GIB, 8, 10),
        ];
        for target in [None, Some(0), Some(7 * GIB), Some(20 * GIB)] {
            for max_items in 0..=4 {
                let mut req = request(PressureLevel::Orange, target, Some(1.1));
                req.max_items = max_items;
                let (_, expected) = plan_batch(base.clone(), &req);
                for reverse in [false, true] {
                    for rotation in 0..base.len() {
                        let mut permutation = base.clone();
                        permutation.rotate_left(rotation);
                        if reverse {
                            permutation.reverse();
                        }
                        let (chosen, plan) = plan_batch(permutation, &req);
                        assert_eq!(plan, expected);
                        let identities: HashSet<_> =
                            chosen.iter().filter_map(|c| c.identity).collect();
                        assert_eq!(identities.len(), chosen.len());
                        assert!(chosen.len() <= max_items);
                        assert!(plan.risk_used <= 1.1 + 1e-9);
                        assert_eq!(
                            plan.planned_bytes,
                            chosen.iter().map(|c| c.size_bytes).sum::<u64>()
                        );
                        assert_finite_plan(&plan);
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "APFS rejects non-UTF-8 file names (EILSEQ)"
    )]
    fn real_parent_aliases_share_identity_without_rewriting_execution_paths() {
        use std::os::unix::ffi::OsStringExt;
        use std::os::unix::fs::{MetadataExt, symlink};

        let temp = tempfile::tempdir().unwrap();
        let actual = temp.path().join("actual");
        let target = actual.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let payload = vec![0x5a; 8192];
        std::fs::write(target.join("kept.bin"), &payload).unwrap();
        let alias = temp
            .path()
            .join(std::ffi::OsString::from_vec(b"alias-\xff".to_vec()));
        symlink(&actual, &alias).unwrap();
        let paths = [target.clone(), alias.join("target")];
        let candidates: Vec<_> = paths
            .iter()
            .map(|path| {
                // The final component is a real directory in both observations;
                // only its parent spelling differs. This mirrors walker identity.
                let metadata = std::fs::symlink_metadata(path).unwrap();
                assert!(metadata.is_dir());
                let mut score = identified("/unused", 8192, metadata.dev(), metadata.ino());
                score.path = path.clone();
                score
            })
            .collect();
        assert_eq!(candidates[0].identity, candidates[1].identity);
        let (chosen, plan) = plan_batch(
            candidates,
            &request(PressureLevel::Orange, Some(12_288), None),
        );
        assert_eq!(chosen.len(), 1);
        assert!(paths.contains(&chosen[0].path));
        assert_eq!(plan.chosen[0].path, chosen[0].path);
        assert_eq!(plan.planned_bytes, 8192);
        assert_eq!(plan.top_n_bytes, 8192);
        assert!(!plan.target_met);
        assert_eq!(plan.skipped_for_overlap.len(), 1);
        assert_eq!(std::fs::read(target.join("kept.bin")).unwrap(), payload);
        assert_eq!(std::fs::read_link(alias).unwrap(), actual);
    }
}
