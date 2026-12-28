//! Exact-filesystem authority for automatic cleanup.
//!
//! A pressured mount may authorize traversal through a configured ancestor,
//! but only artifacts on that mount may use its pressure or forecast. The
//! immutable admission crosses scanner queues and is renewed before mutation.
//! It holds observations, never directory descriptors that could block eject.
//!
//! A catalog root has no configured ancestor. It is cleaned through the mount
//! that holds it, which must be writable and show the pressured filesystem.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::time::{Duration, Instant, SystemTime};

use crate::core::config::ScannerConfig;
use crate::daemon::loop_main::{CATALOG_AGE_CHECK_BUDGET, catalog_tree_age};
use crate::monitor::fs_stats::{
    FsStatsSample, ObservedDirectory, collect_background_sample, kernel_mount_id_for_path,
};
use crate::platform::cleanup_catalog::ExpandedCatalogRoot;
use crate::platform::pal::{FsStats, MountPoint, Platform};
use crate::scanner::deletion::SkipReason;
use crate::scanner::scoring::CandidacyScore;
use crate::scanner::walker::{FsEntryKind, TreeAge, identity_for_path};

/// One mount as it was observed. Authority through it ends when its owner,
/// its directory or its place in the namespace changes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedMount {
    owner: MountPoint,
    directory: ObservedDirectory,
    lookup: PathBuf,
}

impl ObservedMount {
    fn of(sample: &FsStatsSample) -> Option<Self> {
        let directory = sample.mount_directory()?;
        let owner = sample.mount_owner();
        (directory.original == owner.path
            && directory.identity.kind == FsEntryKind::Directory
            && (!cfg!(target_os = "linux") || directory.kernel_mount_id.is_some())
            && coherent_stats(&sample.stats, &owner))
        .then(|| Self {
            owner,
            directory: directory.clone(),
            lookup: sample.resolved_mount().to_path_buf(),
        })
    }

    fn writable(sample: &FsStatsSample) -> Option<Self> {
        Self::of(sample).filter(|_| !sample.stats.is_readonly)
    }

    fn binding_current(&self, platform: &dyn Platform) -> bool {
        ObservedDirectory::collect(&self.owner.path).as_ref() == Some(&self.directory)
            && platform.mount_identity(&self.owner.path).ok().as_ref() == Some(&self.owner)
            && platform
                .observe_mount_lookup_path(&self.owner.path)
                .ok()
                .as_ref()
                == Some(&self.lookup)
    }

    /// Native mount IDs are required on Linux, including same-device binds.
    fn holds(&self, resolved: &Path) -> bool {
        identity_for_path(resolved, false)
            .is_ok_and(|identity| identity.device_id == self.directory.identity.device_id)
            && kernel_mount_id_for_path(resolved).is_ok_and(|mount_id| {
                mount_id == self.directory.kernel_mount_id
                    && (!cfg!(target_os = "linux") || mount_id.is_some())
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AdmittedRoot {
    selected: ObservedDirectory,
    configured: Option<ObservedDirectory>,
    lookup: PathBuf,
    owner: MountPoint,
    /// What cleans a catalog root, which has no configured ancestor.
    catalog: Option<CatalogAuthority>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CatalogAuthority {
    /// The root's own mount. A service namespace can show one filesystem as
    /// several mounts: under `ProtectSystem=strict`, `/` is read-only and
    /// `/home` and `/var/tmp` are separate writable mounts.
    mount: ObservedMount,
    /// How long the whole tree must have been unchanged.
    min_age: Duration,
}

/// Time one executor batch has spent reading catalog candidates.
///
/// The executor renews its permissions several times before one removal, and
/// each time the whole tree is read again. All reads of a candidate share
/// [`CATALOG_AGE_CHECK_BUDGET`], and a batch that has spent as much starts no
/// further one: a single thread deletes for every mount.
#[derive(Debug, Default)]
pub(crate) struct CatalogReads {
    candidate: PathBuf,
    on_candidate: Duration,
    on_batch: Duration,
}

impl CatalogReads {
    /// What is left for this candidate, or `None` when the batch has no time
    /// to start on it.
    fn left_for(&mut self, candidate: &Path) -> Option<Duration> {
        if self.candidate != candidate {
            if self.on_batch >= CATALOG_AGE_CHECK_BUDGET {
                return None;
            }
            self.candidate = candidate.to_path_buf();
            self.on_candidate = Duration::ZERO;
        }
        Some(CATALOG_AGE_CHECK_BUDGET.saturating_sub(self.on_candidate))
    }

    fn spent(&mut self, time: Duration) {
        self.on_candidate += time;
        self.on_batch += time;
    }
}

/// Whether the scanner reached the catalog pass one request asked for.
///
/// The monitor keeps one copy and the request carries the other. The scanner's
/// pacing can drop a request it took from the queue, and that must not cost
/// the mount its turn.
#[derive(Debug, Clone, Default)]
pub(crate) struct CatalogPass(Arc<AtomicBool>);

impl CatalogPass {
    /// Asked of the monitor's copy: the request is gone and never started.
    pub(crate) fn was_dropped(&self) -> bool {
        if Arc::strong_count(&self.0) != 1 {
            return false;
        }
        // Pairs with the release of the request's copy, which comes after its
        // store in `start_catalog_pass`.
        fence(Ordering::Acquire);
        !self.0.load(Ordering::Relaxed)
    }
}

/// A pressure observation and the already-authorized directories it may use.
/// Resource-specific permissions remain separate and intersect this scope.
#[derive(Debug, Clone)]
pub struct FilesystemReclaimScope {
    pressured: ObservedMount,
    roots: Vec<AdmittedRoot>,
    cross_devices: bool,
    follow_symlinks: bool,
    catalog: Option<CatalogPass>,
    /// Queue admission for one automatic pressure response. This telemetry
    /// receipt never changes filesystem permission or scan pacing equality.
    reaction_start: Option<Arc<ReclaimReactionStart>>,
}

#[derive(Debug)]
struct ReclaimReactionStart {
    admitted_at: Instant,
    poll_interval: Duration,
    accepted: AtomicBool,
}

impl FilesystemReclaimScope {
    /// Capture completed native observations without filesystem work on the
    /// monitor. Missing roots grant no authority; an absent mount denies the
    /// pass. `paths` remains the selected scope even when `roots` also contains
    /// observations of configured ancestors needed to verify child selections.
    pub(crate) fn from_observed_roots(
        mount: &FsStatsSample,
        paths: &[PathBuf],
        roots: &[FsStatsSample],
        scanner: &ScannerConfig,
    ) -> Option<Self> {
        let pressured = ObservedMount::writable(mount)?;
        let mut admitted = Vec::new();
        for path in paths {
            let Some(sample) = observed_path(roots, path) else {
                continue;
            };
            let Some(selected) = sample.query_directory() else {
                continue;
            };
            let Some(lookup) = sample.resolved_query() else {
                continue;
            };
            let Some(configured) = scanner.root_paths.iter().find_map(|root| {
                let configured = observed_path(roots, root)?.query_directory()?;
                (selected.original.starts_with(&configured.original)
                    && selected.resolved.starts_with(&configured.resolved)
                    && (scanner.cross_devices || same_native_mount(selected, configured)))
                .then(|| configured.clone())
            }) else {
                continue;
            };
            let on_mount = sample.mount_owner() == pressured.owner
                && sample.mount_directory() == Some(&pressured.directory)
                && same_native_mount(selected, &pressured.directory);
            // Cross-device scanning is traversal permission only. A root on
            // a peer filesystem cannot contribute candidates; only a real
            // ancestor can lead the walker to the observed nested mount.
            let leads_to_mount = scanner.cross_devices
                && mount.resolved_mount() != lookup
                && mount.resolved_mount().starts_with(lookup);
            if !on_mount && !leads_to_mount {
                continue;
            }
            if admitted
                .iter()
                .any(|root: &AdmittedRoot| root.selected.original == selected.original)
            {
                continue;
            }
            admitted.push(AdmittedRoot {
                selected: selected.clone(),
                configured: Some(configured),
                lookup: lookup.to_path_buf(),
                owner: sample.mount_owner(),
                catalog: None,
            });
        }
        (!admitted.is_empty()).then_some(Self {
            pressured,
            roots: admitted,
            cross_devices: scanner.cross_devices,
            follow_symlinks: scanner.follow_symlinks,
            catalog: None,
            reaction_start: None,
        })
    }

    /// The pressured mount's evidence for a catalog pass. It admits no root,
    /// so it authorizes nothing until the scanner has observed the roots
    /// (`admit_catalog_roots`). The mount itself may be read-only here.
    pub(crate) fn for_catalog(
        mount: &FsStatsSample,
        scanner: &ScannerConfig,
        pass: CatalogPass,
    ) -> Option<Self> {
        if !scanner.catalog_roots_on_pressured_device {
            return None;
        }
        Some(Self {
            pressured: ObservedMount::of(mount)?,
            roots: Vec::new(),
            cross_devices: scanner.cross_devices,
            follow_symlinks: scanner.follow_symlinks,
            catalog: Some(pass),
            reaction_start: None,
        })
    }

    /// The scanner's pacing let this catalog pass through; its turn is spent.
    pub(crate) fn start_catalog_pass(&self) {
        if let Some(pass) = &self.catalog {
            pass.0.store(true, Ordering::Release);
        }
    }

    /// This scope for pacing comparisons, which outlive the request. Holding
    /// the request's catalog pass there would make a dropped request look live.
    pub(super) fn for_pacing(self: &Arc<Self>) -> Arc<Self> {
        if self.catalog.is_none() {
            return Arc::clone(self);
        }
        let mut scope = Self::clone(self);
        scope.catalog = Some(CatalogPass::default());
        Arc::new(scope)
    }

    /// Observe catalog roots and admit those on a writable mount of the
    /// pressured filesystem. This is filesystem work for the scanner thread:
    /// the monitor's observation queue lost its pressured mounts behind 245
    /// such lookups, and their samples expired before the next tick (bd-5ktk).
    pub(crate) fn admit_catalog_roots(
        &mut self,
        roots: &[ExpandedCatalogRoot],
        platform: &dyn Platform,
        mut keep_going: impl FnMut() -> bool,
    ) {
        self.roots.clear();
        if self.catalog.is_none() {
            return;
        }
        let Some(pressured) = collect_background_sample(platform, &self.pressured.owner.path)
            .ok()
            .filter(|sample| self.matches_sample(sample))
        else {
            return;
        };
        for ExpandedCatalogRoot { path, min_age, .. } in roots {
            if !keep_going() {
                return;
            }
            if self
                .roots
                .iter()
                .any(|root| root.selected.original == *path)
            {
                continue;
            }
            if let Ok(sample) = collect_background_sample(platform, path)
                && let Some(root) = self.catalog_root(&sample, &pressured, *min_age)
            {
                self.roots.push(root);
            }
        }
    }

    fn catalog_root(
        &self,
        sample: &FsStatsSample,
        pressured: &FsStatsSample,
        min_age: Duration,
    ) -> Option<AdmittedRoot> {
        let selected = sample.query_directory()?;
        let lookup = sample.resolved_query()?;
        let mount = ObservedMount::writable(sample)?;
        let same_filesystem = mount.directory.identity.device_id == self.device_id()
            && mount.owner.fs_type == self.pressured.owner.fs_type
            && sample.same_capacity_as(pressured);
        (selected.original.is_absolute()
            && same_filesystem
            && same_native_mount(selected, &mount.directory)
            // A mount point inside a cache shows some other directory's files.
            && lookup != mount.lookup)
            .then(|| AdmittedRoot {
                selected: selected.clone(),
                configured: None,
                lookup: lookup.to_path_buf(),
                owner: mount.owner.clone(),
                catalog: Some(CatalogAuthority { mount, min_age }),
            })
    }

    /// The mount that must hold this root's candidates.
    fn cleanup_mount<'a>(&'a self, root: &'a AdmittedRoot) -> &'a ObservedMount {
        root.catalog
            .as_ref()
            .map_or(&self.pressured, |catalog| &catalog.mount)
    }

    /// Whether a catalog candidate has been unchanged for as long as its rule
    /// asks. The scanner nominated it from a bounded sample, some time ago; a
    /// large cache can be in daily use where that sample did not look. This
    /// reads the whole tree, so it belongs before a removal and not to the
    /// checks repeated during one.
    pub(crate) fn authorize_catalog_age(
        &self,
        candidate: &CandidacyScore,
        now: SystemTime,
        reads: &mut CatalogReads,
        keep_going: impl FnMut() -> bool,
    ) -> Result<(), SkipReason> {
        let Some(min_age) = self
            .roots
            .iter()
            .filter(|root| candidate.path.starts_with(&root.selected.original))
            .filter_map(|root| root.catalog.as_ref())
            .map(|catalog| catalog.min_age)
            .max()
        else {
            return Ok(());
        };
        let budget = reads
            .left_for(&candidate.path)
            .ok_or(SkipReason::BatchTimeSpent)?;
        let started = Instant::now();
        let age = catalog_tree_age(&candidate.path, min_age, now, budget, keep_going);
        reads.spent(started.elapsed());
        match age {
            TreeAge::Old => Ok(()),
            TreeAge::Changed => Err(SkipReason::Vetoed),
            TreeAge::Unknown => Err(SkipReason::ContainmentIncomplete),
        }
    }

    /// Called on this request's private scope before publication. Streamed
    /// batches then share one origin, including the queue and preflight waits.
    pub(crate) fn start_reaction(&mut self, admitted_at: Instant, poll_interval: Duration) {
        self.reaction_start = Some(Arc::new(ReclaimReactionStart {
            admitted_at,
            poll_interval,
            accepted: AtomicBool::new(false),
        }));
    }

    /// An event replay is new work, not a continuation of the pressure request
    /// whose scope template it reused. Its original reaction clock is unknown.
    pub(crate) fn forget_reaction(&mut self) {
        self.reaction_start = None;
    }

    pub(crate) fn has_reaction_origin(&self) -> bool {
        self.reaction_start
            .as_ref()
            .is_some_and(|start| !start.accepted.load(Ordering::Acquire))
    }

    /// Consume only after the monitor has verified positive native relief and
    /// the original mount binding. Failed and skipped batches retain the clock
    /// for a later successful batch from the same admitted request.
    pub(crate) fn accept_reaction(&self, completed_at: Instant) -> Option<Duration> {
        let start = self.reaction_start.as_ref()?;
        let cycle = completed_at
            .checked_duration_since(start.admitted_at)?
            .checked_add(start.poll_interval)?;
        start
            .accepted
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
            .then_some(cycle)
    }

    pub(super) fn device_id(&self) -> u64 {
        self.pressured.directory.identity.device_id
    }

    /// The native mount whose observation admitted this cleanup.
    #[must_use]
    pub fn mount(&self) -> &Path {
        &self.pressured.owner.path
    }

    /// A forecast must belong to the same sampled mount incarnation as the
    /// scope it will authorize, even if a replacement reuses the pathname.
    pub(crate) fn matches_sample(&self, sample: &FsStatsSample) -> bool {
        sample.mount_owner() == self.pressured.owner
            && sample.mount_directory() == Some(&self.pressured.directory)
            && sample.resolved_mount() == self.pressured.lookup
    }

    /// Whether completed scans inspected the same native scope. This is a
    /// pacing comparison, never mutation authority: a replacement mount or
    /// directory invalidates old empty-pass evidence even at the same path.
    pub(super) fn same_scan_scope(&self, other: &Self) -> bool {
        self.pressured == other.pressured
            && self.cross_devices == other.cross_devices
            && self.follow_symlinks == other.follow_symlinks
            && self.catalog.is_some() == other.catalog.is_some()
            && self.roots.len() == other.roots.len()
            && self.roots.iter().all(|root| other.roots.contains(root))
    }

    /// Pure monitor-side selection; never resolve a path on the control loop.
    #[must_use]
    pub fn admitted_paths(&self) -> Vec<PathBuf> {
        self.roots
            .iter()
            .map(|root| root.selected.original.clone())
            .collect()
    }

    /// Start an ancestor-root scan at the admitted nested mount, preserving
    /// its configured alias. This pure narrowing avoids spending the pass's
    /// budget on unrelated filesystems before reaching the reclaim surface.
    #[must_use]
    pub fn scan_paths(&self) -> Vec<PathBuf> {
        self.roots
            .iter()
            .map(|root| {
                self.cleanup_mount(root)
                    .lookup
                    .strip_prefix(&root.lookup)
                    .map_or_else(
                        |_| root.selected.original.clone(),
                        |relative| root.selected.original.join(relative),
                    )
            })
            .collect()
    }

    /// Permit scanner discovery on the target mount or along a captured
    /// ancestor leading to it. Candidate admission below is always narrower.
    #[must_use]
    pub fn contains_path(&self, path: &Path) -> bool {
        self.containment(path).is_some()
    }

    fn containment(&self, path: &Path) -> Option<Containment<'_>> {
        let resolved = std::fs::canonicalize(path).ok()?;
        self.roots.iter().find_map(|root| {
            if !within_selection(root, path, &resolved)
                || !root_binding_current(root, self.follow_symlinks)
                || !traversal_allowed(&root.selected.original, path, self.follow_symlinks)
            {
                return None;
            }
            let lookup = candidate_lookup(root, &resolved)?;
            let mount = self.cleanup_mount(root);
            if lookup.starts_with(&mount.lookup) && mount.holds(&resolved) {
                return Some(Containment::OnMount(mount));
            }
            (self.cross_devices && lookup != mount.lookup && mount.lookup.starts_with(lookup))
                .then_some(Containment::LeadsToMount)
        })
    }

    /// [`Self::contains_path`] for one pass that asks about many siblings.
    pub(crate) fn discovery(&self) -> DiscoveryScope<'_> {
        DiscoveryScope {
            scope: self,
            #[cfg(target_os = "linux")]
            proof: None,
            #[cfg(test)]
            full_checks: std::cell::Cell::new(0),
        }
    }

    /// Queue filter for index replay, pre-scan, recursive scan and dispatch.
    /// Native mount IDs are required on Linux, including same-device binds.
    /// This never substitutes for renewing aliases and policy at mutation.
    #[must_use]
    pub fn accepts_candidate(&self, candidate: &CandidacyScore) -> bool {
        let Some(identity) = candidate.identity else {
            return false;
        };
        if !matches!(identity.kind, FsEntryKind::File | FsEntryKind::Directory)
            || identity.device_id != self.device_id()
            || identity_for_path(&candidate.path, false).ok() != Some(identity)
        {
            return false;
        }
        let Ok(resolved) = std::fs::canonicalize(&candidate.path) else {
            return false;
        };
        self.roots.iter().any(|root| {
            let mount = self.cleanup_mount(root);
            within_selection(root, &candidate.path, &resolved)
                && mount.holds(&resolved)
                && root_binding_current(root, self.follow_symlinks)
                && candidate_lookup(root, &resolved)
                    .is_some_and(|path| path.starts_with(&mount.lookup))
                && traversal_allowed(
                    &root.selected.original,
                    &candidate.path,
                    self.follow_symlinks,
                )
        })
    }

    /// Renew the observed mount incarnation and coherent writable capacity.
    /// Missing or replaced evidence defers work without artifact failure debt.
    /// A catalog pass writes through each root's own mount, which
    /// `authorize_candidate` renews, so its pressured mount may be read-only.
    pub fn authorize_mount(&self, platform: &dyn Platform) -> Result<(), SkipReason> {
        let mount = &self.pressured;
        if !mount.binding_current(platform) {
            return Err(SkipReason::PolicyChanged);
        }
        let stats = platform
            .observe_fs_stats(&mount.owner.path)
            .map_err(|_| SkipReason::PolicyChanged)?;
        if !coherent_stats(&stats, &mount.owner)
            || (stats.is_readonly && self.catalog.is_none())
            || !mount.binding_current(platform)
        {
            return Err(SkipReason::PolicyChanged);
        }
        Ok(())
    }

    /// Revalidate both spellings, configured ancestor, candidate identity and
    /// exact native mount at the irreversible mutation boundary. The caller
    /// applies the existing protection/source/lease/content checks as well.
    pub fn authorize_candidate(
        &self,
        candidate: &CandidacyScore,
        scanner: &ScannerConfig,
        platform: &dyn Platform,
    ) -> Result<PathBuf, SkipReason> {
        self.authorize_mount(platform)?;
        if !self.accepts_candidate(candidate)
            || self.cross_devices != scanner.cross_devices
            || self.follow_symlinks != scanner.follow_symlinks
            || (self.catalog.is_some() && !scanner.catalog_roots_on_pressured_device)
        {
            return Err(SkipReason::PolicyChanged);
        }
        let resolved = candidate
            .path
            .canonicalize()
            .map_err(|_| SkipReason::PolicyChanged)?;
        let root = self
            .roots
            .iter()
            .find(|root| {
                within_selection(root, &candidate.path, &resolved)
                    && Self::root_current(root, scanner, platform)
            })
            .ok_or(SkipReason::PolicyChanged)?;
        if excluded(&candidate.path, &resolved, &scanner.excluded_paths) {
            return Err(SkipReason::PolicyChanged);
        }
        let mount = self.cleanup_mount(root);
        let owner = platform
            .mount_identity(&candidate.path)
            .map_err(|_| SkipReason::PolicyChanged)?;
        let stats = platform
            .observe_fs_stats(&candidate.path)
            .map_err(|_| SkipReason::PolicyChanged)?;
        if owner != mount.owner
            || !coherent_stats(&stats, &mount.owner)
            || stats.is_readonly
            || !platform
                .observe_mount_lookup_path(&candidate.path)
                .is_ok_and(|path| path.starts_with(&mount.lookup))
            || !mount.binding_current(platform)
            || !Self::root_current(root, scanner, platform)
            || !self.accepts_candidate(candidate)
            || candidate.path.canonicalize().ok().as_ref() != Some(&resolved)
            || platform.mount_identity(&candidate.path).ok().as_ref() != Some(&mount.owner)
        {
            return Err(SkipReason::PolicyChanged);
        }
        Ok(resolved)
    }

    fn root_current(root: &AdmittedRoot, scanner: &ScannerConfig, platform: &dyn Platform) -> bool {
        if !root_binding_current(root, scanner.follow_symlinks)
            || excluded(
                &root.selected.original,
                &root.selected.resolved,
                &scanner.excluded_paths,
            )
            || platform
                .mount_identity(&root.selected.original)
                .ok()
                .as_ref()
                != Some(&root.owner)
            || platform
                .observe_mount_lookup_path(&root.selected.original)
                .ok()
                .as_ref()
                != Some(&root.lookup)
        {
            return false;
        }
        root.configured.as_ref().is_none_or(|configured| {
            scanner.root_paths.contains(&configured.original)
                && !excluded(
                    &configured.original,
                    &configured.resolved,
                    &scanner.excluded_paths,
                )
                && traversal_allowed(
                    &configured.original,
                    &root.selected.original,
                    scanner.follow_symlinks,
                )
        })
    }
}

/// Why a path is inside a scope.
enum Containment<'a> {
    /// It is on the mount this scope cleans.
    OnMount(#[cfg_attr(not(target_os = "linux"), allow(dead_code))] &'a ObservedMount),
    /// It is an ancestor through which traversal reaches that mount.
    LeadsToMount,
}

/// Scope checks for the pre-scan, which asks about every directory it meets.
///
/// The full check resolves the path, observes the root and its configured
/// parent and looks up the mount each time. A child of a directory that has
/// just passed it can differ in only three ways: it is a symlink, it is on
/// another device, or something is mounted on it. On Linux one call answers
/// all three. Every other answer comes from the full check, so a path is
/// refused only by that, and dispatch and deletion still check it afresh.
/// Elsewhere there is no mount ID to rule out a mount (or a macOS firmlink),
/// and every path gets the full check.
pub(crate) struct DiscoveryScope<'a> {
    scope: &'a FilesystemReclaimScope,
    #[cfg(target_os = "linux")]
    proof: Option<DiscoveryProof<'a>>,
    #[cfg(test)]
    full_checks: std::cell::Cell<usize>,
}

/// A full check that vouches for a directory's children for a moment.
#[cfg(target_os = "linux")]
struct DiscoveryProof<'a> {
    mount: &'a ObservedMount,
    at: Instant,
    /// The directory that passed, then the admitted directories on the way
    /// down to the last path asked about.
    directories: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
impl DiscoveryProof<'_> {
    const FRESH: Duration = Duration::from_secs(1);

    fn admits_child(&mut self, parent: &Path, name: &std::ffi::OsStr) -> bool {
        // Rebuilt from the name: a trailing slash would follow a symlink.
        let child = parent.join(name);
        let directory = &self.mount.directory;
        let same_mount = crate::platform::linux::no_symlinks::unlinked_entry_mount(&child)
            .is_ok_and(|entry| {
                entry.is_some_and(|(device, mount)| {
                    device == directory.identity.device_id
                        && Some(mount) == directory.kernel_mount_id
                })
            });
        if same_mount {
            self.directories.push(child);
        }
        same_mount
    }
}

impl<'a> DiscoveryScope<'a> {
    #[cfg_attr(
        not(target_os = "linux"),
        expect(
            clippy::needless_pass_by_ref_mut,
            reason = "only Linux keeps proven parents"
        )
    )]
    pub(crate) fn contains_path(&mut self, path: &Path) -> bool {
        #[cfg(target_os = "linux")]
        if self.is_child_of_proven(path) {
            return true;
        }
        self.full_check(path).is_some()
    }

    fn full_check(&self, path: &Path) -> Option<Containment<'a>> {
        #[cfg(test)]
        self.full_checks.set(self.full_checks.get() + 1);
        self.scope.containment(path)
    }

    #[cfg(target_os = "linux")]
    fn is_child_of_proven(&mut self, path: &Path) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return false;
        };
        if let Some(proof) = &mut self.proof {
            while proof.directories.last().is_some_and(|last| last != parent) {
                proof.directories.pop();
            }
            if proof.directories.is_empty() || proof.at.elapsed() >= DiscoveryProof::FRESH {
                self.proof = None;
            }
        }
        if self.proof.is_none() {
            let at = Instant::now();
            if let Some(Containment::OnMount(mount)) = self.full_check(parent) {
                self.proof = Some(DiscoveryProof {
                    mount,
                    at,
                    directories: vec![parent.to_path_buf()],
                });
            }
        }
        self.proof
            .as_mut()
            .is_some_and(|proof| proof.admits_child(parent, name))
    }
}

fn coherent_stats(stats: &FsStats, owner: &MountPoint) -> bool {
    if stats.mount_point != owner.path {
        return false;
    }
    stats.fs_type == owner.fs_type
        && stats.total_bytes > 0
        && stats.free_bytes <= stats.total_bytes
        && stats.available_bytes <= stats.free_bytes
}

fn observed_path<'a>(samples: &'a [FsStatsSample], path: &Path) -> Option<&'a FsStatsSample> {
    samples.iter().find(|sample| {
        let Some(directory) = sample.query_directory() else {
            return false;
        };
        directory.original == path
            && directory.original.is_absolute()
            && ObservedMount::writable(sample)
                .is_some_and(|mount| same_native_mount(directory, &mount.directory))
    })
}

fn same_native_mount(left: &ObservedDirectory, right: &ObservedDirectory) -> bool {
    left.identity.device_id == right.identity.device_id
        && left.kernel_mount_id == right.kernel_mount_id
        && (!cfg!(target_os = "linux") || left.kernel_mount_id.is_some())
}

fn within_selection(root: &AdmittedRoot, path: &Path, resolved: &Path) -> bool {
    path.starts_with(&root.selected.original) && resolved.starts_with(&root.selected.resolved)
}

fn candidate_lookup(root: &AdmittedRoot, resolved: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let _ = root;
        // A firmlink crossed below `/` changes namespace without changing
        // the candidate's canonical spelling. Appending its suffix to the
        // parent lookup would misattribute Data-volume paths such as /tmp.
        crate::platform::macos::sys::resolve_firmlinked_path(resolved).ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        resolved
            .strip_prefix(&root.selected.resolved)
            .ok()
            .map(|relative| root.lookup.join(relative))
    }
}

fn root_binding_current(root: &AdmittedRoot, follow_symlinks: bool) -> bool {
    ObservedDirectory::collect(&root.selected.original).as_ref() == Some(&root.selected)
        && root.configured.as_ref().is_none_or(|configured| {
            *configured == root.selected
                || (ObservedDirectory::collect(&configured.original).as_ref() == Some(configured)
                    && traversal_allowed(
                        &configured.original,
                        &root.selected.original,
                        follow_symlinks,
                    ))
        })
}

fn traversal_allowed(root: &Path, path: &Path, follow_symlinks: bool) -> bool {
    let Ok(relative) = path.strip_prefix(root) else {
        return false;
    };
    let mut current = root.to_path_buf();
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return false;
        }
        current.push(component);
        if !follow_symlinks
            && !std::fs::symlink_metadata(&current)
                .is_ok_and(|metadata| !metadata.file_type().is_symlink())
        {
            return false;
        }
    }
    true
}

fn excluded(original: &Path, resolved: &Path, exclusions: &[PathBuf]) -> bool {
    exclusions.iter().any(|exclusion| {
        let Ok(absolute) = std::path::absolute(exclusion) else {
            return true;
        };
        let canonical = exclusion.canonicalize().ok();
        [Some(absolute.as_path()), canonical.as_deref()]
            .into_iter()
            .flatten()
            .any(|excluded| {
                original == excluded
                    || resolved == excluded
                    || (excluded.parent().is_some()
                        && (original.starts_with(excluded) || resolved.starts_with(excluded)))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::monitor::fs_stats::FsStatsCollector;
    use crate::platform::cleanup_catalog::CleanupConfidence;
    use crate::platform::pal::{MemoryInfo, MockPlatform, PlatformPaths};
    use crate::scanner::patterns::ArtifactClassification;
    use crate::scanner::scoring::{
        ArtifactCertainty, DecisionAction, DecisionOutcome, EvidenceLedger, ScoreFactors,
    };

    fn candidate(path: &Path) -> CandidacyScore {
        fs::create_dir(path).unwrap();
        fs::write(path.join("artifact"), [1_u8; 4096]).unwrap();
        CandidacyScore {
            identity: identity_for_path(path, false).ok(),
            path: path.to_path_buf(),
            total_score: 0.9,
            factors: ScoreFactors {
                location: 1.0,
                name: 1.0,
                age: 1.0,
                size: 1.0,
                structure: 1.0,
                pressure_multiplier: 1.0,
            },
            vetoed: false,
            veto_reason: None,
            classification: ArtifactClassification::unknown(),
            size_bytes: 4096,
            age: Duration::from_hours(24),
            decision: DecisionOutcome {
                action: DecisionAction::Delete,
                posterior_abandoned: 0.99,
                expected_loss_keep: 1.0,
                expected_loss_delete: 0.01,
                calibration_score: 1.0,
                fallback_active: false,
                certainty: ArtifactCertainty::Definite,
                posterior_floor_applied: false,
                regret_calibration: 1.0,
                category_suspended: false,
            },
            ledger: EvidenceLedger {
                terms: Vec::new(),
                summary: "filesystem scope fixture".to_string(),
            },
        }
    }

    fn volume(mount: &Path, readonly: bool) -> FsStats {
        FsStats {
            total_bytes: 100_000,
            free_bytes: 10_000,
            available_bytes: 9_000,
            fs_type: "fixture".to_string(),
            mount_point: mount.to_path_buf(),
            is_readonly: readonly,
        }
    }

    fn platform(root: &Path, device: &str, readonly: bool) -> Arc<dyn Platform> {
        platform_of(device, vec![volume(root, readonly)])
    }

    fn platform_of(device: &str, volumes: Vec<FsStats>) -> Arc<dyn Platform> {
        Arc::new(MockPlatform::new(
            volumes
                .iter()
                .map(|stats| MountPoint {
                    path: stats.mount_point.clone(),
                    device: device.to_string(),
                    fs_type: stats.fs_type.clone(),
                    is_ram_backed: false,
                })
                .collect(),
            volumes
                .into_iter()
                .map(|stats| (stats.mount_point.clone(), stats))
                .collect(),
            MemoryInfo {
                total_bytes: 100_000,
                available_bytes: 90_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        ))
    }

    fn scanner(roots: &[PathBuf]) -> ScannerConfig {
        ScannerConfig {
            root_paths: roots.to_vec(),
            excluded_paths: Vec::new(),
            ..ScannerConfig::default()
        }
    }

    fn catalog_roots(paths: &[PathBuf], min_age: Duration) -> Vec<ExpandedCatalogRoot> {
        paths
            .iter()
            .map(|path| ExpandedCatalogRoot {
                path: path.clone(),
                rule: "test-catalog-cache",
                confidence: CleanupConfidence::Definite,
                min_age,
            })
            .collect()
    }

    fn capture(
        platform: Arc<dyn Platform>,
        mount: &Path,
        paths: &[PathBuf],
        scanner: &ScannerConfig,
        catalog: bool,
    ) -> FilesystemReclaimScope {
        let mounts = Arc::clone(&platform);
        let collector = FsStatsCollector::new(platform, Duration::ZERO);
        let mounted = collector.collect_admission_sample(mount).unwrap();
        if catalog {
            let mut scope =
                FilesystemReclaimScope::for_catalog(&mounted, scanner, CatalogPass::default())
                    .unwrap();
            let roots = catalog_roots(paths, Duration::ZERO);
            scope.admit_catalog_roots(&roots, mounts.as_ref(), || true);
            return scope;
        }
        let samples = paths
            .iter()
            .chain(scanner.root_paths.iter())
            .map(|path| collector.collect_admission_sample(path).unwrap())
            .collect::<Vec<_>>();
        FilesystemReclaimScope::from_observed_roots(&mounted, paths, &samples, scanner).unwrap()
    }

    #[test]
    fn scan_pacing_identity_ignores_root_order_but_not_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let paths = vec![a.clone(), b.clone()];
        let config = scanner(&paths);
        let platform = platform(temp.path(), "original", false);
        let scope = capture(Arc::clone(&platform), temp.path(), &paths, &config, false);

        let reversed = vec![b, a.clone()];
        let reordered = capture(
            Arc::clone(&platform),
            temp.path(),
            &reversed,
            &config,
            false,
        );
        assert!(scope.same_scan_scope(&reordered));

        let narrowed = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&a),
            &config,
            false,
        );
        assert!(!scope.same_scan_scope(&narrowed));

        let mut changed_config = config.clone();
        changed_config.cross_devices = !config.cross_devices;
        let changed_policy = capture(
            Arc::clone(&platform),
            temp.path(),
            &paths,
            &changed_config,
            false,
        );
        assert!(!scope.same_scan_scope(&changed_policy));

        // Keep the old inode alive so replacement cannot accidentally reuse
        // its identity. The path alone is insufficient evidence for pacing.
        fs::rename(&a, temp.path().join("old-a")).unwrap();
        fs::create_dir(&a).unwrap();
        let replacement = capture(platform, temp.path(), &paths, &config, false);
        assert!(!scope.same_scan_scope(&replacement));
    }

    #[test]
    fn unchanged_native_scope_admits_its_candidate_and_rejects_missing_identity() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("scratch");
        fs::create_dir(&root).unwrap();
        let paths = vec![root.clone()];
        let scanner = scanner(&paths);
        let platform = platform(temp.path(), "original", false);
        let scope = capture(Arc::clone(&platform), temp.path(), &paths, &scanner, false);
        let mut item = candidate(&root.join("target"));
        assert_eq!(scope.admitted_paths(), paths);
        assert!(scope.contains_path(&root));
        assert!(scope.accepts_candidate(&item));
        assert_eq!(
            scope.authorize_candidate(&item, &scanner, platform.as_ref()),
            Ok(item.path.canonicalize().unwrap())
        );
        item.identity = None;
        assert!(!scope.accepts_candidate(&item));
    }

    #[test]
    fn selected_child_does_not_widen_to_its_configured_ancestor() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        fs::create_dir(&selected).unwrap();
        let scanner = scanner(&[temp.path().to_path_buf()]);
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&selected),
            &scanner,
            false,
        );
        let inside = candidate(&selected.join("target"));
        let sibling = candidate(&temp.path().join("sibling-target"));
        assert_eq!(scope.admitted_paths(), vec![selected]);
        assert!(scope.accepts_candidate(&inside));
        assert!(!scope.contains_path(temp.path()));
        assert!(!scope.accepts_candidate(&sibling));
        assert!(
            scope
                .authorize_candidate(&inside, &scanner, platform.as_ref())
                .is_ok()
        );
    }

    #[test]
    fn selected_child_alias_obeys_the_configured_traversal_policy() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("original");
        let alias = temp.path().join("selected-alias");
        fs::create_dir(&original).unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let artifact = candidate(&alias.join("target"));
        let platform = platform(temp.path(), "original", false);
        for follow_symlinks in [false, true] {
            let scanner = ScannerConfig {
                follow_symlinks,
                ..scanner(&[temp.path().to_path_buf()])
            };
            let scope = capture(
                Arc::clone(&platform),
                temp.path(),
                std::slice::from_ref(&alias),
                &scanner,
                false,
            );
            assert_eq!(scope.contains_path(&alias), follow_symlinks);
            assert_eq!(scope.accepts_candidate(&artifact), follow_symlinks);
            assert_eq!(
                scope
                    .authorize_candidate(&artifact, &scanner, platform.as_ref())
                    .is_ok(),
                follow_symlinks,
            );
        }
    }

    /// The pre-scan's scope check must answer what the full check answers.
    #[test]
    fn discovery_agrees_with_the_full_check_for_every_kind_of_entry() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(root.join("wide/leaf/deep")).unwrap();
        fs::create_dir_all(outside.join("leaf")).unwrap();
        fs::write(root.join("wide/file"), b"x").unwrap();
        symlink(root.join("wide/leaf"), root.join("wide/inside-alias")).unwrap();
        symlink(&outside, root.join("wide/outside-alias")).unwrap();
        symlink(root.join("gone"), root.join("wide/broken")).unwrap();
        let mut asked = vec![root.clone(), root.join("wide")];
        for name in [
            "leaf",
            "leaf/deep",
            "file",
            "inside-alias",
            "inside-alias/deep",
            "inside-alias/",
            "outside-alias",
            "outside-alias/leaf",
            "outside-alias/",
            "broken",
            "missing",
            "missing/child",
            "..",
            "../../outside",
            "leaf/.",
        ] {
            asked.push(root.join("wide").join(name));
        }
        asked.extend([outside.clone(), outside.join("leaf"), temp.path().into()]);
        asked.push(PathBuf::from("/"));
        let platform = platform(temp.path(), "original", false);
        for follow_symlinks in [false, true] {
            let scanner = ScannerConfig {
                follow_symlinks,
                ..scanner(std::slice::from_ref(&root))
            };
            let scope = capture(
                Arc::clone(&platform),
                temp.path(),
                std::slice::from_ref(&root),
                &scanner,
                false,
            );
            assert!(scope.contains_path(&root.join("wide/leaf")));
            // Forwards is the pre-scan's order; backwards resumes mid-tree.
            for order in [asked.clone(), asked.iter().rev().cloned().collect()] {
                let mut discovery = scope.discovery();
                for path in order {
                    assert_eq!(
                        discovery.contains_path(&path),
                        scope.contains_path(&path),
                        "{} (follow_symlinks={follow_symlinks})",
                        path.display()
                    );
                }
            }
        }
    }

    /// bd-vnv2: a pressure pass asked the full check about each of the
    /// 200,000 directories below one wide folder.
    #[cfg(target_os = "linux")]
    #[test]
    fn discovery_does_not_repeat_the_full_check_for_each_sibling() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let siblings: Vec<_> = (0..400)
            .map(|index| root.join(format!("wide/run-{index:03}")))
            .collect();
        for sibling in &siblings {
            fs::create_dir_all(sibling.join("workspace")).unwrap();
        }
        let scanner = scanner(std::slice::from_ref(&root));
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            platform,
            temp.path(),
            std::slice::from_ref(&root),
            &scanner,
            false,
        );
        let mut discovery = scope.discovery();
        let started = Instant::now();
        assert!(discovery.contains_path(&root.join("wide")));
        for sibling in &siblings {
            assert!(discovery.contains_path(sibling));
            assert!(discovery.contains_path(&sibling.join("workspace")));
        }
        // One for the root, and one renewal per second on a slow host.
        let renewals = usize::try_from(started.elapsed().as_secs()).unwrap();
        let full_checks = discovery.full_checks.get();
        assert!(
            full_checks <= 1 + renewals,
            "{full_checks} full checks for {} directories",
            siblings.len() * 2 + 1
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_replaced_root_is_refused_once_its_discovery_proof_is_stale() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let child = root.join("project");
        fs::create_dir_all(&child).unwrap();
        let scanner = scanner(std::slice::from_ref(&root));
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            platform,
            temp.path(),
            std::slice::from_ref(&root),
            &scanner,
            false,
        );
        let mut discovery = scope.discovery();
        assert!(discovery.contains_path(&child));
        fs::rename(&root, temp.path().join("previous")).unwrap();
        fs::create_dir_all(&child).unwrap();
        let proof = discovery.proof.as_mut().unwrap();
        proof.at = proof.at.checked_sub(DiscoveryProof::FRESH).unwrap();
        assert!(!discovery.contains_path(&child));
        assert!(!scope.contains_path(&child));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn discovery_refuses_a_filesystem_mounted_below_a_proven_directory() {
        let platform: Arc<dyn Platform> = Arc::new(crate::platform::current());
        let paths = [PathBuf::from("/")];
        let scanner = scanner(&paths);
        let collector = FsStatsCollector::new(platform, Duration::ZERO);
        let root = collector.collect_admission_sample(&paths[0]).unwrap();
        let Some(scope) = FilesystemReclaimScope::from_observed_roots(
            &root,
            &paths,
            std::slice::from_ref(&root),
            &scanner,
        ) else {
            eprintln!("SKIP: this host's root filesystem is read-only");
            return;
        };
        let mut discovery = scope.discovery();
        assert!(discovery.contains_path(Path::new("/etc")));
        for mounted in ["/proc", "/proc/self"] {
            assert!(!scope.contains_path(Path::new(mounted)));
            assert!(!discovery.contains_path(Path::new(mounted)), "{mounted}");
        }
    }

    #[test]
    fn replaced_selected_root_cannot_borrow_an_unchanged_leaf_identity() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("selected");
        fs::create_dir(&selected).unwrap();
        let scanner = scanner(&[temp.path().to_path_buf()]);
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&selected),
            &scanner,
            false,
        );
        let item = candidate(&selected.join("target"));
        let previous = temp.path().join("previous");
        fs::rename(&selected, &previous).unwrap();
        fs::create_dir(&selected).unwrap();
        fs::rename(previous.join("target"), &item.path).unwrap();
        assert_eq!(identity_for_path(&item.path, false).ok(), item.identity);
        assert!(!scope.contains_path(&selected));
        assert!(!scope.accepts_candidate(&item));
        assert_eq!(
            scope.authorize_candidate(&item, &scanner, platform.as_ref()),
            Err(SkipReason::PolicyChanged)
        );
    }

    #[test]
    fn configured_ancestor_replacement_revokes_an_unchanged_selected_directory() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let selected = root.join("selected");
        fs::create_dir_all(&selected).unwrap();
        let scanner = scanner(std::slice::from_ref(&root));
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&selected),
            &scanner,
            false,
        );
        let item = candidate(&selected.join("target"));
        let previous = temp.path().join("previous-root");
        fs::rename(&root, &previous).unwrap();
        fs::create_dir(&root).unwrap();
        fs::rename(previous.join("selected"), &selected).unwrap();
        assert_eq!(identity_for_path(&item.path, false).ok(), item.identity);
        assert!(!scope.accepts_candidate(&item));
        assert_eq!(
            scope.authorize_candidate(&item, &scanner, platform.as_ref()),
            Err(SkipReason::PolicyChanged)
        );
    }

    #[test]
    fn configured_alias_is_accepted_then_revoked_when_retargeted() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        let alias = temp.path().join("alias");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        symlink(&first, &alias).unwrap();
        let scanner = scanner(std::slice::from_ref(&alias));
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&alias),
            &scanner,
            false,
        );
        let item = candidate(&alias.join("target"));
        assert!(
            scope
                .authorize_candidate(&item, &scanner, platform.as_ref())
                .is_ok()
        );
        fs::rename(&alias, temp.path().join("old-alias")).unwrap();
        symlink(&second, &alias).unwrap();
        fs::rename(first.join("target"), second.join("target")).unwrap();
        assert_eq!(identity_for_path(&item.path, false).ok(), item.identity);
        assert!(!scope.contains_path(&alias));
        assert!(!scope.accepts_candidate(&item));
    }

    #[test]
    fn nested_symlink_cannot_escape_even_when_following_is_enabled() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&outside).unwrap();
        let mut scanner = scanner(std::slice::from_ref(&root));
        scanner.follow_symlinks = true;
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            platform,
            temp.path(),
            std::slice::from_ref(&root),
            &scanner,
            false,
        );
        let mut item = candidate(&outside.join("target"));
        symlink(&outside, root.join("escape")).unwrap();
        item.path = root.join("escape/target");
        assert!(!scope.contains_path(&item.path));
        assert!(!scope.accepts_candidate(&item));
    }

    #[test]
    fn changed_owner_readonly_or_removed_policy_cannot_authorize_queued_work() {
        let temp = tempfile::tempdir().unwrap();
        let paths = vec![temp.path().to_path_buf()];
        let mut scanner = scanner(&paths);
        let original = platform(temp.path(), "original", false);
        let scope = capture(Arc::clone(&original), temp.path(), &paths, &scanner, false);
        let item = candidate(&temp.path().join("target"));
        for current in [
            platform(temp.path(), "replacement-device", false),
            platform(temp.path(), "original", true),
        ] {
            assert_eq!(
                scope.authorize_mount(current.as_ref()),
                Err(SkipReason::PolicyChanged)
            );
            assert_eq!(
                scope.authorize_candidate(&item, &scanner, current.as_ref()),
                Err(SkipReason::PolicyChanged)
            );
        }
        scanner.root_paths.clear();
        assert_eq!(
            scope.authorize_candidate(&item, &scanner, original.as_ref()),
            Err(SkipReason::PolicyChanged)
        );
    }

    #[test]
    fn catalog_root_keeps_its_exact_selection_and_current_opt_in() {
        let temp = tempfile::tempdir().unwrap();
        let selected = temp.path().join("cache");
        fs::create_dir(&selected).unwrap();
        let mut scanner = scanner(&[]);
        scanner.catalog_roots_on_pressured_device = true;
        let platform = platform(temp.path(), "original", false);
        let scope = capture(
            Arc::clone(&platform),
            temp.path(),
            std::slice::from_ref(&selected),
            &scanner,
            true,
        );
        let item = candidate(&selected.join("target"));
        assert!(
            scope
                .authorize_candidate(&item, &scanner, platform.as_ref())
                .is_ok()
        );
        let sibling = candidate(&temp.path().join("unrelated-target"));
        assert!(!scope.accepts_candidate(&sibling));
        scanner.catalog_roots_on_pressured_device = false;
        assert_eq!(
            scope.authorize_candidate(&item, &scanner, platform.as_ref()),
            Err(SkipReason::PolicyChanged)
        );
    }

    /// sbh's own unit sets `ProtectSystem=strict`: `/` is read-only and each
    /// writable path is a separate mount of the same filesystem.
    #[test]
    fn catalog_roots_are_cleaned_only_through_their_own_writable_mount() {
        let temp = tempfile::tempdir().unwrap();
        let system = temp.path().join("system");
        let home = system.join("home");
        let frozen = system.join("frozen");
        let larger = system.join("larger");
        let foreign = system.join("foreign");
        let cache = home.join("cache");
        let bound = home.join("bound");
        let refused = [
            system.join("cache"),
            frozen.join("cache"),
            larger.join("cache"),
            foreign.join("cache"),
            bound.clone(),
            home.join("missing"),
        ];
        for path in refused[..5].iter().chain([&cache]) {
            fs::create_dir_all(path).unwrap();
        }
        let volumes = |home_readonly| {
            vec![
                volume(&system, true),
                volume(&home, home_readonly),
                volume(&frozen, true),
                FsStats {
                    total_bytes: 200_000,
                    ..volume(&larger, false)
                },
                FsStats {
                    fs_type: "other".to_string(),
                    ..volume(&foreign, false)
                },
                volume(&bound, false),
            ]
        };
        let platform = platform_of("original", volumes(false));
        let mut scanner = scanner(&[]);
        scanner.catalog_roots_on_pressured_device = true;
        let paths: Vec<_> = refused.iter().chain([&cache]).cloned().collect();
        let mut scope = capture(Arc::clone(&platform), &system, &paths, &scanner, true);
        assert_eq!(scope.scan_paths(), std::slice::from_ref(&cache));

        let item = candidate(&cache.join("target"));
        let authorize = |scope: &FilesystemReclaimScope, platform: &Arc<dyn Platform>| {
            scope.authorize_candidate(&item, &scanner, platform.as_ref())
        };
        assert!(scope.contains_path(&cache));
        assert_eq!(
            authorize(&scope, &platform),
            Ok(item.path.canonicalize().unwrap())
        );
        for path in &refused {
            assert!(!scope.contains_path(path), "{}", path.display());
        }

        // The root's own mount is renewed at the mutation, not only here.
        let remounted = platform_of("original", volumes(true));
        assert_eq!(
            authorize(&scope, &remounted),
            Err(SkipReason::PolicyChanged)
        );

        // Neither a pass cut short nor a replaced pressured mount keeps an
        // earlier admission.
        let replaced = platform_of("replacement", volumes(false));
        for (platform, keep_going) in [(&platform, false), (&replaced, true)] {
            let roots = catalog_roots(&paths, Duration::ZERO);
            scope.admit_catalog_roots(&roots, platform.as_ref(), || keep_going);
            assert!(scope.admitted_paths().is_empty());
            assert!(!scope.contains_path(&cache));
            assert!(!scope.accepts_candidate(&item));
            assert_eq!(authorize(&scope, platform), Err(SkipReason::PolicyChanged));
        }
    }

    /// The scanner nominates a cache from a sample of it. A file in daily use
    /// deeper than that sample must still keep the whole cache.
    #[test]
    fn a_catalog_candidate_goes_only_when_all_of_it_is_older_than_its_rule_asks() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().canonicalize().unwrap();
        let item = candidate(&mount.join("cache"));
        let paths = [item.path.clone()];
        let platform = platform(&mount, "original", false);
        let mut scanner = scanner(&[]);
        scanner.catalog_roots_on_pressured_device = true;
        let mut scope = capture(Arc::clone(&platform), &mount, &paths, &scanner, true);
        let min_age = Duration::from_hours(14 * 24);
        let roots = catalog_roots(&paths, min_age);
        scope.admit_catalog_roots(&roots, platform.as_ref(), || true);
        assert_eq!(scope.scan_paths(), paths);

        // The clock moves, not the files: a birth time cannot be set back.
        let next_month = SystemTime::now() + Duration::from_hours(30 * 24);
        let age = |now, keep_going: bool| {
            scope.authorize_catalog_age(&item, now, &mut CatalogReads::default(), || keep_going)
        };
        assert_eq!(age(next_month, true), Ok(()));
        assert_eq!(age(SystemTime::now(), true), Err(SkipReason::Vetoed));
        assert_eq!(
            age(next_month, false),
            Err(SkipReason::ContainmentIncomplete)
        );

        let deep = item.path.join("a/b/c/d/e/f/g/h");
        fs::create_dir_all(&deep).unwrap();
        let used = deep.join("model.bin");
        fs::write(&used, "in use").unwrap();
        assert_eq!(age(next_month, true), Ok(()));
        filetime::set_file_mtime(
            &used,
            filetime::FileTime::from_system_time(next_month - Duration::from_hours(24)),
        )
        .unwrap();
        assert_eq!(age(next_month, true), Err(SkipReason::Vetoed));

        // Only catalog cleanup has a rule to ask about.
        let configured = capture(
            Arc::clone(&platform),
            &mount,
            &paths,
            &self::scanner(&paths),
            false,
        );
        let mut used_up = CatalogReads {
            on_batch: CATALOG_AGE_CHECK_BUDGET,
            ..CatalogReads::default()
        };
        assert_eq!(
            configured.authorize_catalog_age(&item, next_month, &mut used_up, || true),
            Ok(())
        );
    }

    /// The executor asks up to five times before one removal. Slow trees must
    /// not hold its only thread for five budgets each.
    #[test]
    fn all_reads_of_a_catalog_candidate_share_one_budget_and_so_does_a_batch() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().canonicalize().unwrap();
        let [slow, next] = ["slow", "next"].map(|name| candidate(&mount.join(name)));
        let paths = [slow.path.clone(), next.path.clone()];
        for path in &paths {
            fs::write(path.join("entry"), "cache").unwrap();
        }
        let platform = platform(&mount, "original", false);
        let mut scanner = scanner(&[]);
        scanner.catalog_roots_on_pressured_device = true;
        let mut scope = capture(Arc::clone(&platform), &mount, &paths, &scanner, true);
        let roots = catalog_roots(&paths, Duration::ZERO);
        scope.admit_catalog_roots(&roots, platform.as_ref(), || true);

        let ahead = SystemTime::now() + Duration::from_hours(1);
        let mut reads = CatalogReads::default();
        let mut ask = |item: &CandidacyScore, took: Duration| {
            let answer = scope.authorize_catalog_age(item, ahead, &mut reads, || true);
            reads.spent(took);
            answer
        };
        let most = CATALOG_AGE_CHECK_BUDGET * 9 / 10;
        assert_eq!(ask(&slow, most), Ok(()));
        // Another candidate has its own time while the batch has some left.
        assert_eq!(ask(&next, Duration::ZERO), Ok(()));
        assert_eq!(ask(&next, Duration::from_secs(20)), Ok(()));
        // The batch is over its time. One it has begun may still finish.
        assert_eq!(ask(&next, CATALOG_AGE_CHECK_BUDGET), Ok(()));
        assert_eq!(
            ask(&next, Duration::ZERO),
            Err(SkipReason::ContainmentIncomplete)
        );
        assert_eq!(
            ask(&slow, Duration::ZERO),
            Err(SkipReason::BatchTimeSpent),
            "a candidate that was not read is not held against it"
        );
    }

    /// The mounts of sbh's own unit, made by systemd: `/` is read-only and the
    /// granted directory is another mount of the same filesystem.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires root and a live systemd manager; creates only a disposable transient unit"]
    fn native_strict_namespace_cleans_a_cache_of_the_read_only_root_filesystem() {
        use std::process::Command;

        use crate::platform::cleanup_catalog::device_of;

        const GRANTED: &str = "SBH_TEST_STRICT_NAMESPACE_GRANT";
        const NAME: &str = "daemon::filesystem_reclaim::tests::native_strict_namespace_cleans_a_cache_of_the_read_only_root_filesystem";
        if let Some(granted) = std::env::var_os(GRANTED) {
            clean_a_cache_in_a_strict_namespace(Path::new(&granted));
            return;
        }
        assert!(nix::unistd::geteuid().is_root(), "run this proof as root");
        let temp = tempfile::tempdir_in("/var/tmp").unwrap();
        assert_eq!(
            device_of(temp.path()),
            device_of(Path::new("/")),
            "this proof needs /var/tmp on the root filesystem"
        );
        let granted = temp.path().display();
        let output = Command::new("systemd-run")
            .args(["--wait", "--pipe", "--collect", "--quiet"])
            .arg(format!("--unit=sbh-catalog-{}", std::process::id()))
            .arg("--property=Type=oneshot")
            .arg("--property=RuntimeMaxSec=60")
            .arg("--property=ProtectSystem=strict")
            .arg(format!("--property=ReadWritePaths={granted}"))
            .arg(format!("--setenv={GRANTED}={granted}"))
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--ignored", "--nocapture"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
            "the unit must run exactly one test: {output:?}"
        );
        assert!(temp.path().join("cache").is_dir());
        assert!(!temp.path().join("cache/target").exists());
    }

    #[cfg(target_os = "linux")]
    fn clean_a_cache_in_a_strict_namespace(granted: &Path) {
        let platform = crate::platform::pal::detect_platform().unwrap();
        let root = collect_background_sample(platform.as_ref(), Path::new("/")).unwrap();
        assert!(root.stats.is_readonly, "ProtectSystem=strict is missing");
        // A scan root in the grant is on the disk of `/`, on another mount.
        let grant = collect_background_sample(platform.as_ref(), granted).unwrap();
        assert_ne!(grant.stats.mount_point, root.stats.mount_point);
        assert!(grant.same_disk_as(&root), "{grant:?} {root:?}");
        let cache = granted.join("cache");
        fs::create_dir(&cache).unwrap();
        let item = candidate(&cache.join("target"));
        let mut scanner = scanner(&[]);
        scanner.catalog_roots_on_pressured_device = true;
        let mut scope =
            FilesystemReclaimScope::for_catalog(&root, &scanner, CatalogPass::default()).unwrap();
        // `/etc` is on the read-only mount, and the grant is a mount point.
        let paths = [PathBuf::from("/etc"), granted.to_path_buf(), cache.clone()];
        let roots = catalog_roots(&paths, Duration::ZERO);
        scope.admit_catalog_roots(&roots, platform.as_ref(), || true);
        assert_eq!(scope.scan_paths(), [cache]);
        let authorized = scope
            .authorize_candidate(&item, &scanner, platform.as_ref())
            .unwrap();
        fs::remove_dir_all(authorized).unwrap();
    }

    #[test]
    fn missing_mount_or_selected_directory_evidence_grants_no_authority() {
        let temp = tempfile::tempdir().unwrap();
        let paths = vec![temp.path().to_path_buf()];
        let scanner = scanner(&paths);
        let collector =
            FsStatsCollector::new(platform(temp.path(), "original", false), Duration::ZERO);
        let counters_only = collector.collect_sample(temp.path()).unwrap();
        let observed = collector.collect_admission_sample(temp.path()).unwrap();
        assert!(
            FilesystemReclaimScope::from_observed_roots(
                &counters_only,
                &paths,
                std::slice::from_ref(&observed),
                &scanner,
            )
            .is_none()
        );
        assert!(
            FilesystemReclaimScope::from_observed_roots(&observed, &paths, &[], &scanner).is_none()
        );
    }

    #[test]
    fn nested_owner_scan_keeps_alias_and_rejects_same_device_parent_candidates() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("parent");
        let nested = parent.join("nested-mount");
        let alias = temp.path().join("alias");
        fs::create_dir_all(&nested).unwrap();
        symlink(&parent, &alias).unwrap();
        let mounts = [temp.path().to_path_buf(), nested.clone()];
        let platform: Arc<dyn Platform> = Arc::new(MockPlatform::new(
            mounts
                .iter()
                .map(|mount| MountPoint {
                    path: mount.clone(),
                    device: "same-device-fixture".to_string(),
                    fs_type: "fixture".to_string(),
                    is_ram_backed: false,
                })
                .collect(),
            mounts
                .iter()
                .map(|mount| {
                    (
                        mount.clone(),
                        FsStats {
                            total_bytes: 100_000,
                            free_bytes: 10_000,
                            available_bytes: 9_000,
                            fs_type: "fixture".to_string(),
                            mount_point: mount.clone(),
                            is_readonly: false,
                        },
                    )
                })
                .collect(),
            MemoryInfo {
                total_bytes: 100_000,
                available_bytes: 90_000,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        ));
        let mut scanner = scanner(std::slice::from_ref(&alias));
        scanner.cross_devices = true;
        let scope = capture(
            platform,
            &nested,
            std::slice::from_ref(&alias),
            &scanner,
            false,
        );
        assert_eq!(scope.admitted_paths(), vec![alias.clone()]);
        assert_eq!(scope.scan_paths(), vec![alias.join("nested-mount")]);
        assert!(scope.contains_path(&alias));
        let parent_item = candidate(&alias.join("parent-target"));
        let nested_item = candidate(&alias.join("nested-mount/target"));
        assert_eq!(
            parent_item.identity.unwrap().device_id,
            nested_item.identity.unwrap().device_id
        );
        assert!(!scope.contains_path(&parent_item.path));
        assert!(!scope.accepts_candidate(&parent_item));
        assert!(scope.accepts_candidate(&nested_item));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_device_and_inode_do_not_replace_a_missing_or_changed_kernel_mount_id() {
        let temp = tempfile::tempdir().unwrap();
        let paths = vec![temp.path().to_path_buf()];
        let scanner = scanner(&paths);
        let platform = platform(temp.path(), "original", false);
        let original = capture(Arc::clone(&platform), temp.path(), &paths, &scanner, false);
        let item = candidate(&temp.path().join("target"));
        let old_id = original.pressured.directory.kernel_mount_id.unwrap();
        for changed in [None, Some(old_id.wrapping_add(1))] {
            let mut scope = original.clone();
            scope.pressured.directory.kernel_mount_id = changed;
            assert_eq!(
                scope.pressured.directory.identity,
                original.pressured.directory.identity
            );
            assert!(!scope.contains_path(temp.path()));
            assert!(!scope.accepts_candidate(&item));
            assert_eq!(
                scope.authorize_mount(platform.as_ref()),
                Err(SkipReason::PolicyChanged)
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cross_device_parent_traversal_never_authorizes_candidates_from_the_parent() {
        let Ok(temp) = tempfile::TempDir::new_in("/dev/shm") else {
            eprintln!("SKIP: a writable /dev/shm is required for native cross-mount scope proof");
            return;
        };
        let platform: Arc<dyn Platform> = Arc::new(crate::platform::current());
        let mount = platform.mount_identity(temp.path()).unwrap().path;
        let paths = vec![PathBuf::from("/")];
        let mut scanner = scanner(&paths);
        scanner.cross_devices = true;
        let scope = capture(Arc::clone(&platform), &mount, &paths, &scanner, false);
        let item = candidate(&temp.path().join("target"));
        assert!(scope.contains_path(Path::new("/")));
        assert!(scope.contains_path(temp.path()));
        assert!(scope.accepts_candidate(&item));
        assert!(
            scope
                .authorize_candidate(&item, &scanner, platform.as_ref())
                .is_ok()
        );
        let peer = tempfile::tempdir().unwrap();
        let peer_item = candidate(&peer.path().join("target"));
        if peer_item.identity.unwrap().device_id != item.identity.unwrap().device_id {
            assert!(!scope.contains_path(peer.path()));
            assert!(!scope.accepts_candidate(&peer_item));
        }
        scanner.cross_devices = false;
        let collector = FsStatsCollector::new(platform, Duration::ZERO);
        let mounted = collector.collect_admission_sample(&mount).unwrap();
        let parent = collector.collect_admission_sample(Path::new("/")).unwrap();
        assert!(
            FilesystemReclaimScope::from_observed_roots(&mounted, &paths, &[parent], &scanner,)
                .is_none()
        );
    }
}
