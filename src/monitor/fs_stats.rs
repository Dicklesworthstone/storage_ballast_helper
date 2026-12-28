//! Filesystem statistics collector: statvfs wrapper, usage percentages, inode tracking.

#![allow(missing_docs)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::core::errors::{Result, SbhError};
use crate::platform::pal::{FsStats, InodeStats, MountPoint, Platform};
use crate::scanner::walker::{FsEntryKind, FsIdentity, identity_for_path};

pub(crate) mod background;

use background::BoundedObserver;

/// A capacity observation with its original time and discovered filesystem
/// binding. Reading it from the cache does not make it a new rate sample.
/// The binding has the same PAL/discovery-TTL limits as the collector itself.
#[derive(Debug, Clone)]
pub(crate) struct FsStatsSample {
    binding: MountBinding,
    pub stats: FsStats,
    pub collected_at: Instant,
    auxiliary: Option<AuxiliaryEvidence>,
}

impl FsStatsSample {
    /// Rates cannot span a replaced mount, a capacity change or a transition
    /// to read-only, even if the caller's pathname stayed the same.
    ///
    /// A pooled filesystem's reported size is not its capacity: a ZFS
    /// dataset reports `used + pool available`, which moves whenever any
    /// dataset in the pool writes. Treating that as a replaced filesystem
    /// reset the mount's controller, rates and forecast, and cancelled the
    /// quarantine sweep, on nearly every tick (bd-3ljr: 3443 resets in 10 h
    /// on one host). Its identity is the binding alone.
    pub fn same_filesystem_as(&self, other: &Self) -> bool {
        self.same_capacity_as(other) && self.same_mount_binding_as(other)
    }

    /// The same capacity domain: equal total size, or a pool whose reported
    /// size floats. Two mount points of one device can differ (a project
    /// quota directory), and then their counters are not interchangeable.
    pub(crate) fn same_capacity_as(&self, other: &Self) -> bool {
        self.stats.total_bytes == other.stats.total_bytes || self.has_pooled_capacity()
    }

    /// Whether the reported total size floats with a shared storage pool.
    fn has_pooled_capacity(&self) -> bool {
        self.binding.fs_type.eq_ignore_ascii_case("zfs")
    }

    /// A resize changes forecasting capacity while preserving the route to a
    /// reserve. A different mount, directory identity or write mode revokes it.
    pub(crate) fn same_mount_binding_as(&self, other: &Self) -> bool {
        self.binding == other.binding
            && self.stats.is_readonly == other.stats.is_readonly
            && self
                .auxiliary
                .as_ref()
                .map(|evidence| evidence.directory_identity)
                == other
                    .auxiliary
                    .as_ref()
                    .map(|evidence| evidence.directory_identity)
            && self.mount_directory() == other.mount_directory()
    }

    pub(crate) fn inode_stats(&self) -> Option<InodeStats> {
        self.auxiliary
            .as_ref()
            .and_then(|evidence| evidence.inode_stats)
    }

    pub(crate) fn is_ram_backed(&self) -> Option<bool> {
        self.auxiliary
            .as_ref()
            .map(|evidence| evidence.is_ram_backed)
    }

    /// This query's binding with a newer reading of the same physical
    /// filesystem taken through another query. Capacity, availability, inode
    /// counters and the observation time come from `newer`; the mount
    /// spelling, binding, directory identities and write mode stay this
    /// sample's own, since a bind alias can differ in those.
    pub(crate) fn with_newer_counters_of(&self, newer: &Self) -> Self {
        let mut sample = self.clone();
        sample.stats.total_bytes = newer.stats.total_bytes;
        sample.stats.free_bytes = newer.stats.free_bytes;
        sample.stats.available_bytes = newer.stats.available_bytes;
        sample.collected_at = newer.collected_at;
        if let Some(own) = sample.auxiliary.as_mut() {
            own.inode_stats = newer.inode_stats();
        }
        sample
    }

    pub(crate) fn mount_device_id(&self) -> Option<u64> {
        self.mount_directory_identity().map(|(device, _)| device)
    }

    /// Whether both samples read one disk, possibly through two mounts.
    ///
    /// `ProtectSystem=strict` gives every writable path a mount of its own, so
    /// `/` and `/var/tmp` differ by mount there and by nothing else. Btrfs
    /// numbers each subvolume as a device; what they share is the block device
    /// they name. Other names (`tmpfs`, `overlay`) say nothing about a disk.
    pub(crate) fn same_disk_as(&self, other: &Self) -> bool {
        let device = self.mount_device_id();
        self.binding.fs_type == other.binding.fs_type
            && ((device.is_some() && device == other.mount_device_id())
                || (self.binding.device.starts_with("/dev/")
                    && self.binding.device == other.binding.device))
    }

    pub(crate) fn has_virtual_capacity(&self) -> bool {
        self.auxiliary.as_ref().is_some_and(|a| a.virtual_capacity)
    }

    pub(crate) fn mount_directory_identity(&self) -> Option<(u64, u64)> {
        self.auxiliary
            .as_ref()
            .and_then(|evidence| evidence.directory_identity)
    }

    pub(crate) fn mount_owner(&self) -> MountPoint {
        MountPoint {
            path: self.binding.path.clone(),
            device: self.binding.device.clone(),
            fs_type: self.binding.fs_type.clone(),
            is_ram_backed: self.binding.is_ram_backed,
        }
    }

    pub(crate) fn resolved_query(&self) -> Option<&Path> {
        self.auxiliary
            .as_ref()
            .map(|evidence| evidence.resolved_query.as_path())
    }

    /// A queried directory's real canonical spelling and identity, captured
    /// on the same worker as the capacity sample. The mount-lookup spelling
    /// is deliberately separate: macOS firmlinks use a different namespace.
    pub(crate) fn query_directory(&self) -> Option<&ObservedDirectory> {
        self.auxiliary
            .as_ref()
            .and_then(|evidence| evidence.query_directory.as_ref())
    }

    /// The actual mounted directory, including native mount identity when
    /// available. Capacity alone must not admit a deferred cleanup request.
    pub(crate) fn mount_directory(&self) -> Option<&ObservedDirectory> {
        self.auxiliary
            .as_ref()
            .and_then(|evidence| evidence.mount_directory.as_ref())
    }

    pub(crate) fn resolved_mount(&self) -> &Path {
        &self.binding.resolved
    }
}

/// Directory admission evidence which can cross onto the monitoring thread
/// without another canonicalize/stat operation. Mutation boundaries still
/// revalidate the original alias, canonical path and directory identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObservedDirectory {
    pub original: PathBuf,
    pub resolved: PathBuf,
    pub identity: FsIdentity,
    /// Linux mount IDs distinguish bind mounts sharing device and inode.
    /// Other platforms retain their native owner and directory evidence.
    pub kernel_mount_id: Option<u64>,
}

impl ObservedDirectory {
    /// Collect only on a filesystem worker or an explicitly synchronous path.
    pub(crate) fn collect(path: &Path) -> Option<Self> {
        let resolved = std::fs::canonicalize(path).ok()?;
        let identity = identity_for_path(&resolved, false).ok()?;
        if identity.kind != FsEntryKind::Directory {
            return None;
        }
        let kernel_mount_id = kernel_mount_id_for_path(&resolved).ok().flatten();
        if std::fs::canonicalize(path).ok().as_ref() != Some(&resolved)
            || identity_for_path(&resolved, false).ok() != Some(identity)
        {
            return None;
        }
        Some(Self {
            original: path.to_path_buf(),
            resolved,
            identity,
            kernel_mount_id,
        })
    }
}

/// Read a mount ID from an immediately dropped descriptor. Retaining the
/// descriptor in queued work would prevent an unconfigured volume ejecting.
#[cfg_attr(not(target_os = "linux"), allow(clippy::unnecessary_wraps))]
pub(crate) fn kernel_mount_id_for_path(path: &Path) -> std::io::Result<Option<u64>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsFd;

        use crate::platform::linux::no_symlinks::{mount_id, open_without_symlinks};

        let descriptor = open_without_symlinks(path, rustix::fs::OFlags::PATH)?;
        mount_id(descriptor.as_fd()).map(Some)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Whether the kernel puts both entries on one mount.
///
/// They then share one pool of free space. Btrfs gives every subvolume a device
/// number of its own, so two numbers can differ on one filesystem. An entry that
/// is itself a symlink is never followed. False when either mount cannot be
/// read, and off Linux, where the device number is all there is.
#[must_use]
pub fn on_same_kernel_mount(left: &Path, right: &Path) -> bool {
    let mount = |path: &Path| {
        let located = match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => parent.canonicalize().ok()?.join(name),
            _ => path.canonicalize().ok()?,
        };
        kernel_mount_id_for_path(&located).ok()?
    };
    mount(left).is_some_and(|id| mount(right) == Some(id))
}

/// Background probes collect every native input needed by the pressure path.
/// Synchronous callers retain their existing cost and have no auxiliary frame.
#[derive(Debug, Clone)]
struct AuxiliaryEvidence {
    inode_stats: Option<InodeStats>,
    is_ram_backed: bool,
    virtual_capacity: bool,
    directory_identity: Option<(u64, u64)>,
    mount_directory: Option<ObservedDirectory>,
    resolved_query: PathBuf,
    query_directory: Option<ObservedDirectory>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ProbeRequest {
    Filesystem(PathBuf),
    MountInventory,
    CapacityMetadata,
}

#[derive(Clone)]
enum ProbeValue {
    Filesystem(Box<FsStatsSample>),
    /// The requested path does not exist, which is an answer, unlike a probe
    /// that failed or has not finished.
    MissingPath,
    MountInventory(Vec<MountPoint>),
    CapacityMetadata,
}

/// The PAL's ownership evidence, including the resolved mount spelling.
/// A reused pathname alone is not a cache identity.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountBinding {
    path: PathBuf,
    resolved: PathBuf,
    device: String,
    fs_type: String,
    is_ram_backed: bool,
}

impl MountBinding {
    /// `resolved` must come from the same `Platform::mount_lookup_path` that
    /// spells the paths looked up against it. On macOS that lookup rewrites
    /// firmlinks (`/Volumes/X` -> `/System/Volumes/Data/Volumes/X`); a mount
    /// point left in its raw spelling would never match, and every path on an
    /// external volume would be attributed to the Data volume instead.
    fn of(mount: &MountPoint, resolved: PathBuf) -> Self {
        Self {
            path: mount.path.clone(),
            resolved,
            device: mount.device.clone(),
            fs_type: mount.fs_type.clone(),
            is_ram_backed: mount.is_ram_backed,
        }
    }
}

#[derive(Debug, Clone)]
struct MountSnapshot {
    bindings: Vec<MountBinding>,
    collected_at: Instant,
    generation: u64,
}

#[derive(Default)]
struct CollectorState {
    cache: HashMap<PathBuf, FsStatsSample>,
    mounts: Option<MountSnapshot>,
    generation: u64,
}

/// Cache-aware, mount-deduplicating filesystem statistics collector.
///
/// Readings belong to a discovered mount binding, not merely its path. A
/// topology refresh invalidates changed bindings, and an in-flight read from
/// an older discovery cannot publish into the new snapshot. This is a cache
/// consistency contract, not an atomic kernel mount-namespace snapshot: the
/// PAL and configured discovery TTL still bound detection of mount changes.
pub struct FsStatsCollector {
    platform: Arc<dyn Platform>,
    cache_ttl: Duration,
    state: RwLock<CollectorState>,
    background: Option<BoundedObserver<ProbeRequest, ProbeValue>>,
}

impl FsStatsCollector {
    #[must_use]
    pub fn new(platform: Arc<dyn Platform>, cache_ttl: Duration) -> Self {
        Self {
            platform,
            cache_ttl,
            state: RwLock::new(CollectorState::default()),
            background: None,
        }
    }

    /// Start observations lazily on bounded workers. Every lookup returns
    /// immediately with still-current evidence or an unknown/pending error.
    /// The root filesystem has a reserved worker even if other roots stall.
    #[must_use]
    pub fn new_background(
        platform: Arc<dyn Platform>,
        cache_ttl: Duration,
        max_sample_age: Duration,
    ) -> Self {
        let worker_platform = Arc::clone(&platform);
        let probe = Arc::new(move |request: &ProbeRequest| {
            match request {
                ProbeRequest::Filesystem(path) => {
                    match collect_background_sample(worker_platform.as_ref(), path) {
                        Ok(sample) => Ok(ProbeValue::Filesystem(Box::new(sample))),
                        Err(_) if path_is_missing(path) => Ok(ProbeValue::MissingPath),
                        Err(error) => Err(error),
                    }
                }
                ProbeRequest::MountInventory => worker_platform
                    .mount_points()
                    .map(ProbeValue::MountInventory),
                ProbeRequest::CapacityMetadata => worker_platform
                    .refresh_capacity_metadata()
                    .map(|()| ProbeValue::CapacityMetadata),
            }
            .map_err(|error| error.to_string())
        });
        Self {
            platform,
            cache_ttl,
            state: RwLock::new(CollectorState::default()),
            background: Some(BoundedObserver::new(
                probe,
                cache_ttl,
                max_sample_age,
                16,
                512,
            )),
        }
    }

    #[must_use]
    pub fn is_background(&self) -> bool {
        self.background.is_some()
    }

    /// Inventory discovery has its own bounded job; targeted native probes
    /// never wait for this result or canonicalize every unrelated mount.
    pub fn mount_points(&self) -> Result<Vec<MountPoint>> {
        let Some(background) = &self.background else {
            return self.platform.mount_points();
        };
        if self.platform.has_capacity_metadata() {
            // Optional metadata may read global disk caches or invoke native
            // tools. Keep it separate from both targeted capacity and mount
            // inventory, with its own accounted-for bounded worker slot.
            let _ = background.observe(&ProbeRequest::CapacityMetadata, false);
        }
        let observation = background
            .observe(&ProbeRequest::MountInventory, false)
            .map_err(|details| SbhError::FsStats {
                path: PathBuf::from("/"),
                details,
            })?;
        match observation.value {
            ProbeValue::MountInventory(mounts) => Ok(mounts),
            ProbeValue::Filesystem(_) | ProbeValue::MissingPath | ProbeValue::CapacityMetadata => {
                unreachable!("inventory request has inventory result")
            }
        }
    }

    /// Revoke old evidence without freeing slots held by blocked workers.
    pub fn invalidate_observations(&self) {
        if let Some(background) = &self.background {
            background.invalidate();
        }
        let mut state = self.state.write();
        state.cache.clear();
        state.mounts = None;
    }

    pub fn set_max_sample_age(&mut self, max_sample_age: Duration) {
        if let Some(background) = &self.background {
            background.set_max_age(max_sample_age);
        }
    }

    pub fn collect(&self, path: &Path) -> Result<FsStats> {
        self.collect_sample(path).map(|sample| sample.stats)
    }

    /// Schedule each root once, then take the pressure tick's observations
    /// together. Waiting never renews a failed request, even at zero TTL.
    pub(crate) fn pressure_samples(
        &self,
        paths: &[PathBuf],
        grace: Duration,
        poll: Duration,
    ) -> (Vec<Result<FsStatsSample>>, Duration) {
        let Some(background) = &self.background else {
            return (
                paths.iter().map(|path| self.collect_sample(path)).collect(),
                Duration::ZERO,
            );
        };
        let started = Instant::now();
        let keys: Vec<_> = paths
            .iter()
            .map(|path| (ProbeRequest::Filesystem(path.clone()), is_system_root(path)))
            .collect();
        let requests = background.request_batch(&keys);
        if self.platform.has_capacity_metadata() {
            let _ = background.observe(&ProbeRequest::CapacityMetadata, false);
        }
        let (results, waited) = background.finish_batch(&requests, started, grace, poll);
        (
            paths
                .iter()
                .zip(results)
                .map(|(path, observation)| Self::filesystem_sample(path, observation))
                .collect(),
            waited,
        )
    }

    fn filesystem_sample(
        path: &Path,
        observation: std::result::Result<background::Observation<ProbeValue>, String>,
    ) -> Result<FsStatsSample> {
        let observation = observation.map_err(|details| SbhError::FsStats {
            path: path.to_path_buf(),
            details,
        })?;
        match observation.value {
            ProbeValue::Filesystem(mut sample) => {
                // A delayed receiver cannot manufacture fresh rate evidence.
                sample.collected_at = observation.collected_at;
                Ok(*sample)
            }
            ProbeValue::MissingPath => Err(SbhError::FsStats {
                path: path.to_path_buf(),
                details: "path does not exist".to_string(),
            }),
            ProbeValue::MountInventory(_) | ProbeValue::CapacityMetadata => {
                unreachable!("filesystem request has filesystem result")
            }
        }
    }

    /// Retain provenance for consumers that derive rates between readings.
    pub(crate) fn collect_sample(&self, path: &Path) -> Result<FsStatsSample> {
        if let Some(background) = &self.background {
            let observation = background.observe(
                &ProbeRequest::Filesystem(path.to_path_buf()),
                is_system_root(path),
            );
            if self.platform.has_capacity_metadata() {
                // Sampling must keep optional metadata refreshing even on
                // platforms without the uncovered-mount inventory sweep.
                // The same key deduplicates this with inventory requests.
                let _ = background.observe(&ProbeRequest::CapacityMetadata, false);
            }
            return Self::filesystem_sample(path, observation);
        }
        let mounts = self.cached_mounts()?;
        let lookup_path = self.platform.mount_lookup_path(path)?;
        let mount =
            find_mount(&lookup_path, &mounts.bindings).ok_or_else(|| SbhError::FsStats {
                path: path.to_path_buf(),
                details: "path does not belong to known mount".to_string(),
            })?;
        self.collect_for_mount(mount, mounts.generation)
    }

    /// Whether the latest look at `path` found nothing there. A look that
    /// failed or is still running says nothing, so it is not "missing".
    pub(crate) fn is_missing(&self, path: &Path) -> bool {
        self.background.as_ref().map_or_else(
            || path_is_missing(path),
            |background| {
                background
                    .observe(
                        &ProbeRequest::Filesystem(path.to_path_buf()),
                        is_system_root(path),
                    )
                    .is_ok_and(|seen| matches!(seen.value, ProbeValue::MissingPath))
            },
        )
    }

    /// Whether both paths are on one disk, possibly through two mounts: the
    /// rule by which the daemon decides that a disk has a scan root.
    pub fn on_one_disk(&self, left: &Path, right: &Path) -> Result<bool> {
        let left = self.collect_admission_sample(left)?;
        Ok(left.same_disk_as(&self.collect_admission_sample(right)?))
    }

    /// Admission needs coherent root and mount identities as well as counters.
    /// The daemon's background collector never does native work here; explicit
    /// synchronous callers collect the same complete frame on their worker.
    pub(crate) fn collect_admission_sample(&self, path: &Path) -> Result<FsStatsSample> {
        if self.is_background() {
            self.collect_sample(path)
        } else {
            collect_background_sample(self.platform.as_ref(), path)
        }
    }

    pub fn collect_many(&self, paths: &[PathBuf]) -> Result<HashMap<PathBuf, FsStats>> {
        if paths.is_empty() {
            return Ok(HashMap::new());
        }
        if self.is_background() {
            let mut readings = HashMap::with_capacity(paths.len());
            let mut first_error = None;
            for path in paths {
                match self.collect(path) {
                    Ok(stats) => {
                        readings.insert(path.clone(), stats);
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
            }
            // Schedule every requested root, including those following a
            // stalled peer, before reporting an incomplete batch.
            return first_error.map_or(Ok(readings), Err);
        }
        let mounts = self.cached_mounts()?;
        let resolved_paths: Vec<PathBuf> = paths
            .iter()
            .map(|path| self.platform.mount_lookup_path(path))
            .collect::<Result<_>>()?;
        let mut mounts_needed = BTreeMap::new();
        let mut owners = Vec::with_capacity(paths.len());
        for (path, resolved_path) in paths.iter().zip(&resolved_paths) {
            let Some(mount) = find_mount(resolved_path, &mounts.bindings) else {
                return Err(SbhError::FsStats {
                    path: path.clone(),
                    details: "path does not belong to known mount".to_string(),
                });
            };
            mounts_needed.insert(mount.path.clone(), mount);
            owners.push((path, mount));
        }

        let mut per_mount = HashMap::<PathBuf, FsStats>::new();
        for (mount_path, mount) in mounts_needed {
            let stats = self.collect_for_mount(mount, mounts.generation)?.stats;
            per_mount.insert(mount_path, stats);
        }

        // Do not assemble a batch across different topology generations.
        let state = self.state.read();
        ensure_generation(&state, mounts.generation, &paths[0])?;
        let mut out = HashMap::with_capacity(paths.len());
        for (path, mount) in owners {
            let reading = per_mount
                .get(&mount.path)
                .cloned()
                .ok_or_else(|| SbhError::FsStats {
                    path: mount.path.clone(),
                    details: "mount stats missing after collection".to_string(),
                })?;
            out.insert(path.clone(), reading);
        }

        Ok(out)
    }

    pub fn prune_expired_cache(&self) {
        if let Some(background) = &self.background {
            background.prune();
            return;
        }
        let now = Instant::now();
        let ttl = self.cache_ttl;
        let mut state = self.state.write();
        state
            .cache
            .retain(|_, entry| now.duration_since(entry.collected_at) <= ttl);

        if state
            .mounts
            .as_ref()
            .is_some_and(|snapshot| now.duration_since(snapshot.collected_at) > ttl)
        {
            state.mounts = None;
        }
    }

    pub fn set_ttl(&mut self, ttl: Duration) {
        if self.cache_ttl == ttl {
            return;
        }
        self.cache_ttl = ttl;
        if let Some(background) = &self.background {
            background.set_refresh_after(ttl);
        }
        // Increasing a TTL must not resurrect evidence that already expired.
        let state = self.state.get_mut();
        state.cache.clear();
        state.mounts = None;
    }

    fn cached_mounts(&self) -> Result<MountSnapshot> {
        {
            let state = self.state.read();
            if let Some(snapshot) = &state.mounts
                && snapshot.collected_at.elapsed() <= self.cache_ttl
            {
                return Ok(snapshot.clone());
            }
        }
        // Serialize discoveries, not capacity probes. An older slow discovery
        // cannot overwrite a newer topology, and concurrent misses share it.
        let mut state = self.state.write();
        if let Some(snapshot) = &state.mounts
            && snapshot.collected_at.elapsed() <= self.cache_ttl
        {
            return Ok(snapshot.clone());
        }
        state.mounts = None;
        let collected_at = Instant::now();
        let bindings = self
            .platform
            .mount_points()?
            .iter()
            .map(|mount| {
                self.platform
                    .mounted_lookup_path(&mount.path)
                    .map(|resolved| MountBinding::of(mount, resolved))
            })
            .collect::<Result<Vec<_>>>()?;
        state.generation = state
            .generation
            .checked_add(1)
            .ok_or_else(|| SbhError::FsStats {
                path: PathBuf::from("/"),
                details: "mount discovery generation exhausted".to_string(),
            })?;
        let snapshot = MountSnapshot {
            bindings,
            collected_at,
            generation: state.generation,
        };
        state
            .cache
            .retain(|_, entry| snapshot.bindings.contains(&entry.binding));
        state.mounts = Some(snapshot.clone());
        drop(state);
        Ok(snapshot)
    }

    fn collect_for_mount(&self, mount: &MountBinding, generation: u64) -> Result<FsStatsSample> {
        let collected_at = Instant::now();
        // Compare in the binding's own namespace. `resolved` was spelled by
        // the platform's mount lookup, so a plain path resolution reports
        // every firmlinked macOS volume (`/Volumes/X`) as changed.
        if self.platform.mount_lookup_path(&mount.path).ok().as_ref() != Some(&mount.resolved) {
            self.invalidate(mount, generation, collected_at);
            return Err(changed_mount(&mount.path));
        }
        {
            let state = self.state.read();
            ensure_generation(&state, generation, &mount.path)?;
            if let Some(hit) = state.cache.get(&mount.path)
                && hit.binding == *mount
                && hit.collected_at.elapsed() <= self.cache_ttl
            {
                return Ok(hit.clone());
            }
        }

        let fresh = match self.platform.fs_stats(&mount.path) {
            Ok(fresh) => fresh,
            Err(error) => {
                self.invalidate(mount, generation, collected_at);
                return Err(error);
            }
        };
        if fresh.free_bytes > fresh.total_bytes || fresh.available_bytes > fresh.free_bytes {
            self.invalidate(mount, generation, collected_at);
            return Err(SbhError::FsStats {
                path: mount.path.clone(),
                details: "inconsistent filesystem capacity counters".to_string(),
            });
        }
        // Re-resolve both spellings in the binding's namespace (the platform's
        // mount lookup, which also catches an alias retargeted since discovery).
        let resolved_now = self.platform.mount_lookup_path(&mount.path);
        let fresh_resolved = self.platform.mount_lookup_path(&fresh.mount_point);
        if resolved_now.ok().as_ref() != Some(&mount.resolved)
            || fresh_resolved.ok().as_ref() != Some(&mount.resolved)
            || fresh.fs_type != mount.fs_type
        {
            self.invalidate(mount, generation, collected_at);
            return Err(changed_mount(&mount.path));
        }
        let mut state = self.state.write();
        ensure_generation(&state, generation, &mount.path)?;
        if state
            .cache
            .get(&mount.path)
            .is_some_and(|entry| entry.collected_at > collected_at)
        {
            // Capacity probes need not finish in the order they started.
            // Never replace a later observation with this older result.
            return Err(SbhError::FsStats {
                path: mount.path.clone(),
                details: "filesystem reading superseded by a newer observation".to_string(),
            });
        }
        let sample = FsStatsSample {
            binding: mount.clone(),
            stats: fresh,
            collected_at,
            auxiliary: None,
        };
        state.cache.insert(mount.path.clone(), sample.clone());
        drop(state);
        Ok(sample)
    }

    fn invalidate(&self, mount: &MountBinding, generation: u64, started: Instant) {
        let mut state = self.state.write();
        // A late error from an obsolete probe must not evict a newer reading.
        if state
            .cache
            .get(&mount.path)
            .is_some_and(|entry| entry.collected_at > started)
        {
            return;
        }
        if state
            .mounts
            .as_ref()
            .is_some_and(|snapshot| snapshot.generation == generation)
        {
            state.cache.remove(&mount.path);
            state.mounts = None;
        }
    }
}

/// Collect a coherent native frame without walking or resolving unrelated
/// mount points. Every potentially blocking operation stays on this worker.
/// The system root keeps the observer's reserved worker when other roots
/// stall. On macOS the daemon observes it through the writable Data volume,
/// so that spelling is the system root too.
fn is_system_root(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if path == Path::new(crate::platform::macos::sys::FIRMLINK_DATA_ROOT) {
        return true;
    }
    path == Path::new("/")
}

/// Follows symlinks: a dangling one leads nowhere either.
fn path_is_missing(path: &Path) -> bool {
    std::fs::metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

/// Collect one complete sample on the calling thread. It can block on a stuck
/// filesystem, so only observation workers and the scanner thread call it.
pub(crate) fn collect_background_sample(
    platform: &dyn Platform,
    path: &Path,
) -> Result<FsStatsSample> {
    let collected_at = Instant::now();
    let resolved_query = platform.observe_mount_lookup_path(path)?;
    let query_directory = ObservedDirectory::collect(path);
    let owner = platform.mount_identity(path)?;
    let resolved_owner = platform.observe_mount_lookup_path(&owner.path)?;
    if !resolved_query.starts_with(&resolved_owner) {
        return Err(changed_mount(path));
    }
    let directory_identity = mount_directory_identity(&owner.path)?;
    let mount_directory = ObservedDirectory::collect(&owner.path);
    let stats = platform.observe_fs_stats(&owner.path)?;
    if stats.free_bytes > stats.total_bytes || stats.available_bytes > stats.free_bytes {
        return Err(SbhError::FsStats {
            path: path.to_path_buf(),
            details: "inconsistent filesystem capacity counters".to_string(),
        });
    }
    if stats.fs_type != owner.fs_type
        || platform.observe_mount_lookup_path(&stats.mount_point)? != resolved_owner
    {
        return Err(changed_mount(path));
    }
    let inode_stats = match platform.inode_stats(&owner.path)? {
        Some(stats) => Some(stats.validated().ok_or_else(|| SbhError::FsStats {
            path: path.to_path_buf(),
            details: "inconsistent filesystem inode counters".to_string(),
        })?),
        None => None,
    };
    let is_ram_backed = platform.is_ram_backed(&owner.path)?;
    // Bracket all native inputs, including inode and RAM classification, by
    // equal ownership and real-directory identity. A renamed or replaced
    // mount cannot keep authority merely because its pathname was reused.
    if is_ram_backed != owner.is_ram_backed
        || platform.observe_mount_lookup_path(path)? != resolved_query
        || platform.mount_identity(path)? != owner
        || platform.observe_mount_lookup_path(&owner.path)? != resolved_owner
        || mount_directory_identity(&owner.path)? != directory_identity
        || ObservedDirectory::collect(&owner.path) != mount_directory
        || ObservedDirectory::collect(path) != query_directory
    {
        return Err(changed_mount(path));
    }
    Ok(FsStatsSample {
        binding: MountBinding::of(&owner, resolved_owner),
        stats,
        collected_at,
        auxiliary: Some(AuxiliaryEvidence {
            inode_stats,
            is_ram_backed,
            virtual_capacity: platform.has_virtual_capacity(&owner.path),
            directory_identity,
            mount_directory,
            resolved_query,
            query_directory,
        }),
    })
}

fn mount_directory_identity(path: &Path) -> Result<Option<(u64, u64)>> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| SbhError::FsStats {
        path: path.to_path_buf(),
        details: format!("could not verify mount directory: {error}"),
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(SbhError::FsStats {
            path: path.to_path_buf(),
            details: "mount owner is not a real directory".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(Some((metadata.dev(), metadata.ino())))
    }
    #[cfg(not(unix))]
    {
        Ok(None)
    }
}

fn changed_mount(path: &Path) -> SbhError {
    SbhError::FsStats {
        path: path.to_path_buf(),
        details: "mount ownership changed during collection; rediscovery required".to_string(),
    }
}

fn ensure_generation(state: &CollectorState, generation: u64, path: &Path) -> Result<()> {
    if state
        .mounts
        .as_ref()
        .is_some_and(|snapshot| snapshot.generation == generation)
    {
        Ok(())
    } else {
        Err(changed_mount(path))
    }
}

fn find_mount<'a>(path: &Path, mounts: &'a [MountBinding]) -> Option<&'a MountBinding> {
    mounts
        .iter()
        .filter(|mount| path.starts_with(&mount.resolved))
        // Compare the prefix that matched, not the length of a symlink alias.
        .max_by_key(|mount| mount.resolved.components().count())
}

#[cfg(test)]
mod topology_tests;

#[cfg(test)]
mod background_tests;

#[cfg(test)]
mod tests {
    use super::FsStatsCollector;
    use crate::core::errors::{Result, SbhError};
    use crate::platform::pal::{
        FsStats, MemoryInfo, MountPoint, Platform, PlatformPaths, ServiceManager,
    };
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// The daemon observes the macOS system root through the Data volume;
    /// that spelling must keep the reserved worker "/" has.
    #[test]
    fn the_system_root_keeps_its_reserved_worker_in_either_spelling() {
        assert!(super::is_system_root(Path::new("/")));
        assert_eq!(
            super::is_system_root(Path::new("/System/Volumes/Data")),
            cfg!(target_os = "macos")
        );
        assert!(!super::is_system_root(Path::new("/private/tmp")));
    }

    #[derive(Default)]
    struct TestServiceManager;
    impl ServiceManager for TestServiceManager {
        fn install(&self) -> Result<()> {
            Ok(())
        }
        fn uninstall(&self) -> Result<()> {
            Ok(())
        }
        fn status(&self) -> Result<String> {
            Ok("ok".to_string())
        }
    }

    struct CountingPlatform {
        mounts: Vec<MountPoint>,
        stats: HashMap<PathBuf, FsStats>,
        fs_stats_calls: AtomicUsize,
        mount_points_calls: AtomicUsize,
    }

    impl CountingPlatform {
        fn new(mounts: Vec<MountPoint>, stats: HashMap<PathBuf, FsStats>) -> Self {
            Self {
                mounts,
                stats,
                fs_stats_calls: AtomicUsize::new(0),
                mount_points_calls: AtomicUsize::new(0),
            }
        }
    }

    impl Platform for CountingPlatform {
        fn fs_stats(&self, path: &Path) -> Result<FsStats> {
            self.fs_stats_calls.fetch_add(1, Ordering::SeqCst);
            self.stats
                .get(path)
                .cloned()
                .ok_or_else(|| SbhError::FsStats {
                    path: path.to_path_buf(),
                    details: "missing stats".to_string(),
                })
        }

        fn mount_points(&self) -> Result<Vec<MountPoint>> {
            self.mount_points_calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.mounts.clone())
        }

        fn is_ram_backed(&self, _path: &Path) -> Result<bool> {
            Ok(false)
        }

        fn default_paths(&self) -> PlatformPaths {
            PlatformPaths::default()
        }

        fn memory_info(&self) -> Result<MemoryInfo> {
            Ok(MemoryInfo {
                total_bytes: 1,
                available_bytes: 1,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            })
        }

        fn service_manager(&self) -> Box<dyn ServiceManager> {
            Box::<TestServiceManager>::default()
        }
    }

    #[test]
    fn collect_many_deduplicates_mount_queries() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/tmp"),
            device: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            is_ram_backed: true,
        }];
        let tmp_stats = FsStats {
            total_bytes: 100,
            free_bytes: 80,
            available_bytes: 80,
            fs_type: "tmpfs".to_string(),
            mount_point: PathBuf::from("/tmp"),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(PathBuf::from("/tmp"), tmp_stats.clone())]),
        ));
        let collector = FsStatsCollector::new(platform.clone(), Duration::from_secs(5));

        let inputs = vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")];
        let out = collector
            .collect_many(&inputs)
            .expect("collect_many should work");
        assert_eq!(out.len(), 2);
        assert_eq!(out[&PathBuf::from("/tmp/a")], tmp_stats);
        assert_eq!(platform.fs_stats_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cache_hit_avoids_repeat_syscall() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/tmp"),
            device: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            is_ram_backed: true,
        }];
        let tmp_stats = FsStats {
            total_bytes: 100,
            free_bytes: 80,
            available_bytes: 80,
            fs_type: "tmpfs".to_string(),
            mount_point: PathBuf::from("/tmp"),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(PathBuf::from("/tmp"), tmp_stats)]),
        ));
        let collector = FsStatsCollector::new(platform.clone(), Duration::from_secs(10));

        let first = collector
            .collect_sample(Path::new("/tmp/work"))
            .expect("first collect should work");
        let second = collector
            .collect_sample(Path::new("/tmp/work"))
            .expect("second collect should hit cache");

        assert_eq!(platform.fs_stats_calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.collected_at, second.collected_at);
        assert!(first.same_filesystem_as(&second));
        assert_eq!(first.stats, second.stats);
    }

    #[test]
    fn collect_many_empty_input() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/"),
            device: "root".to_string(),
            fs_type: "ext4".to_string(),
            is_ram_backed: false,
        }];
        let platform = Arc::new(CountingPlatform::new(mounts, HashMap::new()));
        let collector = FsStatsCollector::new(platform.clone(), Duration::from_secs(5));
        let out = collector
            .collect_many(&[])
            .expect("empty collect_many should succeed");
        assert!(out.is_empty());
        assert_eq!(platform.fs_stats_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn collect_fails_for_unknown_mount() {
        let platform = Arc::new(CountingPlatform::new(
            vec![MountPoint {
                path: PathBuf::from("/tmp"),
                device: "tmpfs".to_string(),
                fs_type: "tmpfs".to_string(),
                is_ram_backed: true,
            }],
            HashMap::new(),
        ));
        let collector = FsStatsCollector::new(platform, Duration::from_secs(5));
        let err = collector
            .collect(Path::new("/unknown/path"))
            .expect_err("should fail");
        assert!(err.to_string().contains("does not belong to known mount"));
    }

    #[test]
    fn prune_expired_cache_removes_old_entries() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/tmp"),
            device: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            is_ram_backed: true,
        }];
        let stats = FsStats {
            total_bytes: 100,
            free_bytes: 80,
            available_bytes: 80,
            fs_type: "tmpfs".to_string(),
            mount_point: PathBuf::from("/tmp"),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(PathBuf::from("/tmp"), stats)]),
        ));
        // Use zero TTL so everything expires immediately.
        let collector = FsStatsCollector::new(platform.clone(), Duration::ZERO);
        let _ = collector
            .collect(Path::new("/tmp/foo"))
            .expect("first collect");
        // Wait a tiny bit for expiry.
        std::thread::sleep(Duration::from_millis(1));
        collector.prune_expired_cache();
        // After prune, next collect should call platform again.
        let _ = collector
            .collect(Path::new("/tmp/foo"))
            .expect("second collect");
        assert_eq!(platform.fs_stats_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn mount_cache_avoids_repeat_proc_reads() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/tmp"),
            device: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            is_ram_backed: true,
        }];
        let stats = FsStats {
            total_bytes: 100,
            free_bytes: 80,
            available_bytes: 80,
            fs_type: "tmpfs".to_string(),
            mount_point: PathBuf::from("/tmp"),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(PathBuf::from("/tmp"), stats)]),
        ));
        let collector = FsStatsCollector::new(platform.clone(), Duration::from_secs(10));

        // Two collect calls should only read mount_points() once.
        let _ = collector.collect(Path::new("/tmp/a")).expect("first");
        let _ = collector.collect(Path::new("/tmp/b")).expect("second");
        assert_eq!(platform.mount_points_calls.load(Ordering::SeqCst), 1);

        // collect_many should also reuse the cached mounts.
        let _ = collector
            .collect_many(&[PathBuf::from("/tmp/c")])
            .expect("many");
        assert_eq!(platform.mount_points_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn prune_clears_expired_mount_cache() {
        let mounts = vec![MountPoint {
            path: PathBuf::from("/tmp"),
            device: "tmpfs".to_string(),
            fs_type: "tmpfs".to_string(),
            is_ram_backed: true,
        }];
        let stats = FsStats {
            total_bytes: 100,
            free_bytes: 80,
            available_bytes: 80,
            fs_type: "tmpfs".to_string(),
            mount_point: PathBuf::from("/tmp"),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(PathBuf::from("/tmp"), stats)]),
        ));
        // Zero TTL so caches expire immediately.
        let collector = FsStatsCollector::new(platform.clone(), Duration::ZERO);

        let _ = collector.collect(Path::new("/tmp/a")).expect("first");
        assert_eq!(platform.mount_points_calls.load(Ordering::SeqCst), 1);

        std::thread::sleep(Duration::from_millis(1));
        collector.prune_expired_cache();

        // After prune, mount cache is cleared; next collect reads mount_points() again.
        let _ = collector.collect(Path::new("/tmp/a")).expect("second");
        assert_eq!(platform.mount_points_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(unix)]
    #[test]
    fn collect_resolves_symlink_path_to_mount() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().expect("tempdir");
        let mount_real = tmp.path().join("mount-real");
        std::fs::create_dir_all(&mount_real).expect("create mount");
        let link_mount = tmp.path().join("mount-link");
        symlink(&mount_real, &link_mount).expect("create symlink");
        std::fs::create_dir_all(link_mount.join("work")).expect("create child");

        let mounts = vec![MountPoint {
            path: mount_real.clone(),
            device: "dev".to_string(),
            fs_type: "ext4".to_string(),
            is_ram_backed: false,
        }];
        let stats = FsStats {
            total_bytes: 100,
            free_bytes: 60,
            available_bytes: 60,
            fs_type: "ext4".to_string(),
            mount_point: mount_real.clone(),
            is_readonly: false,
        };
        let platform = Arc::new(CountingPlatform::new(
            mounts,
            HashMap::from([(mount_real, stats.clone())]),
        ));
        let collector = FsStatsCollector::new(platform.clone(), Duration::from_secs(5));

        let observed = collector
            .collect(&link_mount.join("work"))
            .expect("symlink path should resolve to mount");
        assert_eq!(observed, stats);
        assert_eq!(platform.fs_stats_calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replaced_native_mount_id_breaks_rate_continuity_even_with_same_device_and_inode() {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().to_path_buf();
        let platform = Arc::new(CountingPlatform::new(
            vec![MountPoint {
                path: mount.clone(),
                device: "fixture".to_string(),
                fs_type: "ext4".to_string(),
                is_ram_backed: false,
            }],
            HashMap::from([(
                mount.clone(),
                FsStats {
                    total_bytes: 100,
                    free_bytes: 20,
                    available_bytes: 20,
                    fs_type: "ext4".to_string(),
                    mount_point: mount.clone(),
                    is_readonly: false,
                },
            )]),
        ));
        let collector = FsStatsCollector::new(platform, Duration::ZERO);
        let original = collector.collect_admission_sample(&mount).unwrap();
        assert!(original.same_filesystem_as(&original));
        let mut replacement = original.clone();
        let directory = replacement
            .auxiliary
            .as_mut()
            .unwrap()
            .mount_directory
            .as_mut()
            .unwrap();
        directory.kernel_mount_id = Some(directory.kernel_mount_id.unwrap().wrapping_add(1));
        assert_eq!(
            original.mount_directory_identity(),
            replacement.mount_directory_identity()
        );
        assert!(!original.same_filesystem_as(&replacement));
        assert!(!replacement.same_filesystem_as(&original));
    }

    fn sample_on(fs_type: &str) -> (tempfile::TempDir, super::FsStatsSample) {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().to_path_buf();
        let platform = Arc::new(CountingPlatform::new(
            vec![MountPoint {
                path: mount.clone(),
                device: "pool/dataset".to_string(),
                fs_type: fs_type.to_string(),
                is_ram_backed: false,
            }],
            HashMap::from([(
                mount.clone(),
                FsStats {
                    total_bytes: 1_000,
                    free_bytes: 400,
                    available_bytes: 400,
                    fs_type: fs_type.to_string(),
                    mount_point: mount.clone(),
                    is_readonly: false,
                },
            )]),
        ));
        let collector = FsStatsCollector::new(platform, Duration::ZERO);
        let sample = collector.collect_admission_sample(&mount).unwrap();
        (temp, sample)
    }

    #[test]
    fn pooled_zfs_size_drift_is_not_a_replaced_filesystem() {
        // A sibling dataset wrote 100 bytes: this dataset's reported size
        // (used + pool available) drops though nothing about it changed.
        let (_temp, original) = sample_on("zfs");
        let mut drifted = original.clone();
        drifted.stats.total_bytes = 900;
        drifted.stats.free_bytes = 300;
        drifted.stats.available_bytes = 300;
        assert!(original.same_filesystem_as(&drifted));
        assert!(drifted.same_filesystem_as(&original));
        // A changed binding still replaces it.
        let mut remounted = drifted;
        remounted.stats.is_readonly = true;
        assert!(!original.same_filesystem_as(&remounted));
    }

    #[test]
    fn fixed_size_filesystem_resize_is_still_a_change() {
        let (_temp, original) = sample_on("ext4");
        let mut resized = original.clone();
        resized.stats.total_bytes = 2_000;
        assert!(!original.same_filesystem_as(&resized));
    }

    #[test]
    fn one_disk_is_recognized_through_two_mounts() {
        let (_temp, sample) = sample_on("ext4");
        let on = |number: Option<u64>, device: &str, fs_type: &str| {
            let mut sample = sample.clone();
            sample.binding.device = device.to_string();
            sample.binding.fs_type = fs_type.to_string();
            sample.auxiliary.as_mut().unwrap().directory_identity =
                number.map(|device| (device, 2));
            sample
        };
        let cases = [
            // `/` and `/var/tmp` to a daemon under `ProtectSystem=strict`.
            (
                (Some(1), "/dev/sda2", "ext4"),
                (Some(1), "/dev/sda2", "ext4"),
                true,
            ),
            // Two spellings of one device, and two Btrfs subvolumes.
            (
                (Some(1), "/dev/root", "ext4"),
                (Some(1), "/dev/sda2", "ext4"),
                true,
            ),
            (
                (Some(1), "/dev/sda2", "btrfs"),
                (Some(2), "/dev/sda2", "btrfs"),
                true,
            ),
            (
                (None, "/dev/sda2", "ext4"),
                (None, "/dev/sda2", "ext4"),
                true,
            ),
            // Two disks, two tmpfs mounts, and two unknown devices.
            (
                (Some(1), "/dev/sda2", "ext4"),
                (Some(2), "/dev/sdb1", "ext4"),
                false,
            ),
            (
                (Some(1), "tmpfs", "tmpfs"),
                (Some(2), "tmpfs", "tmpfs"),
                false,
            ),
            (
                (None, "overlay", "overlay"),
                (None, "overlay", "overlay"),
                false,
            ),
            (
                (Some(1), "/dev/sda2", "ext4"),
                (Some(1), "/dev/sda2", "xfs"),
                false,
            ),
        ];
        for (left, right, same) in cases {
            let (a, b) = (on(left.0, left.1, left.2), on(right.0, right.1, right.2));
            assert_eq!(a.same_disk_as(&b), same, "{left:?} {right:?}");
            assert_eq!(b.same_disk_as(&a), same, "{right:?} {left:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_is_missing_only_once_a_probe_found_nothing_there() {
        let temp = tempfile::tempdir().unwrap();
        let gone = temp.path().join("gone");
        let dangling = temp.path().join("dangling");
        std::os::unix::fs::symlink(&gone, &dangling).unwrap();
        let collector = FsStatsCollector::new_background(
            Arc::new(crate::platform::linux::LinuxPal::new()),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let settled = |check: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !check() {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        for path in [&gone, &dangling] {
            assert!(!collector.is_missing(path), "its probe has just started");
            settled(&|| collector.is_missing(path));
            let error = collector.collect_sample(path).unwrap_err().to_string();
            assert!(error.contains("does not exist"), "{error}");
        }
        settled(&|| collector.collect_sample(temp.path()).is_ok());
        assert!(!collector.is_missing(temp.path()));
    }
}
