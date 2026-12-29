//! PAL trait and platform-specific implementations (Linux, macOS, Windows).

#![allow(missing_docs)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::core::config::PathsConfig;
use crate::core::errors::{Result, SbhError};
use crate::platform::quota::{TmpfsQuotaReport, UserQuotaUsage};
use crate::platform::types::{
    Capacity, DeletedOpenFilesLimits, DeletedOpenFilesReport, ExecutablesResult,
    FullDiskAccessStatus, LocalSnapshotInfo, MappedRegion, MemoryPressure, MemoryPressureCallback,
    MemoryPressureLevel, MountInfo, OpenFile, OpenFilesResult, PalError, ProcessInfo, ProcessIo,
    ProcessIoSnapshot, SacredPath, SelfStats, ServiceKind, SubscriptionHandle,
};

/// Filesystem statistics for a path/mount.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FsStats {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub available_bytes: u64,
    pub fs_type: String,
    pub mount_point: PathBuf,
    pub is_readonly: bool,
}

impl FsStats {
    #[must_use]
    pub fn free_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        #[allow(clippy::cast_precision_loss)]
        {
            (self.available_bytes as f64 * 100.0) / self.total_bytes as f64
        }
    }
}

/// Finite filesystem inode accounting, independent of byte capacity.
///
/// Some filesystems have no fixed inode limit and report zero or sentinel
/// counters. Those readings are unavailable, never evidence of exhaustion.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct InodeStats {
    /// Total number of inodes reported by the filesystem.
    pub total: u64,
    /// Free inodes, including any reserved for privileged callers.
    pub free: u64,
    /// Free inodes available to an ordinary caller.
    pub available: u64,
}

impl InodeStats {
    /// Accept only a finite, internally consistent filesystem reading.
    #[must_use]
    pub fn new(total: u64, free: u64, available: u64) -> Option<Self> {
        Self {
            total,
            free,
            available,
        }
        .validated()
    }

    /// Revalidate externally supplied or deserialized counters.
    #[must_use]
    pub fn validated(self) -> Option<Self> {
        (self.total > 0
            && self.total != u64::MAX
            && self.free <= self.total
            && self.available <= self.free)
            .then_some(self)
    }

    /// Available inode percentage, absent for unsupported or invalid counters.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn available_pct(&self) -> Option<f64> {
        self.validated()
            .map(|stats| (stats.available as f64 * 100.0) / stats.total as f64)
    }
}

/// Mount-point metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MountPoint {
    pub path: PathBuf,
    pub device: String,
    pub fs_type: String,
    pub is_ram_backed: bool,
}

/// What a mount point leads to: `directory` of the filesystem `filesystem`.
/// Two mounts can show the same directory, or one inside the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountedDirectory {
    pub path: PathBuf,
    /// The platform's identity for the mounted filesystem (Linux: the
    /// superblock's `major:minor`, shared by all subvolumes of a btrfs).
    pub filesystem: String,
    /// `None` when the filesystem does not say which directory it is.
    pub directory: Option<PathBuf>,
}

/// Backing block-device characteristics for a path, used to size writeback limits.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockDeviceInfo {
    /// Resolved base block device (e.g. `nvme0n1`, `sda`), or the raw device when
    /// the disk could not be resolved (LVM/mapper/network mounts).
    pub device: String,
    /// Raw device string from the mount table (e.g. `/dev/mapper/vg-root`).
    pub source_device: String,
    /// Filesystem type backing the path (e.g. `btrfs`, `ext4`).
    pub fs_type: String,
    /// `Some(true)` rotational (HDD), `Some(false)` non-rotational (SSD/NVMe),
    /// `None` when the rotational flag could not be read.
    pub rotational: Option<bool>,
    /// Device model string when available.
    pub model: Option<String>,
}

/// Current system memory info.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

/// Meaning of a finite process-local memory boundary.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBoundaryKind {
    /// Crossing this boundary triggers throttling and reclaim pressure.
    Throttle,
    /// Further unreclaimable charges can reach the cgroup's hard limit.
    HardLimit,
}

/// The tightest observed finite memory boundary in the visible hierarchy.
///
/// This is current uncharged headroom, without assuming that existing charges
/// can be reclaimed or adding swap to RAM. It is not an allocation reservation.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct MemoryHeadroom {
    /// The scope whose own usage is compared with its own boundary.
    pub scope: PathBuf,
    /// Kernel interface name, such as `memory.high` or `memory.max`.
    pub boundary: &'static str,
    /// Distinguishes a throttle boundary from a hard limit.
    pub boundary_kind: MemoryBoundaryKind,
    /// Largest usage observed while reading this scope's boundary.
    pub current_bytes: u64,
    /// The finite boundary in bytes.
    pub limit_bytes: u64,
}

impl MemoryHeadroom {
    /// Headroom before reaching the observed boundary, zero when already over it.
    #[must_use]
    pub const fn available_bytes(&self) -> u64 {
        self.limit_bytes.saturating_sub(self.current_bytes)
    }
}

/// Platform-specific data/service directories.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlatformPaths {
    pub ballast_dir: PathBuf,
    pub state_file: PathBuf,
    pub sqlite_db: PathBuf,
    pub jsonl_log: PathBuf,
}

impl From<FsStats> for Capacity {
    fn from(value: FsStats) -> Self {
        Self {
            mount_point: value.mount_point,
            fs_type: value.fs_type,
            total_bytes: value.total_bytes,
            free_bytes: value.free_bytes,
            available_bytes: value.available_bytes,
            is_readonly: value.is_readonly,
            container_id: None,
            container_total_bytes: None,
            container_available_bytes: None,
            volume_total_bytes: Some(value.total_bytes),
            volume_available_bytes: Some(value.available_bytes),
            volume_role: None,
            shared_volumes: Vec::new(),
            is_primary: false,
            purgeable_bytes: None,
            local_snapshot_bytes: None,
            estimated_reclaimable_by_snapshot_thinning: None,
        }
    }
}

impl From<MountPoint> for MountInfo {
    fn from(value: MountPoint) -> Self {
        Self {
            device: value.device,
            mount_point: value.path,
            fs_type: value.fs_type,
            container_id: None,
            total_bytes: None,
            available_bytes: None,
            purgeable_bytes: None,
            local_snapshot_bytes: None,
            estimated_reclaimable_by_snapshot_thinning: None,
            is_readonly: false,
            is_ram_backed: value.is_ram_backed,
            is_apfs_data_volume: false,
            is_apfs_system_snapshot: false,
            is_apfs_vm_volume: false,
        }
    }
}

impl Default for PlatformPaths {
    fn default() -> Self {
        let defaults = PathsConfig::default();
        Self {
            ballast_dir: defaults.ballast_dir,
            state_file: defaults.state_file,
            sqlite_db: defaults.sqlite_db,
            jsonl_log: defaults.jsonl_log,
        }
    }
}

fn pal_not_implemented<T>(os_name: &'static str, method_name: &'static str) -> Result<T> {
    Err(PalError::not_implemented(os_name, method_name).into())
}

/// Bound optional process telemetry without changing mutation-safety inventories.
/// A native operation already in progress cannot be preempted; callers check
/// again before starting the next operation.
pub(crate) fn check_process_sampling_deadline(
    os_name: &'static str,
    method: &'static str,
    deadline: Instant,
) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(PalError::method_failed(os_name, method, "sampling deadline expired").into());
    }
    Ok(())
}

/// Read counters only between matching native identities. Native readers use
/// their unrounded start token as `I`, so converting a token to milliseconds
/// cannot hide an identity change during the counter read.
pub(crate) fn sample_process_io_with_identity<I: Eq>(
    os_name: &'static str,
    pid: i32,
    deadline: Instant,
    mut read_identity: impl FnMut() -> Result<(I, i64)>,
    read_io: impl FnOnce() -> Result<ProcessIo>,
) -> Result<ProcessIoSnapshot> {
    const METHOD: &str = "process_io_snapshot";
    if pid <= 0 {
        return Err(PalError::method_failed(os_name, METHOD, "PID must be positive").into());
    }
    check_process_sampling_deadline(os_name, METHOD, deadline)?;
    let (before, start_time_unix_ms) = read_identity()?;
    if start_time_unix_ms < 0 {
        return Err(PalError::method_failed(os_name, METHOD, "unknown process start time").into());
    }
    check_process_sampling_deadline(os_name, METHOD, deadline)?;
    let io = read_io()?;
    check_process_sampling_deadline(os_name, METHOD, deadline)?;
    let (after, after_start_time) = read_identity()?;
    check_process_sampling_deadline(os_name, METHOD, deadline)?;
    if before != after || start_time_unix_ms != after_start_time || io.pid != pid {
        return Err(PalError::method_failed(
            os_name,
            METHOD,
            "process identity changed while reading I/O counters",
        )
        .into());
    }
    Ok(ProcessIoSnapshot {
        io,
        start_time_unix_ms,
    })
}

pub(crate) fn verify_preallocated_blocks(
    os_name: &'static str,
    path: &Path,
    size: u64,
    blocks_512: u64,
) -> Result<()> {
    let allocated_bytes = blocks_512.checked_mul(512).ok_or_else(|| {
        PalError::method_failed(
            os_name,
            "preallocate_file",
            format!("allocated block count overflowed for {}", path.display()),
        )
    })?;

    if allocated_bytes < size {
        return Err(PalError::method_failed(
            os_name,
            "preallocate_file",
            format!(
                "{} has {allocated_bytes} allocated bytes after preallocation; expected at least {size}",
                path.display()
            ),
        )
        .into());
    }

    Ok(())
}

/// Reserve storage through an already-owned descriptor, never through `path`.
/// The pathname is diagnostic only. Neither an existing larger file nor its
/// contents are truncated; callers retain responsibility for CoW policy.
fn preallocate_descriptor(file: &fs::File, path: &Path, size: u64) -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use rustix::fs::{FallocateFlags, fallocate};
        use std::os::unix::fs::MetadataExt as _;

        let before = file.metadata().map_err(|error| SbhError::io(path, error))?;
        if !before.is_file() {
            return Err(SbhError::io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "allocation requires a regular file",
                ),
            ));
        }
        // rustix 1.1.4 emulates macOS fallocate with F_PREALLOCATE followed
        // by ftruncate(offset + len). Refuse a smaller request before that
        // call can discard an existing tail. Fresh exclusive slots are empty;
        // existing-file repair has its own non-truncating preparation path.
        #[cfg(target_os = "macos")]
        if before.len() > size {
            return Err(SbhError::io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "macOS descriptor preallocation would shrink an existing file",
                ),
            ));
        }
        fallocate(file, FallocateFlags::empty(), 0, size)
            .map_err(|error| SbhError::io(path, error.into()))?;
        let metadata = file.metadata().map_err(|error| SbhError::io(path, error))?;
        if metadata.len() < size {
            file.set_len(size)
                .map_err(|error| SbhError::io(path, error))?;
        }
        file.sync_all().map_err(|error| SbhError::io(path, error))?;
        let metadata = file.metadata().map_err(|error| SbhError::io(path, error))?;
        verify_preallocated_blocks("descriptor", path, size, metadata.blocks())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (file, path, size);
        pal_not_implemented("unknown", "preallocate_open_file")
    }
}

/// Service control surface (systemd, launchd, etc.).
pub trait ServiceManager: Send + Sync {
    fn install(&self) -> Result<()>;
    fn uninstall(&self) -> Result<()>;
    fn status(&self) -> Result<String>;

    fn watchdog_enabled(&self, watchdog_sec: u64) -> bool {
        let _ = watchdog_sec;
        false
    }

    fn notify_watchdog(&self, status: &str) -> Result<()> {
        let _ = status;
        Ok(())
    }

    /// Tell the service manager that startup is complete.
    ///
    /// systemd `Type=notify` units stay in `activating` until the daemon sends
    /// `READY=1` and are killed at `TimeoutStartSec` otherwise; managers
    /// without a readiness protocol accept the default no-op.
    fn notify_ready(&self) -> Result<()> {
        Ok(())
    }

    /// Tell the service manager that an orderly shutdown has begun
    /// (`STOPPING=1` for systemd). Default no-op.
    fn notify_stopping(&self) -> Result<()> {
        Ok(())
    }

    /// Ask for more startup time while work that precedes `notify_ready` is
    /// still running (`EXTEND_TIMEOUT_USEC=` for systemd: the start timeout
    /// becomes at least `extend_by` from now). Default no-op.
    fn notify_extend_startup(&self, extend_by: std::time::Duration, status: &str) -> Result<()> {
        let _ = (extend_by, status);
        Ok(())
    }

    fn restart(&self) -> Result<()> {
        pal_not_implemented("service", "restart")
    }

    fn logs_path(&self) -> Result<Option<PathBuf>> {
        Ok(None)
    }

    fn is_loaded(&self) -> Result<bool> {
        let status = self.status()?;
        Ok(matches!(status.as_str(), "active" | "loaded" | "running"))
    }
}

/// OS abstraction used by monitoring and daemon orchestration.
pub trait Platform: Send + Sync {
    fn name(&self) -> &'static str {
        "unknown"
    }

    fn fs_stats(&self, path: &Path) -> Result<FsStats>;
    /// Latency-sensitive native capacity observation. Optional metadata must
    /// come from memory here; platforms refresh it independently so a remote
    /// cache directory cannot stall every filesystem's pressure observation.
    fn observe_fs_stats(&self, path: &Path) -> Result<FsStats> {
        self.fs_stats(path)
    }

    /// Whether capacity comes from a virtual device identified by the
    /// mount's reported device name, independently of the host directory.
    /// This affects observation sharing only, never filesystem authority.
    fn has_virtual_capacity(&self, _path: &Path) -> bool {
        false
    }

    /// Whether capacity observations use independently refreshed metadata.
    fn has_capacity_metadata(&self) -> bool {
        false
    }

    /// Refresh optional capacity metadata. The daemon runs this on its own
    /// bounded worker, never as a dependency of an individual mount probe.
    fn refresh_capacity_metadata(&self) -> Result<()> {
        Ok(())
    }

    /// Fresh inode accounting, when the filesystem has a finite inode limit.
    /// Unsupported platforms must not substitute byte capacity or host data.
    fn inode_stats(&self, _path: &Path) -> Result<Option<InodeStats>> {
        Ok(None)
    }
    fn mount_points(&self) -> Result<Vec<MountPoint>>;
    /// Disks of other machines that [`Self::mount_points`] leaves out (macOS),
    /// from the kernel's table without asking any of them. They only tell where
    /// not to go, so a table that cannot be read gives none.
    fn network_mounts(&self) -> Vec<MountPoint> {
        Vec::new()
    }
    /// The directory each reachable mount shows, read fresh and without
    /// touching the mounted filesystems. `None` where the platform does not
    /// say, or its answer is incomplete: then nothing may be concluded about
    /// two paths being different ground.
    fn mounted_directories(&self) -> Option<Vec<MountedDirectory>> {
        None
    }
    /// Identify only the filesystem owning this path. Native implementations
    /// must not probe or resolve unrelated mounts: one unavailable volume must
    /// not delay observations of every healthy filesystem.
    fn mount_identity(&self, path: &Path) -> Result<MountPoint> {
        let FsStats {
            mount_point,
            fs_type,
            ..
        } = self.fs_stats(path)?;
        self.mount_points()?
            .into_iter()
            .find(|mount| mount.path == mount_point && mount.fs_type == fs_type)
            .ok_or_else(|| SbhError::FsStats {
                path: path.to_path_buf(),
                details: "could not verify filesystem owner".to_string(),
            })
    }
    /// Resolve a path in the namespace used by this platform's mount table.
    /// Native platforms may need more than symlink resolution (APFS firmlinks).
    fn mount_lookup_path(&self, path: &Path) -> Result<PathBuf> {
        Ok(crate::core::paths::resolve_absolute_path(path))
    }
    /// [`Self::mount_lookup_path`] of a mount from this platform's own table.
    /// Native platforms must not touch what is mounted there: a dead network
    /// disk hangs whoever asks it for anything, and `sbh clean` of a healthy
    /// disk hung with it (bd-edku).
    fn mounted_lookup_path(&self, mount: &Path) -> Result<PathBuf> {
        self.mount_lookup_path(mount)
    }
    /// Fresh query spelling for background observations that also authorize
    /// path scope. Native implementations must bypass ancestor alias caches.
    fn observe_mount_lookup_path(&self, path: &Path) -> Result<PathBuf> {
        self.mount_lookup_path(path)
    }
    fn is_ram_backed(&self, path: &Path) -> Result<bool>;
    fn default_paths(&self) -> PlatformPaths;
    fn memory_info(&self) -> Result<MemoryInfo>;
    fn service_manager(&self) -> Box<dyn ServiceManager>;

    /// Additional process-local memory constraints for a RAM-backed writer.
    /// Host memory and filesystem checks remain the caller's responsibility.
    /// Linux observes visible cgroup limits; the default adds no platform-local
    /// policy. An error is missing evidence and must refuse the RAM route, not
    /// be treated as an unconstrained process. This never reserves memory.
    fn ram_write_memory_refusal(&self, _minimum_available_percent: u8) -> Result<Option<String>> {
        Ok(None)
    }

    /// Current process-local headroom for an explicit RAM-backed byte request.
    /// Linux observes all visible cgroup ancestors; `None` means no finite
    /// additional memory boundary was found. Errors are unknown evidence, not
    /// unlimited capacity. Host memory remains separate, and swap is not added.
    fn ram_write_headroom(&self) -> Result<Option<MemoryHeadroom>> {
        Ok(None)
    }

    fn capacity(&self, mount: &Path) -> Result<Capacity> {
        self.fs_stats(mount).map(Into::into)
    }

    fn mounts(&self) -> Result<Vec<MountInfo>> {
        self.mount_points()
            .map(|mounts| mounts.into_iter().map(Into::into).collect())
    }

    /// Report tmpfs per-user limits separately from filesystem capacity.
    /// This evidence is for status/notifications and does not authorize cleanup.
    /// Daemon callers must perform this inventory on a bounded worker.
    fn tmpfs_user_quotas(&self) -> Result<TmpfsQuotaReport> {
        Ok(TmpfsQuotaReport::default())
    }

    /// Read one user's limits for the filesystem backing a write preflight.
    /// Platforms without tmpfs user quota accounting have no such boundary.
    fn tmpfs_quota_for_user(
        &self,
        _path: &Path,
        _mount: &Path,
        _uid: u32,
    ) -> Result<Option<UserQuotaUsage>> {
        Ok(None)
    }

    fn local_time_machine_snapshots(&self, _mount: &Path) -> Result<Vec<LocalSnapshotInfo>> {
        Ok(Vec::new())
    }

    fn memory_pressure(&self) -> Result<MemoryPressure> {
        pal_not_implemented(self.name(), "memory_pressure")
    }

    fn full_disk_access_status(&self) -> Result<FullDiskAccessStatus> {
        Ok(FullDiskAccessStatus::not_applicable(self.name()))
    }

    fn subscribe_memory_pressure(
        &self,
        _callback: MemoryPressureCallback,
    ) -> Result<SubscriptionHandle> {
        pal_not_implemented(self.name(), "subscribe_memory_pressure")
    }

    fn process_list(&self) -> Result<Vec<ProcessInfo>> {
        pal_not_implemented(self.name(), "process_list")
    }

    /// [`Self::process_list`] with `command_line` left empty. Reading another
    /// process's command line can block until that process releases its
    /// memory-map lock, for many minutes under memory pressure: on ts2
    /// (2026-10-15) the daemon's monitor thread sat 15+ minutes reading a
    /// rustc's argv while one of its threads waited in mmap. The daemon's
    /// monitor-thread callers and the scanner's active-reference index need
    /// pids, names, cwd and counters only.
    fn process_list_without_command_lines(&self) -> Result<Vec<ProcessInfo>> {
        self.process_list()
    }

    /// [`Self::process_list_without_command_lines`] cut to what one
    /// `/proc/<pid>/stat` read gives on Linux: pid, parent, name, start time
    /// and CPU times, with no executable, cwd or memory counters. Callers that
    /// need every process's metadata may use this; bounded I/O telemetry uses
    /// `process_ids` and selected `process_io_snapshot` probes instead.
    fn process_list_brief(&self) -> Result<Vec<ProcessInfo>> {
        self.process_list_without_command_lines()
    }

    /// PID-only inventory for optional, bounded I/O telemetry. This must not
    /// read per-process metadata or replace any complete safety inventory.
    /// An incomplete deadline-limited inventory is an error.
    fn process_ids(&self, _deadline: Instant) -> Result<Vec<i32>> {
        pal_not_implemented(self.name(), "process_ids")
    }

    /// Counters for one selected PID, bracketed by equal native start tokens.
    /// Unknown, exited or reused identities must fail; no fallback to separate
    /// inventory and counter reads is safe. Do not start another native probe
    /// once the supplied deadline has expired.
    fn process_io_snapshot(&self, _pid: i32, _deadline: Instant) -> Result<ProcessIoSnapshot> {
        pal_not_implemented(self.name(), "process_io_snapshot")
    }

    fn process_io(&self, _pid: i32) -> Result<ProcessIo> {
        pal_not_implemented(self.name(), "process_io")
    }

    /// Observe allocations retained by unlinked regular files without opening
    /// their contents or taking action on their owners. Deadlines are checked
    /// between native operations; an already-blocked syscall is not preempted.
    /// This optional diagnostic never substitutes for deletion-safety evidence.
    fn deleted_open_files(
        &self,
        _deadline: Instant,
        _limits: DeletedOpenFilesLimits,
    ) -> Result<DeletedOpenFilesReport> {
        Ok(DeletedOpenFilesReport::unsupported())
    }

    fn open_files_under(&self, _path: &Path) -> Result<OpenFilesResult> {
        pal_not_implemented(self.name(), "open_files_under")
    }

    fn executables_under(&self, _path: &Path) -> Result<ExecutablesResult> {
        pal_not_implemented(self.name(), "executables_under")
    }

    fn mmap_regions_under(&self, _path: &Path) -> Result<Vec<MappedRegion>> {
        pal_not_implemented(self.name(), "mmap_regions_under")
    }

    /// Mutation-boundary mapping evidence. A successful answer must come from
    /// a process sweep started by this call, never a cached absence verdict.
    /// Incomplete observations may be reused to bound retries; they remain
    /// errors. Platforms without this guarantee must refuse the query.
    fn mmap_regions_under_fresh(&self, _path: &Path) -> Result<Vec<MappedRegion>> {
        pal_not_implemented(self.name(), "mmap_regions_under_fresh")
    }

    /// Fresh mutation evidence for an entire batch. Native whole-host probes
    /// override this to inspect the process table once for all candidate roots.
    fn mmap_regions_under_roots_fresh(&self, roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
        let mut regions = Vec::new();
        for root in roots {
            regions.extend(self.mmap_regions_under_fresh(root)?);
        }
        Ok(regions)
    }

    /// Return mapped-file evidence under any candidate root. Platforms with a
    /// host-wide process sweep should override this to scan once per pass.
    /// Partial or inaccessible coverage is an error, not negative evidence.
    fn mmap_regions_under_roots(&self, roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
        let mut merged = Vec::new();
        for root in roots {
            merged.extend(self.mmap_regions_under(root)?);
        }
        Ok(merged)
    }

    /// Open files under any of `roots`. The default asks root by root; a
    /// platform whose sweep reads every process anyway answers all roots from
    /// one sweep. A catalog pass hands over ~170 roots, and asking per root
    /// cost a full process sweep each (trj: 160-514 CPU-s a pass, bd-om52).
    /// A root that cannot be read leaves the result incomplete, never empty.
    fn open_files_under_roots(&self, roots: &[PathBuf]) -> Result<OpenFilesResult> {
        let mut merged = OpenFilesResult::complete(Vec::new());
        for root in roots {
            match self.open_files_under(root) {
                Ok(result) => {
                    merged.complete &= result.complete;
                    if merged.incomplete_reason.is_none() {
                        merged.incomplete_reason = result.incomplete_reason;
                    }
                    merged.files.extend(result.files);
                }
                Err(_) => merged.complete = false,
            }
        }
        Ok(merged)
    }

    /// Running executables under any of `roots`; see
    /// [`Platform::open_files_under_roots`].
    fn executables_under_roots(&self, roots: &[PathBuf]) -> Result<ExecutablesResult> {
        let mut merged = ExecutablesResult::complete(Vec::new());
        for root in roots {
            match self.executables_under(root) {
                Ok(result) => {
                    merged.complete &= result.complete;
                    if merged.incomplete_reason.is_none() {
                        merged.incomplete_reason = result.incomplete_reason;
                    }
                    merged.processes.extend(result.processes);
                }
                Err(_) => merged.complete = false,
            }
        }
        Ok(merged)
    }

    /// Directories a running build names as its own without necessarily
    /// holding anything open in them: the cargo home's cache subtrees and the
    /// target directory in a live cargo/rustc's environment (bd-d1kt). Each
    /// entry is `(pid, path)`. Platforms that cannot tell report none.
    fn build_directories_in_use(&self) -> Vec<(i32, PathBuf)> {
        Vec::new()
    }

    /// Build-directory evidence together with coverage of the attempted
    /// observation. The default preserves legacy platform implementations;
    /// platforms with a coverage-aware collector should override this.
    fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
        (self.build_directories_in_use(), true)
    }

    fn self_stats(&self) -> Result<SelfStats> {
        pal_not_implemented(self.name(), "self_stats")
    }

    fn preallocate_file(&self, _path: &Path, _size: u64) -> Result<()> {
        pal_not_implemented(self.name(), "preallocate_file")
    }

    /// Allocate through the caller's file without reopening its pathname.
    /// Implementations must not truncate, replace, or unlink the file; `path`
    /// is only a diagnostic/injection key. Unsupported or sparse allocation
    /// is an error so the caller may write data through the same descriptor.
    fn preallocate_open_file(&self, file: &fs::File, path: &Path, size: u64) -> Result<()> {
        preallocate_descriptor(file, path, size)
    }

    fn file_block_count(&self, path: &Path) -> Result<u64> {
        let meta = fs::metadata(path).map_err(|source| SbhError::Io {
            path: path.to_path_buf(),
            source,
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(meta.blocks())
        }
        #[cfg(not(unix))]
        {
            Ok(meta.len().saturating_add(511) / 512)
        }
    }

    fn user_home(&self) -> PathBuf {
        std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
    }

    fn temp_dirs(&self) -> Vec<PathBuf> {
        vec![std::env::temp_dir()]
    }

    fn cache_roots(&self) -> Vec<PathBuf> {
        std::env::var_os("HOME")
            .map_or_else(Vec::new, |home| vec![PathBuf::from(home).join(".cache")])
    }

    fn sacred_paths(&self) -> Vec<SacredPath> {
        Vec::new()
    }

    fn service_kind(&self) -> ServiceKind {
        ServiceKind::None
    }

    /// Snapshot the kernel's current dirty-page (writeback) configuration.
    ///
    /// Only meaningful where the kernel exposes tunable writeback limits (Linux
    /// `/proc/sys/vm`). Other platforms return a not-implemented PAL error, which
    /// callers treat as "not applicable".
    fn writeback_state(&self) -> Result<crate::tuning::writeback::WritebackState> {
        pal_not_implemented(self.name(), "writeback_state")
    }

    /// Resolve the backing block device + characteristics for a path.
    fn block_device_for(&self, _path: &Path) -> Result<BlockDeviceInfo> {
        pal_not_implemented(self.name(), "block_device_for")
    }

    /// Apply writeback byte limits to the running kernel (requires privilege).
    ///
    /// This writes the live `/proc/sys/vm` knobs only; persistence across reboot
    /// is handled separately by the caller via a `sysctl.d` snippet. Never called
    /// from the daemon — only from privileged, operator-invoked CLI paths.
    fn apply_writeback_runtime(
        &self,
        _dirty_bytes: u64,
        _dirty_background_bytes: u64,
    ) -> Result<()> {
        pal_not_implemented(self.name(), "apply_writeback_runtime")
    }
}

/// No-op service manager for early development and tests.
#[derive(Debug, Default)]
pub struct NoopServiceManager;

impl ServiceManager for NoopServiceManager {
    fn install(&self) -> Result<()> {
        Ok(())
    }

    fn uninstall(&self) -> Result<()> {
        Ok(())
    }

    fn status(&self) -> Result<String> {
        Ok("unknown".to_string())
    }
}

/// In-memory mock implementation for deterministic tests.
#[derive(Debug, Clone)]
pub struct MockPlatform {
    name: &'static str,
    mounts: Vec<MountPoint>,
    network_mounts: Vec<MountPoint>,
    stats_by_mount: HashMap<PathBuf, FsStats>,
    inode_stats_by_mount: HashMap<PathBuf, InodeStats>,
    memory: MemoryInfo,
    paths: PlatformPaths,
    memory_pressure: MemoryPressure,
    full_disk_access: FullDiskAccessStatus,
    subscription: SubscriptionHandle,
    processes: Vec<ProcessInfo>,
    process_io: HashMap<i32, ProcessIo>,
    open_files: Vec<OpenFile>,
    executables: Vec<ProcessInfo>,
    mmap_regions: Vec<MappedRegion>,
    self_stats: SelfStats,
    preallocated: Vec<(PathBuf, u64)>,
    preallocate_failures: HashMap<PathBuf, PalError>,
    block_counts: HashMap<PathBuf, u64>,
    local_snapshots: HashMap<PathBuf, Vec<LocalSnapshotInfo>>,
    home: PathBuf,
    temp_dirs: Vec<PathBuf>,
    cache_roots: Vec<PathBuf>,
    sacred_paths: Vec<SacredPath>,
    service_kind: ServiceKind,
    open_files_complete: bool,
    executables_complete: bool,
    build_directories: (Vec<(i32, PathBuf)>, bool),
    process_list_delay: Duration,
}

impl MockPlatform {
    #[must_use]
    pub fn new(
        mounts: Vec<MountPoint>,
        stats_by_mount: HashMap<PathBuf, FsStats>,
        memory: MemoryInfo,
        paths: PlatformPaths,
    ) -> Self {
        Self {
            name: "mock",
            mounts,
            network_mounts: Vec::new(),
            stats_by_mount,
            inode_stats_by_mount: HashMap::new(),
            memory,
            paths,
            memory_pressure: default_mock_memory_pressure(),
            full_disk_access: FullDiskAccessStatus::not_applicable("mock"),
            subscription: SubscriptionHandle::active("mock"),
            processes: Vec::new(),
            process_io: HashMap::new(),
            open_files: Vec::new(),
            executables: Vec::new(),
            mmap_regions: Vec::new(),
            self_stats: default_mock_self_stats(),
            preallocated: Vec::new(),
            preallocate_failures: HashMap::new(),
            block_counts: HashMap::new(),
            local_snapshots: HashMap::new(),
            home: PathBuf::from("/home/mock"),
            temp_dirs: vec![PathBuf::from("/tmp")],
            cache_roots: vec![PathBuf::from("/home/mock/.cache")],
            sacred_paths: Vec::new(),
            service_kind: ServiceKind::None,
            open_files_complete: true,
            executables_complete: true,
            build_directories: (Vec::new(), true),
            process_list_delay: Duration::ZERO,
        }
    }

    #[must_use]
    pub fn healthy() -> Self {
        let mount = PathBuf::from("/");
        let stats = FsStats {
            total_bytes: 1_000_000_000_000,
            free_bytes: 500_000_000_000,
            available_bytes: 500_000_000_000,
            fs_type: "mockfs".to_string(),
            mount_point: mount.clone(),
            is_readonly: false,
        };
        let mut stats_by_mount = HashMap::new();
        stats_by_mount.insert(mount.clone(), stats);
        Self::new(
            vec![MountPoint {
                path: mount,
                device: "mockdev".to_string(),
                fs_type: "mockfs".to_string(),
                is_ram_backed: false,
            }],
            stats_by_mount,
            MemoryInfo {
                total_bytes: 64 * 1024 * 1024 * 1024,
                available_bytes: 32 * 1024 * 1024 * 1024,
                swap_total_bytes: 8 * 1024 * 1024 * 1024,
                swap_free_bytes: 8 * 1024 * 1024 * 1024,
            },
            PlatformPaths::default(),
        )
    }

    /// [`Self::healthy`] with the root filesystem type the host's own root
    /// has. Walk fixtures live on that real filesystem, and on macOS scan
    /// coverage treats a non-APFS volume as one that can alias paths: with
    /// a "mockfs" root no scan root is isolated there, so every candidate
    /// that waits for coverage waits forever.
    #[must_use]
    pub fn healthy_native_root() -> Self {
        let mut platform = Self::healthy();
        if cfg!(target_os = "macos") {
            for mount in &mut platform.mounts {
                mount.fs_type = "apfs".to_string();
            }
            for stats in platform.stats_by_mount.values_mut() {
                stats.fs_type = "apfs".to_string();
            }
        }
        platform
    }

    #[must_use]
    pub fn with_name(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }

    #[must_use]
    pub fn with_memory_pressure(mut self, memory_pressure: MemoryPressure) -> Self {
        self.memory_pressure = memory_pressure;
        self
    }

    #[must_use]
    pub fn with_full_disk_access_status(mut self, status: FullDiskAccessStatus) -> Self {
        self.full_disk_access = status;
        self
    }

    #[must_use]
    pub fn with_subscription(mut self, subscription: SubscriptionHandle) -> Self {
        self.subscription = subscription;
        self
    }

    #[must_use]
    pub fn with_process(mut self, process: ProcessInfo) -> Self {
        self.processes.push(process);
        self
    }

    #[must_use]
    pub fn with_process_io(mut self, io: ProcessIo) -> Self {
        self.process_io.insert(io.pid, io);
        self
    }

    #[must_use]
    pub fn with_network_mounts(mut self, mounts: Vec<MountPoint>) -> Self {
        self.network_mounts = mounts;
        self
    }

    #[must_use]
    pub fn with_open_file(mut self, open_file: OpenFile) -> Self {
        self.open_files.push(open_file);
        self
    }

    #[must_use]
    pub fn with_executable(mut self, process: ProcessInfo) -> Self {
        self.executables.push(process);
        self
    }

    #[must_use]
    pub fn with_mmap_region(mut self, region: MappedRegion) -> Self {
        self.mmap_regions.push(region);
        self
    }

    #[must_use]
    pub fn with_open_files_complete(mut self, complete: bool) -> Self {
        self.open_files_complete = complete;
        self
    }

    /// Let every process list take this long, as on a busy host.
    #[must_use]
    pub fn with_process_list_delay(mut self, delay: Duration) -> Self {
        self.process_list_delay = delay;
        self
    }

    #[must_use]
    pub fn with_executables_complete(mut self, complete: bool) -> Self {
        self.executables_complete = complete;
        self
    }

    /// The directories running builds write to, and whether every process
    /// could be asked.
    #[must_use]
    pub fn with_build_directories(mut self, found: Vec<(i32, PathBuf)>, complete: bool) -> Self {
        self.build_directories = (found, complete);
        self
    }

    #[must_use]
    pub fn with_self_stats(mut self, stats: SelfStats) -> Self {
        self.self_stats = stats;
        self
    }

    #[must_use]
    pub fn with_preallocated_file(mut self, path: impl Into<PathBuf>, size: u64) -> Self {
        self.preallocated.push((path.into(), size));
        self
    }

    #[must_use]
    pub fn with_preallocate_failure(mut self, path: impl Into<PathBuf>, failure: PalError) -> Self {
        self.preallocate_failures.insert(path.into(), failure);
        self
    }

    #[must_use]
    pub fn with_block_count(mut self, path: impl Into<PathBuf>, blocks: u64) -> Self {
        self.block_counts.insert(path.into(), blocks);
        self
    }

    #[must_use]
    pub fn with_local_time_machine_snapshots(
        mut self,
        mount: impl Into<PathBuf>,
        snapshots: Vec<LocalSnapshotInfo>,
    ) -> Self {
        self.local_snapshots.insert(mount.into(), snapshots);
        self
    }

    #[must_use]
    pub fn with_home(mut self, home: impl Into<PathBuf>) -> Self {
        self.home = home.into();
        self
    }

    #[must_use]
    pub fn with_temp_dirs(mut self, temp_dirs: Vec<PathBuf>) -> Self {
        self.temp_dirs = temp_dirs;
        self
    }

    #[must_use]
    pub fn with_cache_roots(mut self, cache_roots: Vec<PathBuf>) -> Self {
        self.cache_roots = cache_roots;
        self
    }

    #[must_use]
    pub fn with_sacred_paths(mut self, sacred_paths: Vec<SacredPath>) -> Self {
        self.sacred_paths = sacred_paths;
        self
    }

    #[must_use]
    pub fn with_service_kind(mut self, service_kind: ServiceKind) -> Self {
        self.service_kind = service_kind;
        self
    }

    /// Supply inode readings explicitly; byte fixtures never inherit host data.
    #[must_use]
    pub fn with_inode_stats(mut self, stats: HashMap<PathBuf, InodeStats>) -> Self {
        self.inode_stats_by_mount = stats;
        self
    }
}

impl Platform for MockPlatform {
    fn name(&self) -> &'static str {
        self.name
    }

    fn fs_stats(&self, path: &Path) -> Result<FsStats> {
        let mount = find_mount(path, &self.mounts).ok_or_else(|| SbhError::FsStats {
            path: path.to_path_buf(),
            details: "mock mount not found".to_string(),
        })?;
        self.stats_by_mount
            .get(&mount.path)
            .cloned()
            .ok_or_else(|| SbhError::FsStats {
                path: mount.path.clone(),
                details: "mock stats not found".to_string(),
            })
    }

    fn inode_stats(&self, path: &Path) -> Result<Option<InodeStats>> {
        let mount = find_mount(path, &self.mounts).ok_or_else(|| SbhError::FsStats {
            path: path.to_path_buf(),
            details: "mock mount not found".to_string(),
        })?;
        Ok(self
            .inode_stats_by_mount
            .get(&mount.path)
            .copied()
            .and_then(InodeStats::validated))
    }

    fn mount_points(&self) -> Result<Vec<MountPoint>> {
        Ok(self.mounts.clone())
    }

    fn network_mounts(&self) -> Vec<MountPoint> {
        self.network_mounts.clone()
    }

    /// Native platforms map a path to its filesystem after resolving
    /// symlinks (Linux resolves the path; macOS `statfs` follows it), so an
    /// alias spelling names the filesystem it reaches. Fixtures may register
    /// mounts under unresolved spellings, so the lexical spelling is the
    /// fallback when no mock mount contains the resolved one.
    fn mount_identity(&self, path: &Path) -> Result<MountPoint> {
        let resolved = crate::core::paths::resolve_absolute_path(path);
        let lookup = if find_mount(&resolved, &self.mounts).is_some() {
            resolved.as_path()
        } else {
            path
        };
        let FsStats {
            mount_point,
            fs_type,
            ..
        } = self.fs_stats(lookup)?;
        self.mounts
            .iter()
            .find(|mount| mount.path == mount_point && mount.fs_type == fs_type)
            .cloned()
            .ok_or_else(|| SbhError::FsStats {
                path: path.to_path_buf(),
                details: "could not verify filesystem owner".to_string(),
            })
    }

    fn mount_lookup_path(&self, path: &Path) -> Result<PathBuf> {
        Ok(mock_mount_lookup_path(path))
    }

    fn local_time_machine_snapshots(&self, mount: &Path) -> Result<Vec<LocalSnapshotInfo>> {
        Ok(self.local_snapshots.get(mount).cloned().unwrap_or_default())
    }

    fn is_ram_backed(&self, path: &Path) -> Result<bool> {
        Ok(find_mount(path, &self.mounts).is_some_and(|mount| mount.is_ram_backed))
    }

    fn default_paths(&self) -> PlatformPaths {
        self.paths.clone()
    }

    fn memory_info(&self) -> Result<MemoryInfo> {
        Ok(self.memory.clone())
    }

    fn service_manager(&self) -> Box<dyn ServiceManager> {
        Box::<NoopServiceManager>::default()
    }

    fn memory_pressure(&self) -> Result<MemoryPressure> {
        Ok(self.memory_pressure.clone())
    }

    fn full_disk_access_status(&self) -> Result<FullDiskAccessStatus> {
        Ok(self.full_disk_access.clone())
    }

    fn subscribe_memory_pressure(
        &self,
        _callback: MemoryPressureCallback,
    ) -> Result<SubscriptionHandle> {
        Ok(self.subscription.clone())
    }

    fn process_list(&self) -> Result<Vec<ProcessInfo>> {
        std::thread::sleep(self.process_list_delay);
        Ok(self.processes.clone())
    }

    fn process_ids(&self, deadline: Instant) -> Result<Vec<i32>> {
        check_process_sampling_deadline(self.name(), "process_ids", deadline)?;
        let mut pids = Vec::with_capacity(self.processes.len());
        for process in &self.processes {
            check_process_sampling_deadline(self.name(), "process_ids", deadline)?;
            if process.pid > 0 {
                pids.push(process.pid);
            }
        }
        Ok(pids)
    }

    fn process_io_snapshot(&self, pid: i32, deadline: Instant) -> Result<ProcessIoSnapshot> {
        sample_process_io_with_identity(
            self.name(),
            pid,
            deadline,
            || {
                let start = self
                    .processes
                    .iter()
                    .find(|process| process.pid == pid)
                    .and_then(|process| process.start_time_unix_ms)
                    .ok_or_else(|| {
                        PalError::method_failed(
                            self.name(),
                            "process_io_snapshot",
                            "mock process identity unavailable",
                        )
                    })?;
                Ok((start, start))
            },
            || self.process_io(pid),
        )
    }

    fn process_io(&self, pid: i32) -> Result<ProcessIo> {
        self.process_io
            .get(&pid)
            .cloned()
            .ok_or_else(|| PalError::not_implemented(self.name(), "process_io").into())
    }

    fn open_files_under(&self, path: &Path) -> Result<OpenFilesResult> {
        let root = crate::core::paths::resolve_absolute_path(path);
        Ok(OpenFilesResult {
            files: self
                .open_files
                .iter()
                .filter(|open_file| {
                    crate::core::paths::resolve_absolute_path(&open_file.path).starts_with(&root)
                })
                .cloned()
                .collect(),
            complete: self.open_files_complete,
            incomplete_reason: None,
        })
    }

    fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
        self.build_directories.clone()
    }

    fn executables_under(&self, path: &Path) -> Result<ExecutablesResult> {
        let root = crate::core::paths::resolve_absolute_path(path);
        Ok(ExecutablesResult {
            processes: self
                .executables
                .iter()
                .filter(|process| {
                    process.executable.as_deref().is_some_and(|executable| {
                        crate::core::paths::resolve_absolute_path(executable).starts_with(&root)
                    })
                })
                .cloned()
                .collect(),
            complete: self.executables_complete,
            incomplete_reason: None,
        })
    }

    fn mmap_regions_under(&self, path: &Path) -> Result<Vec<MappedRegion>> {
        let root = crate::core::paths::resolve_absolute_path(path);
        Ok(self
            .mmap_regions
            .iter()
            .filter(|region| {
                crate::core::paths::resolve_absolute_path(&region.path).starts_with(&root)
            })
            .cloned()
            .collect())
    }

    fn mmap_regions_under_fresh(&self, path: &Path) -> Result<Vec<MappedRegion>> {
        // Mock observations are supplied directly, without a process cache.
        self.mmap_regions_under(path)
    }

    fn self_stats(&self) -> Result<SelfStats> {
        Ok(self.self_stats.clone())
    }

    fn preallocate_file(&self, path: &Path, size: u64) -> Result<()> {
        if let Some(failure) = self.preallocate_failures.get(path) {
            return Err(SbhError::Pal {
                source: failure.clone(),
            });
        }

        let request_is_expected = self
            .preallocated
            .iter()
            .any(|(expected_path, expected_size)| expected_path == path && *expected_size == size)
            || self.preallocated.is_empty();

        if !request_is_expected {
            return Err(PalError::method_failed(
                self.name(),
                "preallocate_file",
                format!(
                    "unexpected mock preallocation request for {}",
                    path.display()
                ),
            )
            .into());
        }

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(path).map_err(|source| SbhError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        file.set_len(size).map_err(|source| SbhError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        file.sync_all().map_err(|source| SbhError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    fn preallocate_open_file(&self, file: &fs::File, path: &Path, size: u64) -> Result<()> {
        if let Some(failure) = self.preallocate_failures.get(path) {
            return Err(SbhError::Pal {
                source: failure.clone(),
            });
        }
        if !self.preallocated.is_empty()
            && !self
                .preallocated
                .iter()
                .any(|(expected, bytes)| expected == path && *bytes == size)
        {
            return Err(PalError::method_failed(
                self.name(),
                "preallocate_open_file",
                format!(
                    "unexpected mock descriptor allocation for {}",
                    path.display()
                ),
            )
            .into());
        }
        // Preserve the mock's deliberately sparse allocation behavior. The
        // manager must check the descriptor and write real blocks when needed;
        // injected block-count metadata is not proof of physical allocation.
        let metadata = file.metadata().map_err(|error| SbhError::io(path, error))?;
        if !metadata.is_file() {
            return Err(SbhError::io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "allocation requires a regular file",
                ),
            ));
        }
        if metadata.len() < size {
            file.set_len(size)
                .map_err(|error| SbhError::io(path, error))?;
        }
        file.sync_all().map_err(|error| SbhError::io(path, error))
    }

    fn file_block_count(&self, path: &Path) -> Result<u64> {
        Ok(self.block_counts.get(path).copied().unwrap_or(0))
    }

    fn user_home(&self) -> PathBuf {
        self.home.clone()
    }

    fn temp_dirs(&self) -> Vec<PathBuf> {
        self.temp_dirs.clone()
    }

    fn cache_roots(&self) -> Vec<PathBuf> {
        self.cache_roots.clone()
    }

    fn sacred_paths(&self) -> Vec<SacredPath> {
        self.sacred_paths.clone()
    }

    fn service_kind(&self) -> ServiceKind {
        self.service_kind
    }
}

impl Default for MockPlatform {
    fn default() -> Self {
        Self::healthy()
    }
}

fn default_mock_memory_pressure() -> MemoryPressure {
    MemoryPressure {
        level: MemoryPressureLevel::Normal,
        free_pages: None,
        used_pages: None,
        page_size_bytes: None,
        compressor_used_bytes: None,
        swap_total_bytes: None,
        swap_used_bytes: None,
        linux_psi_avg10: None,
    }
}

fn default_mock_self_stats() -> SelfStats {
    SelfStats {
        rss_bytes: 0,
        virtual_memory_bytes: 0,
        cpu_user_micros: 0,
        cpu_system_micros: 0,
        idle_wakeups: None,
        bytes_read: None,
        bytes_written: None,
    }
}

/// Detect active platform implementation.
pub fn detect_platform() -> Result<Arc<dyn Platform>> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // W10: under SBH_TEST_MODE=1 with SBH_TEST_FS_STATS, every mount
        // query answers from the injected table first.
        crate::platform::test_overlay::wrap_if_requested(Arc::new(crate::platform::current()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(SbhError::UnsupportedPlatform {
            details: "sbh requires Linux or macOS".to_string(),
        })
    }
}

pub(crate) fn find_mount<'a>(path: &Path, mounts: &'a [MountPoint]) -> Option<&'a MountPoint> {
    mounts
        .iter()
        .filter(|mount| path.starts_with(&mount.path))
        .max_by_key(|mount| mount.path.as_os_str().len())
}

/// The mock's lookup spelling, in the native platform's namespace. On macOS
/// the native platform resolves APFS firmlinks (`/private/tmp/x` ->
/// `/System/Volumes/Data/private/tmp/x`), and filesystem-reclaim scopes
/// resolve candidates the same way. A lookup that skipped that step would
/// never contain a candidate, so every macOS fixture would refuse it.
fn mock_mount_lookup_path(path: &Path) -> PathBuf {
    let resolved = crate::core::paths::resolve_absolute_path(path);
    #[cfg(target_os = "macos")]
    {
        crate::platform::macos::sys::resolve_firmlinked_path(&resolved).unwrap_or(resolved)
    }
    #[cfg(not(target_os = "macos"))]
    {
        resolved
    }
}

#[cfg(test)]
mod tests {
    use super::{InodeStats, MockPlatform, Platform, ServiceKind, sample_process_io_with_identity};
    use crate::platform::types::{
        MappedRegion, OpenFile, OpenFileKind, OpenFileMode, ProcessInfo, ProcessIo, SacredPath,
        SacredPathKind, SacredPathSource,
    };
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    fn sampled_io(pid: i32) -> ProcessIo {
        ProcessIo {
            pid,
            bytes_read_total: 10,
            bytes_written_total: 20,
            bytes_read_recent_15m: None,
            bytes_written_recent_15m: None,
        }
    }

    #[test]
    fn io_snapshot_requires_identity_on_both_sides_of_the_counter_read() {
        use std::cell::Cell;

        let reads = Cell::new(0);
        let io_read = Cell::new(false);
        let snapshot = sample_process_io_with_identity(
            "test",
            42,
            Instant::now() + Duration::from_secs(60),
            || {
                let seen = reads.get();
                assert_eq!(io_read.get(), seen != 0);
                reads.set(seen + 1);
                Ok((123_u64, 456_i64))
            },
            || {
                assert_eq!(reads.get(), 1);
                io_read.set(true);
                Ok(sampled_io(42))
            },
        )
        .unwrap();
        assert_eq!(reads.get(), 2);
        assert_eq!(snapshot.start_time_unix_ms, 456);
        assert_eq!(snapshot.io.bytes_written_total, 20);
    }

    #[test]
    fn io_snapshot_rejects_reused_pid_even_when_start_milliseconds_match() {
        let mut identities = [(123_u64, 456_i64), (124, 456)].into_iter();
        let result = sample_process_io_with_identity(
            "test",
            42,
            Instant::now() + Duration::from_secs(60),
            || Ok(identities.next().unwrap()),
            || Ok(sampled_io(42)),
        );
        assert!(result.is_err());

        let mut reads = 0;
        let result = sample_process_io_with_identity(
            "test",
            42,
            Instant::now() + Duration::from_secs(60),
            || {
                reads += 1;
                if reads == 1 {
                    Ok((123_u64, 456_i64))
                } else {
                    Err(crate::platform::types::PalError::method_failed(
                        "test",
                        "identity",
                        "process exited",
                    )
                    .into())
                }
            },
            || Ok(sampled_io(42)),
        );
        assert!(result.is_err());
        assert_eq!(reads, 2);
    }

    #[test]
    fn io_snapshot_unknown_identity_and_expired_budget_do_not_read_counters() {
        let result = sample_process_io_with_identity(
            "test",
            42,
            Instant::now() + Duration::from_secs(60),
            || Ok((123_u64, -1_i64)),
            || panic!("unknown identity must not read counters"),
        );
        assert!(result.is_err());

        let result = sample_process_io_with_identity::<u64>(
            "test",
            42,
            Instant::now(),
            || panic!("expired budget must not read identity"),
            || panic!("expired budget must not read counters"),
        );
        assert!(result.is_err());

        let result = sample_process_io_with_identity(
            "test",
            42,
            Instant::now() + Duration::from_secs(60),
            || Ok((123_u64, 456_i64)),
            || Ok(sampled_io(99)),
        );
        assert!(result.is_err());
    }

    #[test]
    fn inode_stats_require_finite_consistent_counters() {
        for (total, free, available) in [
            (0, 0, 0),
            (u64::MAX, u64::MAX, u64::MAX),
            (100, 101, 1),
            (100, 10, 11),
            (100, u64::MAX, 0),
            (100, 10, u64::MAX),
        ] {
            assert!(InodeStats::new(total, free, available).is_none());
        }
        assert_eq!(
            InodeStats::new(100, 20, 10).unwrap().available_pct(),
            Some(10.0)
        );
        assert_eq!(
            InodeStats::new(100, 0, 0).unwrap().available_pct(),
            Some(0.0)
        );
        assert_eq!(
            InodeStats::new(100, 100, 100).unwrap().available_pct(),
            Some(100.0)
        );
    }

    #[test]
    fn mock_inode_accounting_is_explicit_and_revalidated() {
        use std::collections::HashMap;
        use std::path::Path;

        assert_eq!(
            MockPlatform::healthy()
                .inode_stats(Path::new("/x"))
                .unwrap(),
            None
        );
        let expected = InodeStats::new(100, 2, 1).unwrap();
        let platform = MockPlatform::healthy()
            .with_inode_stats(HashMap::from([(PathBuf::from("/"), expected)]));
        assert_eq!(
            platform.inode_stats(Path::new("/x")).unwrap(),
            Some(expected)
        );
        let invalid = InodeStats {
            total: 0,
            free: 0,
            available: 0,
        };
        let platform = MockPlatform::healthy()
            .with_inode_stats(HashMap::from([(PathBuf::from("/"), invalid)]));
        assert_eq!(platform.inode_stats(Path::new("/x")).unwrap(), None);
    }

    fn process(pid: i32, name: &str, executable: Option<PathBuf>) -> ProcessInfo {
        ProcessInfo {
            pid,
            parent_pid: None,
            name: name.to_string(),
            command_line: Vec::new(),
            executable,
            cwd: None,
            start_time_unix_ms: None,
            virtual_memory_bytes: None,
            resident_memory_bytes: None,
            cpu_user_micros: None,
            cpu_system_micros: None,
        }
    }

    #[test]
    fn mock_platform_builder_covers_extended_pal_methods() {
        let temp = tempfile::tempdir().expect("mock root tempdir");
        let root = temp.path().to_path_buf();
        let open_path = root.join("target/debug/object.o");
        let executable_path = root.join("target/debug/tool");
        let mmap_path = root.join("target/incremental/cache.bin");
        let ballast_path = root.join("ballast.bin");
        let sacred = SacredPath {
            pattern: "~/Pictures/Photos Library.photoslibrary".to_string(),
            kind: SacredPathKind::ExactMatch,
            reason: "Photos library".to_string(),
            source: SacredPathSource::Builtin,
        };

        let platform = MockPlatform::healthy()
            .with_name("mock-macos")
            .with_process(process(42, "rustc", None))
            .with_process_io(ProcessIo {
                pid: 42,
                bytes_read_total: 10,
                bytes_written_total: 20,
                bytes_read_recent_15m: Some(3),
                bytes_written_recent_15m: Some(4),
            })
            .with_open_file(OpenFile {
                pid: 42,
                path: open_path.clone(),
                fd: Some(9),
                kind: OpenFileKind::Regular,
                mode: OpenFileMode::ReadWrite,
            })
            .with_executable(process(42, "rustc", Some(executable_path.clone())))
            .with_mmap_region(MappedRegion {
                pid: 42,
                path: mmap_path.clone(),
                start_address: Some(0x1000),
                end_address: Some(0x2000),
                protection: Some("r--".to_string()),
            })
            .with_block_count(ballast_path.clone(), 16)
            .with_preallocated_file(ballast_path.clone(), 1024)
            .with_home("/Users/mock")
            .with_temp_dirs(vec![PathBuf::from("/private/tmp")])
            .with_cache_roots(vec![PathBuf::from("/Users/mock/Library/Caches")])
            .with_sacred_paths(vec![sacred.clone()])
            .with_service_kind(ServiceKind::Launchd);

        assert_eq!(platform.name(), "mock-macos");
        assert_eq!(platform.process_list().unwrap()[0].pid, 42);
        assert_eq!(platform.process_io(42).unwrap().bytes_written_total, 20);
        assert_eq!(
            platform.open_files_under(&root).unwrap().files[0].path,
            open_path
        );
        assert!(platform.open_files_under(&root).unwrap().complete);
        assert_eq!(
            platform.executables_under(&root).unwrap().processes[0].executable,
            Some(executable_path)
        );
        assert!(platform.executables_under(&root).unwrap().complete);
        assert_eq!(
            platform.mmap_regions_under(&root).unwrap()[0].path,
            mmap_path
        );
        assert_eq!(platform.file_block_count(&ballast_path).unwrap(), 16);
        platform.preallocate_file(&ballast_path, 1024).unwrap();
        assert_eq!(platform.user_home(), PathBuf::from("/Users/mock"));
        assert_eq!(platform.temp_dirs(), vec![PathBuf::from("/private/tmp")]);
        assert_eq!(
            platform.cache_roots(),
            vec![PathBuf::from("/Users/mock/Library/Caches")]
        );
        assert_eq!(platform.sacred_paths(), vec![sacred]);
        assert_eq!(platform.service_kind(), ServiceKind::Launchd);
    }

    #[test]
    fn mock_platform_drives_active_reference_collection_without_real_syscalls() {
        let temp = tempfile::tempdir().expect("active reference tempdir");
        let root = temp.path().to_path_buf();
        let candidate = root.join("target");
        let open_path = candidate.join("debug/object.o");
        let executable_path = candidate.join("debug/tool");
        let mmap_path = candidate.join("incremental/cache.bin");

        let platform = MockPlatform::healthy()
            .with_process(process(7, "cargo", None))
            .with_open_file(OpenFile {
                pid: 7,
                path: open_path,
                fd: Some(3),
                kind: OpenFileKind::Regular,
                mode: OpenFileMode::Read,
            })
            .with_executable(process(7, "cargo", Some(executable_path)))
            .with_mmap_region(MappedRegion {
                pid: 7,
                path: mmap_path,
                start_address: Some(0x1000),
                end_address: Some(0x2000),
                protection: Some("r--".to_string()),
            });

        let index = crate::scanner::walker::collect_active_reference_index(
            &platform,
            std::slice::from_ref(&root),
        );
        let normalized_candidate = crate::core::paths::resolve_absolute_path(&candidate);
        let summary = index.summary_for(&normalized_candidate);
        let process = summary
            .processes
            .iter()
            .find(|process| process.pid == 7)
            .expect("mock process should be represented in active reference summary");

        assert!(index.is_complete());
        assert_eq!(process.name.as_deref(), Some("cargo"));
        assert_eq!(process.open_file_descriptors, 1);
        assert!(process.running_executable);
        assert_eq!(process.mmap_regions, 1);
    }

    #[test]
    fn descriptor_allocation_does_not_open_the_diagnostic_path() {
        let temp = tempfile::tempdir().unwrap();
        let owned = temp.path().join("owned");
        let unrelated = temp.path().join("unrelated");
        std::fs::write(&owned, b"preserved").unwrap();
        std::fs::write(&unrelated, b"do not touch").unwrap();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&owned)
            .unwrap();
        let platform = MockPlatform::healthy();
        platform
            .preallocate_open_file(&file, &unrelated, 8192)
            .unwrap();
        assert_eq!(std::fs::read(&unrelated).unwrap(), b"do not touch");
        assert_eq!(file.metadata().unwrap().len(), 8192);
        assert!(std::fs::read(&owned).unwrap().starts_with(b"preserved"));
        platform
            .preallocate_open_file(&file, &unrelated, 4096)
            .unwrap();
        assert_eq!(
            file.metadata().unwrap().len(),
            8192,
            "never shrink old allocation"
        );
    }

    #[test]
    fn descriptor_mock_retains_failure_and_expected_request_checks() {
        use crate::platform::types::PalError;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("reserve");
        std::fs::write(&path, b"preserve").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let failing = MockPlatform::healthy().with_preallocate_failure(
            &path,
            PalError::method_failed("mock", "preallocate_file", "ENOSPC"),
        );
        assert!(
            failing
                .preallocate_open_file(&file, &path, 8192)
                .unwrap_err()
                .to_string()
                .contains("ENOSPC")
        );
        let expected = MockPlatform::healthy().with_preallocated_file(&path, 4096);
        assert!(expected.preallocate_open_file(&file, &path, 8192).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"preserve");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn native_descriptor_allocation_never_resolves_a_replaced_name() {
        use std::os::unix::fs::MetadataExt as _;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("reserve");
        let moved = temp.path().join("owned-inode");
        std::fs::write(&path, b"old reserve").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let inode = file.metadata().unwrap().ino();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"replacement is not ours").unwrap();
        let result = super::preallocate_descriptor(&file, &path, 65536);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement is not ours");
        assert_eq!(file.metadata().unwrap().ino(), inode);
        assert!(std::fs::read(moved).unwrap().starts_with(b"old reserve"));
        if result.is_ok() {
            assert!(file.metadata().unwrap().blocks() * 512 >= 65536);
            assert!(file.metadata().unwrap().len() >= 65536);
        } else {
            eprintln!("native allocation refused on this filesystem: {result:?}");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn native_descriptor_request_preserves_an_existing_larger_tail() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("larger-reserve");
        let contents = vec![0xa5u8; 65536];
        std::fs::write(&path, &contents).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let result = super::preallocate_descriptor(&file, &path, 8192);
        assert_eq!(file.metadata().unwrap().len(), 65536);
        assert_eq!(std::fs::read(&path).unwrap(), contents);
        if cfg!(target_os = "macos") {
            assert!(matches!(
                result,
                Err(crate::core::errors::SbhError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::Unsupported
            ));
        }
    }
}
