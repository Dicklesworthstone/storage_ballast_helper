//! Test-mode filesystem injection (W10).
//!
//! One mechanism that lets a real `sbh daemon` binary see mounts and
//! free-space readings that do not exist on the test host, so multi-mount
//! pressure scenarios run end to end on a single-filesystem CI runner.
//!
//! Activation needs two environment variables:
//!
//! - `SBH_TEST_MODE=1`
//! - `SBH_TEST_FS_STATS=<json>` with the shape
//!   `{"mounts":[{"path":"/data","fs_type":"ext4","total":1000000,"free":120000,
//!   "series":[{"after_secs":30,"free":60000}]}],"memory_level":"Normal"}`
//!
//! With a `memory_level` the daemon still watches the host's memory, at the
//! usual cost, but every reading reports that level. Without one a scenario
//! behaves differently on a build host that is short of memory (bd-xlwu).
//!
//! Every PAL mount query goes through [`TestOverlayPlatform`]: `fs_stats`,
//! `capacity`, `mount_points`, `mounts` and `is_ram_backed` answer from the
//! injected table for paths under an injected mount and delegate everything
//! else to the real platform. A `series` steps `free` over time from process
//! start, which is how a rising-usage scenario is expressed. A daemon started
//! in test mode under a service manager refuses to run: the injected table
//! must never drive a production unit.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use serde::Deserialize;

use crate::core::errors::{Result, SbhError};
use crate::platform::pal::{
    BlockDeviceInfo, FsStats, InodeStats, MemoryHeadroom, MemoryInfo, MountPoint, Platform,
    PlatformPaths, ServiceManager,
};
use crate::platform::quota::{TmpfsQuotaMount, TmpfsQuotaReport, UserQuotaUsage};
use crate::platform::types::{
    Capacity, DeletedOpenFilesLimits, DeletedOpenFilesReport, ExecutablesResult,
    FullDiskAccessStatus, LocalSnapshotInfo, MappedRegion, MemoryPressure, MemoryPressureCallback,
    MemoryPressureLevel, MountInfo, OpenFilesResult, ProcessInfo, ProcessIo, ProcessIoSnapshot,
    SacredPath, SelfStats, ServiceKind, SubscriptionHandle,
};
use crate::tuning::writeback::WritebackState;

/// Environment variable that enables test mode.
pub const TEST_MODE_ENV: &str = "SBH_TEST_MODE";
/// Environment variable carrying the injected mount table (JSON).
pub const TEST_FS_STATS_ENV: &str = "SBH_TEST_FS_STATS";

/// One point of a rising/falling usage series.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct InjectedPoint {
    /// Seconds after overlay creation at which this reading takes effect.
    pub after_secs: u64,
    /// Free (and available) bytes from then on.
    pub free: u64,
}

/// One injected mount.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct InjectedMount {
    /// Mount point; paths under it answer from this entry.
    pub path: PathBuf,
    /// Filesystem type reported for the mount (`ext4` by default).
    #[serde(default = "default_fs_type")]
    pub fs_type: String,
    /// Device name reported for the mount.
    #[serde(default)]
    pub device: Option<String>,
    /// Total bytes.
    pub total: u64,
    /// Free bytes at time zero.
    pub free: u64,
    /// Optional finite inode accounting. Missing means unknown, never host data.
    #[serde(default)]
    pub inodes: Option<InodeStats>,
    /// Whether the mount is RAM-backed (tmpfs-like).
    #[serde(default)]
    pub ram_backed: bool,
    /// Whether the mount is read-only.
    #[serde(default)]
    pub readonly: bool,
    /// Mount options relevant to reporting-only quota observations.
    #[serde(default)]
    pub options: Vec<String>,
    /// Native-shaped user quota readings, used only on quota-enabled tmpfs.
    #[serde(default)]
    pub user_quotas: Vec<UserQuotaUsage>,
    /// Explicit missing quota evidence, never translated into unlimited usage.
    #[serde(default)]
    pub quota_issues: Vec<String>,
    /// Free bytes over time, applied in order of `after_secs`.
    #[serde(default)]
    pub series: Vec<InjectedPoint>,
}

fn default_fs_type() -> String {
    "ext4".to_string()
}

/// The injected mount table.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct InjectedFsTable {
    /// Injected mounts, longest path wins for a given query path.
    #[serde(default)]
    pub mounts: Vec<InjectedMount>,
    /// Level every memory-pressure reading reports instead of the host's.
    #[serde(default)]
    pub memory_level: Option<MemoryPressureLevel>,
}

impl InjectedFsTable {
    /// Parse the JSON form used by `SBH_TEST_FS_STATS`.
    pub fn parse(json: &str) -> Result<Self> {
        let table: Self = serde_json::from_str(json).map_err(|e| SbhError::InvalidConfig {
            details: format!("{TEST_FS_STATS_ENV}: {e}"),
        })?;
        for mount in &table.mounts {
            if !mount.path.is_absolute() {
                return Err(SbhError::InvalidConfig {
                    details: format!(
                        "{TEST_FS_STATS_ENV}: mount path must be absolute: {}",
                        mount.path.display()
                    ),
                });
            }
            if mount.total == 0 || mount.free > mount.total {
                return Err(SbhError::InvalidConfig {
                    details: format!(
                        "{TEST_FS_STATS_ENV}: {} needs 0 < free <= total (got free={} total={})",
                        mount.path.display(),
                        mount.free,
                        mount.total
                    ),
                });
            }
            if mount.series.iter().any(|point| point.free > mount.total) {
                return Err(SbhError::InvalidConfig {
                    details: format!(
                        "{TEST_FS_STATS_ENV}: {} has a series point above total",
                        mount.path.display()
                    ),
                });
            }
            if mount
                .inodes
                .is_some_and(|stats| stats.validated().is_none())
            {
                return Err(SbhError::InvalidConfig {
                    details: format!(
                        "{TEST_FS_STATS_ENV}: {} has invalid inode accounting",
                        mount.path.display()
                    ),
                });
            }
        }
        Ok(table)
    }

    /// The injected mount that owns `path`, if any (longest prefix wins).
    #[must_use]
    pub fn owner(&self, path: &Path) -> Option<&InjectedMount> {
        self.mounts
            .iter()
            .filter(|mount| path.starts_with(&mount.path))
            .max_by_key(|mount| mount.path.as_os_str().len())
    }
}

impl InjectedMount {
    fn has_user_quotas(&self) -> bool {
        self.fs_type == "tmpfs"
            && !self.readonly
            && self
                .options
                .iter()
                .any(|option| matches!(option.as_str(), "usrquota" | "quota"))
    }

    /// Free bytes `elapsed_secs` after overlay creation.
    #[must_use]
    pub fn free_at(&self, elapsed_secs: u64) -> u64 {
        self.series
            .iter()
            .filter(|point| point.after_secs <= elapsed_secs)
            .max_by_key(|point| point.after_secs)
            .map_or(self.free, |point| point.free)
    }

    fn stats_at(&self, elapsed_secs: u64) -> FsStats {
        let free = self.free_at(elapsed_secs).min(self.total);
        FsStats {
            total_bytes: self.total,
            free_bytes: free,
            available_bytes: free,
            fs_type: self.fs_type.clone(),
            mount_point: self.path.clone(),
            is_readonly: self.readonly,
        }
    }

    fn mount_point(&self) -> MountPoint {
        MountPoint {
            path: self.path.clone(),
            device: self
                .device
                .clone()
                .unwrap_or_else(|| format!("sbh-test:{}", self.path.display())),
            fs_type: self.fs_type.clone(),
            is_ram_backed: self.ram_backed,
        }
    }
}

/// Whether test mode is requested by the environment.
#[must_use]
pub fn test_mode_requested() -> bool {
    std::env::var_os(TEST_MODE_ENV).is_some_and(|value| value == "1" || value == "true")
}

/// Refuse to run a test-mode daemon under a service manager. The injected
/// table exists for the e2e runner; a unit that inherited the variables
/// would make the daemon act on fiction.
pub fn refuse_under_service_manager() -> Result<()> {
    if !test_mode_requested() {
        return Ok(());
    }
    let managed = [
        "INVOCATION_ID",
        "NOTIFY_SOCKET",
        "LAUNCH_JOB_KEY",
        "XPC_SERVICE_NAME",
    ]
    .iter()
    .find(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
    managed.map_or(Ok(()), |name| {
        Err(SbhError::Runtime {
            details: format!(
                "{TEST_MODE_ENV} is set but the process runs under a service manager \
                 ({name} present); refusing to start with injected filesystem statistics"
            ),
        })
    })
}

/// Wrap `inner` in the overlay when the environment asks for it.
///
/// `SBH_TEST_FS_STATS` without `SBH_TEST_MODE=1` is ignored, so a stray
/// variable cannot change a production daemon's view of its disks. An
/// unparsable table is an error: a scenario must not run on real stats by
/// accident.
pub fn wrap_if_requested(inner: Arc<dyn Platform>) -> Result<Arc<dyn Platform>> {
    if !test_mode_requested() {
        return Ok(inner);
    }
    let Some(raw) = std::env::var_os(TEST_FS_STATS_ENV) else {
        return Ok(inner);
    };
    let table = InjectedFsTable::parse(&raw.to_string_lossy())?;
    eprintln!(
        "[SBH-TEST] {TEST_MODE_ENV}=1: {} injected mount(s) overlay the platform: {}",
        table.mounts.len(),
        table
            .mounts
            .iter()
            .map(|m| format!("{} total={} free={}", m.path.display(), m.total, m.free))
            .collect::<Vec<_>>()
            .join(", ")
    );
    // The daemon's threads each detect their own platform, some of them only at
    // the first deletion. All of them have to read the same point of a series.
    let mut overlay = TestOverlayPlatform::new(inner, table);
    overlay.started = *PROCESS_START.get_or_init(Instant::now);
    Ok(Arc::new(overlay))
}

/// When this process first asked for the overlay, which it does as it starts.
static PROCESS_START: OnceLock<Instant> = OnceLock::new();

/// A platform whose mount queries answer from an injected table first.
pub struct TestOverlayPlatform {
    inner: Arc<dyn Platform>,
    table: InjectedFsTable,
    started: Instant,
}

impl TestOverlayPlatform {
    /// Overlay `table` on `inner`; series time starts now.
    #[must_use]
    pub fn new(inner: Arc<dyn Platform>, table: InjectedFsTable) -> Self {
        Self {
            inner,
            table,
            started: Instant::now(),
        }
    }

    fn elapsed_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// The injected table.
    #[must_use]
    pub fn table(&self) -> &InjectedFsTable {
        &self.table
    }
}

impl Platform for TestOverlayPlatform {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn fs_stats(&self, path: &Path) -> Result<FsStats> {
        self.table.owner(path).map_or_else(
            || self.inner.fs_stats(path),
            |mount| Ok(mount.stats_at(self.elapsed_secs())),
        )
    }

    fn observe_fs_stats(&self, path: &Path) -> Result<FsStats> {
        self.table.owner(path).map_or_else(
            || self.inner.observe_fs_stats(path),
            |mount| Ok(mount.stats_at(self.elapsed_secs())),
        )
    }

    fn has_capacity_metadata(&self) -> bool {
        self.inner.has_capacity_metadata()
    }

    fn has_virtual_capacity(&self, path: &Path) -> bool {
        self.table.owner(path).is_some() || self.inner.has_virtual_capacity(path)
    }

    fn refresh_capacity_metadata(&self) -> Result<()> {
        self.inner.refresh_capacity_metadata()
    }

    fn inode_stats(&self, path: &Path) -> Result<Option<InodeStats>> {
        self.table.owner(path).map_or_else(
            || self.inner.inode_stats(path),
            |mount| Ok(mount.inodes.and_then(InodeStats::validated)),
        )
    }

    fn mount_points(&self) -> Result<Vec<MountPoint>> {
        // A real mount at or under an injected one is shadowed: the injected
        // mount answers every query below it. Listed anyway, it gave the
        // collector a binding whose readings named the injected mount, so
        // each collection of it failed the ownership check and dropped the
        // whole topology; with `/` injected that was every real mount, and
        // the idle daemon re-resolved all of them several times a second
        // (~100 mounts on trj, bd-du48).
        let mut mounts: Vec<MountPoint> = self
            .inner
            .mount_points()
            .unwrap_or_default()
            .into_iter()
            .filter(|real| self.table.owner(&real.path).is_none())
            .collect();
        mounts.extend(self.table.mounts.iter().map(InjectedMount::mount_point));
        Ok(mounts)
    }

    fn network_mounts(&self) -> Vec<MountPoint> {
        let mut mounts = self.inner.network_mounts();
        mounts.retain(|real| self.table.owner(&real.path).is_none());
        mounts
    }

    fn mount_identity(&self, path: &Path) -> Result<MountPoint> {
        self.table.owner(path).map_or_else(
            || self.inner.mount_identity(path),
            |mount| Ok(mount.mount_point()),
        )
    }

    fn mount_lookup_path(&self, path: &Path) -> Result<PathBuf> {
        self.table.owner(path).map_or_else(
            || self.inner.mount_lookup_path(path),
            |_| Ok(crate::core::paths::resolve_absolute_path(path)),
        )
    }

    fn mounted_lookup_path(&self, mount: &Path) -> Result<PathBuf> {
        self.table.owner(mount).map_or_else(
            || self.inner.mounted_lookup_path(mount),
            |_| Ok(crate::core::paths::resolve_absolute_path(mount)),
        )
    }

    fn observe_mount_lookup_path(&self, path: &Path) -> Result<PathBuf> {
        self.table.owner(path).map_or_else(
            || self.inner.observe_mount_lookup_path(path),
            |_| {
                std::fs::canonicalize(path).map_err(|error| SbhError::FsStats {
                    path: path.to_path_buf(),
                    details: format!("could not resolve observed mount query: {error}"),
                })
            },
        )
    }

    fn is_ram_backed(&self, path: &Path) -> Result<bool> {
        self.table.owner(path).map_or_else(
            || self.inner.is_ram_backed(path),
            |mount| Ok(mount.ram_backed),
        )
    }

    fn default_paths(&self) -> PlatformPaths {
        self.inner.default_paths()
    }

    fn memory_info(&self) -> Result<MemoryInfo> {
        self.inner.memory_info()
    }

    fn ram_write_memory_refusal(&self, minimum_available_percent: u8) -> Result<Option<String>> {
        self.inner
            .ram_write_memory_refusal(minimum_available_percent)
    }

    fn ram_write_headroom(&self) -> Result<Option<MemoryHeadroom>> {
        self.inner.ram_write_headroom()
    }

    fn service_manager(&self) -> Box<dyn ServiceManager> {
        self.inner.service_manager()
    }

    fn capacity(&self, mount: &Path) -> Result<Capacity> {
        self.fs_stats(mount).map(Into::into)
    }

    fn mounts(&self) -> Result<Vec<MountInfo>> {
        self.mount_points()
            .map(|mounts| mounts.into_iter().map(Into::into).collect())
    }

    fn tmpfs_user_quotas(&self) -> Result<TmpfsQuotaReport> {
        let mut report = if self.table.owner(Path::new("/")).is_some() {
            TmpfsQuotaReport::default()
        } else {
            self.inner
                .tmpfs_user_quotas()
                .unwrap_or_else(|error| TmpfsQuotaReport {
                    restricted_to_uid: None,
                    mounts: Vec::new(),
                    issues: vec![error.to_string()],
                })
        };
        report
            .mounts
            .retain(|mount| self.table.owner(&mount.mount_point).is_none());
        report.mounts.extend(
            self.table
                .mounts
                .iter()
                .filter(|mount| mount.has_user_quotas())
                .map(|mount| TmpfsQuotaMount {
                    mount_point: mount.path.clone(),
                    device_id: None,
                    users: mount.user_quotas.clone(),
                    issues: mount.quota_issues.clone(),
                }),
        );
        Ok(report)
    }

    fn tmpfs_quota_for_user(
        &self,
        path: &Path,
        mount: &Path,
        uid: u32,
    ) -> Result<Option<UserQuotaUsage>> {
        let row = match (self.table.owner(mount), self.table.owner(path)) {
            (None, None) => return self.inner.tmpfs_quota_for_user(path, mount, uid),
            (Some(row), Some(target))
                if row.path == mount
                    && target.path == row.path
                    && row.fs_type == "tmpfs"
                    && !row.readonly =>
            {
                row
            }
            _ => {
                return Err(SbhError::FsStats {
                    path: path.to_owned(),
                    details: "target no longer belongs to the selected writable tmpfs".to_owned(),
                });
            }
        };
        if !row.has_user_quotas() {
            return Ok(None);
        }
        if let Some(usage) = row.user_quotas.iter().find(|usage| usage.uid == uid) {
            return Ok(Some(usage.clone()));
        }
        if !row.quota_issues.is_empty() {
            return Err(SbhError::FsStats {
                path: mount.to_owned(),
                details: row.quota_issues.join("; "),
            });
        }
        Ok(None)
    }

    fn local_time_machine_snapshots(&self, mount: &Path) -> Result<Vec<LocalSnapshotInfo>> {
        self.inner.local_time_machine_snapshots(mount)
    }

    fn memory_pressure(&self) -> Result<MemoryPressure> {
        let mut seen = self.inner.memory_pressure()?;
        seen.level = self.table.memory_level.unwrap_or(seen.level);
        Ok(seen)
    }

    fn full_disk_access_status(&self) -> Result<FullDiskAccessStatus> {
        self.inner.full_disk_access_status()
    }

    fn subscribe_memory_pressure(
        &self,
        callback: MemoryPressureCallback,
    ) -> Result<SubscriptionHandle> {
        let injected = self.table.memory_level;
        self.inner
            .subscribe_memory_pressure(Box::new(move |mut seen| {
                seen.level = injected.unwrap_or(seen.level);
                callback(seen);
            }))
    }

    fn process_list(&self) -> Result<Vec<ProcessInfo>> {
        self.inner.process_list()
    }

    fn process_list_without_command_lines(&self) -> Result<Vec<ProcessInfo>> {
        self.inner.process_list_without_command_lines()
    }

    fn process_list_brief(&self) -> Result<Vec<ProcessInfo>> {
        self.inner.process_list_brief()
    }

    fn process_ids(&self, deadline: Instant) -> Result<Vec<i32>> {
        self.inner.process_ids(deadline)
    }

    fn process_io_snapshot(&self, pid: i32, deadline: Instant) -> Result<ProcessIoSnapshot> {
        self.inner.process_io_snapshot(pid, deadline)
    }

    fn process_io(&self, pid: i32) -> Result<ProcessIo> {
        self.inner.process_io(pid)
    }

    fn deleted_open_files(
        &self,
        deadline: Instant,
        limits: DeletedOpenFilesLimits,
    ) -> Result<DeletedOpenFilesReport> {
        self.inner.deleted_open_files(deadline, limits)
    }

    fn open_files_under(&self, path: &Path) -> Result<OpenFilesResult> {
        self.inner.open_files_under(path)
    }

    fn build_directories_in_use(&self) -> Vec<(i32, std::path::PathBuf)> {
        self.inner.build_directories_in_use()
    }

    fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
        self.inner.build_directories_in_use_checked()
    }

    fn executables_under(&self, path: &Path) -> Result<ExecutablesResult> {
        self.inner.executables_under(path)
    }

    fn mmap_regions_under(&self, path: &Path) -> Result<Vec<MappedRegion>> {
        self.inner.mmap_regions_under(path)
    }

    fn mmap_regions_under_fresh(&self, path: &Path) -> Result<Vec<MappedRegion>> {
        self.inner.mmap_regions_under_fresh(path)
    }

    fn mmap_regions_under_roots_fresh(&self, roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
        self.inner.mmap_regions_under_roots_fresh(roots)
    }

    fn mmap_regions_under_roots(&self, roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
        self.inner.mmap_regions_under_roots(roots)
    }

    fn open_files_under_roots(&self, roots: &[std::path::PathBuf]) -> Result<OpenFilesResult> {
        self.inner.open_files_under_roots(roots)
    }

    fn executables_under_roots(&self, roots: &[std::path::PathBuf]) -> Result<ExecutablesResult> {
        self.inner.executables_under_roots(roots)
    }

    fn self_stats(&self) -> Result<SelfStats> {
        self.inner.self_stats()
    }

    fn preallocate_file(&self, path: &Path, size: u64) -> Result<()> {
        self.inner.preallocate_file(path, size)
    }

    fn preallocate_open_file(&self, file: &std::fs::File, path: &Path, size: u64) -> Result<()> {
        self.inner.preallocate_open_file(file, path, size)
    }

    fn file_block_count(&self, path: &Path) -> Result<u64> {
        self.inner.file_block_count(path)
    }

    fn user_home(&self) -> PathBuf {
        self.inner.user_home()
    }

    fn temp_dirs(&self) -> Vec<PathBuf> {
        self.inner.temp_dirs()
    }

    fn cache_roots(&self) -> Vec<PathBuf> {
        self.inner.cache_roots()
    }

    fn sacred_paths(&self) -> Vec<SacredPath> {
        self.inner.sacred_paths()
    }

    fn service_kind(&self) -> ServiceKind {
        self.inner.service_kind()
    }

    fn writeback_state(&self) -> Result<WritebackState> {
        self.inner.writeback_state()
    }

    fn block_device_for(&self, path: &Path) -> Result<BlockDeviceInfo> {
        self.inner.block_device_for(path)
    }

    fn apply_writeback_runtime(&self, dirty_bytes: u64, dirty_background_bytes: u64) -> Result<()> {
        self.inner
            .apply_writeback_runtime(dirty_bytes, dirty_background_bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{InjectedFsTable, TestOverlayPlatform, refuse_under_service_manager};
    use crate::core::errors::Result;
    use crate::platform::pal::{
        FsStats, InodeStats, MemoryInfo, MockPlatform, MountPoint, Platform, PlatformPaths,
        ServiceManager,
    };
    use crate::platform::types::{
        MemoryPressure, MemoryPressureCallback, MemoryPressureLevel, SubscriptionHandle,
    };
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    const TABLE: &str = r#"{"mounts":[
        {"path":"/injected","total":1000000,"free":120000,"fs_type":"btrfs"},
        {"path":"/injected/deep","total":50000,"free":40000,"ram_backed":true,
         "series":[{"after_secs":0,"free":30000},{"after_secs":3600,"free":1000}]}
    ]}"#;

    #[test]
    fn table_parses_and_rejects_impossible_readings() {
        let table = InjectedFsTable::parse(TABLE).unwrap();
        assert_eq!(table.mounts.len(), 2);
        assert_eq!(table.mounts[0].fs_type, "btrfs");
        assert!(table.mounts[1].ram_backed);
        assert!(
            InjectedFsTable::parse(r#"{"mounts":[{"path":"rel","total":10,"free":1}]}"#).is_err()
        );
        assert!(
            InjectedFsTable::parse(r#"{"mounts":[{"path":"/x","total":10,"free":11}]}"#).is_err()
        );
        assert!(
            InjectedFsTable::parse(r#"{"mounts":[{"path":"/x","total":0,"free":0}]}"#).is_err()
        );
        assert!(InjectedFsTable::parse("not json").is_err());
        assert!(
            InjectedFsTable::parse(
                r#"{"mounts":[{"path":"/x","total":10,"free":5,"inodes":{"total":20,"free":2,"available":3}}]}"#
            )
            .is_err()
        );
    }

    /// bd-xlwu: a scenario sees its own memory level, at the start and from the
    /// host's running watcher. Without one it sees the host's.
    #[test]
    fn an_injected_memory_level_replaces_every_reading_of_the_host() {
        /// Short of memory, with a watcher that reports at once; a Mac's own
        /// reports changes only.
        struct WarnHost(MockPlatform);

        impl Platform for WarnHost {
            fn fs_stats(&self, path: &Path) -> Result<FsStats> {
                self.0.fs_stats(path)
            }
            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                self.0.mount_points()
            }
            fn is_ram_backed(&self, path: &Path) -> Result<bool> {
                self.0.is_ram_backed(path)
            }
            fn default_paths(&self) -> PlatformPaths {
                self.0.default_paths()
            }
            fn memory_info(&self) -> Result<MemoryInfo> {
                self.0.memory_info()
            }
            fn service_manager(&self) -> Box<dyn ServiceManager> {
                self.0.service_manager()
            }
            fn memory_pressure(&self) -> Result<MemoryPressure> {
                self.0.memory_pressure()
            }
            fn subscribe_memory_pressure(
                &self,
                callback: MemoryPressureCallback,
            ) -> Result<SubscriptionHandle> {
                callback(self.memory_pressure()?);
                self.0.subscribe_memory_pressure(callback)
            }
        }

        let mut host = MockPlatform::healthy().memory_pressure().unwrap();
        host.level = MemoryPressureLevel::Warn;
        for (table, level) in [
            (r#"{"memory_level":"Normal"}"#, MemoryPressureLevel::Normal),
            (
                r#"{"memory_level":"Critical"}"#,
                MemoryPressureLevel::Critical,
            ),
            (TABLE, MemoryPressureLevel::Warn),
        ] {
            let inner = WarnHost(MockPlatform::healthy().with_memory_pressure(host.clone()));
            let overlay =
                TestOverlayPlatform::new(Arc::new(inner), InjectedFsTable::parse(table).unwrap());
            let mut expected = host.clone();
            expected.level = level;
            assert_eq!(overlay.memory_pressure().unwrap(), expected);

            let (tx, rx) = std::sync::mpsc::channel();
            overlay
                .subscribe_memory_pressure(Box::new(move |seen| tx.send(seen).unwrap()))
                .unwrap();
            assert_eq!(rx.try_recv(), Ok(expected));
        }
    }

    #[test]
    fn inode_overlay_never_pairs_injected_capacity_with_host_accounting() {
        let native = InodeStats::new(1000, 200, 100).unwrap();
        let inner =
            MockPlatform::healthy().with_inode_stats(HashMap::from([(PathBuf::from("/"), native)]));
        let overlay = TestOverlayPlatform::new(
            Arc::new(inner),
            InjectedFsTable::parse(
                r#"{"mounts":[
                    {"path":"/injected","total":1000,"free":900},
                    {"path":"/injected/finite","total":1000,"free":900,
                     "inodes":{"total":100,"free":4,"available":1}}
                ]}"#,
            )
            .unwrap(),
        );
        assert_eq!(overlay.inode_stats(Path::new("/injected/x")).unwrap(), None);
        assert_eq!(
            overlay
                .inode_stats(Path::new("/injected/finite/x"))
                .unwrap(),
            InodeStats::new(100, 4, 1)
        );
        assert_eq!(
            overlay.inode_stats(Path::new("/native")).unwrap(),
            Some(native)
        );
    }

    #[test]
    fn overlay_answers_from_the_longest_injected_prefix_and_delegates_the_rest() {
        let table = InjectedFsTable::parse(TABLE).unwrap();
        let overlay = TestOverlayPlatform::new(Arc::new(MockPlatform::healthy()), table);

        let outer = overlay.fs_stats(Path::new("/injected/projects/x")).unwrap();
        assert_eq!(outer.total_bytes, 1_000_000);
        assert_eq!(outer.available_bytes, 120_000);
        assert_eq!(outer.mount_point, PathBuf::from("/injected"));
        assert_eq!(outer.fs_type, "btrfs");

        // The deeper mount wins for its subtree and its series starts at 0 s.
        let deep = overlay.fs_stats(Path::new("/injected/deep/file")).unwrap();
        assert_eq!(deep.mount_point, PathBuf::from("/injected/deep"));
        assert_eq!(deep.available_bytes, 30_000);
        assert!(
            overlay
                .is_ram_backed(Path::new("/injected/deep/x"))
                .unwrap()
        );
        assert!(!overlay.is_ram_backed(Path::new("/injected/x")).unwrap());

        // Paths outside the table come from the real platform (the mock's `/`).
        let real = overlay.fs_stats(Path::new("/var/tmp")).unwrap();
        assert_eq!(real.mount_point, PathBuf::from("/"));

        let mounts = overlay.mount_points().unwrap();
        assert!(mounts.iter().any(|m| m.path == Path::new("/")));
        assert!(mounts.iter().any(|m| m.path == Path::new("/injected")));
        assert!(
            mounts
                .iter()
                .any(|m| m.path == Path::new("/injected/deep") && m.is_ram_backed)
        );
        assert_eq!(
            overlay
                .capacity(Path::new("/injected"))
                .unwrap()
                .total_bytes,
            1_000_000
        );
        assert_eq!(overlay.name(), MockPlatform::healthy().name());
    }

    /// bd-du48: a real mount under an injected one is not listed, so the
    /// collector binds the path to the injected mount and reads it without
    /// rediscovering the topology. Before, the real `/injected/real` was
    /// listed, its reading named `/injected`, and every collection failed
    /// the ownership check and dropped the topology.
    #[test]
    fn real_mounts_under_an_injected_mount_are_shadowed() {
        use crate::monitor::fs_stats::FsStatsCollector;
        use crate::platform::pal::{FsStats, MemoryInfo, MountPoint, PlatformPaths};
        use std::collections::HashMap;
        use std::time::Duration;

        let real = |path: &str| MountPoint {
            path: PathBuf::from(path),
            device: format!("dev{path}"),
            fs_type: "realfs".to_string(),
            is_ram_backed: false,
        };
        let stats = |path: &str| FsStats {
            total_bytes: 9_000,
            free_bytes: 9_000,
            available_bytes: 9_000,
            fs_type: "realfs".to_string(),
            mount_point: PathBuf::from(path),
            is_readonly: false,
        };
        let mounts = ["/", "/injected/real", "/other"];
        let inner = MockPlatform::new(
            mounts.iter().map(|path| real(path)).collect(),
            mounts
                .iter()
                .map(|path| (PathBuf::from(path), stats(path)))
                .collect::<HashMap<_, _>>(),
            MemoryInfo {
                total_bytes: 1 << 30,
                available_bytes: 1 << 29,
                swap_total_bytes: 0,
                swap_free_bytes: 0,
            },
            PlatformPaths::default(),
        );
        let overlay =
            TestOverlayPlatform::new(Arc::new(inner), InjectedFsTable::parse(TABLE).unwrap());

        let listed: Vec<PathBuf> = overlay
            .mount_points()
            .unwrap()
            .into_iter()
            .map(|mount| mount.path)
            .collect();
        assert!(listed.contains(&PathBuf::from("/other")), "{listed:?}");
        assert!(listed.contains(&PathBuf::from("/injected")), "{listed:?}");
        assert!(
            !listed.contains(&PathBuf::from("/injected/real")),
            "{listed:?}"
        );

        let collector = FsStatsCollector::new(Arc::new(overlay), Duration::from_secs(60));
        let reading = collector
            .collect(Path::new("/injected/real/file"))
            .expect("the injected mount answers for the shadowed real one");
        assert_eq!(reading.mount_point, PathBuf::from("/injected"));
        assert_eq!(reading.available_bytes, 120_000);
        assert_eq!(
            collector
                .collect(Path::new("/other/x"))
                .unwrap()
                .available_bytes,
            9_000
        );
    }

    #[test]
    fn series_steps_free_space_over_time() {
        let table = InjectedFsTable::parse(TABLE).unwrap();
        let mount = &table.mounts[1];
        assert_eq!(mount.free_at(0), 30_000);
        assert_eq!(mount.free_at(3599), 30_000);
        assert_eq!(mount.free_at(3600), 1_000);
        assert_eq!(
            table.mounts[0].free_at(10_000),
            120_000,
            "no series keeps the base reading"
        );
    }

    #[test]
    fn service_manager_refusal_only_applies_in_test_mode() {
        // Not in test mode: never refuses, whatever else is set.
        assert!(refuse_under_service_manager().is_ok());
    }

    #[test]
    fn descriptor_preallocation_delegates_failure_without_touching_the_file() {
        use crate::platform::types::PalError;
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ballast");
        std::fs::write(&path, b"preserve").unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let inner = MockPlatform::healthy().with_preallocate_failure(
            &path,
            PalError::method_failed("mock", "preallocate_file", "ENOSPC"),
        );
        let overlay = TestOverlayPlatform::new(Arc::new(inner), InjectedFsTable::default());
        let error = overlay
            .preallocate_open_file(&file, &path, 8192)
            .unwrap_err();
        assert!(error.to_string().contains("ENOSPC"));
        assert_eq!(std::fs::read(path).unwrap(), b"preserve");
    }

    mod reference_delegation {
        use super::*;
        use crate::core::errors::Result;
        use crate::platform::pal::{
            FsStats, MemoryInfo, MountPoint, PlatformPaths, ServiceManager,
        };
        use crate::platform::types::{
            ExecutablesResult, MappedRegion, OpenFile, OpenFileKind, OpenFileMode, OpenFilesResult,
            PalError, ProcessInfo,
        };
        use std::sync::Mutex;

        #[derive(Default)]
        struct StrictReferences {
            calls: Mutex<Vec<&'static str>>,
        }

        impl StrictReferences {
            fn record(&self, name: &'static str) {
                self.calls.lock().unwrap().push(name);
            }

            fn batch(&self, name: &'static str, roots: &[PathBuf]) {
                assert_eq!(roots, &[PathBuf::from("/one"), PathBuf::from("/two")]);
                self.record(name);
            }
        }

        impl Platform for StrictReferences {
            fn fs_stats(&self, path: &Path) -> Result<FsStats> {
                MockPlatform::healthy().fs_stats(path)
            }
            fn mount_points(&self) -> Result<Vec<MountPoint>> {
                Ok(Vec::new())
            }
            fn is_ram_backed(&self, _: &Path) -> Result<bool> {
                Ok(false)
            }
            fn default_paths(&self) -> PlatformPaths {
                PlatformPaths::default()
            }
            fn memory_info(&self) -> Result<MemoryInfo> {
                MockPlatform::healthy().memory_info()
            }
            fn service_manager(&self) -> Box<dyn ServiceManager> {
                panic!("process evidence must not control services")
            }
            fn process_list(&self) -> Result<Vec<ProcessInfo>> {
                panic!("no-argv queries must not fall back to command-line reads")
            }
            fn process_list_without_command_lines(&self) -> Result<Vec<ProcessInfo>> {
                self.record("processes");
                Ok(Vec::new())
            }
            fn build_directories_in_use(&self) -> Vec<(i32, PathBuf)> {
                panic!("checked evidence must not pass through a positive-only API")
            }
            fn build_directories_in_use_checked(&self) -> (Vec<(i32, PathBuf)>, bool) {
                self.record("builds");
                (vec![(42, PathBuf::from("/active"))], false)
            }
            fn open_files_under(&self, _: &Path) -> Result<OpenFilesResult> {
                panic!("batch descriptor scope must not be split into per-root queries")
            }
            fn open_files_under_roots(&self, roots: &[PathBuf]) -> Result<OpenFilesResult> {
                self.batch("files", roots);
                Ok(OpenFilesResult {
                    files: vec![OpenFile {
                        pid: 42,
                        path: PathBuf::from("/one/active"),
                        fd: Some(7),
                        kind: OpenFileKind::Regular,
                        mode: OpenFileMode::Read,
                    }],
                    complete: false,
                    incomplete_reason: Some("unreadable peer process".to_owned()),
                })
            }
            fn executables_under(&self, _: &Path) -> Result<ExecutablesResult> {
                panic!("batch executable scope must not be split")
            }
            fn executables_under_roots(&self, roots: &[PathBuf]) -> Result<ExecutablesResult> {
                self.batch("executables", roots);
                Ok(ExecutablesResult::incomplete(Vec::new()))
            }
            fn mmap_regions_under(&self, _: &Path) -> Result<Vec<MappedRegion>> {
                panic!("batch mapping scope must not be split")
            }
            fn mmap_regions_under_fresh(&self, path: &Path) -> Result<Vec<MappedRegion>> {
                assert_eq!(path, Path::new("/one/active"));
                self.record("fresh_mappings");
                Err(PalError::method_failed(
                    "fixture",
                    "mmap_regions_under_fresh",
                    "fresh mapped metadata refused",
                )
                .into())
            }
            fn mmap_regions_under_roots(&self, roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
                self.batch("mappings", roots);
                Err(PalError::method_failed(
                    "fixture",
                    "mmap_regions_under_roots",
                    "mapped metadata refused",
                )
                .into())
            }
        }

        #[test]
        fn checked_build_observation_keeps_partial_positives_and_coverage() {
            let inner = Arc::new(StrictReferences::default());
            let overlay = TestOverlayPlatform::new(inner.clone(), InjectedFsTable::default());
            let (directories, complete) = overlay.build_directories_in_use_checked();
            assert!(!complete);
            assert_eq!(directories, vec![(42, PathBuf::from("/active"))]);
            assert_eq!(*inner.calls.lock().unwrap(), vec!["builds"]);
        }

        #[test]
        fn fresh_mapping_queries_preserve_freshness_and_errors_through_overlays() {
            let inner = Arc::new(StrictReferences::default());
            let first = Arc::new(TestOverlayPlatform::new(
                inner.clone(),
                InjectedFsTable::default(),
            ));
            let outer = TestOverlayPlatform::new(first, InjectedFsTable::default());
            let error = outer
                .mmap_regions_under_fresh(Path::new("/one/active"))
                .unwrap_err();
            assert!(error.to_string().contains("fresh mapped metadata refused"));
            assert_eq!(*inner.calls.lock().unwrap(), vec!["fresh_mappings"]);
        }

        #[test]
        fn batch_results_keep_partial_references_errors_and_one_shared_query() {
            let inner = Arc::new(StrictReferences::default());
            let overlay = TestOverlayPlatform::new(inner.clone(), InjectedFsTable::default());
            let roots = vec![PathBuf::from("/one"), PathBuf::from("/two")];
            let files = overlay.open_files_under_roots(&roots).unwrap();
            assert!(!files.complete);
            assert_eq!(
                files.incomplete_reason.as_deref(),
                Some("unreadable peer process")
            );
            assert_eq!(files.files.len(), 1);
            assert_eq!(files.files[0].path, PathBuf::from("/one/active"));
            assert_eq!(files.files[0].pid, 42);
            assert_eq!(files.files[0].fd, Some(7));
            let executables = overlay.executables_under_roots(&roots).unwrap();
            assert!(!executables.complete);
            assert!(executables.processes.is_empty());
            let error = overlay.mmap_regions_under_roots(&roots).unwrap_err();
            assert!(error.to_string().contains("mapped metadata refused"));
            assert_eq!(
                *inner.calls.lock().unwrap(),
                vec!["files", "executables", "mappings"]
            );
        }

        #[test]
        fn nested_overlays_do_not_reintroduce_argv_reads_or_complete_verdicts() {
            let inner = Arc::new(StrictReferences::default());
            let first = Arc::new(TestOverlayPlatform::new(
                inner.clone(),
                InjectedFsTable::default(),
            ));
            let outer = TestOverlayPlatform::new(first, InjectedFsTable::default());
            assert!(
                outer
                    .process_list_without_command_lines()
                    .unwrap()
                    .is_empty()
            );
            let (directories, complete) = outer.build_directories_in_use_checked();
            assert!(!complete);
            assert_eq!(directories, vec![(42, PathBuf::from("/active"))]);
            assert_eq!(*inner.calls.lock().unwrap(), vec!["processes", "builds"]);
        }
    }
}
