//! Ballast file manager: create/verify/reclaim pre-allocated sacrificial space files.
//!
//! Ballast files are named `SBH_BALLAST_FILE_NNNNN.dat` and contain a 4096-byte
//! JSON header followed by reserved data blocks. On platforms with native
//! preallocation, provisioning uses the PAL through an exclusively owned file
//! descriptor; on CoW filesystems, random data is written in 4 MB chunks.
//!
//! Access to the ballast directory is serialized via `flock()` on a lockfile so
//! concurrent daemon + CLI operations don't race.

#![allow(missing_docs)]
#![allow(clippy::cast_precision_loss)]
#![allow(clippy::cast_possible_truncation)]

use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::core::config::BallastConfig;
use crate::core::errors::{Result, SbhError};
use crate::monitor::pid::PressureLevel;
use crate::platform::pal::{FsStats, Platform};

mod admission;
mod creation;
mod emergency;
mod observation;
mod repair;

struct ProvisionLock {
    #[cfg(unix)]
    directory: File,
    #[cfg(unix)]
    lock: nix::fcntl::Flock<File>,
}

// ──────────────────── constants ────────────────────

pub const HEADER_SIZE: usize = 4096;
pub const MAGIC: &str = "SBH_BALLAST_v1";
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MB write chunks
pub const FSYNC_EVERY_BYTES: u64 = 64 * 1024 * 1024; // fsync every 64 MB
/// Provisioning floor used until a caller derives one from config.
///
/// A ballast file is created only if the volume stays at or above this much
/// free space after it. The daemon and CLI replace this with
/// `Config::ballast_provision_floor`, which follows the pressure thresholds.
pub const DEFAULT_PROVISION_FLOOR_PCT: f64 = 20.0;

/// How much of a volume must stay free after each ballast file is created.
///
/// `Thresholds` derives the floor from the pressure thresholds in force on the
/// volume being provisioned, so the absolute floors (`pressure.*_min_free_bytes`)
/// lower it on a large volume exactly as they lower that volume's pressure
/// levels. A single percentage for every volume left a 2 TB disk that the byte
/// floors held at Green without a reserve: each file was refused below the
/// percentage Orange threshold, roughly 100 GB free.
///
/// It also keeps every new file out of the first level at which the daemon
/// releases ballast (#38). A floor at the Orange threshold let a refill on a
/// Yellow volume end in Orange, where the default behavior matrix releases
/// ballast, so the files were released again seconds after they were written.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProvisionFloor {
    /// The same percentage on every volume.
    Fixed(f64),
    /// Derived from `[green, yellow, orange, red]` percentages and their
    /// absolute byte floors (0 = off), as each volume sees them.
    ///
    /// The floor is the threshold that keeps the volume out of
    /// `release_level` plus `margin_pct` points (the level hysteresis), and
    /// never lower than the Orange threshold or two points above Red. With
    /// `release_level = None` (no level releases ballast) only that lower
    /// bound applies.
    Thresholds {
        /// `[green, yellow, orange, red]` minimum free percentages.
        pct: [f64; 4],
        /// The matching absolute floors in bytes (0 = off).
        bytes: [u64; 4],
        /// The least severe level whose behavior releases ballast.
        release_level: Option<PressureLevel>,
        /// Points of free space kept above the threshold of `release_level`.
        margin_pct: f64,
    },
}

impl ProvisionFloor {
    /// The floor, in percent free, on a volume of `total_bytes`. An unusable
    /// rule yields 100%, which admits nothing.
    #[must_use]
    pub fn pct_on(&self, total_bytes: u64) -> f64 {
        let pct = match *self {
            Self::Fixed(pct) => pct,
            Self::Thresholds {
                pct,
                bytes,
                release_level,
                margin_pct,
            } => {
                let [green, yellow, orange, red] =
                    crate::core::config::floored_free_pct_thresholds(pct, bytes, total_bytes);
                let headroom = orange.max(red + 2.0);
                // A volume at or above this much free space is not in the
                // release level: a file that leaves it there cannot be what
                // makes the daemon release the pool.
                let outside_release = match release_level {
                    None => None,
                    // No floor keeps a volume out of Green; staying at Green
                    // is the most a floor can do for a matrix that releases
                    // there.
                    Some(PressureLevel::Green | PressureLevel::Yellow) => Some(green),
                    Some(PressureLevel::Orange) => Some(yellow),
                    Some(PressureLevel::Red) => Some(orange),
                    Some(PressureLevel::Critical) => Some(red),
                };
                match outside_release {
                    None => headroom,
                    // `f64::max` ignores a NaN operand, so an unusable margin
                    // or threshold is turned into NaN explicitly; it becomes
                    // the 100% floor below (admit nothing).
                    Some(threshold) if margin_pct >= 0.0 && !headroom.is_nan() => {
                        let keep_out = threshold + margin_pct;
                        if keep_out.is_nan() {
                            f64::NAN
                        } else {
                            keep_out.max(headroom)
                        }
                    }
                    Some(_) => f64::NAN,
                }
            }
        };
        if pct.is_finite() {
            pct.clamp(0.0, 100.0)
        } else {
            100.0
        }
    }
}

/// Read-only explanation of whether one configured file fits above the floor.
///
/// This is observation, never allocation authority. The provisioner always
/// takes another live capacity reading before it writes a file or a chunk.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BallastHeadroom {
    /// Capacity of the filesystem used to derive its pressure floor.
    pub total_bytes: u64,
    /// Space available to this process at the time of observation.
    pub available_bytes: u64,
    /// Allocation cost of one configured ballast file.
    pub file_size_bytes: u64,
    /// Free percentage which must remain after the allocation.
    pub floor_pct: f64,
    /// Free percentage after subtracting one file, saturating at zero.
    pub free_pct_after: f64,
    /// Whether the exact per-file admission arithmetic permits this file.
    pub can_allocate: bool,
}

impl BallastHeadroom {
    /// Explain headroom using the same integer-rounded predicate as allocation.
    /// Unknown/invalid capacity and a read-only filesystem are errors, not a
    /// measured floor refusal. In particular, being above `floor_pct` before
    /// the write does not prove that another whole file fits.
    pub fn evaluate(
        stats: &FsStats,
        file_size_bytes: u64,
        floor: ProvisionFloor,
    ) -> std::result::Result<Self, &'static str> {
        let floor_pct = floor.pct_on(stats.total_bytes);
        let outcome = admission::evaluate(stats, file_size_bytes, floor_pct, None)?;
        let (can_allocate, free_pct_after) = match outcome {
            Admission::Admit { free_pct_after, .. } => {
                (true, free_pct_after.unwrap_or_else(|| stats.free_pct()))
            }
            Admission::Refuse { free_pct_after, .. } => (false, free_pct_after),
        };
        Ok(Self {
            total_bytes: stats.total_bytes,
            available_bytes: stats.available_bytes,
            file_size_bytes,
            floor_pct,
            free_pct_after,
            can_allocate,
        })
    }
}

// ──────────────────── header ────────────────────

/// JSON metadata stored in the first 4096 bytes of each ballast file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BallastHeader {
    pub magic: String,
    pub file_index: u32,
    pub created_at: String,
    pub file_size: u64,
    pub purpose: String,
}

impl BallastHeader {
    fn new(index: u32, size: u64) -> Self {
        let now = chrono::Utc::now();
        Self {
            magic: MAGIC.to_string(),
            file_index: index,
            created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            file_size: size,
            purpose: "Storage ballast for emergency space recovery".to_string(),
        }
    }

    fn validate(&self) -> bool {
        self.magic == MAGIC
    }
}

// ──────────────────── ballast file info ────────────────────

/// Tracked metadata about a single ballast file.
#[derive(Debug, Clone)]
pub struct BallastFile {
    pub path: PathBuf,
    pub index: u32,
    pub size: u64,
    pub created_at: String,
    pub integrity_ok: bool,
}

// ──────────────────── reports ────────────────────

/// Result of a provision or replenish operation.
#[derive(Debug, Clone)]
pub struct ProvisionReport {
    pub files_created: usize,
    pub files_skipped: usize,
    pub total_bytes: u64,
    pub errors: Vec<String>,
    /// Files not created because creating them would have taken the volume
    /// below the provisioning floor. Not an error: the reserve is partial by
    /// plan and grows on later replenish passes as space frees.
    pub skipped_for_floor: usize,
    /// The floor (percent free) the admission decision used.
    pub floor_pct: f64,
    /// Free percent observed at the last admission decision (after the last
    /// created file, or at the refusal).
    pub free_pct_after: Option<f64>,
    /// Files created this pass with their on-disk sizes, for the activity
    /// log.
    pub created: Vec<(PathBuf, u64)>,
}

/// Result of a verify operation.
#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub files_checked: usize,
    pub files_ok: usize,
    pub files_corrupted: usize,
    pub files_missing: usize,
    pub details: Vec<String>,
}

/// Result of a release operation.
#[derive(Debug, Clone)]
pub struct ReleaseReport {
    pub files_released: usize,
    pub bytes_freed: u64,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    /// Files removed with the sizes they had, for the activity log.
    pub released: Vec<(PathBuf, u64)>,
}

// ──────────────────── health ────────────────────

/// Machine-readable health of a ballast pool: how much of the configured
/// emergency reserve is actually releasable right now (#16).
///
/// The distinction matters operationally: configured totals describe intent,
/// while releasable bytes describe the reserve that actually exists on disk.
/// A dashboard that reads only configured totals can believe a full reserve
/// exists after every file has been released or lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BallastHealth {
    /// No reserve is configured (`file_count == 0` or `file_size_bytes == 0`).
    Unconfigured,
    /// The full configured reserve is present and releasable.
    Ok,
    /// Some reserve is releasable, but less than configured
    /// (released, missing, or truncated files).
    Degraded,
    /// A reserve is configured but zero bytes are releasable — the emergency
    /// reserve does not exist precisely when it may be needed. Surfaces
    /// loudly in `status`, `check`, and `doctor`.
    Empty,
    /// The pool could not be read, so its true state is unknown. Raised when
    /// `stat` fails for a reason other than "not found" — most often because
    /// an unprivileged caller cannot traverse a root-owned ballast directory
    /// (`/root/...` is mode 700). Reporting `Empty` here would be a lie in the
    /// most dangerous direction: it tells an operator their emergency reserve
    /// is gone when the daemon can still see and release every file.
    Indeterminate,
}

impl BallastHealth {
    /// Evaluate pool health from the configured pool size and the bytes that
    /// releasing every inventoried file would actually free.
    ///
    /// Integrity-corrupt configured slots still count toward `releasable_bytes`:
    /// deleting them frees their on-disk bytes regardless of header state.
    /// Surplus files outside the configured slots require a valid header before
    /// inventory may treat them as ballast at all.
    #[must_use]
    pub fn evaluate(configured_pool_bytes: u64, releasable_bytes: u64) -> Self {
        if configured_pool_bytes == 0 {
            Self::Unconfigured
        } else if releasable_bytes == 0 {
            Self::Empty
        } else if releasable_bytes < configured_pool_bytes {
            Self::Degraded
        } else {
            Self::Ok
        }
    }

    /// Stable machine-readable label for JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::Ok => "ok",
            Self::Degraded => "degraded",
            Self::Empty => "empty",
            Self::Indeterminate => "indeterminate",
        }
    }
}

impl std::fmt::Display for BallastHealth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Read-only snapshot of a ballast pool's actual availability (#16).
///
/// Like [`BallastManager::new`], observing never creates the pool directory and
/// never prunes orphans, so it is safe to call from read-only surfaces (`sbh
/// status`, `sbh check`, `sbh doctor`) even on a full or read-only filesystem.
#[derive(Debug, Clone)]
pub struct BallastAvailability {
    /// Configured number of ballast files.
    pub configured_count: usize,
    /// Configured size of each ballast file in bytes.
    pub configured_file_size_bytes: u64,
    /// Configured total pool size (`count × size`, saturating).
    pub configured_pool_bytes: u64,
    /// Independently releasable regular ballast files currently present.
    /// On Unix this includes verified surplus beyond the configured slots.
    pub available_count: usize,
    /// Configured slots confirmed absent or unusable by managed release.
    ///
    /// Includes links, non-regular files and foreign-device slots. Files that
    /// could not be inspected are counted in `unreadable_count` instead, so a
    /// permission failure is never reported as a missing reserve. Surplus does
    /// not erase a missing configured slot from this count.
    pub missing_count: usize,
    /// Configured or surplus files whose state could not be determined because
    /// inspection failed (permission denied, I/O error, concurrent replacement).
    /// At least one is recorded when directory enumeration fails and the exact
    /// number is unknown. Non-zero means this snapshot is not authoritative.
    pub unreadable_count: usize,
    /// Conservative allocation estimate, capped by logical length. Snapshots
    /// may retain blocks after unlink; this is not a guaranteed free-space delta.
    pub releasable_bytes: u64,
    /// Overall pool health derived from the fields above.
    pub health: BallastHealth,
}

impl BallastAvailability {
    /// Observe the pool at `ballast_dir` without mutating anything.
    #[must_use]
    pub fn observe(ballast_dir: &Path, config: &BallastConfig) -> Self {
        observation::observe(ballast_dir, config)
    }

    /// Whether configured slots and surplus discovery were successfully
    /// inspected. Callers should avoid asserting that the reserve is gone when
    /// this is `false`; unknown surplus is not proof of an empty pool.
    #[must_use]
    pub const fn is_authoritative(&self) -> bool {
        self.unreadable_count == 0
    }
}

/// Canonical ballast file name for a 1-based index.
fn ballast_file_name(index: u32) -> String {
    format!("SBH_BALLAST_FILE_{index:05}.dat")
}

/// sbh ballast files in a stranded pool dir, highest index first, with sizes.
///
/// A stranded pool is one the daemon no longer manages: the
/// `<mount>/.sbh/ballast` default left behind when `ballast_dir` was
/// configured elsewhere, or the pool of a bind-mount entry folded into
/// another. Only files named `SBH_BALLAST_FILE_*.dat` whose header carries
/// [`MAGIC`] count, so nothing sbh did not create is ever listed. Read-only.
#[must_use]
pub fn stranded_ballast_files(dir: &Path) -> Vec<(PathBuf, u64)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<(u32, PathBuf, u64)> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let index: u32 = name
                .to_str()?
                .strip_prefix("SBH_BALLAST_FILE_")?
                .strip_suffix(".dat")?
                .parse()
                .ok()?;
            let meta = entry.metadata().ok()?;
            if !meta.is_file() || !has_ballast_magic(&entry.path()) {
                return None;
            }
            Some((index, entry.path(), meta.len()))
        })
        .collect();
    files.sort_by_key(|file| std::cmp::Reverse(file.0));
    files
        .into_iter()
        .map(|(_, path, size)| (path, size))
        .collect()
}

/// Whether `path` starts with an sbh ballast header.
fn has_ballast_magic(path: &Path) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut header = vec![0u8; HEADER_SIZE];
    if file.read_exact(&mut header).is_err() {
        return false;
    }
    let end = header.iter().position(|&b| b == 0).unwrap_or(HEADER_SIZE);
    std::str::from_utf8(&header[..end])
        .ok()
        .and_then(|text| serde_json::from_str::<BallastHeader>(text).ok())
        .is_some_and(|parsed| parsed.validate())
}

/// Ballast files in `dir` whose index is outside `1..=file_count`: leftovers
/// of a larger pool, or files sbh did not create. Read-only.
#[must_use]
pub fn orphan_ballast_files(dir: &Path, file_count: usize) -> Vec<PathBuf> {
    const PREFIX: &str = "SBH_BALLAST_FILE_";
    const SUFFIX: &str = ".dat";
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut orphans: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .filter(|path| {
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                return false;
            };
            if !name.starts_with(PREFIX)
                || !Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dat"))
                || name.len() <= PREFIX.len() + SUFFIX.len()
            {
                return false;
            }
            let index = &name[PREFIX.len()..name.len() - SUFFIX.len()];
            index
                .parse::<u32>()
                .is_ok_and(|index| index == 0 || index as usize > file_count)
        })
        .collect();
    orphans.sort();
    orphans
}

// ──────────────────── manager ────────────────────

/// Manages the lifecycle of ballast files: creation, verification, release, replenishment.
pub struct BallastManager {
    ballast_dir: PathBuf,
    config: BallastConfig,
    inventory: Vec<BallastFile>,
    platform: Arc<dyn Platform>,
    /// When true, skip platform preallocation and always write random data.
    /// Set for CoW filesystems (btrfs, zfs) where zero-allocated extents can
    /// be trivially deduplicated, defeating the purpose of ballast.
    skip_fallocate: bool,
    /// How much of the volume must remain free after each ballast file is
    /// created. See [`DEFAULT_PROVISION_FLOOR_PCT`] and [`ProvisionFloor`].
    provision_floor: ProvisionFloor,
    /// Last controller observation for this manager's physical directory.
    /// A fresh controller can retain actual release credit without treating
    /// never-provisioned configured slots as releases.
    release_history: Option<super::release::BallastReleaseHistory>,
}

/// Outcome of the per-file headroom check.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Admission {
    /// The next file fits: free space after creating it stays above the floor.
    Admit {
        free_pct_after: Option<f64>,
        floor_pct: f64,
    },
    /// Creating the next file would take the volume below the floor.
    Refuse { free_pct_after: f64, floor_pct: f64 },
}

/// Cooperative authority for a daemon refill. The callbacks are evaluated on
/// its worker, including after filesystem calls which may have blocked.
#[derive(Clone, Copy)]
struct ProvisionControl<'a> {
    still_allowed: &'a dyn Fn() -> bool,
    free_pct_check: Option<&'a dyn Fn() -> f64>,
}

impl ProvisionControl<'_> {
    fn check(self, path: &Path) -> Result<()> {
        if (self.still_allowed)() {
            Ok(())
        } else {
            Err(SbhError::io(
                path,
                std::io::Error::new(ErrorKind::Interrupted, "ballast replenishment cancelled"),
            ))
        }
    }
}

/// Identity captured before storage preparation, never re-bound by a later
/// probe. A still-authorized worker must also stop when its slot or pool moves.
struct AllocationGuard<'a> {
    control: ProvisionControl<'a>,
    pool: fs::Metadata,
    initial: fs::Metadata,
}

impl AllocationGuard<'_> {
    #[cfg(unix)]
    fn check_identity(&self, manager: &BallastManager, file: &File, path: &Path) -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let io = |error| SbhError::io(path, error);
        let pool = fs::symlink_metadata(&manager.ballast_dir).map_err(io)?;
        let named = fs::symlink_metadata(path).map_err(io)?;
        let opened = file.metadata().map_err(io)?;
        let same = |left: &fs::Metadata, right: &fs::Metadata| {
            left.dev() == right.dev() && left.ino() == right.ino()
        };
        if !pool.is_dir()
            || !same(&self.pool, &pool)
            || !named.is_file()
            || !opened.is_file()
            || named.nlink() != 1
            || opened.nlink() != 1
            || opened.dev() != self.pool.dev()
            || !same(&self.initial, &named)
            || !same(&self.initial, &opened)
        {
            return Err(io(std::io::Error::new(
                ErrorKind::InvalidData,
                "ballast slot or pool changed during replenishment",
            )));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn check_identity(&self, _manager: &BallastManager, _file: &File, path: &Path) -> Result<()> {
        Err(SbhError::io(
            path,
            std::io::Error::new(
                ErrorKind::Unsupported,
                "guarded ballast replenishment requires Unix file identities",
            ),
        ))
    }

    fn renew(
        &self,
        manager: &BallastManager,
        file: &File,
        path: &Path,
        remaining_bytes: u64,
    ) -> Result<()> {
        self.control.check(path)?;
        self.check_identity(manager, file, path)?;
        let headroom =
            admission::check_remaining(manager, self.control.free_pct_check, remaining_bytes)?;
        // A slow capacity/identity probe cannot renew revoked authority.
        self.check_identity(manager, file, path)?;
        self.control.check(path)?;
        if matches!(headroom, Admission::Refuse { .. }) {
            return Err(SbhError::io(
                path,
                std::io::Error::new(
                    ErrorKind::Interrupted,
                    "ballast replenishment stopped at the live headroom floor",
                ),
            ));
        }
        Ok(())
    }
}

impl BallastManager {
    /// Create a new manager for the given directory and configuration.
    pub fn new(ballast_dir: PathBuf, config: BallastConfig) -> Result<Self> {
        let platform: Arc<dyn Platform> = Arc::new(crate::platform::current());
        Self::with_platform(ballast_dir, config, platform)
    }

    /// Create a new manager with an explicit platform implementation.
    ///
    /// Opening a pool never mutates it: the directory is not created and
    /// orphaned files are not removed, so `sbh ballast status` and the daemon's
    /// startup inventory are read-only. `provision`/`replenish` create the
    /// directory and prune orphans under the flock.
    pub fn with_platform(
        ballast_dir: PathBuf,
        config: BallastConfig,
        platform: Arc<dyn Platform>,
    ) -> Result<Self> {
        let mut mgr = Self {
            ballast_dir,
            config,
            inventory: Vec::new(),
            platform,
            skip_fallocate: false,
            provision_floor: ProvisionFloor::Fixed(DEFAULT_PROVISION_FLOOR_PCT),
            release_history: None,
        };
        mgr.scan_existing();
        Ok(mgr)
    }

    /// Take the worker's starting view without probing or locking the disk.
    /// The coordinator must reject late completion after its pool changes or
    /// an emergency release updates the original inventory.
    pub(crate) fn worker_snapshot(&self) -> Self {
        Self {
            ballast_dir: self.ballast_dir.clone(),
            config: self.config.clone(),
            inventory: self.inventory.clone(),
            platform: Arc::clone(&self.platform),
            skip_fallocate: self.skip_fallocate,
            provision_floor: self.provision_floor,
            release_history: self.release_history,
        }
    }

    /// Files in the pool directory whose index is outside `1..=file_count`
    /// (left behind by a smaller `file_count`, or foreign). Reported by status
    /// even when ownership cannot be verified. On Unix, verified surplus
    /// ballast can be released in an emergency or pruned by provisioning.
    #[must_use]
    pub fn orphans(&self) -> Vec<PathBuf> {
        orphan_ballast_files(&self.ballast_dir, self.config.file_count)
    }

    /// Directory containing ballast files.
    pub fn ballast_dir(&self) -> &Path {
        &self.ballast_dir
    }

    /// Configuration for this manager.
    pub fn config(&self) -> &BallastConfig {
        &self.config
    }

    /// Raise the live reserve target without probing storage on the monitor.
    /// Worker admission still validates inventory, headroom and authority.
    pub(crate) fn raise_file_count(&mut self, count: usize) -> bool {
        if self.config.file_count == 0
            || self.config.file_size_bytes == 0
            || count <= self.config.file_count
        {
            return false;
        }
        self.config.file_count = count;
        true
    }

    /// Current inventory of releasable files, including verified Unix surplus.
    pub fn inventory(&self) -> &[BallastFile] {
        &self.inventory
    }

    /// How many bytes can be released (sum of all inventoried files).
    pub fn releasable_bytes(&self) -> u64 {
        self.inventory
            .iter()
            .map(|file| file.size)
            .fold(0_u64, u64::saturating_add)
    }

    /// Number of ballast files currently available, not configured capacity.
    pub fn available_count(&self) -> usize {
        self.inventory.len()
    }

    pub(crate) fn release_history(&self) -> Option<super::release::BallastReleaseHistory> {
        self.release_history
            .filter(|history| history.matches_pool(&self.ballast_dir))
    }

    pub(crate) fn remember_release_history(
        &mut self,
        history: Option<super::release::BallastReleaseHistory>,
    ) {
        self.release_history = history.filter(|history| history.matches_pool(&self.ballast_dir));
    }

    /// Configured total pool size (`file_count × file_size_bytes`, saturating).
    pub fn configured_pool_bytes(&self) -> u64 {
        (self.config.file_count as u64).saturating_mul(self.config.file_size_bytes)
    }

    /// Current pool health: configured reserve vs actually releasable bytes (#16).
    pub fn health(&self) -> BallastHealth {
        BallastHealth::evaluate(self.configured_pool_bytes(), self.releasable_bytes())
    }

    /// Update configuration at runtime without creating or deleting files.
    ///
    /// On Unix, verified files above a lowered `file_count` remain physical
    /// reserve in the inventory even though they are also reported as orphans.
    /// Lowering or disabling future provisioning must not hide emergency space.
    pub fn update_config(&mut self, config: BallastConfig) {
        self.config = config;
        // Revalidate configured slots and any independently verified surplus.
        self.scan_existing();
    }

    /// Force random-data provisioning, skipping `fallocate`.
    ///
    /// Required on CoW filesystems (btrfs, zfs, bcachefs) where fallocate
    /// allocates zero-filled blocks that are trivially deduplicated.
    /// Set the headroom floor (percent free that must remain after each
    /// file). Callers derive it from the pressure thresholds so the reserve is
    /// built incrementally on a low-but-not-critical volume instead of being
    /// refused wholesale.
    pub fn set_provision_floor(&mut self, floor_pct: f64) {
        self.provision_floor = ProvisionFloor::Fixed(if floor_pct.is_finite() {
            floor_pct.clamp(0.0, 100.0)
        } else {
            100.0
        });
    }

    /// Set the headroom floor as a rule evaluated against the capacity of the
    /// volume each file is created on (see [`ProvisionFloor`]).
    pub fn set_provision_floor_rule(&mut self, floor: ProvisionFloor) {
        self.provision_floor = floor;
    }

    /// The headroom floor rule in effect.
    #[must_use]
    pub const fn provision_floor(&self) -> ProvisionFloor {
        self.provision_floor
    }

    /// The headroom floor before the volume's capacity is known: the floor
    /// without absolute byte floors. Admission replaces it with the floor on
    /// the volume it reads.
    #[must_use]
    pub fn provision_floor_pct(&self) -> f64 {
        self.provision_floor.pct_on(0)
    }

    /// Decide whether the next ballast file fits above the floor.
    ///
    /// Always use a fresh platform capacity reading. The optional caller probe
    /// may tighten that bound, never override it with a more optimistic value.
    /// Unknown, contradictory or read-only capacity stops growth; absence of a
    /// callback does not disable headroom protection.
    fn admit_next_file(&self, free_pct_check: Option<&dyn Fn() -> f64>) -> Result<Admission> {
        admission::check(self, free_pct_check)
    }

    pub fn set_skip_fallocate(&mut self, skip: bool) {
        self.skip_fallocate = skip;
    }

    // ──────────────────── locking ────────────────────

    #[cfg(unix)]
    fn acquire_lock(&self, nonblocking: bool) -> Result<ProvisionLock> {
        use rustix::fs::{Mode, OFlags, openat};
        // Mutating paths own directory creation; opening a manager does not.
        fs::create_dir_all(&self.ballast_dir).map_err(|e| SbhError::io(&self.ballast_dir, e))?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.ballast_dir)
            .map_err(|e| SbhError::io(&self.ballast_dir, e))?;
        let lock_path = self.ballast_dir.join(".lock");
        let file = File::from(
            openat(
                &directory,
                ".lock",
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|e| SbhError::io(&lock_path, e.into()))?,
        );
        if !file
            .metadata()
            .map_err(|e| SbhError::io(&lock_path, e))?
            .is_file()
        {
            return Err(SbhError::Runtime {
                details: format!(
                    "ballast lock is not a regular file: {}",
                    lock_path.display()
                ),
            });
        }
        let operation = if nonblocking {
            nix::fcntl::FlockArg::LockExclusiveNonblock
        } else {
            nix::fcntl::FlockArg::LockExclusive
        };
        #[allow(deprecated)]
        let lock =
            nix::fcntl::Flock::lock(file, operation).map_err(|(_file, e)| SbhError::Runtime {
                details: format!("failed to lock ballast dir: {e}"),
            })?;
        Ok(ProvisionLock { directory, lock })
    }

    #[cfg(not(unix))]
    fn acquire_lock(&self, _nonblocking: bool) -> Result<ProvisionLock> {
        Ok(ProvisionLock {})
    }

    // ──────────────────── provision ────────────────────

    /// Create all ballast files (idempotent: skips existing valid files).
    ///
    /// A fresh capacity reading enforces the headroom floor before each file.
    /// An optional caller probe can impose a stricter free-space bound.
    pub fn provision(
        &mut self,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Result<ProvisionReport> {
        let lock = self.acquire_lock(false)?;
        let mut report = ProvisionReport {
            files_created: 0,
            files_skipped: 0,
            total_bytes: 0,
            errors: Vec::new(),
            skipped_for_floor: 0,
            floor_pct: self.provision_floor_pct(),
            free_pct_after: None,
            created: Vec::new(),
        };

        #[cfg(unix)]
        emergency::prune_surplus(self, &lock)
            .map_err(|error| SbhError::io(&self.ballast_dir, error))?;

        for i in 1..=self.config.file_count {
            let index = i as u32;
            let path = self.file_path(index);

            // A damaged reserve is still emergency space. Repair it in place
            // only after the full replacement allocation passes headroom.
            if path.exists() && self.verify_settled_file(&path, index, None).is_ok() {
                report.files_skipped += 1;
                continue;
            }

            match self.admit_next_file(free_pct_check) {
                Ok(Admission::Admit {
                    free_pct_after,
                    floor_pct,
                }) => {
                    report.free_pct_after = free_pct_after;
                    report.floor_pct = floor_pct;
                }
                Ok(Admission::Refuse {
                    free_pct_after,
                    floor_pct,
                }) => {
                    report.free_pct_after = Some(free_pct_after);
                    report.floor_pct = floor_pct;
                    report.skipped_for_floor = self
                        .config
                        .file_count
                        .saturating_sub(index as usize)
                        .saturating_add(1);
                    break;
                }
                Err(error) => {
                    report
                        .errors
                        .push(format!("file {index}: headroom probe failed: {error}"));
                    break;
                }
            }

            match self.create_ballast_file(index, None, &lock) {
                Ok(()) => {
                    report.files_created += 1;
                    let actual_size =
                        fs::metadata(&path).map_or(self.config.file_size_bytes, |m| m.len());
                    report.total_bytes += actual_size;
                    report.created.push((path.clone(), actual_size));
                }
                Err(e) => {
                    if record_create_error(&mut report, index, &path, &e) {
                        break;
                    }
                }
            }
        }

        self.scan_existing();
        Ok(report)
    }

    // ──────────────────── release ────────────────────

    /// Release N ballast files (delete highest-index first).
    ///
    /// On Unix, use the existing pool lock without allocating or waiting for a
    /// provisioner. Inventory is refreshed under that lock and only successful
    /// removals consume the quota, including verified surplus after a target
    /// change. A busy pool can be retried on a later tick.
    pub fn release(&mut self, count: usize) -> Result<ReleaseReport> {
        emergency::release(self, count, &|| true, &|_, _, _| {})
    }

    /// Release verified ballast from an explicitly selected directory without
    /// loading configuration or creating a pool or lock file.
    ///
    /// No slot receives configured-pool authority: every file must prove its
    /// header, index, original size and full allocation. The existing release
    /// path also refuses symlinks, shared inodes and a missing or busy lock.
    /// The requested directory spelling and physical identity are renewed
    /// immediately before each unlink, including when the spelling is an alias.
    pub fn release_verified_directory(directory: &Path, count: usize) -> Result<ReleaseReport> {
        Self::release_verified_directory_guarded(directory, count, &|| Ok(true), &|_, _, _| {})
    }

    /// Release an explicitly selected reserve while renewing its recovery need.
    ///
    /// `Ok(false)` retains the remaining reserve normally (the recovery target
    /// was reached). `Err` retains it and records why authority was lost. Pool
    /// identity is checked after this potentially blocking callback. `released`
    /// observes each successful unlink immediately, before another slot can be
    /// removed, with the exact metadata that passed verification.
    pub fn release_verified_directory_guarded(
        directory: &Path,
        count: usize,
        still_needed: &dyn Fn() -> std::result::Result<bool, String>,
        released: &dyn Fn(&Path, u64, &fs::Metadata),
    ) -> Result<ReleaseReport> {
        use super::release::BallastInventoryObservation;

        let refuse = |reason: &str| SbhError::SafetyVeto {
            path: directory.to_path_buf(),
            reason: reason.to_string(),
        };
        if count == 0 {
            return Err(refuse(
                "verified ballast release requires a positive file count",
            ));
        }
        let requested =
            std::path::absolute(directory).map_err(|error| SbhError::io(directory, error))?;
        let resolved = requested
            .canonicalize()
            .map_err(|error| SbhError::io(directory, error))?;
        let binding = BallastInventoryObservation::capture(&resolved, 0)
            .ok_or_else(|| refuse("cannot verify the selected ballast directory"))?;
        // A familiar filename cannot inherit the default configuration's
        // managed-slot permission. Zero configured slots makes every entry
        // take the existing, fully verified surplus-ballast path.
        let config = BallastConfig {
            file_count: 0,
            auto_provision: false,
            ..BallastConfig::default()
        };
        let mut manager = Self::new(resolved.clone(), config)?;
        let refusal = std::cell::RefCell::new(None);
        let resolves_to_original = || requested.canonicalize().is_ok_and(|path| path == resolved);
        let allowed = || {
            // A caller's permission check and native metadata reads may block.
            // Reobserve the alias after those reads as well as before them.
            match still_needed() {
                Ok(false) => return false,
                Err(error) => {
                    refusal.borrow_mut().get_or_insert(error);
                    return false;
                }
                Ok(true) => {}
            }
            let current = resolves_to_original()
                && BallastInventoryObservation::capture(&resolved, 0)
                    .is_some_and(|observed| binding.same_pool(observed))
                && resolves_to_original();
            if !current {
                refusal.borrow_mut().get_or_insert_with(|| {
                    "selected ballast directory changed; remaining reserve retained".to_string()
                });
            }
            current
        };
        let mut report = emergency::release(&mut manager, count, &allowed, released)?;
        if let Some(error) = refusal.into_inner() {
            report.errors.push(error);
        }
        Ok(report)
    }

    /// Renew live daemon authority immediately before each verified unlink.
    /// Revocation retains the remaining reserve without claiming a failure or
    /// speculative freed bytes. Explicit CLI release uses its own consent.
    pub(crate) fn release_guarded(
        &mut self,
        count: usize,
        still_allowed: &dyn Fn() -> bool,
    ) -> Result<ReleaseReport> {
        emergency::release(self, count, still_allowed, &|_, _, _| {})
    }

    fn local_snapshot_release_warnings(&self) -> Vec<String> {
        // Use the local native observation path so emergency/bootstrap release
        // never triggers optional global APFS capacity metadata probes.
        let Ok(stats) = self.platform.observe_fs_stats(&self.ballast_dir) else {
            return Vec::new();
        };
        let Ok(snapshots) = self
            .platform
            .local_time_machine_snapshots(&stats.mount_point)
        else {
            return Vec::new();
        };
        if snapshots.is_empty() {
            return Vec::new();
        }

        vec![time_machine_snapshot_release_warning(
            &stats.mount_point,
            &snapshots,
        )]
    }

    // ──────────────────── verify ────────────────────

    /// Verify integrity of all expected ballast files.
    pub fn verify(&mut self) -> Result<VerifyReport> {
        // Hold the pool lock while reading so a concurrent provision or
        // release cannot be observed half-written. A pool that does not
        // exist yet is reported as all-missing without creating anything.
        let _lock = if self.ballast_dir.is_dir() {
            Some(self.acquire_lock(false)?)
        } else {
            None
        };
        let mut report = VerifyReport {
            files_checked: 0,
            files_ok: 0,
            files_corrupted: 0,
            files_missing: 0,
            details: Vec::new(),
        };

        for i in 1..=self.config.file_count {
            let index = i as u32;
            let path = self.file_path(index);
            report.files_checked += 1;

            if !path.exists() {
                report.files_missing += 1;
                report.details.push(format!("file {index}: missing"));
                continue;
            }

            match self.verify_settled_file(&path, index, None) {
                Ok(()) => report.files_ok += 1,
                Err(msg) => {
                    report.files_corrupted += 1;
                    report.details.push(format!("file {index}: {msg}"));
                }
            }
        }

        Ok(report)
    }

    // ──────────────────── replenish ────────────────────

    /// Recreate released ballast files when pressure subsides.
    pub fn replenish(
        &mut self,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Result<ProvisionReport> {
        // Replenish is the same as provision — it's idempotent.
        self.provision(free_pct_check)
    }

    /// Recreate at most one missing ballast file (for gradual replenishment).
    /// A busy pool returns an error immediately so a daemon tick can continue.
    pub fn replenish_one(
        &mut self,
        free_pct_check: Option<&dyn Fn() -> f64>,
    ) -> Result<ProvisionReport> {
        self.replenish_one_inner(free_pct_check, None)
    }

    /// Rebuild at most one file while the daemon still authorizes growth.
    ///
    /// Rechecks authority, the pinned file/pool identities and live headroom
    /// between random-data chunks and around native allocation/finalization.
    /// Cancellation never waits for a blocked syscall; the caller must retain
    /// its occupied worker until this call actually returns. A cancelled new
    /// slot is removed only if still owned; an interrupted repair stays linked
    /// as emergency reserve. Ordinary CLI replenishment keeps its synchronous
    /// API and per-file admission behavior.
    pub fn replenish_one_guarded(
        &mut self,
        free_pct_check: Option<&dyn Fn() -> f64>,
        still_allowed: &dyn Fn() -> bool,
    ) -> Result<ProvisionReport> {
        let control = ProvisionControl {
            still_allowed,
            free_pct_check,
        };
        control.check(&self.ballast_dir)?;
        self.replenish_one_inner(free_pct_check, Some(control))
    }

    fn replenish_one_inner(
        &mut self,
        free_pct_check: Option<&dyn Fn() -> f64>,
        control: Option<ProvisionControl<'_>>,
    ) -> Result<ProvisionReport> {
        let lock = self.acquire_lock(true)?;
        if let Some(control) = control {
            control.check(&self.ballast_dir)?;
        }
        let mut report = ProvisionReport {
            files_created: 0,
            files_skipped: 0,
            total_bytes: 0,
            errors: Vec::new(),
            skipped_for_floor: 0,
            floor_pct: self.provision_floor_pct(),
            free_pct_after: None,
            created: Vec::new(),
        };

        // Background growth does not prune surplus reserve. Its configuration
        // may be revoked while a native directory lookup is blocked, and an
        // emergency can still release those independently verified files.
        #[cfg(unix)]
        if control.is_none() {
            emergency::prune_surplus(self, &lock)
                .map_err(|error| SbhError::io(&self.ballast_dir, error))?;
        }

        for i in 1..=self.config.file_count {
            let index = i as u32;
            let path = self.file_path(index);
            if let Some(control) = control
                && let Err(error) = control.check(&path)
            {
                report.errors.push(error.to_string());
                break;
            }

            // Keep the existing reserve linked throughout an admitted repair.
            if path.exists() && self.verify_settled_file(&path, index, control).is_ok() {
                report.files_skipped += 1;
                continue;
            }

            match self.admit_next_file(free_pct_check) {
                Ok(Admission::Admit {
                    free_pct_after,
                    floor_pct,
                }) => {
                    report.free_pct_after = free_pct_after;
                    report.floor_pct = floor_pct;
                }
                Ok(Admission::Refuse {
                    free_pct_after,
                    floor_pct,
                }) => {
                    report.free_pct_after = Some(free_pct_after);
                    report.floor_pct = floor_pct;
                    report.skipped_for_floor = self
                        .config
                        .file_count
                        .saturating_sub(index as usize)
                        .saturating_add(1);
                    break;
                }
                Err(error) => {
                    report
                        .errors
                        .push(format!("file {index}: headroom probe failed: {error}"));
                    break;
                }
            }

            if let Some(control) = control
                && let Err(error) = control.check(&path)
            {
                report.errors.push(error.to_string());
                break;
            }
            match self.create_ballast_file(index, control, &lock) {
                Ok(()) => {
                    report.files_created += 1;
                    let actual_size =
                        fs::metadata(&path).map_or(self.config.file_size_bytes, |m| m.len());
                    report.total_bytes += actual_size;
                    report.created.push((path.clone(), actual_size));
                    // Only create one file per call.
                    break;
                }
                Err(e) => {
                    if record_create_error(&mut report, index, &path, &e) || control.is_some() {
                        break;
                    }
                }
            }
        }

        self.scan_existing();
        Ok(report)
    }

    // ──────────────────── internal ────────────────────

    fn file_path(&self, index: u32) -> PathBuf {
        self.ballast_dir.join(ballast_file_name(index))
    }

    fn scan_existing(&mut self) {
        self.inventory = observation::inventory(self);
    }

    /// Refresh cached inventory without changing the reserve on disk.
    /// Automatic release workers call this before publishing their receipt.
    pub(crate) fn refresh_inventory(&mut self) {
        self.scan_existing();
    }

    fn verify_single_file(
        &self,
        path: &Path,
        expected_index: u32,
    ) -> std::result::Result<(), String> {
        observation::verify(self, path, expected_index)
    }

    /// [`Self::verify_single_file`] for a caller that acts on the answer: a
    /// slot written moments ago may first need its blocks charged (ZFS).
    fn verify_settled_file(
        &self,
        path: &Path,
        expected_index: u32,
        control: Option<ProvisionControl<'_>>,
    ) -> std::result::Result<(), String> {
        observation::await_block_charge(path, || {
            control.is_none_or(|control| (control.still_allowed)())
        });
        self.verify_single_file(path, expected_index)
    }

    fn create_ballast_file(
        &self,
        index: u32,
        control: Option<ProvisionControl<'_>>,
        lock: &ProvisionLock,
    ) -> Result<()> {
        let size = self.config.file_size_bytes;
        if size < HEADER_SIZE as u64 {
            return Err(SbhError::InvalidConfig {
                details: format!("file_size_bytes ({size}) must be >= HEADER_SIZE ({HEADER_SIZE})"),
            });
        }

        // Existing allocations never enter the new-file cleanup path. Even
        // a failed/partial repair leaves the configured reserve available for
        // emergency release; symlinks and shared inodes are refused untouched.
        if let Some(control) = control {
            control.check(&self.file_path(index))?;
        }
        if repair::existing(self, index, control, lock)? {
            return Ok(());
        }
        // The absent check above is advisory: creation itself must be
        // exclusive, and only its owned inode may be removed on failure.
        creation::create(self, index, control, lock)
    }

    #[cfg(test)]
    fn write_random_data(&self, file: &mut File, data_size: u64, path: &Path) -> Result<()> {
        self.write_random_data_guarded(file, data_size, path, None)
    }

    fn write_random_data_guarded(
        &self,
        file: &mut File,
        data_size: u64,
        path: &Path,
        guard: Option<&AllocationGuard<'_>>,
    ) -> Result<()> {
        let mut rng = rand::rng();
        let mut written: u64 = 0;
        let mut chunk = vec![0u8; CHUNK_SIZE];
        let mut bytes_since_fsync: u64 = 0;

        while written < data_size {
            let remaining = data_size - written;
            if let Some(guard) = guard {
                // The header is written only after the payload succeeds. Its
                // allocation must remain part of the outstanding headroom.
                guard.renew(
                    self,
                    file,
                    path,
                    remaining.saturating_add(HEADER_SIZE as u64),
                )?;
            }
            let to_write = if remaining > CHUNK_SIZE as u64 {
                CHUNK_SIZE
            } else {
                remaining as usize
            };

            rng.fill_bytes(&mut chunk[..to_write]);
            if let Some(guard) = guard {
                guard.control.check(path)?;
            }
            file.write_all(&chunk[..to_write])
                .map_err(|e| SbhError::io(path, e))?;
            written += to_write as u64;
            bytes_since_fsync += to_write as u64;

            if bytes_since_fsync >= FSYNC_EVERY_BYTES {
                file.sync_all().map_err(|e| SbhError::io(path, e))?;
                bytes_since_fsync = 0;
            }
        }

        if let Some(guard) = guard {
            guard.renew(self, file, path, HEADER_SIZE as u64)?;
        }

        Ok(())
    }
}

fn ballast_header_buffer(index: u32, size: u64) -> Result<Vec<u8>> {
    let header = BallastHeader::new(index, size);
    let header_json = serde_json::to_string(&header)?;
    if header_json.len() > HEADER_SIZE {
        return Err(SbhError::Runtime {
            details: format!(
                "ballast header JSON ({} bytes) exceeds HEADER_SIZE ({HEADER_SIZE})",
                header_json.len()
            ),
        });
    }
    let mut header_buf = vec![0u8; HEADER_SIZE];
    header_buf[..header_json.len()].copy_from_slice(header_json.as_bytes());
    Ok(header_buf)
}

fn record_create_error(
    report: &mut ProvisionReport,
    index: u32,
    path: &Path,
    error: &SbhError,
) -> bool {
    if is_storage_exhausted_error(error) {
        report.errors.push(format!(
            "file {index}: storage exhausted while creating ballast at {}; skipping remaining ballast provisioning so scanner and cleanup defenses can continue. Reduce ballast.file_count or ballast.file_size_bytes, free space, or run `sbh ballast replenish` after pressure clears: {error}",
            path.display()
        ));
        true
    } else if creation::is_underallocated(error) {
        report.errors.push(format!(
            "file {index}: {error}; skipping remaining ballast provisioning because each further file at {} would repeat the same write",
            path.parent().unwrap_or(path).display()
        ));
        true
    } else if matches!(error, SbhError::Io { source, .. } if source.kind() == ErrorKind::Interrupted)
    {
        report.errors.push(format!("file {index}: {error}"));
        true
    } else {
        report.errors.push(format!("file {index}: {error}"));
        false
    }
}

fn is_storage_exhausted_error(error: &SbhError) -> bool {
    match error {
        SbhError::Io { source, .. } => io_error_is_storage_full(source),
        SbhError::Pal {
            source:
                crate::platform::types::PalError::MethodFailed {
                    details,
                    method_name,
                    ..
                },
        } if method_name == "preallocate_file" || method_name == "preallocate_open_file" => {
            message_mentions_storage_full(details)
        }
        SbhError::Runtime { details } => message_mentions_storage_full(details),
        _ => false,
    }
}

fn io_error_is_storage_full(error: &std::io::Error) -> bool {
    error.kind() == ErrorKind::StorageFull
        || error
            .raw_os_error()
            .is_some_and(raw_os_error_is_storage_full)
}

#[cfg(unix)]
fn raw_os_error_is_storage_full(code: i32) -> bool {
    code == libc::ENOSPC || code == libc::EDQUOT
}

#[cfg(windows)]
fn raw_os_error_is_storage_full(code: i32) -> bool {
    code == 112
}

#[cfg(not(any(unix, windows)))]
fn raw_os_error_is_storage_full(_code: i32) -> bool {
    false
}

fn message_mentions_storage_full(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("no space left on device")
        || message.contains("enospc")
        || message.contains("storage full")
        || message.contains("disk full")
        || message.contains("not enough space")
        || message.contains("disk quota exceeded")
        || message.contains("edquot")
}

fn time_machine_snapshot_release_warning(
    mount: &Path,
    snapshots: &[crate::platform::types::LocalSnapshotInfo],
) -> String {
    let count = snapshots.len();
    let snapshot_word = if count == 1 {
        "snapshot is"
    } else {
        "snapshots are"
    };
    let retained_bytes = snapshots
        .iter()
        .filter_map(|snapshot| snapshot.retained_bytes_estimate)
        .fold(0_u64, u64::saturating_add);
    let retained_clause = if retained_bytes == 0 {
        String::new()
    } else {
        format!(" Estimated retained bytes: {retained_bytes}.")
    };

    format!(
        "{count} Time Machine local {snapshot_word} present on {}. macOS may retain released ballast bytes until snapshots expire or are thinned.{retained_clause} Thin manually with: {}",
        mount.display(),
        time_machine_thin_command(mount)
    )
}

fn time_machine_thin_command(mount: &Path) -> String {
    let mount_text = mount.to_string_lossy();
    format!(
        "sudo tmutil thinlocalsnapshots {} 9999999999999999 4",
        shell_quote_for_warning(mount_text.as_ref())
    )
}

fn shell_quote_for_warning(value: &str) -> String {
    if value.is_empty() {
        return "''".to_string();
    }

    if value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':' | '@' | '%' | '+')
    }) {
        return value.to_string();
    }

    format!("'{}'", value.replace('\'', "'\\''"))
}

// ──────────────────── tests ────────────────────

#[cfg(test)]
impl BallastManager {
    /// A manager on the real platform with no percentage floor, so tests that
    /// are not about the floor do not depend on how full the build host is.
    /// The live capacity probe, read-only refusal and size check still apply.
    pub(crate) fn new_unfloored(ballast_dir: PathBuf, config: BallastConfig) -> Result<Self> {
        let mut manager = Self::new(ballast_dir, config)?;
        manager.set_provision_floor(0.0);
        Ok(manager)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Regression: an unreadable ballast directory must NOT be reported as an
    /// empty reserve.
    ///
    /// The original `observe()` used `if let Ok(meta) = fs::metadata(..)`, which
    /// swallowed `PermissionDenied` exactly like `NotFound`. On a real fleet the
    /// ballast dir lives under root's home (mode 700), so `sbh status` run as an
    /// unprivileged user reported `available=0 missing=10 health=empty` for a
    /// pool that was fully present and releasable by the (root) daemon — the
    /// alarm fired in the most misleading possible direction.
    #[cfg(unix)]
    #[test]
    fn observe_reports_indeterminate_when_dir_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let ballast_dir = dir.path().join("ballast");
        std::fs::create_dir_all(&ballast_dir).expect("create ballast dir");

        let config = small_config();
        // Populate the pool so the files genuinely exist.
        for i in 1..=config.file_count {
            std::fs::write(ballast_dir.join(ballast_file_name(i as u32)), b"x").expect("write");
        }

        // Sanity: readable → not indeterminate, and all files are found.
        let readable = BallastAvailability::observe(&ballast_dir, &config);
        assert_eq!(readable.available_count, config.file_count);
        assert_eq!(readable.unreadable_count, 0);
        assert!(readable.is_authoritative());
        assert_ne!(readable.health, BallastHealth::Indeterminate);

        // Strip all permissions so stat() inside fails with EACCES.
        std::fs::set_permissions(&ballast_dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let observed = BallastAvailability::observe(&ballast_dir, &config);

        // Restore before asserting so a failure can't leave an undeletable dir.
        let _ = std::fs::set_permissions(&ballast_dir, std::fs::Permissions::from_mode(0o755));

        // Running as root defeats the permission check entirely; skip there.
        if observed.unreadable_count == 0 {
            println!("TEST SKIP: running as root, permissions not enforced");
            return;
        }

        assert_eq!(
            observed.unreadable_count, config.file_count,
            "every unstat-able file must count as unreadable"
        );
        assert_eq!(
            observed.missing_count, 0,
            "permission denied must never be reported as a missing reserve"
        );
        assert_eq!(observed.health, BallastHealth::Indeterminate);
        assert!(!observed.is_authoritative());
        println!("TEST PASS: observe_reports_indeterminate_when_dir_is_unreadable");
    }

    /// `Unconfigured` outranks `Indeterminate`: when no reserve is configured at
    /// all, an unreadable directory is irrelevant and must not produce a WARN
    /// telling the operator to sudo-inspect a pool that does not exist by design.
    #[cfg(unix)]
    #[test]
    fn observe_reports_unconfigured_even_when_dir_is_unreadable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let ballast_dir = dir.path().join("ballast");
        std::fs::create_dir_all(&ballast_dir).expect("create ballast dir");

        // file_count > 0 but zero-size files => configured_pool_bytes == 0.
        let mut config = small_config();
        config.file_size_bytes = 0;

        std::fs::set_permissions(&ballast_dir, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");
        let observed = BallastAvailability::observe(&ballast_dir, &config);
        let _ = std::fs::set_permissions(&ballast_dir, std::fs::Permissions::from_mode(0o755));

        assert_eq!(
            observed.health,
            BallastHealth::Unconfigured,
            "a zero-byte configured pool is Unconfigured regardless of readability"
        );
        println!("TEST PASS: observe_reports_unconfigured_even_when_dir_is_unreadable");
    }

    /// A genuinely absent pool must still report `Empty`, not `Indeterminate` —
    /// the fix must not mask the real "reserve is gone" alarm.
    #[test]
    fn observe_still_reports_empty_when_files_are_truly_absent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ballast_dir = dir.path().join("ballast");
        std::fs::create_dir_all(&ballast_dir).expect("create ballast dir");

        let config = small_config();
        let observed = BallastAvailability::observe(&ballast_dir, &config);

        assert_eq!(observed.available_count, 0);
        assert_eq!(observed.missing_count, config.file_count);
        assert_eq!(observed.unreadable_count, 0);
        assert!(observed.is_authoritative());
        assert_eq!(observed.health, BallastHealth::Empty);
        println!("TEST PASS: observe_still_reports_empty_when_files_are_truly_absent");
    }

    use crate::platform::pal::{MockPlatform, Platform};
    use crate::platform::types::LocalSnapshotInfo;
    use crate::platform::types::PalError;

    fn unfloored(dir: PathBuf, config: BallastConfig) -> Result<BallastManager> {
        BallastManager::new_unfloored(dir, config)
    }

    /// A manager whose volume reports half its space free, whatever the build
    /// host's disk looks like, so floor tests exercise the floor and the
    /// caller's probe rather than the host (they failed on a 99%-full Mac).
    /// Pool files are written for real and seeded with their allocation.
    fn roomy(dir: &Path, config: BallastConfig) -> BallastManager {
        let blocks = config.file_size_bytes.div_ceil(512);
        let mut platform = MockPlatform::healthy();
        for index in 1..=u32::try_from(config.file_count).unwrap() {
            platform = platform.with_block_count(dir.join(ballast_file_name(index)), blocks);
        }
        let mut manager =
            BallastManager::with_platform(dir.to_path_buf(), config, Arc::new(platform)).unwrap();
        manager.set_skip_fallocate(true);
        manager
    }

    fn small_config() -> BallastConfig {
        BallastConfig {
            file_count: 3,
            file_size_bytes: HEADER_SIZE as u64 + 8192, // header + 8KB data
            replenish_cooldown_minutes: 0,
            auto_provision: true,
            overrides: std::collections::BTreeMap::new(),
        }
    }

    #[cfg(unix)]
    #[test]
    fn verified_directory_release_retains_unproven_named_files() {
        use std::os::unix::fs::{MetadataExt, symlink};

        let root = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(root.path()).unwrap_or_else(|_| root.path().to_path_buf());
        let pool = base.join("pool");
        let mut manager = BallastManager::new_unfloored(pool.clone(), small_config()).unwrap();
        assert_eq!(manager.provision(None).unwrap().files_created, 3);
        let slot = |index| pool.join(ballast_file_name(index));
        fs::write(slot(2), b"not a ballast header").unwrap();
        let linked = root.path().join("shared-reserve");
        fs::hard_link(slot(3), &linked).unwrap();
        let linked_bytes = fs::read(&linked).unwrap();
        fs::copy(slot(1), slot(4)).unwrap(); // The header belongs to index 1.
        // APFS allocates holes of up to 16 MiB in full (measured on macOS 26.2),
        // so a smaller fixture is not sparse there.
        let sparse_size = 64 * 1024 * 1024;
        let mut sparse = File::create(slot(5)).unwrap();
        sparse
            .write_all(&ballast_header_buffer(5, sparse_size).unwrap())
            .unwrap();
        sparse.set_len(sparse_size).unwrap();
        sparse.sync_all().unwrap();
        assert!(sparse.metadata().unwrap().blocks().saturating_mul(512) < sparse_size);
        let outside = root.path().join("ordinary-data");
        fs::write(&outside, b"keep me").unwrap();
        symlink(&outside, slot(6)).unwrap();
        fs::write(pool.join("notes.txt"), b"ordinary pool neighbor").unwrap();
        let lock_inode = fs::metadata(pool.join(".lock")).unwrap().ino();

        let report = BallastManager::release_verified_directory(&pool, usize::MAX).unwrap();
        assert_eq!(report.files_released, 1);
        assert_eq!(report.bytes_freed, small_config().file_size_bytes);
        assert_eq!(
            report.released,
            vec![(slot(1), small_config().file_size_bytes)]
        );
        assert!(!report.errors.is_empty());
        assert!(!slot(1).exists());
        assert_eq!(fs::read(slot(2)).unwrap(), b"not a ballast header");
        assert_eq!(fs::read(&linked).unwrap(), linked_bytes);
        assert_eq!(fs::metadata(slot(3)).unwrap().nlink(), 2);
        assert!(slot(4).exists());
        assert_eq!(fs::metadata(slot(5)).unwrap().len(), sparse_size);
        assert!(
            fs::symlink_metadata(slot(6))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&outside).unwrap(), b"keep me");
        assert_eq!(
            fs::read(pool.join("notes.txt")).unwrap(),
            b"ordinary pool neighbor"
        );
        assert_eq!(fs::metadata(pool.join(".lock")).unwrap().ino(), lock_inode);
    }

    #[cfg(unix)]
    #[test]
    fn verified_directory_release_stops_after_alias_or_pool_replacement() {
        use std::os::unix::fs::symlink;

        for replace_alias in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let pool = root.path().join("pool");
            let peer = root.path().join("peer");
            for path in [&pool, &peer] {
                let mut manager =
                    BallastManager::new_unfloored(path.clone(), small_config()).unwrap();
                assert_eq!(manager.provision(None).unwrap().files_created, 3);
            }
            let alias = root.path().join("alias");
            symlink(&pool, &alias).unwrap();
            let requested = if replace_alias { &alias } else { &pool };
            let retained = root.path().join("retained-pool");
            let changed = std::cell::Cell::new(false);
            let report = BallastManager::release_verified_directory_guarded(
                requested,
                3,
                &|| {
                    if !changed.get() && !pool.join(ballast_file_name(3)).exists() {
                        changed.set(true);
                        if replace_alias {
                            let replacement = root.path().join("new-alias");
                            symlink(&peer, &replacement).unwrap();
                            fs::rename(replacement, &alias).unwrap();
                        } else {
                            fs::rename(&pool, &retained).unwrap();
                            fs::rename(&peer, &pool).unwrap();
                        }
                    }
                    Ok(true)
                },
                &|_, _, _| {},
            )
            .unwrap();
            assert!(changed.get());
            assert_eq!(report.files_released, 1);
            assert_eq!(report.bytes_freed, small_config().file_size_bytes);
            assert_eq!(report.released.len(), 1);
            assert!(report.errors.iter().any(|error| error.contains("changed")));
            let original = if replace_alias { &pool } else { &retained };
            let replacement = if replace_alias { &peer } else { &pool };
            for index in 1..=2 {
                assert!(original.join(ballast_file_name(index)).exists());
            }
            assert!(!original.join(ballast_file_name(3)).exists());
            for index in 1..=3 {
                assert!(replacement.join(ballast_file_name(index)).exists());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn verified_directory_release_stops_normally_and_observes_each_completed_unlink() {
        use std::os::unix::fs::MetadataExt;

        for denied in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(root.path()).unwrap_or_else(|_| root.path().to_path_buf());
            let pool = base.join("pool");
            let mut manager = BallastManager::new_unfloored(pool.clone(), small_config()).unwrap();
            assert_eq!(manager.provision(None).unwrap().files_created, 3);
            let last = pool.join(ballast_file_name(3));
            let released_inode = fs::metadata(&last).unwrap().ino();
            let observations = std::cell::RefCell::new(Vec::new());
            let report = BallastManager::release_verified_directory_guarded(
                &pool,
                usize::MAX,
                &|| {
                    if last.exists() {
                        Ok(true)
                    } else if denied {
                        Err("selected recovery root disappeared".into())
                    } else {
                        Ok(false)
                    }
                },
                &|path, bytes, metadata| {
                    assert!(!path.exists(), "the observer must follow actual unlink");
                    assert!(pool.join(ballast_file_name(2)).exists());
                    observations
                        .borrow_mut()
                        .push((path.to_owned(), bytes, metadata.ino()));
                },
            )
            .unwrap();
            assert_eq!(report.files_released, 1);
            assert_eq!(
                observations.into_inner(),
                [(last, small_config().file_size_bytes, released_inode)]
            );
            assert_eq!(report.errors.is_empty(), !denied);
            if denied {
                assert!(report.errors[0].contains("recovery root disappeared"));
            }
            assert!(pool.join(ballast_file_name(1)).exists());
            assert!(pool.join(ballast_file_name(2)).exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn verified_directory_release_renews_slot_after_capacity_callback() {
        use std::os::unix::fs::MetadataExt;

        for replace_payload in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let pool = root.path().join("pool");
            let mut manager = BallastManager::new_unfloored(pool.clone(), small_config()).unwrap();
            assert_eq!(manager.provision(None).unwrap().files_created, 3);
            let last = pool.join(ballast_file_name(3));
            let retained = root.path().join("retained-payload");
            let original = fs::read(&last).unwrap();
            let calls = std::cell::Cell::new(0);
            let report = BallastManager::release_verified_directory_guarded(
                &pool,
                1,
                &|| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 2 {
                        // First admission preceded slot inspection. Simulate
                        // a change during the per-unlink capacity observation.
                        if replace_payload {
                            fs::rename(&last, &retained).unwrap();
                            fs::write(&last, b"ordinary replacement data").unwrap();
                        } else {
                            fs::hard_link(&last, &retained).unwrap();
                        }
                    }
                    Ok(calls.get() <= 2)
                },
                &|_, _, _| panic!("changed slots must not receive completion receipts"),
            )
            .unwrap();
            assert_eq!(report.files_released, 0);
            assert_eq!(report.bytes_freed, 0);
            assert!(report.released.is_empty());
            assert!(!report.errors.is_empty());
            assert_eq!(fs::read(&retained).unwrap(), original);
            if replace_payload {
                assert_eq!(fs::read(&last).unwrap(), b"ordinary replacement data");
            } else {
                assert_eq!(fs::metadata(&last).unwrap().nlink(), 2);
                assert_eq!(fs::read(&last).unwrap(), original);
            }
            for index in 1..=2 {
                assert!(pool.join(ballast_file_name(index)).exists());
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_directory_release_closes_payload_before_completion_observer() {
        use std::os::unix::fs::MetadataExt;

        let root = tempfile::tempdir().unwrap();
        let pool = root.path().join("pool");
        let mut manager = BallastManager::new_unfloored(pool.clone(), small_config()).unwrap();
        assert_eq!(manager.provision(None).unwrap().files_created, 3);
        let observed = std::cell::Cell::new(false);
        let report = BallastManager::release_verified_directory_guarded(
            &pool,
            1,
            &|| Ok(true),
            &|path, _, metadata| {
                observed.set(true);
                assert!(!path.exists());
                for entry in fs::read_dir("/proc/self/fd").unwrap().flatten() {
                    if let Ok(opened) = fs::metadata(entry.path()) {
                        assert!(
                            opened.dev() != metadata.dev() || opened.ino() != metadata.ino(),
                            "an open released payload still reserves the receipt's disk space"
                        );
                    }
                }
            },
        )
        .unwrap();
        assert!(observed.get());
        assert_eq!(report.files_released, 1);
        assert!(report.errors.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn verified_directory_release_never_creates_a_pool_or_lock_and_never_waits_for_one() {
        use rustix::fs::{FlockOperation, flock};

        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("missing");
        assert!(BallastManager::release_verified_directory(&missing, 0).is_err());
        assert!(BallastManager::release_verified_directory(&missing, 1).is_err());
        assert!(!missing.exists());
        let empty = root.path().join("empty");
        fs::create_dir(&empty).unwrap();
        assert_eq!(
            BallastManager::release_verified_directory(&empty, 1)
                .unwrap()
                .files_released,
            0
        );
        assert!(fs::read_dir(&empty).unwrap().next().is_none());

        let pool = root.path().join("pool");
        let mut manager = BallastManager::new_unfloored(pool.clone(), small_config()).unwrap();
        assert_eq!(manager.provision(None).unwrap().files_created, 3);
        let lock = File::open(pool.join(".lock")).unwrap();
        flock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        let busy = BallastManager::release_verified_directory(&pool, 1).unwrap_err();
        assert!(busy.to_string().contains("busy"));
        flock(&lock, FlockOperation::Unlock).unwrap();
        fs::rename(pool.join(".lock"), pool.join("saved-lock")).unwrap();
        let missing_lock = BallastManager::release_verified_directory(&pool, 1).unwrap_err();
        assert!(missing_lock.to_string().contains("lock is missing"));
        assert!(!pool.join(".lock").exists());
        for index in 1..=3 {
            assert!(pool.join(ballast_file_name(index)).exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn pool_replacement_during_admission_cannot_redirect_creation_or_repair() {
        for mode in 0..3 {
            for existing in [false, true] {
                let tmp = tempfile::tempdir().unwrap();
                let pool = tmp.path().join("pool");
                let retired = tmp.path().join("retired");
                let mut cfg = small_config();
                cfg.file_count = 1;
                let mut mgr = roomy(&pool, cfg);
                let slot = pool.join(ballast_file_name(1));
                let admission = || {
                    if !retired.exists() {
                        fs::rename(&pool, &retired).unwrap();
                        fs::create_dir(&pool).unwrap();
                        // Keep even the original lock inode at the configured
                        // name: matching the lock alone cannot identify a pool.
                        fs::rename(retired.join(".lock"), pool.join(".lock")).unwrap();
                        if existing {
                            fs::write(&slot, b"foreign contents").unwrap();
                        }
                    }
                    90.0
                };
                let report = match mode {
                    0 => mgr.provision(Some(&admission)),
                    1 => mgr.replenish_one(Some(&admission)),
                    _ => mgr.replenish_one_guarded(Some(&admission), &|| true),
                }
                .unwrap();
                assert_eq!(report.files_created, 0, "{report:?}");
                assert!(!report.errors.is_empty(), "{report:?}");
                if existing {
                    assert_eq!(fs::read(&slot).unwrap(), b"foreign contents");
                } else {
                    assert!(!slot.exists());
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_pool_cannot_create_a_lock_in_the_link_target() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("unmanaged");
        let pool = tmp.path().join("pool");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &pool).unwrap();
        let mut mgr = roomy(&pool, small_config());
        assert!(mgr.provision(None).is_err());
        assert!(fs::read_dir(target).unwrap().next().is_none());
    }

    /// Opening a pool is read-only: no directory is created and orphans are
    /// reported, not removed. Only provision prunes them, under the lock.
    #[test]
    fn opening_a_pool_neither_creates_nor_prunes() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("pool-that-does-not-exist");
        let mgr = BallastManager::new(missing.clone(), small_config()).unwrap();
        assert!(!missing.exists(), "opening must not create the pool dir");
        assert!(mgr.inventory().is_empty());
        assert_eq!(mgr.orphans(), Vec::<PathBuf>::new());

        // A pool with one valid slot and two orphans (index 0 and index 9 > file_count 3).
        let pool = dir.path().join("pool");
        std::fs::create_dir_all(&pool).unwrap();
        let orphan_hi = pool.join(ballast_file_name(9));
        let orphan_zero = pool.join(ballast_file_name(0));
        std::fs::write(&orphan_hi, b"stale").unwrap();
        std::fs::write(&orphan_zero, b"stale").unwrap();
        std::fs::write(pool.join("unrelated.dat"), b"keep").unwrap();
        let mut mgr = unfloored(pool.clone(), small_config()).unwrap();
        mgr.set_skip_fallocate(true);
        assert_eq!(mgr.orphans(), vec![orphan_zero.clone(), orphan_hi.clone()]);
        assert!(
            orphan_hi.exists() && orphan_zero.exists(),
            "status-style open leaves orphans"
        );
        assert_eq!(
            orphan_ballast_files(&pool, 3),
            mgr.orphans(),
            "the free function is what the manager reports"
        );

        // verify() on the existing pool takes the lock and creates nothing new.
        let report = mgr.verify().unwrap();
        assert_eq!(report.files_missing, 3);
        assert!(orphan_hi.exists(), "verify never prunes");

        // Neither a lookalike filename nor index zero proves sbh ownership.
        let report = mgr.provision(None).unwrap();
        assert_eq!(report.files_created, 3, "{report:?}");
        assert_eq!(fs::read(&orphan_hi).unwrap(), b"stale");
        assert_eq!(fs::read(&orphan_zero).unwrap(), b"stale");
        assert!(pool.join("unrelated.dat").exists());
        assert_eq!(mgr.orphans(), vec![orphan_zero, orphan_hi]);

        // verify() on a missing pool reports all-missing and still creates nothing.
        let mut absent = BallastManager::new(missing.clone(), small_config()).unwrap();
        let report = absent.verify().unwrap();
        assert_eq!(report.files_missing, 3);
        assert!(!missing.exists());
    }

    #[test]
    fn provision_creates_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        let report = mgr.provision(None).unwrap();

        assert_eq!(report.files_created, 3);
        assert_eq!(report.files_skipped, 0);
        assert!(
            report.errors.is_empty(),
            "expected no provisioning errors, got {:?}",
            report.errors
        );
        assert_eq!(mgr.inventory().len(), 3);

        // Verify files exist with correct size.
        for i in 1..=3 {
            let path = dir.path().join(format!("SBH_BALLAST_FILE_{i:05}.dat"));
            assert!(path.exists());
            assert_eq!(
                fs::metadata(&path).unwrap().len(),
                small_config().file_size_bytes
            );
        }
    }

    #[test]
    fn provision_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();

        let r1 = mgr.provision(None).unwrap();
        assert_eq!(r1.files_created, 3);

        let r2 = mgr.provision(None).unwrap();
        assert_eq!(r2.files_created, 0);
        assert_eq!(r2.files_skipped, 3);
    }

    #[test]
    fn verify_detects_good_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();

        let report = mgr.verify().unwrap();
        assert_eq!(report.files_checked, 3);
        assert_eq!(report.files_ok, 3);
        assert_eq!(report.files_corrupted, 0);
        assert_eq!(report.files_missing, 0);
    }

    #[test]
    fn verify_detects_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        // Don't provision — all files are missing.

        let report = mgr.verify().unwrap();
        assert_eq!(report.files_missing, 3);
    }

    #[test]
    fn verify_detects_corrupted_header() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();

        // Corrupt file 2's header.
        let path = dir.path().join("SBH_BALLAST_FILE_00002.dat");
        let mut data = fs::read(&path).unwrap();
        data[0..5].copy_from_slice(b"JUNK!");
        fs::write(&path, &data).unwrap();

        let report = mgr.verify().unwrap();
        assert_eq!(report.files_ok, 2);
        assert_eq!(report.files_corrupted, 1);
    }

    #[test]
    fn verify_detects_sparse_or_underallocated_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = small_config();
        let expected_blocks = config.file_size_bytes.div_ceil(512);
        let platform = MockPlatform::healthy()
            .with_block_count(
                dir.path().join("SBH_BALLAST_FILE_00001.dat"),
                expected_blocks.saturating_sub(1),
            )
            .with_block_count(
                dir.path().join("SBH_BALLAST_FILE_00002.dat"),
                expected_blocks,
            )
            .with_block_count(
                dir.path().join("SBH_BALLAST_FILE_00003.dat"),
                expected_blocks,
            );
        let mut mgr =
            BallastManager::with_platform(dir.path().to_path_buf(), config, Arc::new(platform))
                .unwrap();
        mgr.provision(None).unwrap();

        let report = mgr.verify().unwrap();
        assert_eq!(report.files_ok, 2);
        assert_eq!(report.files_corrupted, 1);
        assert!(
            report
                .details
                .iter()
                .any(|detail| detail.contains("allocated bytes mismatch")),
            "sparse ballast file should fail allocated-block verification: {:?}",
            report.details
        );
    }

    #[test]
    fn provisioned_files_have_allocated_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();
        let platform = crate::platform::current();

        for i in 1..=3 {
            let path = dir.path().join(format!("SBH_BALLAST_FILE_{i:05}.dat"));
            let allocated_bytes = platform.file_block_count(&path).unwrap() * 512;
            assert!(
                allocated_bytes >= small_config().file_size_bytes,
                "{} allocated {allocated_bytes} bytes, expected at least {}",
                path.display(),
                small_config().file_size_bytes
            );
        }
    }

    #[test]
    fn release_deletes_highest_index_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();

        let report = mgr.release(2).unwrap();
        assert_eq!(report.files_released, 2);
        assert_eq!(report.bytes_freed, 2 * small_config().file_size_bytes);

        // File 1 should remain, files 2 and 3 should be gone.
        assert!(dir.path().join("SBH_BALLAST_FILE_00001.dat").exists());
        assert!(!dir.path().join("SBH_BALLAST_FILE_00002.dat").exists());
        assert!(!dir.path().join("SBH_BALLAST_FILE_00003.dat").exists());

        assert_eq!(mgr.inventory().len(), 1);
        assert_eq!(mgr.available_count(), 1);
    }

    #[test]
    fn release_warns_when_time_machine_local_snapshots_exist() {
        let dir = tempfile::tempdir().unwrap();
        let platform = MockPlatform::healthy()
            .with_name("macos")
            .with_local_time_machine_snapshots(
                PathBuf::from("/"),
                vec![LocalSnapshotInfo {
                    name: "com.apple.TimeMachine.2026-05-07-010203.local".to_string(),
                    date: Some("2026-05-07-010203".to_string()),
                    retained_bytes_estimate: Some(64),
                    mount_path: PathBuf::from("/"),
                }],
            );
        let mut mgr = BallastManager::with_platform(
            dir.path().to_path_buf(),
            small_config(),
            Arc::new(platform),
        )
        .unwrap();
        mgr.provision(None).unwrap();

        let report = mgr.release(1).unwrap();

        assert_eq!(report.files_released, 1);
        assert_eq!(report.warnings.len(), 1);
        assert!(report.warnings[0].contains("1 Time Machine local snapshot is present on /"));
        assert!(report.warnings[0].contains("Estimated retained bytes: 64"));
        assert!(report.warnings[0].contains("sudo tmutil thinlocalsnapshots / 9999999999999999 4"));
    }

    #[test]
    fn replenish_recreates_released_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();
        mgr.release(2).unwrap();
        assert_eq!(mgr.available_count(), 1);

        let report = mgr.replenish(None).unwrap();
        assert_eq!(report.files_created, 2);
        assert_eq!(mgr.available_count(), 3);
    }

    #[test]
    fn releasable_bytes_computed_correctly() {
        let dir = tempfile::tempdir().unwrap();
        let config = small_config();
        let expected = config.file_size_bytes * 3;
        let mut mgr = unfloored(dir.path().to_path_buf(), config).unwrap();
        mgr.provision(None).unwrap();

        assert_eq!(mgr.releasable_bytes(), expected);

        mgr.release(1).unwrap();
        assert_eq!(
            mgr.releasable_bytes(),
            expected - small_config().file_size_bytes
        );
    }

    /// A volume below the floor gets no files, and that is a plan outcome
    /// (`skipped_for_floor`), not an error: the pool grows on a later pass.
    #[test]
    fn provision_refuses_files_that_would_breach_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = roomy(dir.path(), small_config());
        mgr.set_provision_floor(10.0);

        let report = mgr.provision(Some(&|| 9.0)).unwrap();

        assert_eq!(report.files_created, 0);
        assert_eq!(report.skipped_for_floor, 3);
        assert!((report.floor_pct - 10.0).abs() < f64::EPSILON);
        assert!(
            report.errors.is_empty(),
            "a headroom refusal is not an error, got {:?}",
            report.errors
        );
        let after = report
            .free_pct_after
            .expect("refusal reports the projected free pct");
        assert!(
            after < 10.0,
            "projected free {after} should sit below the floor"
        );
        assert_eq!(mgr.available_count(), 0);
    }

    /// The production bug this guards: a volume at 12% free with a 10% floor
    /// must get its whole reserve. The old fixed 20% abort left such hosts
    /// with zero ballast, so the daemon had nothing to release under pressure.
    #[test]
    fn provision_admits_a_full_reserve_when_the_volume_stays_above_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = roomy(dir.path(), small_config());
        mgr.set_provision_floor(10.0);

        let report = mgr.provision(Some(&|| 12.0)).unwrap();

        assert_eq!(report.files_created, 3);
        assert_eq!(report.skipped_for_floor, 0);
        assert!(report.errors.is_empty(), "got {:?}", report.errors);
        let after = report
            .free_pct_after
            .expect("admission reports the projected free pct");
        assert!((10.0..=12.0).contains(&after), "projected free {after}");
        assert_eq!(mgr.available_count(), 3);
    }

    /// Admission is per file against a live probe, so a volume that crosses
    /// the floor mid-pass ends up with a partial reserve rather than none.
    #[test]
    fn provision_stops_at_the_file_that_would_cross_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = roomy(dir.path(), small_config());
        mgr.set_provision_floor(10.0);

        // Free space as the caller's probe would see it before each file:
        // 12% -> 11% -> 9.5% (third file would breach the floor).
        let probes = std::cell::RefCell::new(vec![12.0, 11.0, 9.5].into_iter());
        let free_check = || probes.borrow_mut().next().unwrap_or(0.0);

        let report = mgr.provision(Some(&free_check)).unwrap();

        assert_eq!(report.files_created, 2);
        assert_eq!(report.skipped_for_floor, 1);
        assert!(report.errors.is_empty(), "got {:?}", report.errors);
        assert_eq!(mgr.available_count(), 2);
    }

    /// Why the daemon and CLI must set the floor from config: the built-in
    /// default keeps the legacy 20% and would refuse a 12%-free volume.
    #[test]
    fn default_floor_refuses_a_volume_that_config_would_admit() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = roomy(dir.path(), small_config());
        assert!((mgr.provision_floor_pct() - DEFAULT_PROVISION_FLOOR_PCT).abs() < f64::EPSILON);

        let report = mgr.provision(Some(&|| 12.0)).unwrap();
        assert_eq!(report.files_created, 0);
        assert_eq!(report.skipped_for_floor, 3);

        mgr.set_provision_floor(10.0);
        let report = mgr.provision(Some(&|| 12.0)).unwrap();
        assert_eq!(report.files_created, 3);
        assert_eq!(report.skipped_for_floor, 0);
    }

    /// Replenish uses the same admission: a released file is not rebuilt
    /// while the volume is below the floor, and the refusal is reported.
    #[test]
    fn replenish_one_honors_the_floor() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = roomy(dir.path(), small_config());
        mgr.set_provision_floor(10.0);
        assert_eq!(mgr.provision(None).unwrap().files_created, 3);
        assert_eq!(mgr.release(1).unwrap().files_released, 1);

        let held = mgr.replenish_one(Some(&|| 9.0)).unwrap();
        assert_eq!(held.files_created, 0);
        assert_eq!(held.skipped_for_floor, 1);
        assert!(held.errors.is_empty(), "got {:?}", held.errors);
        assert_eq!(mgr.available_count(), 2);

        let rebuilt = mgr.replenish_one(Some(&|| 12.0)).unwrap();
        assert_eq!(rebuilt.files_created, 1);
        assert_eq!(rebuilt.skipped_for_floor, 0);
        assert_eq!(mgr.available_count(), 3);
    }

    #[test]
    fn provision_stops_gracefully_when_storage_is_full() {
        let dir = tempfile::tempdir().unwrap();
        let first_ballast = dir.path().join("SBH_BALLAST_FILE_00001.dat");
        let second_ballast = dir.path().join("SBH_BALLAST_FILE_00002.dat");
        let platform = MockPlatform::healthy().with_preallocate_failure(
            first_ballast.clone(),
            PalError::method_failed(
                "macos",
                "preallocate_file",
                "No space left on device (os error 28)",
            ),
        );
        let mut mgr = BallastManager::with_platform(
            dir.path().to_path_buf(),
            small_config(),
            Arc::new(platform),
        )
        .unwrap();

        let report = mgr.provision(None).unwrap();

        assert_eq!(report.files_created, 0);
        assert_eq!(report.errors.len(), 1);
        assert!(report.errors[0].contains("storage exhausted"));
        assert!(report.errors[0].contains("sbh ballast replenish"));
        assert!(
            !first_ballast.exists(),
            "partial ballast file should not remain after storage exhaustion"
        );
        assert!(
            !second_ballast.exists(),
            "provisioning should stop after storage exhaustion instead of hammering the volume"
        );
        assert_eq!(mgr.available_count(), 0);
    }

    #[test]
    fn full_lifecycle_provision_verify_release_replenish() {
        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();

        // 1. Provision
        let p = mgr.provision(None).unwrap();
        assert_eq!(p.files_created, 3);

        // 2. Verify
        let v = mgr.verify().unwrap();
        assert_eq!(v.files_ok, 3);

        // 3. Release 2
        let r = mgr.release(2).unwrap();
        assert_eq!(r.files_released, 2);
        assert_eq!(mgr.available_count(), 1);

        // 4. Verify again (2 missing now)
        let v2 = mgr.verify().unwrap();
        assert_eq!(v2.files_ok, 1);
        assert_eq!(v2.files_missing, 2);

        // 5. Replenish
        let rep = mgr.replenish(None).unwrap();
        assert_eq!(rep.files_created, 2);

        // 6. Final verify
        let v3 = mgr.verify().unwrap();
        assert_eq!(v3.files_ok, 3);
    }

    #[test]
    fn header_roundtrip() {
        let header = BallastHeader::new(7, 1_073_741_824);
        let json = serde_json::to_string(&header).unwrap();
        let parsed: BallastHeader = serde_json::from_str(&json).unwrap();
        assert!(parsed.validate());
        assert_eq!(parsed.file_index, 7);
        assert_eq!(parsed.file_size, 1_073_741_824);
    }

    #[test]
    #[cfg(unix)]
    fn ballast_files_have_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let mut mgr = unfloored(dir.path().to_path_buf(), small_config()).unwrap();
        mgr.provision(None).unwrap();

        let path = dir.path().join("SBH_BALLAST_FILE_00001.dat");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "ballast file should be owner-only (0o600)");
    }

    #[test]
    fn reducing_file_count_removes_orphans() {
        let dir = tempfile::tempdir().unwrap();
        // Start with 5 files
        let mut config = small_config();
        config.file_count = 5;
        let mut mgr = unfloored(dir.path().to_path_buf(), config.clone()).unwrap();
        mgr.provision(None).unwrap();

        assert_eq!(mgr.available_count(), 5);
        for i in 1..=5 {
            assert!(
                dir.path()
                    .join(format!("SBH_BALLAST_FILE_{i:05}.dat"))
                    .exists()
            );
        }

        // Reduce the target, not the physical reserve that emergency release
        // can use. The portable non-Unix backend still inventories slots only.
        config.file_count = 3;
        mgr.update_config(config);
        let expected_available = if cfg!(unix) { 5 } else { 3 };
        assert_eq!(mgr.available_count(), expected_available);
        assert_eq!(mgr.config().file_count, 3);
        assert_eq!(
            mgr.releasable_bytes(),
            expected_available as u64 * small_config().file_size_bytes
        );
        let observed = BallastAvailability::observe(dir.path(), mgr.config());
        assert_eq!(observed.available_count, expected_available);
        assert_eq!(observed.configured_count, 3);
        assert_eq!(observed.releasable_bytes, mgr.releasable_bytes());

        // Files 4 and 5 are orphans now: reported, not removed (config
        // reload runs unlocked; only provision/replenish prune).
        let file4 = dir.path().join("SBH_BALLAST_FILE_00004.dat");
        let file5 = dir.path().join("SBH_BALLAST_FILE_00005.dat");
        assert!(
            file4.exists() && file5.exists(),
            "orphans survive a config update"
        );
        assert_eq!(mgr.orphans(), vec![file4.clone(), file5.clone()]);

        // Unix can bind the verified old slots to the locked directory. The
        // portable backend retains them when it cannot prove that identity.
        mgr.provision(None).unwrap();
        assert_eq!(file4.exists(), !cfg!(unix));
        assert_eq!(file5.exists(), !cfg!(unix));
        assert_eq!(mgr.available_count(), 3);
    }

    // ──── #16: health / availability ────

    #[test]
    fn ballast_health_evaluate_covers_all_states() {
        assert_eq!(BallastHealth::evaluate(0, 0), BallastHealth::Unconfigured);
        // Unconfigured wins even if stray bytes exist on disk.
        assert_eq!(BallastHealth::evaluate(0, 100), BallastHealth::Unconfigured);
        // Configured reserve with zero releasable bytes is the fail-loud state.
        assert_eq!(BallastHealth::evaluate(1000, 0), BallastHealth::Empty);
        assert_eq!(BallastHealth::evaluate(1000, 999), BallastHealth::Degraded);
        assert_eq!(BallastHealth::evaluate(1000, 1000), BallastHealth::Ok);
        // Over-provisioned (e.g. larger files than configured) still reads Ok.
        assert_eq!(BallastHealth::evaluate(1000, 1001), BallastHealth::Ok);
    }

    #[test]
    fn ballast_health_labels_are_stable() {
        assert_eq!(BallastHealth::Unconfigured.as_str(), "unconfigured");
        assert_eq!(BallastHealth::Ok.as_str(), "ok");
        assert_eq!(BallastHealth::Degraded.as_str(), "degraded");
        assert_eq!(BallastHealth::Empty.as_str(), "empty");
        assert_eq!(BallastHealth::Empty.to_string(), "empty");
    }

    #[test]
    fn availability_observe_reports_full_pool_and_never_mutates() {
        let dir = tempfile::tempdir().unwrap();
        let config = small_config();
        let mut mgr = unfloored(dir.path().to_path_buf(), config.clone()).unwrap();
        mgr.provision(None).unwrap();

        let availability = BallastAvailability::observe(dir.path(), &config);
        assert_eq!(availability.configured_count, 3);
        assert_eq!(availability.available_count, 3);
        assert_eq!(availability.missing_count, 0);
        assert_eq!(
            availability.releasable_bytes,
            3 * config.file_size_bytes,
            "releasable bytes should sum all present files"
        );
        assert_eq!(availability.health, BallastHealth::Ok);
        assert_eq!(mgr.health(), BallastHealth::Ok);
    }

    #[test]
    fn availability_observe_flags_empty_reserve_after_release() {
        let dir = tempfile::tempdir().unwrap();
        let config = small_config();
        let mut mgr = unfloored(dir.path().to_path_buf(), config.clone()).unwrap();
        mgr.provision(None).unwrap();

        // Release one file → degraded.
        mgr.release(1).unwrap();
        let availability = BallastAvailability::observe(dir.path(), &config);
        assert_eq!(availability.available_count, 2);
        assert_eq!(availability.missing_count, 1);
        assert_eq!(availability.health, BallastHealth::Degraded);
        assert_eq!(mgr.health(), BallastHealth::Degraded);

        // Release the rest → configured-but-empty, the false-green trap (#16).
        mgr.release(2).unwrap();
        let availability = BallastAvailability::observe(dir.path(), &config);
        assert_eq!(availability.available_count, 0);
        assert_eq!(availability.missing_count, 3);
        assert_eq!(availability.releasable_bytes, 0);
        assert_eq!(availability.health, BallastHealth::Empty);
        assert_eq!(mgr.health(), BallastHealth::Empty);
    }

    #[test]
    fn availability_observe_missing_directory_is_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let pool_dir = dir.path().join("does-not-exist");
        let config = small_config();

        let availability = BallastAvailability::observe(&pool_dir, &config);
        assert_eq!(availability.available_count, 0);
        assert_eq!(availability.health, BallastHealth::Empty);
        // Observation must not create the pool directory.
        assert!(!pool_dir.exists(), "observe must never create directories");
    }

    #[test]
    fn availability_observe_unconfigured_pool() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = small_config();
        config.file_count = 0;
        let availability = BallastAvailability::observe(dir.path(), &config);
        assert_eq!(availability.configured_pool_bytes, 0);
        assert_eq!(availability.health, BallastHealth::Unconfigured);
    }
}

#[cfg(all(test, unix))]
mod guarded_replenishment_tests {
    use super::*;
    use crate::platform::pal::{FsStats, MemoryInfo, MockPlatform, MountPoint, PlatformPaths};
    use std::cell::Cell;
    use std::collections::{BTreeMap, HashMap};
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::MetadataExt;

    const SIZE: u64 = 2 * CHUNK_SIZE as u64 + HEADER_SIZE as u64;

    fn fixture() -> (tempfile::TempDir, BallastManager) {
        let temp = tempfile::tempdir().unwrap();
        let mut manager = BallastManager::new_unfloored(
            temp.path().join("pool"),
            BallastConfig {
                file_count: 2,
                file_size_bytes: SIZE,
                replenish_cooldown_minutes: 0,
                auto_provision: true,
                overrides: BTreeMap::new(),
            },
        )
        .unwrap();
        manager.set_skip_fallocate(true);
        (temp, manager)
    }

    fn file_len(path: &Path) -> u64 {
        fs::symlink_metadata(path).map_or(0, |meta| meta.len())
    }

    fn assert_stopped(report: &ProvisionReport) {
        assert_eq!(report.files_created, 0, "{report:?}");
        assert_eq!(report.total_bytes, 0, "{report:?}");
        assert!(report.created.is_empty(), "{report:?}");
        assert_eq!(report.errors.len(), 1, "{report:?}");
    }

    #[test]
    fn revoked_growth_never_creates_a_pool_or_lock() {
        let (_temp, mut manager) = fixture();
        let result = manager.replenish_one_guarded(None, &|| false);
        assert!(matches!(
            result,
            Err(SbhError::Io { source, .. }) if source.kind() == ErrorKind::Interrupted
        ));
        assert!(!manager.ballast_dir.exists());
    }

    #[test]
    fn cancellation_after_a_real_chunk_discards_only_the_incomplete_new_slot() {
        let (temp, mut manager) = fixture();
        let path = manager.file_path(1);
        let neighbor = temp.path().join("unrelated");
        fs::write(&neighbor, b"retain unrelated data").unwrap();
        let observed = Cell::new(0);
        let allowed = || {
            let length = file_len(&path);
            observed.set(observed.get().max(length));
            length <= HEADER_SIZE as u64
        };
        let report = manager.replenish_one_guarded(None, &allowed).unwrap();
        assert_stopped(&report);
        assert_eq!(observed.get(), CHUNK_SIZE as u64 + HEADER_SIZE as u64);
        assert!(!path.exists());
        assert!(!manager.file_path(2).exists());
        assert_eq!(fs::read(neighbor).unwrap(), b"retain unrelated data");
        // A new generation with current authority can make a complete file.
        let completed = manager.replenish_one_guarded(None, &|| true).unwrap();
        assert_eq!(completed.files_created, 1, "{completed:?}");
        assert!(manager.verify_single_file(&path, 1).is_ok());
    }

    #[test]
    fn lost_headroom_or_revocation_during_its_probe_stops_between_chunks() {
        for revoke in [false, true] {
            let (_temp, mut manager) = fixture();
            let path = manager.file_path(1);
            let allowed = Cell::new(true);
            let observed = Cell::new(0);
            let free_check = || {
                let length = file_len(&path);
                observed.set(observed.get().max(length));
                if length > HEADER_SIZE as u64 {
                    if revoke {
                        allowed.set(false);
                        100.0
                    } else {
                        0.0
                    }
                } else {
                    100.0
                }
            };
            let report = manager
                .replenish_one_guarded(Some(&free_check), &|| allowed.get())
                .unwrap();
            assert_stopped(&report);
            assert_eq!(observed.get(), CHUNK_SIZE as u64 + HEADER_SIZE as u64);
            assert!(!path.exists());
            assert!(!manager.file_path(2).exists());
        }
    }

    #[test]
    fn changing_the_slot_or_pool_during_a_chunk_probe_keeps_replacements() {
        for replace_pool in [false, true] {
            let (temp, mut manager) = fixture();
            let path = manager.file_path(1);
            let original = temp.path().join("retained-original");
            let changed = Cell::new(false);
            let free_check = || {
                if !changed.get() && file_len(&path) > HEADER_SIZE as u64 {
                    changed.set(true);
                    if replace_pool {
                        fs::rename(path.parent().unwrap(), &original).unwrap();
                        fs::create_dir(path.parent().unwrap()).unwrap();
                    } else {
                        fs::rename(&path, &original).unwrap();
                    }
                    fs::write(&path, b"replacement must survive").unwrap();
                }
                100.0
            };
            let report = manager
                .replenish_one_guarded(Some(&free_check), &|| true)
                .unwrap();
            assert_stopped(&report);
            assert!(changed.get());
            assert_eq!(fs::read(&path).unwrap(), b"replacement must survive");
            if replace_pool {
                // New-slot rollback is relative to its original directory fd.
                assert!(!original.join(ballast_file_name(1)).exists());
            } else {
                // A renamed inode is no longer this attempt's named slot.
                assert_eq!(file_len(&original), CHUNK_SIZE as u64 + HEADER_SIZE as u64);
            }
            assert!(!manager.file_path(2).exists());
        }
    }

    #[test]
    fn cancelled_repair_keeps_the_existing_inode_header_and_reserve() {
        let (_temp, mut manager) = fixture();
        fs::create_dir_all(&manager.ballast_dir).unwrap();
        let path = manager.file_path(1);
        fs::write(&path, vec![7u8; SIZE as usize]).unwrap();
        let before = fs::metadata(&path).unwrap();
        let saw_payload_write = Cell::new(false);
        let allowed = || {
            let mut file = File::open(&path).unwrap();
            file.seek(SeekFrom::Start(HEADER_SIZE as u64)).unwrap();
            let mut bytes = [0; 32];
            file.read_exact(&mut bytes).unwrap();
            let changed = bytes != [7; 32];
            saw_payload_write.set(saw_payload_write.get() || changed);
            !changed
        };
        let report = manager.replenish_one_guarded(None, &allowed).unwrap();
        assert_stopped(&report);
        assert!(saw_payload_write.get());
        let after = fs::metadata(&path).unwrap();
        assert_eq!(after.ino(), before.ino());
        assert_eq!(after.len(), before.len());
        assert!(after.blocks() >= before.blocks());
        let mut header = [0; HEADER_SIZE];
        File::open(&path).unwrap().read_exact(&mut header).unwrap();
        assert_eq!(header, [7; HEADER_SIZE]);
        assert!(!manager.file_path(2).exists());
        assert_eq!(manager.available_count(), 1);
        assert_eq!(manager.release(1).unwrap().bytes_freed, SIZE);
    }

    #[test]
    fn chunk_headroom_charges_only_the_unwritten_remainder() {
        let (_temp, mut manager) = fixture();
        let path = manager.file_path(1);
        let total = 100_000_000_u64;
        manager.platform = Arc::new(
            MockPlatform::new(
                vec![MountPoint {
                    path: PathBuf::from("/"),
                    device: "test-device".to_string(),
                    fs_type: "mockfs".to_string(),
                    is_ram_backed: false,
                }],
                HashMap::from([(
                    PathBuf::from("/"),
                    FsStats {
                        total_bytes: total,
                        free_bytes: 90_000_000,
                        available_bytes: 90_000_000,
                        fs_type: "mockfs".to_string(),
                        mount_point: PathBuf::from("/"),
                        is_readonly: false,
                    },
                )]),
                MemoryInfo {
                    total_bytes: 1 << 30,
                    available_bytes: 1 << 29,
                    swap_total_bytes: 0,
                    swap_free_bytes: 0,
                },
                PlatformPaths::default(),
            )
            .with_block_count(&path, SIZE / 512),
        );
        manager.set_provision_floor(20.0);
        let free_check = || {
            let written = file_len(&path).saturating_sub(HEADER_SIZE as u64);
            let available = 20_000_000 + SIZE + 65_536 - written;
            available as f64 / total as f64 * 100.0
        };
        let report = manager
            .replenish_one_guarded(Some(&free_check), &|| true)
            .unwrap();
        assert_eq!(report.files_created, 1, "{report:?}");
        assert_eq!(report.total_bytes, SIZE);
        assert!(report.errors.is_empty(), "{report:?}");
        assert!(manager.verify_single_file(&path, 1).is_ok());
    }

    #[test]
    fn worker_snapshot_preserves_memory_without_rescanning_the_pool() {
        let (temp, mut manager) = fixture();
        manager.replenish_one(None).unwrap();
        let retained = temp.path().join("retained-pool");
        fs::rename(&manager.ballast_dir, retained).unwrap();
        let worker = manager.worker_snapshot();
        assert_eq!(worker.available_count(), 1);
        assert_eq!(worker.releasable_bytes(), SIZE);
        assert_eq!(worker.ballast_dir, manager.ballast_dir);
        assert_eq!(worker.config, manager.config);
        assert_eq!(worker.provision_floor, manager.provision_floor);
        assert_eq!(worker.skip_fallocate, manager.skip_fallocate);
    }
}
