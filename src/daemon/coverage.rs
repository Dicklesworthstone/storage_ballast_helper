//! Volumes that no scanner root covers.
//!
//! The daemon measures pressure only on the mounts of `scanner.root_paths`
//! (plus `/`). A volume nobody listed there was invisible: on css
//! (2026-10-23) TMPDIR and the build trees had moved to a ZFS pool that no
//! root covered, the pool's top-level quota reached zero, and sbh logged
//! nothing while 104 tasks blocked writing to it and sshd stopped answering.
//!
//! [`UncoveredMountTracker`] finds those volumes and classifies their free
//! space with the same thresholds the controllers use, so the daemon can
//! raise its ReclaimUnavailable alert for them. They only feed that alert:
//! they get no controller, never enter the worst-mount response and never
//! steer policy, so a data volume that is full by design cannot push the
//! global level to Critical.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::hash::BuildHasher;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::core::config::PressureConfig;
use crate::monitor::pid::{PressureLevel, classify_level};
use crate::platform::cleanup_catalog::{
    CATALOG_ROOTS, ExpandedCatalogRoot, catalog_roots_for_mount, user_homes,
};
use crate::platform::pal::{FsStats, MountPoint, Platform, find_mount};

/// How often the daemon re-enumerates mounts for this check. Not every tick:
/// 95328ba removed a per-tick statfs sweep of every mount.
pub const UNCOVERED_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Volumes smaller than this are not worth an alert.
pub const UNCOVERED_MIN_TOTAL_BYTES: u64 = 1 << 30;

/// At most this many capacity lookups are attempted per poll, including failures.
pub const UNCOVERED_MAX_MOUNTS: usize = 64;

/// Kernel pseudo filesystems, RAM-backed and image filesystems: like
/// [`NETWORK_FS_TYPES`], none of them holds local space this host can reclaim.
/// FUSE types are excluded by name part.
const NO_LOCAL_SPACE_FS_TYPES: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "devfs",
    "tmpfs",
    "ramfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "pstore",
    "bpf",
    "mqueue",
    "hugetlbfs",
    "configfs",
    "fusectl",
    "autofs",
    "binfmt_misc",
    "efivarfs",
    "nsfs",
    "rpc_pipefs",
    "selinuxfs",
    "squashfs",
    "iso9660",
    "overlay",
];

/// Filesystems whose data lies on another machine, or on a virtual machine's
/// host.
const NETWORK_FS_TYPES: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smb3",
    "smbfs",
    "ceph",
    "glusterfs",
    "afs",
    "afpfs",
    "webdav",
    "lustre",
    "gpfs",
    "beegfs",
    "orangefs",
    "9p",
    "virtiofs",
];

/// Kernel pseudo filesystems. They report a size, sometimes a full one
/// (macOS `devfs` always reads 100% used), but no file in them can be
/// reclaimed, so their "pressure" means nothing. `autofs` only marks where a
/// disk gets mounted, and asking it would mount that disk.
const KERNEL_PSEUDO_FS_TYPES: &[&str] = &[
    "autofs",
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "devfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "pstore",
    "bpf",
    "mqueue",
    "hugetlbfs",
    "configfs",
    "fusectl",
    "binfmt_misc",
    "efivarfs",
    "nsfs",
    "rpc_pipefs",
    "selinuxfs",
];

/// Whether `fs_type` is a kernel pseudo filesystem (see
/// [`KERNEL_PSEUDO_FS_TYPES`]); RAM-backed and network filesystems are not.
#[must_use]
pub fn is_kernel_pseudo_fs(fs_type: &str) -> bool {
    KERNEL_PSEUDO_FS_TYPES.contains(&fs_type)
}

/// Whether a disk of this type may leave a question unanswered for good.
///
/// A network disk whose server is gone does, and so does a FUSE program that
/// hangs. Whoever asks one hangs, even beyond `SIGKILL`. A local disk behind a
/// FUSE driver (`fuseblk`) is as good as any other. Linux calls the rest `fuse`
/// or `fuse.sshfs`; on macOS the name depends on the driver.
#[must_use]
pub fn may_never_answer(fs_type: &str) -> bool {
    NETWORK_FS_TYPES.contains(&fs_type)
        || (fs_type.contains("fuse") && !matches!(fs_type, "fuseblk" | "fusectl"))
}

/// Every mount in the kernel's table, disks of other machines included.
#[must_use]
pub fn all_mounts(platform: &dyn Platform) -> Vec<MountPoint> {
    let mut mounts = platform.mount_points().unwrap_or_default();
    mounts.extend(platform.network_mounts());
    mounts
}

/// How long one look at the mount table serves [`silent_mounts`].
#[cfg(not(test))]
const MOUNT_TABLE_IS_GOOD_FOR: Duration = Duration::from_secs(10);

/// The mounts of this host that decide whether a path is on a disk that
/// [`may_never_answer`]. The other ones are left out: a host can have a
/// thousand, and a sweep over all processes asks for every path.
#[cfg(not(test))]
#[must_use]
pub fn silent_mounts() -> Arc<[MountPoint]> {
    type Look = (Instant, Arc<[MountPoint]>);
    static KNOWN: parking_lot::Mutex<Option<Look>> = parking_lot::Mutex::new(None);
    let last = KNOWN.lock().clone();
    if let Some((as_of, mounts)) = &last
        && as_of.elapsed() < MOUNT_TABLE_IS_GOOD_FOR
    {
        return Arc::clone(mounts);
    }
    let platform = crate::platform::current();
    let mounts = match (platform.mount_points(), last) {
        // Such a disk is still there when sbh has no descriptor left.
        (Err(_), Some((_, mounts))) => mounts,
        (local, _) => {
            let mut mounts = local.unwrap_or_default();
            mounts.extend(platform.network_mounts());
            only_silent(mounts).into()
        }
    };
    *KNOWN.lock() = Some((Instant::now(), Arc::clone(&mounts)));
    mounts
}

#[cfg(test)]
thread_local! {
    /// What [`silent_mounts`] says in a test, which must not depend on its host.
    pub(crate) static TEST_SILENT_MOUNTS: std::cell::RefCell<Vec<MountPoint>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// What the test says is mounted.
#[cfg(test)]
pub fn silent_mounts() -> Arc<[MountPoint]> {
    only_silent(TEST_SILENT_MOUNTS.with_borrow(Clone::clone)).into()
}

/// [`silent_mounts`], with the disks that hold one of `roots` as good as any
/// other, wherever they are mounted. sbh works there, so it asks them anyway.
#[must_use]
pub fn silent_mounts_apart_from<'a>(roots: impl IntoIterator<Item = &'a Path>) -> Vec<MountPoint> {
    let mut mounts = silent_mounts().to_vec();
    if !mounts.iter().any(is_silent) {
        return mounts;
    }
    let roots: Vec<_> = roots.into_iter().collect();
    let holds_a_root = |mount: &MountPoint| {
        is_silent(mount) && roots.iter().any(|root| root.starts_with(&mount.path))
    };
    // Many FUSE programs give all their disks the same name, like `s3fs`.
    let names_its_server =
        |mount: &MountPoint| NETWORK_FS_TYPES.contains(&mount.fs_type.as_str()) && is_silent(mount);
    let asked: HashSet<_> = mounts
        .iter()
        .filter(|mount| names_its_server(mount) && holds_a_root(mount))
        .map(|mount| mount.device.clone())
        .collect();
    for mount in &mut mounts {
        if holds_a_root(mount) || (names_its_server(mount) && asked.contains(&mount.device)) {
            // It stays in the list, because it can hide an automount point.
            mount.fs_type.clear();
        }
    }
    mounts
}

/// How long a disk that [`may_never_answer`] gets for one answer.
const ANSWERS_WITHIN: Duration = Duration::from_secs(5);

/// What `question` finds out about `path`, also when `path` leads to a disk
/// that [`may_never_answer`].
///
/// A local disk is asked right here, and any other as [`ask_in_time`] does.
pub fn ask<T: Send + 'static>(
    path: &Path,
    question: impl FnOnce(&Path) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let mounts = silent_mounts();
    // The mounts have absolute paths.
    let from_root = std::path::absolute(path);
    let Some(there) = up_to_silent_disk(from_root.as_deref().unwrap_or(path), &mounts) else {
        return question(path);
    };
    let disk = find_mount(&there, &mounts).map_or_else(|| there.clone(), |at| at.path.clone());
    let path = path.to_path_buf();
    ask_in_time(&disk, move || question(&path))
}

/// Since when somebody has owed an answer, and how long to wait for it.
///
/// After `umount --lazy` it never comes, although another disk may be mounted
/// there by now. So sbh asks again after an hour, and then after two, four and
/// so on: each question can leave a thread behind that never ends.
#[derive(Debug)]
pub(crate) struct Silence {
    since: Instant,
    ask_after: Duration,
}

impl Silence {
    pub(crate) fn new() -> Self {
        Self {
            since: Instant::now(),
            ask_after: Duration::from_hours(1),
        }
    }

    /// Whether to ask again. Who is told so does it, and nobody else does until
    /// twice that time has passed.
    pub(crate) fn is_over(&mut self) -> bool {
        let over = self.since.elapsed() >= self.ask_after;
        if over {
            self.since = Instant::now();
            self.ask_after *= 2;
        }
        over
    }

    /// As if `time` had passed.
    #[cfg(test)]
    pub(crate) fn ages(&mut self, time: Duration) {
        self.since = self.since.checked_sub(time).unwrap();
    }
}

/// Who gave no answer yet, see [`ask_in_time`].
static UNANSWERED: parking_lot::Mutex<BTreeMap<PathBuf, Silence>> =
    parking_lot::Mutex::new(BTreeMap::new());

/// What `question` finds out, when that can hang for good because of `disk`.
///
/// A thread of its own asks. The caller gets an error after [`ANSWERS_WITHIN`],
/// and so does at once whoever asks that disk again before the thread returns,
/// or before the [`Silence`] is over.
pub fn ask_in_time<T: Send + 'static>(
    disk: &Path,
    question: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let no_answer = || {
        let why = format!("no answer from {}", disk.display());
        io::Error::new(io::ErrorKind::TimedOut, why)
    };
    let owes_one = |silence: &mut Silence| !silence.is_over();
    if UNANSWERED.lock().get_mut(disk).is_some_and(owes_one) {
        return Err(no_answer());
    }
    let (tell, told) = crossbeam_channel::bounded(1);
    let asked = disk.to_path_buf();
    std::thread::Builder::new()
        .name("sbh-far-disk".to_string())
        .spawn(move || {
            let answer = question();
            // Both under the lock: who has the answer can ask again.
            let mut unanswered = UNANSWERED.lock();
            unanswered.remove(&asked);
            let _ = tell.send(answer);
            drop(unanswered);
        })?;
    if let Ok(answer) = told.recv_timeout(ANSWERS_WITHIN) {
        return answer;
    }
    // Under the lock, so that an answer from just now is not missed.
    let mut unanswered = UNANSWERED.lock();
    told.try_recv().unwrap_or_else(|_| {
        unanswered
            .entry(disk.to_path_buf())
            .or_insert_with(Silence::new);
        Err(no_answer())
    })
}

/// What `test` finds while the network disk at `disk` is there, and then while
/// its server is gone. Nothing of it can be asked then, so a test sees a
/// question that went there by the answer.
#[cfg(test)]
pub(crate) fn with_a_network_disk<T>(disk: &Path, mut test: impl FnMut() -> T) -> [T; 2] {
    TEST_SILENT_MOUNTS.set(vec![MountPoint {
        path: disk.to_path_buf(),
        device: "server:/export".to_string(),
        fs_type: "nfs4".to_string(),
        is_ram_backed: false,
    }]);
    let there = test();
    UNANSWERED.lock().insert(disk.to_path_buf(), Silence::new());
    let gone = test();
    UNANSWERED.lock().remove(disk);
    TEST_SILENT_MOUNTS.take();
    [there, gone]
}

/// An automount point stays with all that is mounted there: only below the
/// folders where nothing is does a question call a server.
fn only_silent(mut mounts: Vec<MountPoint>) -> Vec<MountPoint> {
    let automounted: Vec<_> = mounts
        .iter()
        .filter(|mount| mount.fs_type == "autofs")
        .map(|mount| mount.path.clone())
        .collect();
    mounts.retain(|mount| {
        is_silent(mount)
            || automounted
                .iter()
                .any(|point| mount.path.starts_with(point))
    });
    mounts
}

/// Whether to stay away from this mount. When the disk with `/` itself does not
/// answer, nothing on the host does. A container can have such a one.
fn is_silent(mount: &MountPoint) -> bool {
    may_never_answer(&mount.fs_type) && mount.path != Path::new("/")
}

/// Whether a question for `path` goes to a disk that [`may_never_answer`],
/// for a path without links on the way. This does not look for any, so a sweep
/// can ask it for every path; [`on_silent_disk`] does.
#[must_use]
pub fn names_silent_disk(path: &Path, mounts: &[MountPoint]) -> bool {
    mounts
        .iter()
        .any(|mount| is_silent(mount) && path.starts_with(&mount.path))
        || find_mount(path, mounts).is_some_and(|mount| mount.fs_type == "autofs")
}

/// Whether a disk that [`may_never_answer`] is mounted on `path` itself.
#[must_use]
pub fn is_silent_mount_point(path: &Path) -> bool {
    silent_mounts()
        .iter()
        .any(|mount| is_silent(mount) && mount.path == path)
}

/// Links followed in one path, as many as Linux follows.
const MAX_LINKS: u32 = 40;

/// Whether `path` leads to a disk that [`may_never_answer`].
#[must_use]
pub fn on_silent_disk(path: &Path, mounts: &[MountPoint]) -> bool {
    up_to_silent_disk(path, mounts).is_some()
}

/// Where `path` leads when that is a disk that [`may_never_answer`]: without
/// the links on the way there, and as it stands from that disk on.
///
/// Asking the path itself would hang already. So this follows the links on the
/// way one by one and stops at the first name that is on such a disk: reading
/// a link asks only the disk that holds it. A name below an automount point
/// where nothing is mounted counts as well: asking for it calls the server.
#[must_use]
pub fn up_to_silent_disk(path: &Path, mounts: &[MountPoint]) -> Option<PathBuf> {
    fn parts(path: &Path) -> Vec<OsString> {
        path.iter().rev().map(ToOwned::to_owned).collect()
    }
    // Without such a disk and without automount points no link needs a look.
    if mounts.is_empty() {
        return None;
    }
    let silent = |here: &Path, last: bool| {
        find_mount(here, mounts).is_some_and(|mount| {
            is_silent(mount) || (mount.fs_type == "autofs" && (last || mount.path != here))
        })
    };
    let mut ahead = parts(path);
    let mut here = PathBuf::new();
    let mut links = 0;
    while let Some(part) = ahead.pop() {
        if part == ".." {
            here.pop();
            continue;
        }
        // The first part of an absolute path replaces what was there.
        here.push(part);
        if silent(&here, ahead.is_empty()) {
            here.extend(ahead.into_iter().rev());
            return Some(here);
        }
        if let Ok(target) = std::fs::read_link(&here) {
            links += 1;
            if links > MAX_LINKS {
                // The kernel gives up on such a path too, and at once.
                return None;
            }
            here.pop();
            ahead.extend(parts(&target));
        }
    }
    None
}

/// The homes whose caches the catalog names.
///
/// One on a disk of another machine is left out: a dead server would hang the
/// search in all the other homes. So a cache that such a home links back to a
/// disk of this host stays, too.
#[must_use]
pub fn catalog_homes(platform: &dyn Platform, mounts: &[MountPoint]) -> Vec<PathBuf> {
    user_homes(&platform.user_home(), |home| on_silent_disk(home, mounts))
}

/// The directories on `device` that catalog cleanup may take.
#[must_use]
pub fn catalog_roots_on_device(platform: &dyn Platform, device: u64) -> Vec<ExpandedCatalogRoot> {
    let mounts = all_mounts(platform);
    let homes = catalog_homes(platform, &mounts);
    let left_out = |path: &Path| on_silent_disk(path, &mounts);
    catalog_roots_for_mount(CATALOG_ROOTS, &homes, left_out, device)
}

/// Whether `mount` can hold local data that fills up.
#[must_use]
pub fn watchable_mount(mount: &MountPoint) -> bool {
    !mount.is_ram_backed
        && !mount.fs_type.contains("fuse")
        && !NETWORK_FS_TYPES.contains(&mount.fs_type.as_str())
        && !NO_LOCAL_SPACE_FS_TYPES.contains(&mount.fs_type.as_str())
}

/// The scanner roots that lie in the ZFS pool of the volume at `volume`.
///
/// Each dataset is a filesystem of its own, so a root in one covers none of
/// the others. They share the pool's free space though: what sbh deletes under
/// these roots helps `volume` too, unless a quota on it, or on a dataset above
/// it, is the limit.
#[must_use]
pub fn roots_in_same_pool(volume: &Path, roots: &[PathBuf], mounts: &[MountPoint]) -> Vec<PathBuf> {
    let pool_at = |path: &Path| {
        let owner = find_mount(path, mounts).filter(|owner| owner.fs_type == "zfs")?;
        owner
            .device
            .split(['/', '@'])
            .next()
            .filter(|pool| !pool.is_empty())
    };
    let Some(pool) = pool_at(volume) else {
        return Vec::new();
    };
    roots
        .iter()
        .filter(|root| pool_at(root) == Some(pool))
        .cloned()
        .collect()
}

/// A filesystem may have several usable aliases. A failed first alias must
/// not hide every other path to the same device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum FilesystemKey {
    Device { device: String, fs_type: String },
    Path { path: PathBuf, fs_type: String },
}

impl FilesystemKey {
    fn of(mount: &MountPoint) -> Self {
        if mount.device.is_empty() {
            Self::Path {
                path: mount.path.clone(),
                fs_type: mount.fs_type.clone(),
            }
        } else {
            Self::Device {
                device: mount.device.clone(),
                fs_type: mount.fs_type.clone(),
            }
        }
    }
}

struct ObservedPressure {
    mount: PathBuf,
    level: PressureLevel,
    observed_at: Instant,
    unknown: bool,
}

struct PendingFilesystem {
    key: FilesystemKey,
    next_alias: usize,
}

struct ObservationRound {
    started: Instant,
    last_poll: Instant,
    planned: bool,
    pending: VecDeque<PendingFilesystem>,
}

/// A bounded retry window consumes asynchronously requested observations
/// before their cache expires. Stalled volumes never cause endless polling.
const PROBE_RETRY_WINDOW: Duration = Duration::from_secs(10);
const PROBE_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// One capacity result with the native owner and acquisition time that
/// produced it. Cached counters must not be paired with a newer inventory's
/// replacement device or relabelled as a fresh observation.
#[derive(Clone)]
pub struct UncoveredObservation {
    /// Filesystem identity observed with these counters.
    pub owner: MountPoint,
    /// Counters measured on that owner.
    pub stats: FsStats,
    /// Original native acquisition time, preserved through cache hits.
    pub collected_at: Instant,
}

/// Observations for alerting only. Unknown readings preserve an incident's
/// history but must not emit reminders or authorize any cleanup.
pub struct UncoveredSnapshot {
    /// Latest observed level for each retained filesystem incident.
    pub levels: HashMap<PathBuf, PressureLevel>,
    /// Retained paths lacking a current successful observation.
    pub unknown: HashSet<PathBuf>,
    /// Old ownership disappeared, changed, or became covered by the monitor.
    /// Forget its notification acknowledgement before reporting a replacement.
    pub retired: Vec<PathBuf>,
}

/// Fair, bounded observation of local filesystems outside the pressure loop.
///
/// Each poll performs at most 64 capacity lookups, including failures. Rounds
/// rotate through devices, and failed aliases rotate within each selected
/// device. A missing sample preserves the last incident without inventing
/// recovery; topology changes retire the old device's incident explicitly.
#[derive(Default)]
pub struct UncoveredMountTracker {
    observed: HashMap<FilesystemKey, ObservedPressure>,
    alias_cursors: HashMap<FilesystemKey, usize>,
    cursor: Option<FilesystemKey>,
    round: Option<ObservationRound>,
    next_round: Option<Instant>,
    poll_interval: Option<Duration>,
}

impl UncoveredMountTracker {
    /// Match the collector's observation lifetime while retaining a small
    /// minimum wait and the normal half-second upper bound.
    pub fn set_poll_interval(&mut self, interval: Duration) {
        self.poll_interval = Some(interval.clamp(Duration::from_millis(5), PROBE_POLL_INTERVAL));
    }

    fn poll_interval(&self) -> Duration {
        self.poll_interval.unwrap_or(PROBE_POLL_INTERVAL)
    }

    /// Time until a pending result needs a lightweight wakeup. Idle rounds
    /// do not alter the daemon's sleep or pressure-control cadence.
    #[must_use]
    pub fn next_poll_delay(&self, now: Instant) -> Option<Duration> {
        self.round.as_ref().map(|round| {
            self.poll_interval()
                .saturating_sub(now.saturating_duration_since(round.last_poll))
        })
    }

    /// Whether the next bounded polling step is due.
    #[must_use]
    pub fn poll_due(&self, now: Instant) -> bool {
        self.round.as_ref().map_or_else(
            || self.next_round.is_none_or(|next| now >= next),
            |round| now.saturating_duration_since(round.last_poll) >= self.poll_interval(),
        )
    }

    /// Whether a requested round still needs its asynchronous results.
    #[must_use]
    pub fn has_pending_round(&self) -> bool {
        self.round.is_some()
    }

    /// Configuration changes invalidate coverage, not the last real incident.
    /// The next successful inventory decides which owners remain uncovered.
    pub fn invalidate(&mut self) {
        self.round = None;
        self.next_round = None;
        for observation in self.observed.values_mut() {
            observation.unknown = true;
        }
    }

    /// Inventory failure is unknown, never an empty mount list. Callers may
    /// poll an active round from their existing lightweight sleep wakeups;
    /// they need not accelerate the daemon's pressure-control tick.
    pub fn poll<S: BuildHasher>(
        &mut self,
        mounts: Option<&[MountPoint]>,
        monitored: &HashSet<PathBuf, S>,
        mut stat: impl FnMut(&MountPoint) -> Option<UncoveredObservation>,
        pressure: &PressureConfig,
        now: Instant,
    ) -> Option<UncoveredSnapshot> {
        if !self.poll_due(now) {
            return None;
        }
        let mut round = self.round.take().unwrap_or_else(|| ObservationRound {
            started: now,
            last_poll: now,
            planned: false,
            pending: VecDeque::new(),
        });
        round.last_poll = now;
        let mut retired = Vec::new();

        if let Some(mounts) = mounts {
            let groups = uncovered_groups(mounts, monitored);
            retired = self.retire_missing_owners(&groups);
            self.alias_cursors.retain(|key, _| groups.contains_key(key));

            self.plan_round(&mut round, &groups);
            round
                .pending
                .retain(|pending| groups.contains_key(&pending.key));
            // Every selected device receives at most one lookup in this poll.
            // Failures remain pending; the next poll tries its next alias.
            let attempts = round.pending.len().min(UNCOVERED_MAX_MOUNTS);
            for _ in 0..attempts {
                let mut pending = round.pending.pop_front().expect("pending device exists");
                let aliases = &groups[&pending.key];
                let alias_index = pending.next_alias % aliases.len();
                let alias = aliases[alias_index];
                pending.next_alias = (alias_index + 1) % aliases.len();
                let level = stat(alias)
                    .filter(|observation| {
                        self.observed
                            .get(&pending.key)
                            .is_none_or(|old| observation.collected_at >= old.observed_at)
                    })
                    .and_then(|observation| {
                        observed_level(alias, &observation, pressure)
                            .map(|level| (level, observation.collected_at))
                    });
                if let Some((level, observed_at)) = level {
                    self.alias_cursors.insert(pending.key.clone(), alias_index);
                    let reported = self
                        .observed
                        .get(&pending.key)
                        .map_or_else(|| alias.path.clone(), |old| old.mount.clone());
                    self.observed.insert(
                        pending.key,
                        ObservedPressure {
                            mount: reported,
                            level,
                            observed_at,
                            unknown: false,
                        },
                    );
                } else {
                    self.alias_cursors
                        .insert(pending.key.clone(), pending.next_alias);
                    if let Some(old) = self.observed.get_mut(&pending.key) {
                        old.unknown = true;
                    }
                    round.pending.push_back(pending);
                }
            }
        } else {
            for observation in self.observed.values_mut() {
                observation.unknown = true;
            }
        }

        if (round.planned && round.pending.is_empty())
            || now.saturating_duration_since(round.started) >= PROBE_RETRY_WINDOW
        {
            self.next_round = now.checked_add(UNCOVERED_REFRESH_INTERVAL);
        } else {
            self.round = Some(round);
        }
        Some(self.snapshot(now, retired))
    }

    fn plan_round(
        &mut self,
        round: &mut ObservationRound,
        groups: &BTreeMap<FilesystemKey, Vec<&MountPoint>>,
    ) {
        if round.planned {
            return;
        }
        let keys: Vec<_> = groups.keys().cloned().collect();
        let start = self
            .cursor
            .as_ref()
            .and_then(|cursor| keys.iter().position(|key| key > cursor))
            .unwrap_or(0);
        round.pending = keys
            .iter()
            .cycle()
            .skip(start)
            .take(keys.len().min(UNCOVERED_MAX_MOUNTS))
            .cloned()
            .map(|key| {
                let next_alias = self.alias_cursors.get(&key).copied().unwrap_or(0);
                PendingFilesystem { key, next_alias }
            })
            .collect();
        self.cursor = round.pending.back().map(|pending| pending.key.clone());
        round.planned = true;
    }

    fn retire_missing_owners(
        &mut self,
        groups: &BTreeMap<FilesystemKey, Vec<&MountPoint>>,
    ) -> Vec<PathBuf> {
        let mut retired = Vec::new();
        self.observed.retain(|key, observation| {
            let Some(aliases) = groups.get(key) else {
                retired.push(observation.mount.clone());
                return false;
            };
            if !aliases.iter().any(|alias| alias.path == observation.mount) {
                retired.push(observation.mount.clone());
                observation.mount.clone_from(&aliases[0].path);
                observation.unknown = true;
            }
            true
        });
        retired.sort();
        retired
    }

    fn snapshot(&self, now: Instant, retired: Vec<PathBuf>) -> UncoveredSnapshot {
        let mut levels = HashMap::new();
        let mut unknown = HashSet::new();
        for observation in self.observed.values() {
            levels.insert(observation.mount.clone(), observation.level);
            if observation.unknown
                || now.saturating_duration_since(observation.observed_at)
                    > UNCOVERED_REFRESH_INTERVAL
            {
                unknown.insert(observation.mount.clone());
            }
        }
        UncoveredSnapshot {
            levels,
            unknown,
            retired,
        }
    }
}

fn uncovered_groups<'a, S: BuildHasher>(
    mounts: &'a [MountPoint],
    monitored: &HashSet<PathBuf, S>,
) -> BTreeMap<FilesystemKey, Vec<&'a MountPoint>> {
    let covered: HashSet<_> = mounts
        .iter()
        .filter(|mount| monitored.contains(&mount.path))
        .map(FilesystemKey::of)
        .collect();
    let mut groups = BTreeMap::<FilesystemKey, Vec<&MountPoint>>::new();
    for mount in mounts.iter().filter(|mount| watchable_mount(mount)) {
        let key = FilesystemKey::of(mount);
        if !covered.contains(&key) {
            groups.entry(key).or_default().push(mount);
        }
    }
    for aliases in groups.values_mut() {
        // Preserve the native inventory's preferred alias while deduplicating.
        let mut seen = HashSet::new();
        aliases.retain(|alias| seen.insert(alias.path.clone()));
    }
    groups
}

fn observed_level(
    mount: &MountPoint,
    observation: &UncoveredObservation,
    pressure: &PressureConfig,
) -> Option<PressureLevel> {
    let stats = &observation.stats;
    if observation.owner != *mount
        || stats.mount_point != mount.path
        || stats.fs_type != mount.fs_type
        || stats.is_readonly
        || stats.total_bytes < UNCOVERED_MIN_TOTAL_BYTES
        || stats.free_bytes > stats.total_bytes
        || stats.available_bytes > stats.free_bytes
    {
        return None;
    }
    let [green, yellow, orange, red] = pressure.free_pct_thresholds_for(stats.total_bytes);
    Some(classify_level(stats.free_pct(), green, yellow, orange, red))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_that_leads_to_a_disk_without_an_answer_is_known_without_asking() {
        let mount = |path: &str, fs_type: &str| MountPoint {
            path: path.into(),
            device: "x".into(),
            fs_type: fs_type.into(),
            is_ram_backed: false,
        };
        let mounts = [
            mount("/", "ext4"),
            mount("/nas", "nfs4"),
            mount("/nas/local", "ext4"),
            // Not below `/home`: on a Mac that is a link to somewhere else.
            mount("/people/me/remote", "fuse.sshfs"),
            mount("/auto", "autofs"),
            mount("/auto/there", "ext4"),
        ];
        for (path, silent) in [
            ("/auto/there/cache", false),
            ("/auto/elsewhere", true),
            ("/auto", true),
            ("/people/me", false),
            ("/people/me/remote/cache", true),
            ("/nas/me", true),
            // The way to this local disk goes through the other one.
            ("/nas/local/me", true),
            ("/nasty", false),
        ] {
            assert_eq!(on_silent_disk(Path::new(path), &mounts), silent, "{path}");
        }
        assert!(!on_silent_disk(Path::new("/nas/me"), &[]));

        // `/home/me -> /nas/me` hangs whoever asks for it, by any way there.
        #[cfg(unix)]
        {
            let homes = tempfile::tempdir().unwrap();
            let homes = homes.path().canonicalize().unwrap();
            std::fs::create_dir(homes.join("local")).unwrap();
            for (link, target, silent) in [
                ("me", "/nas/me", true),
                ("nested", "me/cache", true),
                ("sideways", "local/../me", true),
                ("back", "/nas/../home/me", true),
                ("here", "local", false),
                ("loop", "loop", false),
            ] {
                let link = homes.join(link);
                std::os::unix::fs::symlink(target, &link).unwrap();
                let below = link.join("cache");
                assert_eq!(on_silent_disk(&below, &mounts), silent, "{target}");
            }
            assert_eq!(
                up_to_silent_disk(&homes.join("nested/deep"), &mounts),
                Some("/nas/me/cache/deep".into())
            );
        }
    }

    /// The names that macOS gives FUSE disks come from the driver.
    #[test]
    fn network_and_fuse_disks_may_never_answer_and_local_ones_do() {
        for fs_type in [
            "nfs",
            "nfs4",
            "cifs",
            "smbfs",
            "afpfs",
            "webdav",
            "lustre",
            "gpfs",
            "beegfs",
            "9p",
            "virtiofs",
            "fuse",
            "fuse.sshfs",
            "macfuse",
            "osxfuse",
        ] {
            assert!(may_never_answer(fs_type), "{fs_type}");
        }
        for fs_type in [
            "ext4", "btrfs", "apfs", "tmpfs", "fuseblk", "fusectl", "autofs", "",
        ] {
            assert!(!may_never_answer(fs_type), "{fs_type}");
        }
    }

    fn silent_test_mounts(mounts: &[(&str, &str, &str)]) {
        let mount = |&(path, device, fs_type): &(&str, &str, &str)| MountPoint {
            path: path.into(),
            device: device.into(),
            fs_type: fs_type.into(),
            is_ram_backed: false,
        };
        TEST_SILENT_MOUNTS.set(mounts.iter().map(mount).collect());
    }

    /// All automount points of systemd have the same device, and one of them
    /// stands below the disk that it has mounted. So do the disks of many a FUSE
    /// program.
    #[test]
    fn only_the_disk_that_holds_a_root_is_asked() {
        silent_test_mounts(&[
            ("/", "overlay", "fuse.overlayfs"),
            ("/data", "/dev/sda", "ext4"),
            ("/mnt/a", "systemd-1", "autofs"),
            ("/mnt/a", "server:/a", "nfs4"),
            ("/mnt/b", "systemd-1", "autofs"),
            ("/also/a", "server:/a", "nfs4"),
            ("/c", "server:/c", "nfs4"),
            ("/s3/a", "s3fs", "fuse.s3fs"),
            ("/s3/b", "s3fs", "fuse.s3fs"),
        ]);
        let listed: Vec<_> = silent_mounts().iter().map(|at| at.path.clone()).collect();
        let expected = [
            "/mnt/a", "/mnt/a", "/mnt/b", "/also/a", "/c", "/s3/a", "/s3/b",
        ];
        assert_eq!(listed, expected.map(PathBuf::from));

        for (root, asked) in [
            ("/data/tmp", vec!["/data/x", "/x"]),
            ("/mnt/a/tmp", vec!["/data/x", "/x", "/mnt/a/x", "/also/a/x"]),
            ("/s3/a/tmp", vec!["/data/x", "/x", "/s3/a/x"]),
        ] {
            let mounts = silent_mounts_apart_from([Path::new(root)]);
            for path in [
                "/data/x",
                "/x",
                "/mnt/a/x",
                "/also/a/x",
                "/mnt/b/x",
                "/c/x",
                "/s3/a/x",
                "/s3/b/x",
            ] {
                let silent = names_silent_disk(Path::new(path), &mounts);
                assert_eq!(silent, !asked.contains(&path), "{root}: {path}");
                assert_eq!(silent, on_silent_disk(Path::new(path), &mounts), "{path}");
            }
        }
        assert!(is_silent_mount_point(Path::new("/c")));
        assert!(!is_silent_mount_point(Path::new("/c/x")));
        assert!(!is_silent_mount_point(Path::new("/")));
        TEST_SILENT_MOUNTS.take();
    }

    #[test]
    fn a_disk_that_does_not_answer_is_asked_again_when_it_does() {
        silent_test_mounts(&[("/sbh-test/far", "x", "nfs4"), ("/sbh-test/b", "y", "nfs4")]);
        let far = Path::new("/sbh-test/far/file");
        assert_eq!(ask(far, |path| Ok(path.to_path_buf())).unwrap(), far);
        let gone = ask(far, |path| std::fs::read(path)).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound);

        let (answer, waits) = crossbeam_channel::bounded::<()>(0);
        let hangs = ask(far, move |_| Ok(waits.recv().is_ok())).unwrap_err();
        assert_eq!(hangs.to_string(), "no answer from /sbh-test/far");
        // Nobody else hangs there, and other disks go on.
        let next = ask(far, |_| Ok(())).unwrap_err();
        assert_eq!(next.kind(), io::ErrorKind::TimedOut);
        // `cd / && sbh scan sbh-test/far` leads there, too.
        let here = std::env::current_dir().unwrap();
        let up: PathBuf = here.iter().skip(1).map(|_| "..").collect();
        let next = ask(&up.join("sbh-test/far"), |_| Ok(())).unwrap_err();
        assert_eq!(next.kind(), io::ErrorKind::TimedOut);
        assert_eq!(ask(Path::new("/sbh-test/b/file"), |_| Ok(1)).unwrap(), 1);
        assert_eq!(ask(Path::new("/sbh-test/local"), |_| Ok(2)).unwrap(), 2);

        answer.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while ask(far, |_| Ok(())).is_err() {
            assert!(Instant::now() < deadline, "the disk answers again");
            std::thread::sleep(Duration::from_millis(5));
        }

        // After `umount --lazy`, nobody answers the first question. An hour
        // later another disk can be there. If that one does not answer either,
        // the next question comes after two hours.
        let (_keep, never) = crossbeam_channel::bounded::<()>(0);
        let hangs = |path: &Path| {
            let never = never.clone();
            ask(path, move |_| Ok(never.recv().is_ok())).is_err()
        };
        let passes = |minutes| {
            let far = Path::new("/sbh-test/far");
            let time = Duration::from_mins(minutes);
            UNANSWERED.lock().get_mut(far).unwrap().ages(time);
        };
        assert!(hangs(far));
        passes(50);
        assert!(ask(far, |_| Ok(())).is_err());
        passes(20);
        assert!(hangs(far));
        passes(100);
        assert!(ask(far, |_| Ok(())).is_err());
        passes(30);
        assert!(ask(far, |_| Ok(())).is_ok());
        assert!(ask(far, |_| Ok(())).is_ok());
        TEST_SILENT_MOUNTS.take();
    }

    #[test]
    fn kernel_pseudo_filesystems_are_named_and_others_are_not() {
        for fs in ["devfs", "proc", "sysfs", "cgroup2", "autofs"] {
            assert!(is_kernel_pseudo_fs(fs), "{fs}");
            assert!(NO_LOCAL_SPACE_FS_TYPES.contains(&fs), "{fs}");
        }
        for fs in ["apfs", "ext4", "zfs", "tmpfs", "nfs", "btrfs"] {
            assert!(!is_kernel_pseudo_fs(fs), "{fs}");
        }
    }

    const GIB: u64 = 1 << 30;

    impl UncoveredMountTracker {
        /// Capacity-only fixtures stand for current, coherently owned samples.
        /// Provenance regressions below call poll directly with native frames.
        fn poll_stats<S: BuildHasher>(
            &mut self,
            mounts: Option<&[MountPoint]>,
            monitored: &HashSet<PathBuf, S>,
            mut stat: impl FnMut(&Path) -> Option<FsStats>,
            pressure: &PressureConfig,
            now: Instant,
        ) -> Option<UncoveredSnapshot> {
            self.poll(
                mounts,
                monitored,
                |owner| {
                    Some(UncoveredObservation {
                        owner: owner.clone(),
                        stats: stat(&owner.path)?,
                        collected_at: now,
                    })
                },
                pressure,
                now,
            )
        }
    }

    fn mount(path: &str, device: &str, fs_type: &str) -> MountPoint {
        MountPoint {
            path: PathBuf::from(path),
            device: device.to_string(),
            fs_type: fs_type.to_string(),
            is_ram_backed: fs_type == "tmpfs" || fs_type == "ramfs",
        }
    }

    fn stats(mount_point: &str, total_gib: u64, available_gib: u64) -> FsStats {
        FsStats {
            total_bytes: total_gib * GIB,
            free_bytes: available_gib * GIB,
            available_bytes: available_gib * GIB,
            fs_type: "zfs".to_string(),
            mount_point: PathBuf::from(mount_point),
            is_readonly: false,
        }
    }

    fn levels_once(
        mounts: &[MountPoint],
        monitored: &HashSet<PathBuf>,
        stat: impl FnMut(&Path) -> Option<FsStats>,
        pressure: &PressureConfig,
    ) -> HashMap<PathBuf, PressureLevel> {
        UncoveredMountTracker::default()
            .poll_stats(Some(mounts), monitored, stat, pressure, Instant::now())
            .unwrap()
            .levels
    }

    /// The css layout on 2026-10-23: only `/` monitored, TMPDIR's ZFS
    /// dataset at zero available behind the pool's top-level quota.
    #[test]
    fn css_tmpdir_dataset_at_quota_is_reported_critical() {
        let mounts = vec![
            mount("/", "/dev/nvme0n1p4", "ext4"),
            mount("/proc", "proc", "proc"),
            mount("/dev/shm", "tmpfs", "tmpfs"),
            mount("/data/ssd", "buildpool", "zfs"),
            mount("/data/ssd/tmp", "buildpool/tmp", "zfs"),
            mount("/data/ssd/build", "buildpool/build", "zfs"),
            mount("/mnt/nas", "nas", "fuseblk"),
        ];
        let monitored: HashSet<PathBuf> = [PathBuf::from("/")].into();
        let stat = |path: &Path| match path.to_str()? {
            // The pool's own root dataset: 512 MiB, under the size floor.
            "/data/ssd" => Some(FsStats {
                total_bytes: GIB / 2,
                ..stats("/data/ssd", 0, 0)
            }),
            "/data/ssd/tmp" => Some(stats("/data/ssd/tmp", 440, 0)),
            "/data/ssd/build" => Some(stats("/data/ssd/build", 800, 400)),
            "/mnt/nas" => Some(stats("/mnt/nas", 10_000, 10)),
            _ => None,
        };
        let levels = levels_once(&mounts, &monitored, stat, &PressureConfig::default());

        assert_eq!(
            levels.get(Path::new("/data/ssd/tmp")),
            Some(&PressureLevel::Critical)
        );
        assert_eq!(
            levels.get(Path::new("/data/ssd/build")),
            Some(&PressureLevel::Green)
        );
        assert!(!levels.contains_key(Path::new("/")), "monitored already");
        assert!(!levels.contains_key(Path::new("/proc")));
        assert!(!levels.contains_key(Path::new("/dev/shm")));
        assert!(!levels.contains_key(Path::new("/mnt/nas")), "network/FUSE");
        assert!(
            !levels.contains_key(Path::new("/data/ssd")),
            "smaller than {UNCOVERED_MIN_TOTAL_BYTES} bytes"
        );
    }

    /// css on 2026-12-24: six datasets full with the pool, two others cleaned.
    #[test]
    fn a_root_in_another_dataset_of_the_pool_is_found_and_no_other() {
        let mounts = [
            mount("/", "/dev/nvme0n1p4", "ext4"),
            mount("/data/ssd", "buildpool", "zfs"),
            mount("/data/ssd/tmp", "buildpool/tmp", "zfs"),
            mount("/data/ssd/build", "buildpool/build", "zfs"),
            mount("/data/ssd/archive", "buildpool/archive", "zfs"),
            mount("/data/ssd/snapshot", "buildpool@daily", "zfs"),
            mount("/bulk/parked", "buildpool2/parked", "zfs"),
            mount("/disk", "buildpool/tmp", "ext4"),
            mount("/unnamed", "", "zfs"),
            mount("/unnamed-too", "", "zfs"),
        ];
        let roots = [
            "/data/tmp",
            "/data/ssd/tmp",
            "/data/ssd/build/ci",
            "/unnamed",
        ]
        .map(PathBuf::from);
        let in_pool = ["/data/ssd/tmp", "/data/ssd/build/ci"].map(PathBuf::from);
        for (volume, expected) in [
            ("/data/ssd/archive", &in_pool[..]),
            ("/data/ssd", &in_pool[..]),
            ("/data/ssd/snapshot", &in_pool[..]),
            ("/bulk/parked", &[]),
            ("/disk", &[]),
            ("/unnamed-too", &[]),
            ("/", &[]),
        ] {
            assert_eq!(
                roots_in_same_pool(Path::new(volume), &roots, &mounts),
                expected,
                "{volume}"
            );
        }
    }

    #[test]
    fn bind_mounts_shadowed_paths_and_read_only_volumes_are_skipped() {
        let mounts = vec![
            mount("/", "/dev/sda1", "ext4"),
            // A bind mount of the monitored root device.
            mount("/srv/bound-root", "/dev/sda1", "ext4"),
            mount("/data/ssd/work", "buildpool/work", "zfs"),
            // The same dataset bind-mounted again: one entry per device.
            mount("/data/projects/mtdt/scratch/ssd", "buildpool/work", "zfs"),
            // statfs resolves to another mount (shadowed path).
            mount("/data/old", "/dev/sdb1", "ext4"),
            mount("/media/ro", "/dev/sdc1", "ext4"),
        ];
        let monitored: HashSet<PathBuf> = [PathBuf::from("/")].into();
        let stat = |path: &Path| match path.to_str()? {
            "/data/ssd/work" => Some(stats("/data/ssd/work", 1000, 30)),
            "/data/projects/mtdt/scratch/ssd" => {
                Some(stats("/data/projects/mtdt/scratch/ssd", 1000, 30))
            }
            "/media/ro" => Some(FsStats {
                is_readonly: true,
                ..stats("/media/ro", 500, 0)
            }),
            // `/`, its bind mount, and the shadowed `/data/old` all resolve to `/`.
            _ => Some(stats("/", 900, 100)),
        };
        let levels = levels_once(&mounts, &monitored, stat, &PressureConfig::default());

        assert_eq!(
            levels.keys().collect::<Vec<_>>(),
            vec![Path::new("/data/ssd/work")],
            "{levels:?}"
        );
        // 3% free: below the default red threshold.
        assert_eq!(levels[Path::new("/data/ssd/work")], PressureLevel::Critical);
    }

    #[test]
    fn measurement_is_bounded() {
        let mounts: Vec<MountPoint> = (0..UNCOVERED_MAX_MOUNTS + 10)
            .map(|i| mount(&format!("/vol/{i}"), &format!("dev{i}"), "ext4"))
            .collect();
        let calls = std::cell::Cell::new(0_usize);
        let stat = |path: &Path| {
            calls.set(calls.get() + 1);
            Some(FsStats {
                fs_type: "ext4".into(),
                ..stats(path.to_str().unwrap(), 100, 50)
            })
        };
        let levels = levels_once(&mounts, &HashSet::new(), stat, &PressureConfig::default());
        assert_eq!(levels.len(), UNCOVERED_MAX_MOUNTS);
        assert_eq!(calls.get(), UNCOVERED_MAX_MOUNTS);
    }

    #[test]
    fn failed_and_ineligible_probes_count_toward_budget_and_later_mounts_get_a_turn() {
        let mounts: Vec<_> = (0..UNCOVERED_MAX_MOUNTS + 10)
            .map(|index| {
                mount(
                    &format!("/vol/{index:03}"),
                    &format!("device-{index:03}"),
                    "zfs",
                )
            })
            .collect();
        let mut tracker = UncoveredMountTracker::default();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let calls = std::cell::Cell::new(0);
        let probe = |path: &Path| {
            calls.set(calls.get() + 1);
            let index: usize = path.file_name()?.to_str()?.parse().ok()?;
            if index >= UNCOVERED_MAX_MOUNTS {
                return Some(stats(path.to_str()?, 100, 0));
            }
            match index % 4 {
                0 => None,
                1 => Some(FsStats {
                    is_readonly: true,
                    ..stats(path.to_str()?, 100, 0)
                }),
                2 => Some(stats(path.to_str()?, 0, 0)),
                _ => Some(FsStats {
                    available_bytes: 101 * GIB,
                    ..stats(path.to_str()?, 100, 50)
                }),
            }
        };
        let initial = tracker
            .poll_stats(Some(&mounts), &monitored, probe, &pressure, start)
            .unwrap();
        assert!(initial.levels.is_empty());
        assert_eq!(calls.get(), UNCOVERED_MAX_MOUNTS);
        assert!(tracker.has_pending_round());
        calls.set(0);
        tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                probe,
                &pressure,
                start + PROBE_RETRY_WINDOW,
            )
            .unwrap();
        assert_eq!(calls.get(), UNCOVERED_MAX_MOUNTS);
        assert!(!tracker.has_pending_round());
        assert!(
            !tracker.poll_due(start + PROBE_RETRY_WINDOW + PROBE_POLL_INTERVAL),
            "unavailable volumes must back off after their retry window"
        );
        calls.set(0);
        let later = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                probe,
                &pressure,
                start + PROBE_RETRY_WINDOW + UNCOVERED_REFRESH_INTERVAL,
            )
            .unwrap();
        assert_eq!(calls.get(), UNCOVERED_MAX_MOUNTS);
        for volume in &mounts[UNCOVERED_MAX_MOUNTS..] {
            assert_eq!(
                later.levels.get(&volume.path),
                Some(&PressureLevel::Critical),
                "failed early probes must not permanently hide {}",
                volume.path.display()
            );
        }
    }

    #[test]
    fn failed_first_alias_does_not_hide_an_exhausted_filesystem() {
        let mounts = [
            mount("/alias-a", "buildpool", "zfs"),
            mount("/alias-b", "buildpool", "zfs"),
        ];
        let mut tracker = UncoveredMountTracker::default();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let probe =
            |path: &Path| (path == Path::new("/alias-b")).then(|| stats("/alias-b", 100, 0));
        assert!(
            tracker
                .poll_stats(Some(&mounts), &monitored, probe, &pressure, start)
                .unwrap()
                .levels
                .is_empty()
        );
        let observed = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                probe,
                &pressure,
                start + PROBE_POLL_INTERVAL,
            )
            .unwrap();
        assert_eq!(
            observed.levels,
            HashMap::from([(PathBuf::from("/alias-b"), PressureLevel::Critical)])
        );
        assert!(observed.unknown.is_empty());
        assert!(!tracker.has_pending_round());
    }

    #[test]
    fn missing_or_invalid_readings_hold_an_incident_until_verified_recovery() {
        let mounts = [mount("/work", "buildpool", "zfs")];
        let mut tracker = UncoveredMountTracker::default();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |_| Some(stats("/work", 100, 0)),
                &pressure,
                start,
            )
            .unwrap();
        let missing = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |_| None,
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL,
            )
            .unwrap();
        assert_eq!(missing.levels[Path::new("/work")], PressureLevel::Critical);
        assert!(missing.unknown.contains(Path::new("/work")));
        assert!(missing.retired.is_empty());

        let invalid = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |_| {
                    Some(FsStats {
                        available_bytes: 101 * GIB,
                        ..stats("/work", 100, 50)
                    })
                },
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + PROBE_POLL_INTERVAL,
            )
            .unwrap();
        assert_eq!(invalid.levels[Path::new("/work")], PressureLevel::Critical);
        assert!(invalid.unknown.contains(Path::new("/work")));
        let healthy = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |_| Some(stats("/work", 100, 50)),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + PROBE_POLL_INTERVAL * 2,
            )
            .unwrap();
        assert_eq!(healthy.levels[Path::new("/work")], PressureLevel::Green);
        assert!(healthy.unknown.is_empty());
    }

    #[test]
    fn inventory_failure_is_unknown_but_removal_and_new_coverage_retire_ownership() {
        let mounts = [
            mount("/work", "buildpool", "zfs"),
            mount("/covered-alias", "buildpool", "zfs"),
        ];
        let mut tracker = UncoveredMountTracker::default();
        let mut monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |path| Some(stats(path.to_str()?, 100, 0)),
                &pressure,
                start,
            )
            .unwrap();
        let missing = tracker
            .poll_stats(
                None,
                &monitored,
                |_| panic!("inventory failure must not probe an invented owner"),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL,
            )
            .unwrap();
        assert_eq!(missing.levels.len(), 1);
        assert_eq!(missing.unknown.len(), 1);
        assert!(missing.retired.is_empty());

        monitored.insert(PathBuf::from("/work"));
        let covered = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |_| panic!("already monitored device must not be probed"),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + PROBE_POLL_INTERVAL,
            )
            .unwrap();
        assert!(covered.levels.is_empty());
        assert_eq!(covered.retired, vec![PathBuf::from("/work")]);

        // A configuration change can make the same device uncovered again.
        monitored.clear();
        tracker.invalidate();
        let reopened = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |path| Some(stats(path.to_str()?, 100, 0)),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + PROBE_POLL_INTERVAL * 2,
            )
            .unwrap();
        assert_eq!(reopened.levels.len(), 1);
        tracker.invalidate();
        let removed = tracker
            .poll_stats(
                Some(&[]),
                &monitored,
                |_| panic!("removed mounts must not be probed"),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + PROBE_POLL_INTERVAL * 3,
            )
            .unwrap();
        assert!(removed.levels.is_empty());
        assert_eq!(removed.retired, vec![PathBuf::from("/work")]);
    }

    #[test]
    fn replacement_at_the_same_path_cannot_inherit_the_old_incident() {
        let old = [mount("/work", "old-device", "zfs")];
        let new = [mount("/work", "new-device", "zfs")];
        let mut tracker = UncoveredMountTracker::default();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        tracker
            .poll_stats(
                Some(&old),
                &monitored,
                |_| Some(stats("/work", 100, 0)),
                &pressure,
                start,
            )
            .unwrap();
        let replaced = tracker
            .poll_stats(
                Some(&new),
                &monitored,
                |_| None,
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL,
            )
            .unwrap();
        assert!(replaced.levels.is_empty());
        assert!(replaced.unknown.is_empty());
        assert_eq!(replaced.retired, vec![PathBuf::from("/work")]);
    }

    #[test]
    fn stalled_inventory_retry_window_is_bounded() {
        let mut tracker = UncoveredMountTracker::default();
        let start = Instant::now();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        for elapsed in [Duration::ZERO, PROBE_POLL_INTERVAL, PROBE_RETRY_WINDOW] {
            tracker
                .poll_stats(
                    None,
                    &monitored,
                    |_| panic!("no inventory"),
                    &pressure,
                    start + elapsed,
                )
                .unwrap();
        }
        assert!(!tracker.has_pending_round());
        assert!(
            tracker
                .poll_stats(
                    None,
                    &monitored,
                    |_| panic!("no inventory"),
                    &pressure,
                    start + PROBE_RETRY_WINDOW + PROBE_POLL_INTERVAL,
                )
                .is_none()
        );
    }

    #[test]
    fn failed_alias_rotation_survives_the_end_of_a_retry_window() {
        let mounts: Vec<_> = (0..30)
            .map(|index| mount(&format!("/alias/{index:02}"), "buildpool", "zfs"))
            .collect();
        let mut tracker = UncoveredMountTracker::default();
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let probe =
            |path: &Path| (path == Path::new("/alias/25")).then(|| stats("/alias/25", 100, 0));
        for step in 0..=20 {
            let snapshot = tracker
                .poll_stats(
                    Some(&mounts),
                    &monitored,
                    probe,
                    &pressure,
                    start + PROBE_POLL_INTERVAL * step,
                )
                .unwrap();
            assert!(snapshot.levels.is_empty());
        }
        assert!(!tracker.has_pending_round());
        let next_round = start + PROBE_RETRY_WINDOW + UNCOVERED_REFRESH_INTERVAL;
        let mut observed = None;
        for step in 0..5 {
            observed = tracker.poll_stats(
                Some(&mounts),
                &monitored,
                probe,
                &pressure,
                next_round + PROBE_POLL_INTERVAL * step,
            );
        }
        assert_eq!(
            observed.unwrap().levels[Path::new("/alias/25")],
            PressureLevel::Critical
        );
        let next = tracker
            .poll_stats(
                Some(&mounts),
                &monitored,
                |path| {
                    assert_eq!(path, Path::new("/alias/25"), "reuse the working alias");
                    Some(stats("/alias/25", 100, 50))
                },
                &pressure,
                next_round + PROBE_POLL_INTERVAL * 4 + UNCOVERED_REFRESH_INTERVAL,
            )
            .unwrap();
        assert_eq!(next.levels[Path::new("/alias/25")], PressureLevel::Green);
    }

    fn native_observation(
        owner: &MountPoint,
        available_gib: u64,
        collected_at: Instant,
    ) -> UncoveredObservation {
        UncoveredObservation {
            owner: owner.clone(),
            stats: FsStats {
                fs_type: owner.fs_type.clone(),
                ..stats(owner.path.to_str().unwrap(), 100, available_gib)
            },
            collected_at,
        }
    }

    #[test]
    fn new_inventory_owner_cannot_borrow_cached_counters_from_the_replaced_device() {
        let old = mount("/work", "old-device", "zfs");
        let new = mount("/work", "new-device", "zfs");
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let mut tracker = UncoveredMountTracker::default();
        tracker
            .poll(
                Some(std::slice::from_ref(&old)),
                &monitored,
                |_| Some(native_observation(&old, 0, start)),
                &pressure,
                start,
            )
            .unwrap();

        // The inventory refreshed independently of the per-path cache.
        // Path and filesystem type match, but these healthy counters still
        // belong to the old device and must not become the new owner's state.
        let replaced_at = start + UNCOVERED_REFRESH_INTERVAL;
        let cached_old = native_observation(
            &old,
            50,
            replaced_at.checked_sub(Duration::from_secs(1)).unwrap(),
        );
        let replaced = tracker
            .poll(
                Some(std::slice::from_ref(&new)),
                &monitored,
                |_| Some(cached_old.clone()),
                &pressure,
                replaced_at,
            )
            .unwrap();
        assert_eq!(replaced.retired, vec![PathBuf::from("/work")]);
        assert!(
            replaced.levels.is_empty(),
            "old counters cannot establish a new owner"
        );
        assert!(tracker.has_pending_round());

        let fresh_at = replaced_at + PROBE_POLL_INTERVAL;
        let fresh = tracker
            .poll(
                Some(std::slice::from_ref(&new)),
                &monitored,
                |_| Some(native_observation(&new, 0, fresh_at)),
                &pressure,
                fresh_at,
            )
            .unwrap();
        assert_eq!(fresh.levels[Path::new("/work")], PressureLevel::Critical);
        assert!(fresh.unknown.is_empty());
    }

    #[test]
    fn older_healthy_alias_cannot_erase_newer_pressure_on_the_same_device() {
        let mounts = [
            mount("/alias-a", "buildpool", "zfs"),
            mount("/alias-b", "buildpool", "zfs"),
        ];
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let mut tracker = UncoveredMountTracker::default();
        tracker
            .poll(
                Some(&mounts),
                &monitored,
                |owner| Some(native_observation(owner, 0, start)),
                &pressure,
                start,
            )
            .unwrap();
        let retry = start + UNCOVERED_REFRESH_INTERVAL;
        tracker
            .poll(Some(&mounts), &monitored, |_| None, &pressure, retry)
            .unwrap();
        let old_at = start.checked_sub(Duration::from_secs(1)).unwrap();
        let older = tracker
            .poll(
                Some(&mounts),
                &monitored,
                |owner| {
                    assert_eq!(owner.path, Path::new("/alias-b"));
                    Some(native_observation(owner, 50, old_at))
                },
                &pressure,
                retry + PROBE_POLL_INTERVAL,
            )
            .unwrap();
        assert_eq!(older.levels[Path::new("/alias-a")], PressureLevel::Critical);
        assert!(older.unknown.contains(Path::new("/alias-a")));

        let recovered_at = retry + PROBE_POLL_INTERVAL * 2;
        let recovered = tracker
            .poll(
                Some(&mounts),
                &monitored,
                |owner| Some(native_observation(owner, 50, recovered_at)),
                &pressure,
                recovered_at,
            )
            .unwrap();
        assert_eq!(
            recovered.levels[Path::new("/alias-a")],
            PressureLevel::Green
        );
        assert!(recovered.unknown.is_empty());
    }

    #[test]
    fn cache_hits_preserve_native_age_instead_of_renewing_notification_evidence() {
        let owner = mount("/work", "buildpool", "zfs");
        let monitored = HashSet::new();
        let pressure = PressureConfig::default();
        let start = Instant::now();
        let sample = native_observation(&owner, 0, start);
        let mut tracker = UncoveredMountTracker::default();
        tracker
            .poll(
                Some(std::slice::from_ref(&owner)),
                &monitored,
                |_| Some(sample.clone()),
                &pressure,
                start,
            )
            .unwrap();
        let cached = tracker
            .poll(
                Some(std::slice::from_ref(&owner)),
                &monitored,
                |_| Some(sample.clone()),
                &pressure,
                start + UNCOVERED_REFRESH_INTERVAL + Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(cached.levels[Path::new("/work")], PressureLevel::Critical);
        assert!(
            cached.unknown.contains(Path::new("/work")),
            "re-reading the same sample cannot authorize a fresh reminder"
        );
    }
}
