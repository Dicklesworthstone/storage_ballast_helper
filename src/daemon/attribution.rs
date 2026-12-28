//! Bounded, read-only attribution of a mount the daemon cannot reclaim.
//!
//! One shared entry/time budget covers discovery and every consumer. The
//! monitor waits only for a bounded receive, never joins a timed-out probe,
//! and admits no replacement while that probe is still in filesystem I/O.
//! Sizes describe observed allocated blocks, never deletion authority or a
//! promise of reclaimable space. These are not atomic filesystem snapshots.

use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsStr};
use std::fmt::Write as _;
use std::fs::{File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, open, openat, statat};

use crate::platform::pal::{MountPoint, detect_platform};
use crate::scanner::walker::other_disks_below;

/// Top-level directories whose children are reported instead of themselves.
const CONTAINERS: &[&str] = &["home", "data", "var", "srv", "opt", "Users", "root"];
/// Directory-read attempts shared by discovery and all recursive probes.
///
/// At 400k entries and 1.5 s, a multi-terabyte mount gave each top-level
/// consumer ~50 ms: the trees holding hundreds of GiB measured ~0 and the
/// advice named whatever fit, such as a 5 GiB placeholder on ts2 or
/// "/Applications >=0.1 GiB" on mac-studio with 590 GiB of agent scratch in
/// /private (bd-q4nx). With 2 million and 10 s, full disks still showed their
/// largest trees at a tenth to a half of their size (bd-h2mh). A report runs
/// on its own thread, at most hourly per disk under sustained Red, and only
/// directories and hard-linked files are remembered.
pub const PROBE_BUDGET_ENTRIES: usize = 16_000_000;
/// Cooperative allowance, leaving time to publish a partial observation. A
/// full walk took 18, 132 and 305 s on the three hosts measured.
pub const PROBE_TIME_BUDGET: Duration = Duration::from_mins(1);
/// Receive timeout of the reporting thread; no join follows a timeout. Not a
/// real-time guarantee. The monitor never waits on it.
pub const PROBE_WAIT_BUDGET: Duration = Duration::from_secs(65);
/// Entries named in one daemon report.
pub const REPORT_TOP: usize = 8;
/// Names are listed at [`LISTED_PER_UNIT`] a read, so about a million of them.
const MAX_DISCOVERY_READS: usize = 16_384;
/// Directories measured at most. With more of them, [`shortlist`] picks which.
const MAX_CONSUMERS: usize = 128;
const MAX_DEPTH: usize = 32;
const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

// Shared across mounts: a stuck mount must not accumulate a new blocked
// worker on every attribution attempt. No logger or daemon handle is retained.
static PROBE_ACTIVE: OnceLock<Arc<AtomicBool>> = OnceLock::new();

struct ProbePermit(Arc<AtomicBool>);

impl Drop for ProbePermit {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn bounded_probe(
    active: Arc<AtomicBool>,
    deadline: Instant,
    probe: impl FnOnce() -> Vec<Consumer> + Send + 'static,
) -> Option<Vec<Consumer>> {
    if Instant::now() >= deadline
        || active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return None;
    }
    // The worker owns admission, not the waiting monitor. Timeout must not
    // clear it. Dropping the closure on spawn failure or unwinding a worker
    // releases it; a kernel-blocked worker continues to hold it.
    let permit = ProbePermit(active);
    let (tx, rx) = mpsc::sync_channel(1);
    let worker = std::thread::Builder::new()
        .name("sbh-attribution".to_owned())
        .spawn(move || {
            let result = probe();
            drop(permit);
            // Each invocation has its own receiver. A late result is dropped,
            // never presented as a fresh observation of another mount.
            let _ = tx.send(result);
        })
        .ok()?;
    drop(worker);
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

/// One consumer's observed allocation on the selected filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    /// Display path, not execution authority.
    pub path: PathBuf,
    /// Allocated bytes; a lower bound when coverage is incomplete.
    pub bytes: u64,
    /// Whether discovery and this consumer's traversal completed unchanged.
    pub complete: bool,
    /// For an unfinished consumer, a sampled estimate of its whole size
    /// ([`estimate_tree`]): it ranks the consumer and is shown as one, never
    /// as a measurement (bd-q4nx).
    pub estimated: Option<u64>,
}

impl Consumer {
    /// The size it ranks by: the estimate when it exceeds the measurement.
    fn rank_bytes(&self) -> u64 {
        self.estimated
            .map_or(self.bytes, |estimate| estimate.max(self.bytes))
    }
}

struct WorkBudget {
    remaining: usize,
    examined: usize,
    deadline: Instant,
    /// Names under which other disks are mounted, by the inode of the folder
    /// around them. Even their `stat` can wait for good on a dead network
    /// disk, and with it every later report (bd-edku).
    other_disks: HashMap<u64, Vec<CString>>,
}

impl WorkBudget {
    fn new(remaining: usize, deadline: Instant) -> Self {
        Self {
            remaining,
            examined: 0,
            deadline,
            other_disks: HashMap::new(),
        }
    }

    /// Leave the disks in `mounts` alone that are mounted below `mount`.
    fn leave_out(&mut self, mount: &Path, mounts: &[MountPoint]) {
        let Ok(device) = std::fs::metadata(mount).map(|metadata| metadata.dev()) else {
            return;
        };
        let disks = other_disks_below(&[mount.to_path_buf()], mounts);
        for disk in &disks {
            let (Some(around), Some(name)) = (disk.parent(), disk.file_name()) else {
                continue;
            };
            // What lies on another disk itself is never reached.
            if around.ancestors().any(|above| disks.contains(above)) {
                continue;
            }
            if let Ok(folder) = std::fs::metadata(around)
                && folder.dev() == device
                && let Ok(name) = CString::new(name.as_bytes())
            {
                self.other_disks.entry(folder.ino()).or_default().push(name);
            }
        }
    }

    /// The names in the folder `inode` that lead to another disk.
    fn other_disks_in(&self, inode: u64) -> Vec<CString> {
        self.other_disks.get(&inode).cloned().unwrap_or_default()
    }

    fn take(&mut self, allowance: &mut usize, deadline: Instant) -> bool {
        if self.remaining == 0 || *allowance == 0 || Instant::now() >= deadline.min(self.deadline) {
            return false;
        }
        self.remaining -= 1;
        self.examined += 1;
        *allowance -= 1;
        true
    }
}

/// The mount's root or an expanded container, whose directories are listed.
struct Parent {
    path: PathBuf,
    directory: File,
}

/// A directory discovery listed. Only its name is known: there can be hundreds
/// of thousands, too many to `stat` in time or to keep open.
struct Found {
    parent: Rc<Parent>,
    name: CString,
}

impl Found {
    fn path(&self) -> PathBuf {
        self.parent
            .path
            .join(OsStr::from_bytes(self.name.to_bytes()))
    }

    /// `None` when it is no directory of this filesystem. The `stat` comes
    /// first: opening a mount point could start an automount.
    fn open(&self, device: u64) -> io::Result<Option<File>> {
        let parent = &self.parent.directory;
        let stat = statat(parent, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if stat_device(&stat) != Some(device) || !FileType::from_raw_mode(stat.st_mode).is_dir() {
            return Ok(None);
        }
        open_directory(parent, &self.name, &stat).map(Some)
    }

    /// The name up to its last separator, which directories that programs
    /// make by the thousand share: `job-` for `job-x81Kq`.
    fn family(&self) -> &[u8] {
        let name = self.name.to_bytes();
        name.iter()
            .rposition(|byte| b"-._".contains(byte))
            .filter(|&at| at > 0)
            .map_or(name, |at| &name[..=at])
    }
}

struct Candidate {
    path: PathBuf,
    directory: File,
    stamp: Metadata,
}

impl Candidate {
    fn open(found: &Found, device: u64) -> io::Result<Option<Self>> {
        let Some(directory) = found.open(device)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            path: found.path(),
            stamp: directory.metadata()?,
            directory,
        }))
    }
}

/// Largest observed directories on `mount`.
///
/// Conventional containers are expanded by one level. No descendant symlink
/// is followed. File descriptors, depth, retained consumers, directory reads
/// and monitor waiting are bounded.
/// A truncated inventory marks every returned size incomplete: the ranking is
/// among observed consumers, not a claim that unobserved consumers are smaller.
/// Busy, stalled or failed probes return an explicitly incomplete observation.
#[must_use]
pub fn top_consumers(mount: &Path, budget: usize, top: usize) -> Vec<Consumer> {
    let active = Arc::clone(PROBE_ACTIVE.get_or_init(|| Arc::new(AtomicBool::new(false))));
    top_consumers_with_gate(mount, budget, top, active)
}

fn top_consumers_with_gate(
    mount: &Path,
    budget: usize,
    top: usize,
    active: Arc<AtomicBool>,
) -> Vec<Consumer> {
    if top == 0 {
        return Vec::new();
    }
    if budget == 0 {
        return unknown(mount);
    }
    let started = Instant::now();
    let anchor = mount.to_path_buf();
    bounded_probe(active, started + PROBE_WAIT_BUDGET, move || {
        let mut work = WorkBudget::new(
            budget.min(PROBE_BUDGET_ENTRIES),
            started + PROBE_TIME_BUDGET,
        );
        work.leave_out(&anchor, &mounts_now());
        // All filesystem calls, including anchor resolution, stay off the
        // monitor. A cooperative deadline alone cannot bound blocked I/O.
        collect_consumers(&anchor, top, &mut work)
    })
    .unwrap_or_else(|| unknown(mount))
}

/// Without a mount table every entry is still checked for its device.
fn mounts_now() -> Vec<MountPoint> {
    let Ok(platform) = detect_platform() else {
        return Vec::new();
    };
    let mut mounts = platform.mount_points().unwrap_or_default();
    mounts.extend(platform.network_mounts());
    mounts
}

fn unknown(mount: &Path) -> Vec<Consumer> {
    vec![Consumer {
        path: mount.to_path_buf(),
        bytes: 0,
        complete: false,
        estimated: None,
    }]
}

fn collect_consumers(mount: &Path, top: usize, work: &mut WorkBudget) -> Vec<Consumer> {
    if top == 0 {
        return Vec::new();
    }
    if work.remaining == 0 || Instant::now() >= work.deadline {
        return unknown(mount);
    }
    // The configured anchor may be an OS alias (/var on macOS). Resolve it
    // once, then pin its descriptor; traversal below it is always relative.
    let root = std::fs::canonicalize(mount).and_then(|path| {
        open(&path, DIRECTORY_FLAGS, Mode::empty())
            .map(File::from)
            .map_err(io::Error::from)
    });
    let Ok(root) = root else {
        return unknown(mount);
    };
    consumers_below(&root, mount, true, top, work)
}

/// Largest directories inside `directory`, a consumer an earlier probe of
/// `mount` observed. Its children are listed as they are, with no container
/// expansion. A display path is not authority, so it is reopened without
/// following a final symlink and measured only while it is still a
/// directory on the mount's filesystem.
fn collect_within(
    mount: &Path,
    directory: &Path,
    top: usize,
    work: &mut WorkBudget,
) -> Vec<Consumer> {
    if top == 0 {
        return Vec::new();
    }
    if work.remaining == 0 || Instant::now() >= work.deadline {
        return unknown(directory);
    }
    let Ok(mount_device) = std::fs::metadata(mount).map(|metadata| metadata.dev()) else {
        return unknown(directory);
    };
    let Ok(root) = open(directory, DIRECTORY_FLAGS, Mode::empty()).map(File::from) else {
        return unknown(directory);
    };
    if !root
        .metadata()
        .is_ok_and(|metadata| metadata.dev() == mount_device)
    {
        return unknown(directory);
    }
    consumers_below(&root, directory, false, top, work)
}

fn consumers_below(
    root: &File,
    path: &Path,
    expand: bool,
    top: usize,
    work: &mut WorkBudget,
) -> Vec<Consumer> {
    let Ok(stamp) = root.metadata() else {
        return unknown(path);
    };
    let device = stamp.dev();
    let Ok(directory) = root.try_clone() else {
        return unknown(path);
    };
    let anchor = Rc::new(Parent {
        path: path.to_path_buf(),
        directory,
    });
    let mut choose =
        |len: usize| usize::try_from(rand::random::<u64>() % (len as u64)).unwrap_or(0);
    let mut found = Vec::new();
    let mut discovery = work.remaining.min(MAX_DISCOVERY_READS);
    let until = share_of(work, 4);
    let listed_all = discover(
        &anchor,
        device,
        expand,
        &mut found,
        work,
        &mut discovery,
        until,
    );
    let too_many = found.len() > MAX_CONSUMERS;
    if too_many {
        // A few for each one reported: the more there are, the less time each
        // gets and the further its estimate falls short.
        let keep = top.saturating_mul(4).min(MAX_CONSUMERS);
        found = shortlist(found, keep, device, work, &mut choose);
    }
    let opened: Vec<_> = found
        .iter()
        .map(|entry| Candidate::open(entry, device))
        .collect();
    let discovery_complete = listed_all && !too_many && opened.iter().all(Result::is_ok);
    let mut candidates: Vec<Candidate> = opened.into_iter().flatten().flatten().collect();
    if candidates.is_empty() {
        return if discovery_complete {
            Vec::new()
        } else {
            unknown(path)
        };
    }
    candidates.sort_by(|a, b| a.path.cmp(&b.path));
    let mut consumers = measure(&candidates, device, work, &mut choose);
    let unchanged = root
        .metadata()
        .is_ok_and(|after| same_stamp(&stamp, &after));
    if !(discovery_complete && unchanged) {
        for consumer in &mut consumers {
            consumer.complete = false;
        }
    }
    consumers.sort_by(|a, b| {
        b.rank_bytes()
            .cmp(&a.rank_bytes())
            .then_with(|| a.path.cmp(&b.path))
    });
    consumers.truncate(top.min(MAX_CONSUMERS));
    consumers
}

/// Walk every candidate as far as the budget goes and estimate those it could
/// not finish. In the order given.
fn measure(
    candidates: &[Candidate],
    device: u64,
    work: &mut WorkBudget,
    choose: &mut impl FnMut(usize) -> usize,
) -> Vec<Consumer> {
    // Most of the entries and time sample the consumers the walk cannot finish,
    // so their size is estimated rather than read off whatever part of them
    // fit (bd-q4nx). The large ones are what the report is about.
    let estimate_entries = work.remaining / 4 * 3;
    work.remaining -= estimate_entries;
    let walk_until = share_of(work, 4);
    let mut consumers: Vec<Consumer> = candidates
        .iter()
        .map(|candidate| Consumer {
            path: candidate.path.clone(),
            bytes: 0,
            complete: false,
            estimated: None,
        })
        .collect();
    // Small trees finish in the first rounds and leave the budget to the large
    // ones. With one round of even shares, 70 finished trees kept a tenth of
    // the time each while the three that mattered were cut off (bd-h2mh).
    let mut unfinished: Vec<usize> = (0..candidates.len()).collect();
    let mut most = FIRST_WALK_ENTRIES;
    let mut counted = Counted::default();
    while !unfinished.is_empty() && work.remaining > 0 && Instant::now() < walk_until {
        counted.walk += 1;
        let round = std::mem::take(&mut unfinished);
        for (place, &index) in round.iter().enumerate() {
            // Reserve a share for every one left instead of allowing the
            // first large tree to monopolize either remaining budget.
            let left = round.len() - place;
            let mut allowance = most.min(work.remaining / left);
            let now = Instant::now();
            let divisor = u32::try_from(left).unwrap_or(u32::MAX);
            let deadline = now + walk_until.saturating_duration_since(now) / divisor;
            counted.consumer = index;
            let candidate = &candidates[index];
            let (bytes, complete) = measure_directory(
                &candidate.directory,
                device,
                0,
                work,
                &mut allowance,
                deadline,
                &mut counted,
            );
            if !complete && (allowance == 0 || Instant::now() >= deadline) {
                unfinished.push(index);
            }
            let unchanged = candidate
                .directory
                .metadata()
                .is_ok_and(|after| same_stamp(&candidate.stamp, &after));
            let consumer = &mut consumers[index];
            consumer.bytes = consumer.bytes.max(bytes);
            consumer.complete = complete && unchanged;
        }
        most = most.saturating_mul(4);
    }
    work.remaining += estimate_entries;
    for (place, &index) in unfinished.iter().enumerate() {
        let left = unfinished.len() - place;
        let mut allowance = work.remaining / left;
        let until = share_of(work, u32::try_from(left).unwrap_or(u32::MAX));
        consumers[index].estimated = estimate_tree(
            &candidates[index].directory,
            device,
            work,
            &mut allowance,
            until,
            choose,
        )
        .map(|estimate| estimate.bytes);
    }
    consumers
}

/// When a phase that may use one of `parts` of the time left has to stop.
fn share_of(work: &WorkBudget, parts: u32) -> Instant {
    let now = Instant::now();
    now + work.deadline.saturating_duration_since(now) / parts
}

/// The order to look at directories in when time may end before the last.
///
/// Programs leave them by the thousand, alike but for a random ending, so only
/// a few of each family come early. Of those, every other one is the shortest
/// name left: names people choose are short and generated ones long. The rest
/// is random, so what one report misses the next may see.
///
/// ts2's `/build/tmp` on 2026-12-22 held 339,220 directories in 16,543
/// families. The ten that filled it came within the first 3,400.
fn looking_order(found: &[Found], choose: &mut impl FnMut(usize) -> usize) -> Vec<usize> {
    const FEW: usize = 16;
    let mut random: Vec<usize> = (0..found.len()).collect();
    for last in (1..random.len()).rev() {
        random.swap(last, choose(last + 1));
    }
    let mut families: HashMap<&[u8], usize> = HashMap::new();
    let (first, rest): (Vec<usize>, Vec<usize>) = random.into_iter().partition(|&index| {
        let members = families.entry(found[index].family()).or_default();
        *members += 1;
        *members <= FEW
    });
    let mut shortest = first.clone();
    shortest.sort_by_key(|&index| found[index].name.to_bytes().len());
    let mut placed = vec![false; found.len()];
    shortest
        .into_iter()
        .zip(first)
        .flat_map(<[usize; 2]>::from)
        .chain(rest)
        .filter(|&index| !std::mem::replace(&mut placed[index], true))
        .collect()
}

/// The `keep` directories that look largest, from quick samples that may use
/// half of the budget.
///
/// Discovery used to stop at that many, in listing order. ts2's `/tmp` held
/// 4,354 directories on 2026-12-22: the report named one of 0.1 GiB as the
/// largest and never saw the one of 13.9 GiB.
fn shortlist(
    found: Vec<Found>,
    keep: usize,
    device: u64,
    work: &mut WorkBudget,
    choose: &mut impl FnMut(usize) -> usize,
) -> Vec<Found> {
    /// Reads for the first look at a directory. Most need fewer.
    const FIRST_LOOK: usize = 64;
    let until = share_of(work, 2);
    let held = work.remaining / 2;
    work.remaining -= held;
    let order = looking_order(&found, choose);
    let mut sizes: HashMap<usize, u64> = HashMap::new();
    let mut unsized_yet: HashSet<usize> = HashSet::new();
    let mut pending = order.clone();
    let mut reads = FIRST_LOOK;
    // A directory too large for its reads is larger than most. It gets another
    // look with more of them, once the others have had theirs.
    while !pending.is_empty() && work.remaining > 0 && Instant::now() < until {
        let now = Instant::now();
        let round_until = now + (until - now) / 2;
        let mut again = Vec::new();
        for index in pending {
            if work.remaining == 0 || Instant::now() >= round_until {
                break;
            }
            let Ok(Some(directory)) = found[index].open(device) else {
                continue;
            };
            let mut allowance = reads;
            let size = estimate_tree(
                &directory,
                device,
                work,
                &mut allowance,
                round_until,
                choose,
            );
            let cut_short = size.as_ref().map_or_else(
                || allowance == 0 || Instant::now() >= round_until,
                |estimate| estimate.cut_short,
            );
            if cut_short {
                again.push(index);
            }
            if let Some(estimate) = size {
                unsized_yet.remove(&index);
                sizes.insert(index, estimate.bytes);
            } else if cut_short && !sizes.contains_key(&index) {
                unsized_yet.insert(index);
            }
        }
        pending = again;
        reads = reads.saturating_mul(16);
    }
    work.remaining += held;
    // One too large to size in time comes first, but those get only half of
    // the places. One never looked at comes last.
    let mut largest: Vec<(usize, u64)> =
        sizes.iter().map(|(&index, &size)| (index, size)).collect();
    largest.sort_by_key(|&(_, size)| Reverse(size));
    let unseen = order
        .into_iter()
        .filter(|index| !sizes.contains_key(index) && !unsized_yet.contains(index));
    let mut found: Vec<Option<Found>> = found.into_iter().map(Some).collect();
    unsized_yet
        .iter()
        .copied()
        .take(keep / 2)
        .chain(largest.into_iter().map(|(index, _)| index))
        .chain(unseen)
        .filter_map(|index| found[index].take())
        .take(keep)
        .collect()
}

/// What a consumer's first walk may read. One that needs more is walked again
/// in the next round, with four times as much.
const FIRST_WALK_ENTRIES: usize = 16_384;

/// The directories and hard-linked files met so far on one filesystem, each
/// with the consumer and the walk that counted it.
///
/// A second walk of a consumer starts from its top again, so what its first
/// one counted has to count again. What another consumer counted does not.
#[derive(Default)]
struct Counted {
    inodes: HashMap<u64, (usize, u32)>,
    consumer: usize,
    walk: u32,
}

impl Counted {
    /// Whether this walk may count the inode.
    fn first(&mut self, inode: u64) -> bool {
        let now = (self.consumer, self.walk);
        match self.inodes.entry(inode) {
            Entry::Vacant(unseen) => {
                unseen.insert(now);
                true
            }
            Entry::Occupied(mut seen) => {
                let earlier = seen.get().0 == now.0 && seen.get().1 < now.1;
                if earlier {
                    seen.insert(now);
                }
                earlier
            }
        }
    }
}

/// Each level of a tree may use one part in this many of what its estimate has
/// left. With fewer parts the upper levels leave too little for the lower ones.
const LEVEL_PARTS: u32 = 3;
/// Directories of one level an estimate remembers, for the sake of memory:
/// about 200 bytes each. Past this many it reads no more of their parents.
const MAX_LEVEL: usize = 250_000;
/// Files whose size is read per directory; the others are scaled from them.
const FILE_SAMPLE: usize = 32;
/// Directory entries listed per unit of work: a listing costs far less than
/// a `stat`, and only directories and sampled files are `stat`ed.
const LISTED_PER_UNIT: usize = 64;

/// One directory's own allocated bytes (itself and its files) and its
/// subdirectories on the same device.
struct Listing {
    own: u64,
    children: Vec<(CString, Stat)>,
}

/// A directory [`estimate_tree`] met and may read with the rest of its level.
struct Unread {
    /// Where its parent lies, from the top of the tree.
    parent: Rc<Path>,
    name: CString,
    stat: Stat,
}

/// What [`estimate_tree`] made of a tree.
struct Estimate {
    bytes: u64,
    /// Directories were left out for want of budget.
    cut_short: bool,
}

/// A tree's allocated bytes, from a random part of each of its levels.
///
/// The directories of a level are read in random order until the level has used
/// its part of the budget. Each of the others counts as the mean of those read,
/// and so does what lies below it. A tree within the budget is read in full.
/// `None` when nothing below the top was read.
///
/// Single random paths down, each directory weighted by the number of those
/// passed over (Knuth's estimate), miss what lies in a few deep corners or
/// count it hundreds of times: they put `/data/tmp` of hz1 at 5.5 GiB of 31.8
/// and `/data/projects` of yto at 797 GiB of 102.6 (bd-h2mh).
fn estimate_tree(
    root: &File,
    device: u64,
    work: &mut WorkBudget,
    allowance: &mut usize,
    deadline: Instant,
    choose: &mut impl FnMut(usize) -> usize,
) -> Option<Estimate> {
    let unread = |parent: Rc<Path>, children: Vec<(CString, Stat)>| {
        children.into_iter().map(move |(name, stat)| Unread {
            parent: Rc::clone(&parent),
            name,
            stat,
        })
    };
    let top = read_directory(root, device, work, allowance, deadline, choose)?;
    #[allow(clippy::cast_precision_loss)]
    let mut bytes = top.own as f64;
    let mut weight = 1.0_f64;
    let mut cut_short = false;
    let mut next: Vec<Unread> = unread(Path::new("").into(), top.children).collect();
    for depth in 0..MAX_DEPTH {
        let mut level = std::mem::take(&mut next);
        if level.is_empty() {
            break;
        }
        let reserved = *allowance - *allowance / LEVEL_PARTS as usize;
        let now = Instant::now();
        let until = now + deadline.saturating_duration_since(now) / LEVEL_PARTS;
        let (mut own, mut read) = (0_u64, 0_usize);
        while read < level.len() {
            let had_its_part = *allowance <= reserved || Instant::now() >= until;
            if read > 0 && (had_its_part || next.len() >= MAX_LEVEL) {
                break;
            }
            let pick = read + choose(level.len() - read);
            level.swap(read, pick);
            let Unread { parent, name, stat } = &level[read];
            let path = parent.join(OsStr::from_bytes(name.to_bytes()));
            let listing = CString::new(path.as_os_str().as_bytes())
                .ok()
                .and_then(|path| open_directory(root, &path, stat).ok())
                .and_then(|directory| {
                    read_directory(&directory, device, work, allowance, deadline, choose)
                });
            if let Some(listing) = listing {
                own = own.saturating_add(listing.own);
                next.extend(unread(path.into(), listing.children));
            } else if work.remaining == 0
                || *allowance == 0
                || Instant::now() >= deadline.min(work.deadline)
            {
                break;
            } else {
                // Unreadable, or replaced since it was listed: only its own
                // blocks are known. The others are still read.
                own = own.saturating_add(stat_blocks(stat).unwrap_or(0));
            }
            read += 1;
        }
        cut_short |= read < level.len();
        if read == 0 {
            if depth == 0 {
                return None;
            }
            break;
        }
        #[allow(clippy::cast_precision_loss)]
        {
            weight *= level.len() as f64 / read as f64;
            bytes = weight.mul_add(own as f64, bytes);
        }
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes = bytes as u64;
    Some(Estimate { bytes, cut_short })
}

/// List one directory for [`estimate_tree`]. Entry types come from the
/// listing; directories are `stat`ed, and a reservoir of up to [`FILE_SAMPLE`]
/// files sizes the rest. `None` when the budget runs out or it cannot be read.
fn read_directory(
    directory: &File,
    device: u64,
    work: &mut WorkBudget,
    allowance: &mut usize,
    deadline: Instant,
    choose: &mut impl FnMut(usize) -> usize,
) -> Option<Listing> {
    let stamp = directory.metadata().ok()?;
    let mut own = stamp.blocks().checked_mul(512)?;
    let other_disks = work.other_disks_in(stamp.ino());
    let mut entries = Dir::read_from(directory).ok()?;
    let mut children = Vec::new();
    let (mut files, mut sample) = (0_usize, Vec::with_capacity(FILE_SAMPLE));
    let mut listed = 0_usize;
    while let Some(entry) = entries.read() {
        if listed.is_multiple_of(LISTED_PER_UNIT) && !work.take(allowance, deadline) {
            return None;
        }
        listed += 1;
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        let kind = entry.file_type();
        if kind == FileType::RegularFile {
            // Reservoir sampling keeps a uniform sample of any number of files.
            if sample.len() < FILE_SAMPLE {
                sample.push(name.to_owned());
            } else if let Some(slot) = sample.get_mut(choose(files + 1)) {
                name.clone_into(slot);
            }
            files += 1;
            continue;
        }
        if kind != FileType::Directory && kind != FileType::Unknown {
            continue;
        }
        if other_disks.iter().any(|disk| disk.as_c_str() == name) {
            continue;
        }
        if !work.take(allowance, deadline) {
            return None;
        }
        let Ok(stat) = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) else {
            continue;
        };
        if stat_device(&stat) != Some(device) {
            continue;
        }
        if FileType::from_raw_mode(stat.st_mode).is_dir() {
            children.push((name.to_owned(), stat));
        } else {
            own = own.saturating_add(stat_blocks_per_name(&stat).unwrap_or(0));
        }
    }
    let (mut sampled_bytes, mut sampled) = (0_u64, 0_u64);
    for name in &sample {
        if !work.take(allowance, deadline) {
            return None;
        }
        if let Ok(stat) = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            sampled_bytes = sampled_bytes.saturating_add(stat_blocks_per_name(&stat).unwrap_or(0));
            sampled += 1;
        }
    }
    if sampled > 0 {
        let scaled = u128::from(sampled_bytes) * files as u128 / u128::from(sampled);
        own = own.saturating_add(u64::try_from(scaled).unwrap_or(u64::MAX));
    }
    Some(Listing { own, children })
}

#[allow(clippy::too_many_arguments)]
fn discover(
    parent: &Rc<Parent>,
    device: u64,
    expand: bool,
    found: &mut Vec<Found>,
    work: &mut WorkBudget,
    allowance: &mut usize,
    deadline: Instant,
) -> bool {
    let Ok(stamp) = parent.directory.metadata() else {
        return false;
    };
    let Ok(mut entries) = Dir::read_from(&parent.directory) else {
        return false;
    };
    let other_disks = work.other_disks_in(stamp.ino());
    let mut complete = true;
    let mut listed = 0_usize;
    loop {
        if listed.is_multiple_of(LISTED_PER_UNIT) && !work.take(allowance, deadline) {
            return false;
        }
        listed += 1;
        let Some(entry) = entries.read() else {
            break;
        };
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        if !matches!(entry.file_type(), FileType::Directory | FileType::Unknown)
            || other_disks.iter().any(|disk| disk.as_c_str() == name)
        {
            continue;
        }
        let entry = Found {
            parent: Rc::clone(parent),
            name: name.to_owned(),
        };
        if !(expand && name.to_str().is_ok_and(|name| CONTAINERS.contains(&name))) {
            found.push(entry);
            continue;
        }
        let container = match entry.open(device) {
            Ok(Some(directory)) => Rc::new(Parent {
                path: entry.path(),
                directory,
            }),
            Ok(None) => continue,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        complete &= discover(&container, device, false, found, work, allowance, deadline);
    }
    complete
        && parent
            .directory
            .metadata()
            .is_ok_and(|after| same_stamp(&stamp, &after))
}

#[allow(clippy::too_many_arguments)]
fn measure_directory(
    directory: &File,
    device: u64,
    depth: usize,
    work: &mut WorkBudget,
    allowance: &mut usize,
    deadline: Instant,
    counted: &mut Counted,
) -> (u64, bool) {
    if Instant::now() >= deadline.min(work.deadline) {
        return (0, false);
    }
    let Ok(stamp) = directory.metadata() else {
        return (0, false);
    };
    if stamp.dev() != device || !counted.first(stamp.ino()) {
        return (0, false);
    }
    let Some(mut bytes) = stamp.blocks().checked_mul(512) else {
        return (0, false);
    };
    if depth >= MAX_DEPTH {
        return (bytes, false);
    }
    let Ok(mut entries) = Dir::read_from(directory) else {
        return (bytes, false);
    };
    let other_disks = work.other_disks_in(stamp.ino());
    let mut complete = true;
    loop {
        if !work.take(allowance, deadline) {
            complete = false;
            break;
        }
        let Some(entry) = entries.read() else {
            break;
        };
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..")
            || other_disks.iter().any(|disk| disk.as_c_str() == name)
        {
            continue;
        }
        let Ok(stat) = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) else {
            complete = false;
            continue;
        };
        let Some(entry_device) = stat_device(&stat) else {
            complete = false;
            continue;
        };
        if entry_device != device {
            continue;
        }
        let observed = if FileType::from_raw_mode(stat.st_mode).is_dir() {
            let Ok(child) = open_directory(directory, name, &stat) else {
                complete = false;
                continue;
            };
            let (child_bytes, child_complete) = measure_directory(
                &child,
                device,
                depth + 1,
                work,
                allowance,
                deadline,
                counted,
            );
            complete &= child_complete;
            child_bytes
        } else {
            let Some(inode) = stat_inode(&stat) else {
                complete = false;
                continue;
            };
            if stat_hard_linked(&stat) && !counted.first(inode) {
                complete = false;
                continue;
            }
            let Some(allocated) = stat_blocks(&stat) else {
                complete = false;
                continue;
            };
            allocated
        };
        let Some(total) = bytes.checked_add(observed) else {
            complete = false;
            break;
        };
        bytes = total;
    }
    (
        bytes,
        complete
            && directory
                .metadata()
                .is_ok_and(|after| same_stamp(&stamp, &after)),
    )
}

fn open_directory(parent: &File, name: &CStr, expected: &Stat) -> io::Result<File> {
    let file = File::from(openat(parent, name, DIRECTORY_FLAGS, Mode::empty())?);
    let metadata = file.metadata()?;
    if stat_device(expected) != Some(metadata.dev()) || stat_inode(expected) != Some(metadata.ino())
    {
        return Err(io::Error::other("directory changed before attribution"));
    }
    Ok(file)
}

// libc's stat integer widths/signedness differ across supported platforms.
#[allow(clippy::useless_conversion)]
fn stat_device(stat: &Stat) -> Option<u64> {
    u64::try_from(stat.st_dev).ok()
}

#[allow(clippy::useless_conversion)]
fn stat_inode(stat: &Stat) -> Option<u64> {
    u64::try_from(stat.st_ino).ok()
}

#[allow(clippy::useless_conversion)]
fn stat_blocks(stat: &Stat) -> Option<u64> {
    u64::try_from(stat.st_blocks).ok()?.checked_mul(512)
}

/// What one name of a file stands for in an estimate, which cannot tell whether
/// it met the file before. 0.7 GB with 39 names each made a folder of 4 GB look
/// like 31 (bd-xhhm). Names outside the tree take their part with them, as the
/// file stays when the tree goes.
#[allow(clippy::useless_conversion)]
fn stat_blocks_per_name(stat: &Stat) -> Option<u64> {
    Some(stat_blocks(stat)? / u64::from(stat.st_nlink).max(1))
}

/// A file with one link cannot be met twice, so only hard-linked files need
/// remembering: the set stays small however many entries are walked.
#[allow(clippy::useless_conversion)]
fn stat_hard_linked(stat: &Stat) -> bool {
    u64::from(stat.st_nlink) > 1
}

fn same_stamp(left: &Metadata, right: &Metadata) -> bool {
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.mtime() == right.mtime()
        && left.mtime_nsec() == right.mtime_nsec()
        && left.ctime() == right.ctime()
        && left.ctime_nsec() == right.ctime_nsec()
}

/// Levels a report follows the largest directory down. A top-level name
/// such as `/home/ubuntu` or `/data/projects` holding 100+ GiB tells an
/// operator where to start, not what to move; the trees inside it do.
pub const DRILL_LEVELS: usize = 2;
/// Entries named inside each drilled directory.
pub const DRILL_TOP: usize = 5;

/// A drilled directory and the largest directories observed inside it.
pub type Drilled = (PathBuf, Vec<Consumer>);

/// The largest directories inside the largest consumer, level by level.
///
/// The descent continues into the largest child while it holds at least half
/// of its parent, up to [`DRILL_LEVELS`] levels. Each level is its own
/// bounded probe under the shared admission gate, with its own `budget`; a
/// busy, stalled, failed or empty level ends the descent and the levels
/// already observed stand.
#[must_use]
pub fn drill_down(mount: &Path, consumers: &[Consumer], budget: usize) -> Vec<Drilled> {
    let active = Arc::clone(PROBE_ACTIVE.get_or_init(|| Arc::new(AtomicBool::new(false))));
    drill_down_with_gate(mount, consumers, budget, &active)
}

fn drill_down_with_gate(
    mount: &Path,
    consumers: &[Consumer],
    budget: usize,
    active: &Arc<AtomicBool>,
) -> Vec<Drilled> {
    let mut drilled = Vec::new();
    let Some(mut parent) = consumers.first().cloned() else {
        return drilled;
    };
    for _ in 0..DRILL_LEVELS {
        if budget == 0 || parent.path == mount || parent.rank_bytes() == 0 {
            break;
        }
        let started = Instant::now();
        let anchor = mount.to_path_buf();
        let directory = parent.path.clone();
        let children = bounded_probe(Arc::clone(active), started + PROBE_WAIT_BUDGET, move || {
            let mut work = WorkBudget::new(
                budget.min(PROBE_BUDGET_ENTRIES),
                started + PROBE_TIME_BUDGET,
            );
            work.leave_out(&anchor, &mounts_now());
            collect_within(&anchor, &directory, DRILL_TOP, &mut work)
        });
        let Some(children) =
            children.filter(|children| !children.is_empty() && *children != unknown(&parent.path))
        else {
            break;
        };
        let next = children[0].clone();
        let dominant = next.rank_bytes().saturating_mul(2) >= parent.rank_bytes();
        drilled.push((parent.path, children));
        if !dominant {
            break;
        }
        parent = next;
    }
    drilled
}

/// Words that follow the sustained duration in every growth-attribution
/// report; [`parse_report`] tells the reports apart from the other
/// `SBH-2007` warnings by them.
const REPORT_MARKER: &str = " min and reclaim is not keeping up; largest directories: ";
const PARTIAL_NOTE: &str =
    " (partial observation: >= is the part measured, ~ a sampled estimate of the whole)";

/// The `SBH-2007` growth-attribution report for `mount`: its largest
/// directories, then the largest inside each drilled directory, then what to
/// do. Sizes are observations, never deletion authority.
#[must_use]
pub fn report(
    level: &str,
    mount: &Path,
    sustained_minutes: u64,
    consumers: &[Consumer],
    drilled: &[Drilled],
) -> String {
    let mut out = format!(
        "pressure {level} on {} for over {sustained_minutes}{REPORT_MARKER}",
        mount.display()
    );
    push_entries(&mut out, consumers);
    let mut partial = consumers.iter().any(|consumer| !consumer.complete);
    for (directory, inside) in drilled {
        // Debug escaping, as for every display path in a report.
        #[allow(clippy::unnecessary_debug_formatting)]
        let _ = write!(out, "; inside {directory:?}: ");
        push_entries(&mut out, inside);
        partial |= inside.iter().any(|consumer| !consumer.complete);
    }
    if partial {
        out.push_str(PARTIAL_NOTE);
    }
    out.push_str(
        ". Next: move or clean one of these, or add a scanner.root_path covering disposable \
         data in it; `sbh explain --why-not <dir>` names what keeps sbh from reclaiming one",
    );
    out
}

/// The level and mount of a message [`report`] wrote, or `None` for any
/// other message.
#[must_use]
pub fn parse_report(message: &str) -> Option<(&str, &str)> {
    let (head, _) = message.split_once(REPORT_MARKER)?;
    let (level, rest) = head.strip_prefix("pressure ")?.split_once(" on ")?;
    let (mount, minutes) = rest.rsplit_once(" for over ")?;
    (!level.is_empty()
        && !mount.is_empty()
        && !minutes.is_empty()
        && minutes.bytes().all(|byte| byte.is_ascii_digit()))
    .then_some((level, mount))
}

/// Describe observations; `>=` marks lower bounds, not reclaimable bytes.
#[must_use]
pub fn describe(consumers: &[Consumer]) -> String {
    let mut out = String::new();
    push_entries(&mut out, consumers);
    if consumers.iter().any(|consumer| !consumer.complete) {
        out.push_str(PARTIAL_NOTE);
    }
    out
}

fn push_entries(out: &mut String, consumers: &[Consumer]) {
    for (index, consumer) in consumers.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        // Nothing measured is no small size: the folder could not be read,
        // or not in time.
        if !consumer.complete && consumer.bytes == 0 && consumer.estimated.is_none() {
            #[allow(clippy::unnecessary_debug_formatting)]
            let _ = write!(out, "{:?} size unknown", consumer.path);
            continue;
        }
        // An estimate above the measured part is shown as an estimate; a
        // measurement cut short is a lower bound.
        let (bytes, mark, suffix) = match consumer.estimated {
            Some(estimate) if !consumer.complete && estimate > consumer.bytes => {
                (estimate, "~", " est.")
            }
            _ if consumer.complete => (consumer.bytes, "", ""),
            _ => (consumer.bytes, ">=", ""),
        };
        #[allow(clippy::cast_precision_loss)]
        let gib = bytes as f64 / 1_073_741_824.0;
        // Debug escaping keeps hostile file names from injecting log lines or
        // terminal control sequences. These paths are display-only.
        #[allow(clippy::unnecessary_debug_formatting)]
        let _ = write!(out, "{:?} {mark}{gib:.1} GiB{suffix}", consumer.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // Filesystem fixtures use independent admission. Contention and stalled
    // workers are tested explicitly below, without global test-order coupling.
    fn top_consumers(mount: &Path, budget: usize, top: usize) -> Vec<Consumer> {
        top_consumers_with_gate(mount, budget, top, Arc::new(AtomicBool::new(false)))
    }

    fn wait_for_idle(active: &AtomicBool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while active.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !active.load(Ordering::Acquire),
            "probe did not release admission"
        );
    }

    #[test]
    fn largest_directories_first_with_containers_expanded() {
        let mount = tempfile::tempdir().unwrap();
        let big = mount.path().join("home/alice/cache");
        let small = mount.path().join("tools");
        fs::create_dir_all(&big).unwrap();
        fs::create_dir_all(&small).unwrap();
        fs::write(big.join("blob"), vec![7u8; 2 * 1024 * 1024]).unwrap();
        fs::write(small.join("f"), vec![7u8; 64 * 1024]).unwrap();
        let consumers = top_consumers(mount.path(), PROBE_BUDGET_ENTRIES, REPORT_TOP);
        let paths: Vec<&Path> = consumers.iter().map(|c| c.path.as_path()).collect();
        assert_eq!(
            paths,
            vec![mount.path().join("home/alice").as_path(), small.as_path()]
        );
        assert!(consumers[0].bytes >= 2 * 1024 * 1024);
        assert!(consumers.iter().all(|c| c.complete));
    }

    #[test]
    fn budget_truncation_is_reported_as_a_lower_bound() {
        let mount = tempfile::tempdir().unwrap();
        let wide = mount.path().join("wide");
        fs::create_dir(&wide).unwrap();
        for index in 0..20 {
            fs::write(wide.join(format!("f{index}")), b"x").unwrap();
        }
        let consumers = top_consumers(mount.path(), 5, REPORT_TOP);
        assert_eq!(consumers.len(), 1);
        assert!(!consumers[0].complete);
        assert!(describe(&consumers).contains(">="));
    }

    #[test]
    fn directory_reads_share_one_budget_across_all_consumers() {
        let mount = tempfile::tempdir().unwrap();
        for index in 0..8 {
            let dir = mount.path().join(format!("tree-{index}"));
            fs::create_dir(&dir).unwrap();
            for file in 0..40 {
                fs::write(dir.join(format!("f{file}")), b"x").unwrap();
            }
        }
        let mut work = WorkBudget::new(100, Instant::now() + Duration::from_secs(30));
        let consumers = collect_consumers(mount.path(), 8, &mut work);
        assert_eq!(consumers.len(), 8);
        assert!(work.examined <= 100);
        assert_eq!(work.examined + work.remaining, 100);
        assert!(consumers.iter().all(|consumer| !consumer.complete));
    }

    /// Folders stand in for the other disks: were one asked, it would be
    /// found, listed or counted, since it really is on the same disk.
    #[test]
    fn other_disks_in_the_mount_table_are_not_even_asked_for_their_device() {
        let mount = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(mount.path()).unwrap();
        let disk = |path: PathBuf, device: &str| MountPoint {
            path,
            device: device.to_owned(),
            fs_type: "ext4".to_owned(),
            is_ram_backed: false,
        };
        let others = [root.join("share"), root.join("tree/deep/share")];
        let mounts = [
            disk(root.clone(), "/dev/a"),
            disk(others[0].clone(), "server:/one"),
            disk(others[0].join("again"), "server:/two"),
            disk(others[1].clone(), "server:/three"),
        ];
        for folder in &others {
            fs::create_dir_all(folder).unwrap();
            fs::write(folder.join("blob"), vec![7u8; 4 * 1024 * 1024]).unwrap();
        }
        fs::write(root.join("tree/deep/own"), vec![7u8; 64 * 1024]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut work = WorkBudget::new(1_000, deadline);
        work.leave_out(&root, &mounts);
        assert_eq!(work.other_disks.values().flatten().count(), 2);
        let consumers = collect_consumers(&root, 8, &mut work);
        assert_eq!(consumers.len(), 1, "{consumers:?}");
        assert_eq!(consumers[0].path, root.join("tree"));
        assert!(consumers[0].complete && consumers[0].bytes < 1024 * 1024);
        // The estimate of a tree the walk cannot finish leaves it out as well.
        let tree = File::open(root.join("tree")).unwrap();
        let device = tree.metadata().unwrap().dev();
        let estimate = estimate_tree(&tree, device, &mut work, &mut 500, deadline, &mut |_| 0);
        assert!(estimate.unwrap().bytes < 1024 * 1024);
    }

    #[test]
    fn exhausted_deadline_is_unknown_not_an_empty_healthy_inventory() {
        let mount = tempfile::tempdir().unwrap();
        let mut work = WorkBudget::new(100, Instant::now());
        let consumers = collect_consumers(mount.path(), REPORT_TOP, &mut work);
        assert_eq!(work.examined, 0);
        assert_eq!(consumers, unknown(mount.path()));
        assert!(top_consumers(mount.path(), 100, 0).is_empty());
        assert_eq!(top_consumers(mount.path(), 0, 8), unknown(mount.path()));
    }

    #[test]
    fn descendant_symlink_never_attributes_its_target() {
        let mount = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("large"), vec![1u8; 1024 * 1024]).unwrap();
        let tree = mount.path().join("tree");
        fs::create_dir(&tree).unwrap();
        std::os::unix::fs::symlink(outside.path(), tree.join("escape")).unwrap();
        std::os::unix::fs::symlink(outside.path(), mount.path().join("alias")).unwrap();
        let consumers = top_consumers(mount.path(), 100, 8);
        assert_eq!(consumers.len(), 1);
        assert_eq!(consumers[0].path, tree);
        assert!(consumers[0].bytes < 1024 * 1024);
    }

    #[test]
    fn directory_replacement_is_refused_before_descent() {
        let mount = tempfile::tempdir().unwrap();
        fs::create_dir(mount.path().join("tree")).unwrap();
        let root = File::open(mount.path()).unwrap();
        let expected = statat(&root, c"tree", AtFlags::SYMLINK_NOFOLLOW).unwrap();
        fs::rename(mount.path().join("tree"), mount.path().join("saved")).unwrap();
        fs::create_dir(mount.path().join("tree")).unwrap();
        assert!(open_directory(&root, c"tree", &expected).is_err());
    }

    #[test]
    fn depth_limit_preserves_partial_evidence() {
        let mount = tempfile::tempdir().unwrap();
        let mut path = mount.path().join("tree");
        for _ in 0..MAX_DEPTH + 3 {
            fs::create_dir(&path).unwrap();
            path = path.join("d");
        }
        let consumers = top_consumers(mount.path(), 10_000, 8);
        assert_eq!(consumers.len(), 1);
        assert!(!consumers[0].complete);
    }

    #[test]
    fn missing_root_and_control_characters_remain_explicit() {
        let mount = tempfile::tempdir().unwrap();
        let missing = mount.path().join("missing");
        assert_eq!(top_consumers(&missing, 100, 8), unknown(&missing));
        let text = describe(&[Consumer {
            path: PathBuf::from("/tmp/a\n\x1b[2J"),
            bytes: 1024,
            complete: false,
            estimated: None,
        }]);
        assert!(!text.contains('\n'));
        assert!(!text.contains('\x1b'));
        assert!(text.contains("partial observation"));
    }

    #[test]
    fn completed_probe_returns_its_report_and_releases_admission() {
        let active = Arc::new(AtomicBool::new(false));
        let expected = unknown(Path::new("/observed"));
        let result = expected.clone();
        assert_eq!(
            bounded_probe(
                Arc::clone(&active),
                Instant::now() + Duration::from_secs(5),
                move || result,
            ),
            Some(expected)
        );
        assert!(!active.load(Ordering::Acquire));
    }

    #[test]
    fn timed_out_probe_blocks_replacement_and_discards_its_late_result() {
        let active = Arc::new(AtomicBool::new(false));
        let (release, blocked) = mpsc::sync_channel::<()>(1);
        let result = bounded_probe(
            Arc::clone(&active),
            Instant::now() + Duration::from_millis(20),
            move || {
                // Simulate a kernel call that ignores cooperative cancellation.
                blocked.recv().unwrap();
                unknown(Path::new("/old-mount"))
            },
        );
        assert!(result.is_none());
        assert!(active.load(Ordering::Acquire));
        let attempted = Arc::new(AtomicBool::new(false));
        let other_attempt = Arc::clone(&attempted);
        assert!(
            bounded_probe(
                Arc::clone(&active),
                Instant::now() + Duration::from_secs(5),
                move || {
                    other_attempt.store(true, Ordering::Release);
                    Vec::new()
                },
            )
            .is_none()
        );
        assert!(!attempted.load(Ordering::Acquire));
        release.send(()).unwrap();
        wait_for_idle(&active);
        let fresh = unknown(Path::new("/new-mount"));
        let expected = fresh.clone();
        assert_eq!(
            bounded_probe(active, Instant::now() + Duration::from_secs(5), move || {
                fresh
            },),
            Some(expected)
        );
    }

    #[test]
    fn busy_admission_reports_the_requested_mount_as_unknown() {
        let active = Arc::new(AtomicBool::new(true));
        let path = Path::new("/unobserved-mount");
        assert_eq!(top_consumers_with_gate(path, 100, 8, active), unknown(path));
        assert!(super::top_consumers(path, 100, 0).is_empty());
    }

    #[cfg(panic = "unwind")]
    #[test]
    fn unwinding_worker_does_not_permanently_disable_attribution() {
        let active = Arc::new(AtomicBool::new(false));
        assert!(
            bounded_probe(
                Arc::clone(&active),
                Instant::now() + Duration::from_secs(5),
                || panic!("injected attribution failure"),
            )
            .is_none()
        );
        wait_for_idle(&active);
    }

    #[test]
    fn retained_consumer_cap_marks_the_inventory_incomplete() {
        let mount = tempfile::tempdir().unwrap();
        for index in 0..=MAX_CONSUMERS {
            fs::create_dir(mount.path().join(format!("tree-{index}"))).unwrap();
        }
        let consumers = top_consumers(mount.path(), 10_000, usize::MAX);
        assert_eq!(consumers.len(), MAX_CONSUMERS);
        assert!(consumers.iter().all(|consumer| !consumer.complete));
    }

    /// With more directories than are measured, listing order used to decide
    /// which ones the report could name at all.
    #[test]
    fn the_largest_directories_are_found_among_thousands_of_small_ones() {
        let mount = tempfile::tempdir().unwrap();
        let mut large = Vec::new();
        for index in 0..2_000 {
            let directory = mount.path().join(format!("job-{index:04}"));
            if index % 400 == 199 {
                // As copies of a repository are: too wide and too deep for a
                // first look, and nothing large near the top.
                for leaf in 0..400 {
                    let leaf = directory.join(format!("{}/{}", leaf / 4, leaf % 4));
                    fs::create_dir_all(&leaf).unwrap();
                    fs::write(leaf.join("data"), vec![7u8; 16 * 1024]).unwrap();
                }
                large.push(directory);
            } else if index % 20 == 0 {
                // Also too wide for a first look, and small.
                for child in 0..80 {
                    fs::create_dir_all(directory.join(child.to_string())).unwrap();
                }
            } else {
                fs::create_dir(&directory).unwrap();
                fs::write(directory.join("log"), b"small").unwrap();
            }
        }
        let consumers = top_consumers(mount.path(), PROBE_BUDGET_ENTRIES, large.len());
        let mut named: Vec<_> = consumers.iter().map(|row| row.path.clone()).collect();
        named.sort();
        assert_eq!(named, large);
        assert!(consumers.iter().all(|row| row.bytes >= 400 * 16 * 1024));
    }

    /// Of a hundred thousand names there is time for a few thousand: one that
    /// a person chose has to be among the first of them.
    #[test]
    fn a_chosen_name_is_looked_at_before_generated_ones() {
        let directory = tempfile::tempdir().unwrap();
        let parent = Rc::new(Parent {
            path: directory.path().to_path_buf(),
            directory: File::open(directory.path()).unwrap(),
        });
        let ids = (0..3_000).map(|id| format!("{id:021x}"));
        // Shorter than one of the chosen names, so being short is not enough.
        let runs = (0..100_000).map(|run| format!("t-{run:06}"));
        let chosen = ["icyknoll", "claude-1000"].map(str::to_owned);
        let found: Vec<Found> = ids
            .chain(runs)
            .chain(chosen)
            .map(|name| Found {
                parent: Rc::clone(&parent),
                name: CString::new(name).unwrap(),
            })
            .collect();
        let mut state = 1_usize;
        let order = looking_order(&found, &mut |len| {
            state = state
                .wrapping_mul(6_364_136_223)
                .wrapping_add(1_442_695_041);
            (state >> 16) % len
        });
        let at = |index: usize| order.iter().position(|&other| other == index).unwrap();
        // Every other place, behind at most 16 of the runs.
        assert!(at(found.len() - 1) < 36, "claude-1000");
        assert!(at(found.len() - 2) < 36, "icyknoll");
        let mut all = order;
        all.sort_unstable();
        assert!(all.into_iter().eq(0..found.len()), "each exactly once");
    }

    #[test]
    fn hard_links_are_not_counted_again_within_or_between_consumers() {
        let mount = tempfile::tempdir().unwrap();
        let a = mount.path().join("a");
        let b = mount.path().join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        let data = a.join("data");
        fs::write(&data, vec![3u8; 64 * 1024]).unwrap();
        fs::hard_link(&data, a.join("copy")).unwrap();
        fs::hard_link(&data, b.join("copy")).unwrap();
        let expected = [&a, &b, &data]
            .into_iter()
            .map(|path| fs::metadata(path).unwrap().blocks() * 512)
            .sum::<u64>();
        let consumers = top_consumers(mount.path(), 100, 8);
        assert_eq!(consumers.len(), 2);
        assert_eq!(
            consumers.iter().map(|consumer| consumer.bytes).sum::<u64>(),
            expected
        );
        assert!(consumers.iter().any(|consumer| !consumer.complete));
    }

    fn allocated_tree(path: &Path) -> u64 {
        let meta = fs::symlink_metadata(path).unwrap();
        let mut total = meta.blocks() * 512;
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                total += allocated_tree(&entry.unwrap().path());
            }
        }
        total
    }

    /// The size and whether the budget cut it short.
    fn estimate_within(
        path: &Path,
        units: usize,
        choose: &mut impl FnMut(usize) -> usize,
    ) -> Option<(u64, bool)> {
        let root = File::open(path).unwrap();
        let device = root.metadata().unwrap().dev();
        let mut work = WorkBudget::new(units, Instant::now() + Duration::from_secs(30));
        let mut allowance = units;
        estimate_tree(
            &root,
            device,
            &mut work,
            &mut allowance,
            Instant::now() + Duration::from_secs(30),
            choose,
        )
        .map(|estimate| (estimate.bytes, estimate.cut_short))
    }

    /// The sampled estimate is exact on a symmetric tree whichever directories
    /// it reads, and its mean over the choices is exact on any: unbiased,
    /// unlike the share of a tree a budget reaches.
    #[test]
    fn sampled_estimate_is_unbiased() {
        let tree = tempfile::tempdir().unwrap();
        for branch in ["a", "b", "c"] {
            let deep = tree.path().join(branch).join("deep");
            fs::create_dir_all(&deep).unwrap();
            fs::write(deep.join("data"), vec![1u8; 64 * 1024]).unwrap();
        }
        // Four reads for the top and two for each directory below it. Ten are
        // enough for one of the three branches, down to its file.
        let exact = Some((allocated_tree(tree.path()), true));
        assert_eq!(estimate_within(tree.path(), 10, &mut |_| 0), exact);
        assert_eq!(estimate_within(tree.path(), 10, &mut |len| len - 1), exact);

        let skewed = tempfile::tempdir().unwrap();
        let below = skewed.path().join("below");
        fs::create_dir_all(below.join("big")).unwrap();
        fs::write(below.join("big/data"), vec![2u8; 256 * 1024]).unwrap();
        fs::create_dir(below.join("empty")).unwrap();
        let exact = allocated_tree(skewed.path());
        // Seven reads leave two for `big` or `empty`. Each is wrong in its own
        // direction, by as much as the other.
        let (first, _) = estimate_within(skewed.path(), 7, &mut |_| 0).unwrap();
        let (last, _) = estimate_within(skewed.path(), 7, &mut |len| len - 1).unwrap();
        assert!(first.min(last) < exact && exact < first.max(last));
        assert_eq!(u64::midpoint(first, last), exact);
    }

    /// Of forty-one directories, one lies four deep and holds the file. A
    /// random path down passes it 9,999 times in 10,000 and counts it as often
    /// the other time (bd-h2mh).
    #[test]
    fn a_deep_corner_is_neither_missed_nor_multiplied() {
        let tree = tempfile::tempdir().unwrap();
        let mut at = tree.path().to_path_buf();
        for _ in 0..4 {
            for index in 0..9 {
                fs::create_dir(at.join(format!("empty-{index}"))).unwrap();
            }
            at.push("deep");
            fs::create_dir(&at).unwrap();
        }
        fs::write(at.join("data"), vec![8u8; 1 << 20]).unwrap();
        let exact = Some((allocated_tree(tree.path()), false));
        for pick in [0, 1, 5] {
            let choose = &mut |len: usize| pick.min(len - 1);
            assert_eq!(estimate_within(tree.path(), 400, choose), exact);
        }
    }

    /// What lies below one expensive child does not use up the budget before
    /// its siblings are read: it was then extrapolated over them, and a project
    /// whose `derived/` held 29 of its 36 GiB was reported as ~275.7 GiB
    /// (bd-space-report-estimate-skew-1x0m).
    ///
    /// Work units: the root 6, a wide child's listing 61, one wide subdirectory
    /// 33, a small child 2. The level of the children costs 128, inside its
    /// third of what the root leaves of 450. Reading one wide child to the end
    /// would cost 2041.
    #[test]
    fn a_budget_cut_does_not_extrapolate_one_child_over_its_siblings() {
        let tree = tempfile::tempdir().unwrap();
        // Two wide children: 60 subdirectories of 32 files each.
        for wide in ["wide-a", "wide-b"] {
            for sub in 0..60 {
                let dir = tree.path().join(wide).join(format!("s{sub:02}"));
                fs::create_dir_all(&dir).unwrap();
                for index in 0..32 {
                    fs::write(dir.join(format!("f{index}")), vec![5u8; 4096]).unwrap();
                }
            }
        }
        // Three cheap siblings.
        for small in 0..3 {
            let dir = tree.path().join(format!("small{small}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("data"), vec![6u8; 4096]).unwrap();
        }
        let exact = Some((allocated_tree(tree.path()), true));
        for pick in [0, 1, 30] {
            let choose = &mut |len: usize| pick.min(len - 1);
            assert_eq!(estimate_within(tree.path(), 450, choose), exact);
        }
    }

    /// A directory that cannot be followed loses only what it holds. Ending
    /// there left each later sibling unread, so one unreadable path in a
    /// consumer (a folder macOS privacy controls hide from the daemon) could
    /// drop it below `/Applications` in a space report.
    #[test]
    fn a_directory_that_cannot_be_followed_does_not_end_the_estimate() {
        const CHILDREN: usize = 4;
        let tree = tempfile::tempdir().unwrap();
        for child in 0..CHILDREN {
            for sub in ["s0", "s1"] {
                let dir = tree.path().join(format!("c{child}")).join(sub);
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join("data"), vec![7u8; 4096]).unwrap();
            }
        }
        let root = tree.path();
        let exact = allocated_tree(root);
        let lost = fs::metadata(root.join("c0/s0/data")).unwrap().blocks() * 512;
        let mut replaced = false;
        // Once all eight are listed, every `s0` is replaced by a new directory
        // holding the same file: following the one that was listed fails.
        let replace_then_first = &mut |len: usize| {
            if len == 2 * CHILDREN {
                replaced = true;
                for child in 0..CHILDREN {
                    let parent = root.join(format!("c{child}"));
                    let fresh = parent.join("s0.new");
                    fs::create_dir(&fresh).unwrap();
                    fs::rename(parent.join("s0").join("data"), fresh.join("data")).unwrap();
                    fs::remove_dir(parent.join("s0")).unwrap();
                    fs::rename(&fresh, parent.join("s0")).unwrap();
                }
            }
            0
        };
        let estimated = estimate_within(root, 100_000, replace_then_first);
        assert!(replaced);
        let rest = exact - lost * CHILDREN as u64;
        // More budget would not bring them back.
        assert_eq!(estimated, Some((rest, false)));
    }

    #[test]
    fn a_level_read_in_part_stands_for_the_rest() {
        const BRANCHES: usize = 15;
        let tree = tempfile::tempdir().unwrap();
        for index in 0..BRANCHES {
            let dir = tree.path().join(format!("branch-{index}"));
            fs::create_dir(&dir).unwrap();
            let size = if index == 0 { 1 << 20 } else { 8192 };
            fs::write(dir.join("data"), vec![1u8; size]).unwrap();
        }
        let exact = allocated_tree(tree.path());
        // The root listing and 15 stats cost 16. Two more units buy one
        // listing and one file. This works in any filesystem listing order.
        assert_eq!(estimate_within(tree.path(), 16, &mut |_| 0), None);
        let mut sum = 0;
        for pick in 0..BRANCHES {
            let (bytes, cut_short) = estimate_within(tree.path(), 18, &mut |_| pick).unwrap();
            assert!(cut_short, "one of {BRANCHES} read");
            assert_ne!(bytes, exact, "one branch differs from the others");
            sum += bytes;
        }
        assert_eq!(sum, exact * BRANCHES as u64);
        let whole = estimate_within(tree.path(), 110, &mut |_| 0);
        assert_eq!(whole, Some((exact, false)));
    }

    /// Four folders hold the same eight files. The root costs 5 and one folder 9,
    /// so 25 reads one of the four.
    #[test]
    fn an_estimate_counts_a_file_with_several_names_once() {
        let tree = tempfile::tempdir().unwrap();
        let folder = |index: usize| tree.path().join(format!("d{index}"));
        let mut again = 0;
        for index in 0..4 {
            fs::create_dir(folder(index)).unwrap();
            for name in 0..8 {
                let file = folder(index).join(format!("f{name}"));
                if index == 0 {
                    fs::write(file, vec![8u8; 4096]).unwrap();
                } else {
                    let first = folder(0).join(format!("f{name}"));
                    again += fs::metadata(&first).unwrap().blocks() * 512;
                    fs::hard_link(first, file).unwrap();
                }
            }
        }
        let exact = allocated_tree(tree.path()) - again;
        for pick in 0..4 {
            let choose = &mut |len: usize| pick.min(len - 1);
            let estimated = estimate_within(tree.path(), 25, choose);
            assert_eq!(estimated, Some((exact, true)));
        }
        let whole = estimate_within(tree.path(), 1000, &mut |_| 0);
        assert_eq!(whole, Some((exact, false)));
    }

    /// A consumer the walk cannot finish is ranked by its estimated size,
    /// shown as an estimate, above a smaller one measured in full (bd-q4nx).
    #[test]
    fn an_unfinished_consumer_is_ranked_by_its_estimate() {
        let mount = tempfile::tempdir().unwrap();
        for branch in ["one", "two", "three"] {
            let dir = mount.path().join("big").join(branch);
            fs::create_dir_all(&dir).unwrap();
            for index in 0..40 {
                fs::write(dir.join(format!("f{index}")), vec![3u8; 4096]).unwrap();
            }
        }
        fs::create_dir(mount.path().join("small")).unwrap();
        fs::write(mount.path().join("small/data"), vec![4u8; 64 * 1024]).unwrap();
        let mut work = WorkBudget::new(100, Instant::now() + Duration::from_secs(30));
        let consumers = collect_consumers(mount.path(), 8, &mut work);
        assert_eq!(consumers.len(), 2, "{consumers:?}");
        let (big, small) = (&consumers[0], &consumers[1]);
        assert!(big.path.ends_with("big"), "{consumers:?}");
        assert!(!big.complete && small.complete, "{consumers:?}");
        let exact = allocated_tree(&mount.path().join("big"));
        assert_eq!(big.estimated, Some(exact), "{consumers:?}");
        assert!(big.bytes < exact);
        let text = describe(&consumers);
        assert!(text.contains(" ~") && text.contains("GiB est."), "{text}");
    }

    /// What forty small folders leave of the budget goes to the large one
    /// before them. Its second walk counts again what its first one counted,
    /// but still no hard link twice, and a size that was read to the end is
    /// not estimated on top (bd-h2mh).
    #[test]
    fn a_large_consumer_gets_what_the_small_ones_leave() {
        let mount = tempfile::tempdir().unwrap();
        let large = mount.path().join("a-large");
        for branch in ["one", "two"] {
            let dir = large.join(branch);
            fs::create_dir_all(&dir).unwrap();
            for index in 0..400 {
                fs::write(dir.join(format!("f{index}")), vec![5u8; 4096]).unwrap();
            }
        }
        for index in 0..40 {
            let dir = mount.path().join(format!("small-{index}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("data"), vec![6u8; 4096]).unwrap();
        }
        let read = || {
            let mut work = WorkBudget::new(8_000, Instant::now() + Duration::from_secs(30));
            collect_consumers(mount.path(), 8, &mut work).swap_remove(0)
        };

        let first = read();
        assert!(first.path.ends_with("a-large"), "{first:?}");
        assert!(first.complete, "{first:?}");
        assert_eq!(first.estimated, None, "{first:?}");
        let exact = allocated_tree(&large);
        assert_eq!(first.bytes, exact, "{first:?}");

        fs::hard_link(large.join("one/f0"), large.join("two/again")).unwrap();
        let linked = fs::metadata(large.join("one/f0")).unwrap().blocks() * 512;
        let first = read();
        assert_eq!(first.bytes, allocated_tree(&large) - linked, "{first:?}");
        assert!(!first.complete, "{first:?}");
        assert_eq!(first.estimated, None, "{first:?}");
    }

    /// Only directories and hard-linked files are remembered, so a large
    /// budget does not grow the set with every file walked (bd-q4nx).
    #[test]
    fn only_hard_linked_files_are_remembered() {
        let tree = tempfile::tempdir().unwrap();
        for index in 0..20 {
            fs::write(tree.path().join(format!("single-{index}")), b"x").unwrap();
        }
        fs::write(tree.path().join("linked"), b"y").unwrap();
        fs::hard_link(tree.path().join("linked"), tree.path().join("link")).unwrap();
        let directory = File::open(tree.path()).unwrap();
        let device = directory.metadata().unwrap().dev();
        let mut work = WorkBudget::new(1_000, Instant::now() + Duration::from_secs(10));
        let mut allowance = 1_000;
        let mut seen = Counted::default();
        let (bytes, _) = measure_directory(
            &directory,
            device,
            0,
            &mut work,
            &mut allowance,
            Instant::now() + Duration::from_secs(10),
            &mut seen,
        );
        assert!(bytes > 0);
        // The directory itself and the one hard-linked inode.
        assert_eq!(seen.inodes.len(), 2, "{:?}", seen.inodes);
    }

    #[test]
    fn sparse_file_accounting_uses_blocks_instead_of_logical_length() {
        let mount = tempfile::tempdir().unwrap();
        let tree = mount.path().join("tree");
        fs::create_dir(&tree).unwrap();
        let sparse = tree.join("sparse");
        File::create(&sparse)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let expected = fs::metadata(&tree).unwrap().blocks() * 512
            + fs::metadata(&sparse).unwrap().blocks() * 512;
        let consumers = top_consumers(mount.path(), 100, 8);
        assert_eq!(consumers.len(), 1);
        assert_eq!(consumers[0].bytes, expected);
        assert!(consumers[0].complete);
    }

    fn drill(mount: &Path, consumers: &[Consumer]) -> Vec<Drilled> {
        drill_down_with_gate(
            mount,
            consumers,
            PROBE_BUDGET_ENTRIES,
            &Arc::new(AtomicBool::new(false)),
        )
    }

    fn drilled_paths(drilled: &[Drilled]) -> Vec<(PathBuf, Vec<PathBuf>)> {
        drilled
            .iter()
            .map(|(directory, inside)| {
                (
                    directory.clone(),
                    inside
                        .iter()
                        .map(|consumer| consumer.path.clone())
                        .collect(),
                )
            })
            .collect()
    }

    #[test]
    fn drill_down_follows_the_largest_directory_while_it_dominates() {
        let mount = tempfile::tempdir().unwrap();
        let alice = mount.path().join("home/alice");
        let cache = alice.join("cache");
        for (dir, bytes) in [
            (cache.join("run-a"), 4 << 20),
            (cache.join("run-b"), 1 << 20),
            (alice.join("notes"), 64 << 10),
            (mount.path().join("tools"), 64 << 10),
        ] {
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("blob"), vec![7u8; bytes]).unwrap();
        }
        let consumers = top_consumers(mount.path(), PROBE_BUDGET_ENTRIES, REPORT_TOP);
        assert_eq!(consumers[0].path, alice);
        assert_eq!(
            drilled_paths(&drill(mount.path(), &consumers)),
            vec![
                (alice.clone(), vec![cache.clone(), alice.join("notes")]),
                (
                    cache.clone(),
                    vec![cache.join("run-a"), cache.join("run-b")]
                ),
            ]
        );
    }

    #[test]
    fn drill_down_stops_where_no_directory_dominates() {
        let mount = tempfile::tempdir().unwrap();
        let tree = mount.path().join("tree");
        for name in ["a", "b", "c"] {
            let dir = tree.join(name).join("deeper");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("blob"), vec![7u8; 1 << 20]).unwrap();
        }
        let consumers = top_consumers(mount.path(), PROBE_BUDGET_ENTRIES, REPORT_TOP);
        let drilled = drill(mount.path(), &consumers);
        assert_eq!(drilled.len(), 1);
        assert_eq!(drilled[0].0, tree);
        assert_eq!(drilled[0].1.len(), 3);
    }

    #[test]
    fn drill_down_never_follows_a_replaced_directory_or_an_unknown_mount() {
        let mount = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(outside.path().join("inner")).unwrap();
        fs::write(outside.path().join("inner/large"), vec![1u8; 1 << 20]).unwrap();
        let replaced = mount.path().join("tree");
        std::os::unix::fs::symlink(outside.path(), &replaced).unwrap();
        let observed = Consumer {
            path: replaced,
            bytes: 1 << 20,
            complete: true,
            estimated: None,
        };
        assert!(drill(mount.path(), std::slice::from_ref(&observed)).is_empty());
        assert!(drill(mount.path(), &unknown(mount.path())).is_empty());
        assert!(drill(mount.path(), &[]).is_empty());
        // A probe still holding admission blocks the drill as it blocks a report.
        let busy = Arc::new(AtomicBool::new(true));
        let real = mount.path().join("real");
        fs::create_dir_all(real.join("inner")).unwrap();
        let observed = Consumer {
            path: real,
            bytes: 1 << 20,
            complete: true,
            estimated: None,
        };
        assert!(
            drill_down_with_gate(mount.path(), &[observed], PROBE_BUDGET_ENTRIES, &busy).is_empty()
        );
    }

    #[test]
    fn report_names_drilled_directories_and_parses_back_to_its_mount() {
        let measured = |path: &str, complete: bool| Consumer {
            path: PathBuf::from(path),
            bytes: 3 << 30,
            complete,
            estimated: None,
        };
        let drilled = vec![(
            PathBuf::from("/home/ubuntu"),
            vec![measured("/home/ubuntu/.cache\n\x1b[2J", false)],
        )];
        let text = report(
            "critical",
            Path::new("/data"),
            10,
            &[measured("/home/ubuntu", true)],
            &drilled,
        );
        assert!(text.starts_with("pressure critical on /data for over 10 min"));
        assert!(text.contains("; inside \"/home/ubuntu\": \"/home/ubuntu/.cache"));
        assert!(!text.contains('\n') && !text.contains('\x1b'));
        assert_eq!(text.matches("partial observation").count(), 1);
        assert!(text.contains("sbh explain --why-not"));
        assert_eq!(parse_report(&text), Some(("critical", "/data")));
        let spaced = report("red", Path::new("/mnt/a for over b"), 10, &[], &[]);
        assert_eq!(parse_report(&spaced), Some(("red", "/mnt/a for over b")));
        // A disk nobody could read is not a disk with nothing on it: the Mac
        // of bd-2ehh got ">=0.0 GiB" for 931 GiB, 201 times.
        let blind = Path::new("/Volumes/BUILD");
        let text = report("critical", blind, 10, &unknown(blind), &[]);
        assert!(text.contains("\"/Volumes/BUILD\" size unknown"), "{text}");
        assert!(!text.contains("0.0 GiB"), "{text}");
        assert_eq!(parse_report(&text), Some(("critical", "/Volumes/BUILD")));
        // Budget warnings share the code and are not reports.
        assert_eq!(
            parse_report("priority pre-scan stopped by cpu after 38 entries in 1.0s"),
            None
        );
        assert_eq!(parse_report(REPORT_MARKER), None);
    }
}
