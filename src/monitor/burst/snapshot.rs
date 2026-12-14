//! Optional burst-history cache I/O, isolated from pressure monitoring.
//!
//! One retained worker owns every native read/write for a daemon instance.
//! Its bounded mailbox replaces only an older pending snapshot; a blocked
//! syscall keeps the worker rather than creating another one on each tick.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::{
    BurstSnapshot, Centroid, DIGEST_BUFFER, DIGEST_COMPRESSION, MountBurstTracker,
    RAW_WINDOWS_KEPT, REACTION_WINDOW_MAX, REACTION_WINDOW_MIN, SNAPSHOT_VERSION,
};

const MAX_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_MOUNTS: usize = 1024;
const MAX_CENTROIDS: usize = DIGEST_COMPRESSION * 2;
const MAX_PATH_BYTES: usize = 4096;
const SPAWN_RETRY: Duration = Duration::from_secs(30);

// Bincode's byte limit is not a bound on a serde Vec's advertised capacity.
// Check the sequence length before reserving or reading any of its elements.
fn bounded_vec<'de, D, T, const LIMIT: usize>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct BoundedVec<T, const LIMIT: usize>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const LIMIT: usize> Visitor<'de> for BoundedVec<T, LIMIT> {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(formatter, "at most {LIMIT} burst-history values")
        }

        fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            if sequence.size_hint().is_some_and(|size| size > LIMIT) {
                return Err(de::Error::custom(
                    "burst-history sequence exceeds its limit",
                ));
            }
            let mut values = Vec::new();
            while let Some(value) = sequence.next_element()? {
                if values.len() == LIMIT {
                    return Err(de::Error::custom(
                        "burst-history sequence exceeds its limit",
                    ));
                }
                values.push(value);
            }
            Ok(values)
        }
    }

    deserializer.deserialize_seq(BoundedVec::<T, LIMIT>(PhantomData))
}

pub(super) fn deserialize_centroids<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<Centroid>, D::Error>
where
    D: Deserializer<'de>,
{
    bounded_vec::<D, Centroid, MAX_CENTROIDS>(deserializer)
}

pub(super) fn deserialize_buffer<'de, D>(deserializer: D) -> std::result::Result<Vec<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    bounded_vec::<D, f64, DIGEST_BUFFER>(deserializer)
}

pub(super) fn deserialize_raw<'de, D>(
    deserializer: D,
) -> std::result::Result<VecDeque<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    bounded_vec::<D, f64, RAW_WINDOWS_KEPT>(deserializer).map(Into::into)
}

pub(super) fn deserialize_mounts<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<(PathBuf, MountBurstTracker)>, D::Error>
where
    D: Deserializer<'de>,
{
    bounded_vec::<D, (PathBuf, MountBurstTracker), MAX_MOUNTS>(deserializer)
}

#[allow(clippy::cast_precision_loss)]
fn valid_tracker(tracker: &MountBurstTracker) -> bool {
    let digest = &tracker.digest;
    if !tracker.reaction.ewma_secs.is_finite()
        || !(REACTION_WINDOW_MIN.as_secs_f64()..=REACTION_WINDOW_MAX.as_secs_f64())
            .contains(&tracker.reaction.ewma_secs)
        || digest.compression != DIGEST_COMPRESSION
        || digest.centroids.len() > MAX_CENTROIDS
        || digest.buffer.len() > DIGEST_BUFFER
        || tracker.raw.len() > RAW_WINDOWS_KEPT
        || !digest.count.is_finite()
        || digest.count < 0.0
        || (digest.count - tracker.windows as f64).abs() > digest.count.max(1.0) * 1e-12
    {
        return false;
    }
    if tracker.windows == 0 {
        return digest.count == 0.0
            && digest.centroids.is_empty()
            && digest.buffer.is_empty()
            && tracker.raw.is_empty()
            && digest.min == f64::INFINITY
            && digest.max == f64::NEG_INFINITY;
    }
    if !digest.min.is_finite()
        || !digest.max.is_finite()
        || digest.min < 0.0
        || digest.min > digest.max
        || digest.max > u64::MAX as f64
        || tracker.raw.len() as u64 != tracker.windows.min(RAW_WINDOWS_KEPT as u64)
    {
        return false;
    }
    let in_range = |value: f64| value.is_finite() && value >= digest.min && value <= digest.max;
    if !digest.buffer.iter().copied().all(in_range)
        || !tracker.raw.iter().copied().all(in_range)
        || !digest.centroids.iter().all(|centroid| {
            in_range(centroid.mean) && centroid.weight.is_finite() && centroid.weight >= 1.0
        })
    {
        return false;
    }
    let weight = digest
        .centroids
        .iter()
        .map(|centroid| centroid.weight)
        .sum::<f64>()
        + digest.buffer.len() as f64;
    weight.is_finite() && (weight - digest.count).abs() <= digest.count.max(1.0) * 1e-12
}

fn valid(snapshot: &BurstSnapshot) -> bool {
    if snapshot.version != SNAPSHOT_VERSION || snapshot.mounts.len() > MAX_MOUNTS {
        return false;
    }
    let mut seen = BTreeSet::new();
    snapshot.mounts.iter().all(|(mount, tracker)| {
        mount.is_absolute()
            && mount.as_os_str().len() <= MAX_PATH_BYTES
            && seen.insert(mount)
            && valid_tracker(tracker)
    })
}

pub(super) fn read(path: &Path) -> Option<BurstSnapshot> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not hang even a synchronous CLI reader, and a symlink
        // must not redirect the cache read to another file.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_BYTES as u64 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let (snapshot, consumed) = bincode::serde::decode_from_slice::<BurstSnapshot, _>(
        &bytes,
        bincode::config::standard().with_limit::<MAX_BYTES>(),
    )
    .ok()?;
    (consumed == bytes.len() && valid(&snapshot)).then_some(snapshot)
}

pub(super) fn write(path: &Path, snapshot: &BurstSnapshot) -> bool {
    if !valid(snapshot) {
        return false;
    }
    let Ok(bytes) = bincode::serde::encode_to_vec(snapshot, bincode::config::standard()) else {
        return false;
    };
    if bytes.len() > MAX_BYTES {
        return false;
    }
    let temporary = path.with_file_name(format!(
        ".sbh-burst-{}-{:032x}.tmp",
        std::process::id(),
        rand::random::<u128>()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // A pre-existing name is never ours to truncate or remove.
    let Ok(mut file) = options.open(&temporary) else {
        return false;
    };
    let staged = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    if staged.is_err() || fs::rename(&temporary, path).is_err() {
        let _ = fs::remove_file(&temporary);
        return false;
    }
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if File::open(parent)
            .and_then(|directory| directory.sync_all())
            .is_err()
        {
            return false;
        }
    }
    true
}

pub(super) trait Backend: Send + Sync + fmt::Debug {
    fn read(&self, path: &Path) -> Option<BurstSnapshot>;
    fn write(&self, path: &Path, snapshot: &BurstSnapshot) -> bool;
}

#[derive(Debug)]
struct Filesystem;

impl Backend for Filesystem {
    fn read(&self, path: &Path) -> Option<BurstSnapshot> {
        read(path)
    }

    fn write(&self, path: &Path, snapshot: &BurstSnapshot) -> bool {
        write(path, snapshot)
    }
}

/// Only one producer replaces pending messages. The worker/monitor may take
/// the old message concurrently, but can never make the second send full.
fn latest<T>(sender: &Sender<T>, pending: &Receiver<T>, value: T) -> Option<T> {
    match sender.try_send(value) {
        Ok(()) => None,
        Err(TrySendError::Full(value)) => {
            let _ = pending.try_recv();
            sender.try_send(value).err().map(TrySendError::into_inner)
        }
        Err(TrySendError::Disconnected(value)) => Some(value),
    }
}

#[derive(Debug)]
struct Worker {
    handle: JoinHandle<()>,
    snapshots: Sender<BurstSnapshot>,
    pending: Receiver<BurstSnapshot>,
    loaded: Receiver<Option<BurstSnapshot>>,
    written: Receiver<bool>,
}

#[derive(Default)]
pub(super) enum LoadResult {
    #[default]
    Pending,
    Complete(Option<BurstSnapshot>),
}

#[derive(Default)]
pub(super) struct Update {
    pub loaded: LoadResult,
    pub write_failed: bool,
}

#[derive(Debug)]
pub(super) struct Background {
    path: PathBuf,
    backend: Arc<dyn Backend>,
    worker: Option<Worker>,
    load_pending: bool,
    pending: Option<BurstSnapshot>,
    last_started: Option<Instant>,
}

impl Background {
    pub(super) fn new(path: PathBuf, load: bool) -> Self {
        Self::with_backend(path, load, Arc::new(Filesystem))
    }

    pub(super) fn with_backend(path: PathBuf, load: bool, backend: Arc<dyn Backend>) -> Self {
        let mut background = Self {
            path,
            backend,
            worker: None,
            load_pending: load,
            pending: None,
            last_started: None,
        };
        background.start();
        background
    }

    pub(super) fn loading(&self) -> bool {
        self.load_pending
    }

    fn start(&mut self) {
        if self.worker.is_some()
            || self
                .last_started
                .is_some_and(|last| last.elapsed() < SPAWN_RETRY)
        {
            return;
        }
        self.last_started = Some(Instant::now());
        let (snapshots, commands) = bounded::<BurstSnapshot>(1);
        let pending = commands.clone();
        let (loaded_tx, loaded) = bounded(1);
        let (written_tx, written) = bounded(1);
        let feedback = written.clone();
        let backend = Arc::clone(&self.backend);
        let path = self.path.clone();
        let load = self.load_pending;
        if let Ok(handle) = std::thread::Builder::new()
            .name("sbh-burst-cache".into())
            .spawn(move || {
                if load && loaded_tx.try_send(backend.read(&path)).is_err() {
                    return;
                }
                while let Ok(snapshot) = commands.recv() {
                    let success = backend.write(&path, &snapshot);
                    let _ = latest(&written_tx, &feedback, success);
                }
            })
        {
            self.worker = Some(Worker {
                handle,
                snapshots,
                pending,
                loaded,
                written,
            });
        }
    }

    pub(super) fn poll(&mut self) -> Update {
        let mut update = Update::default();
        if let Some(worker) = &self.worker {
            if let Ok(loaded) = worker.loaded.try_recv() {
                self.load_pending = false;
                update.loaded = LoadResult::Complete(loaded);
            }
            if let Ok(written) = worker.written.try_recv() {
                update.write_failed = !written;
            }
            if worker.handle.is_finished() {
                let worker = self
                    .worker
                    .take()
                    .expect("finished burst cache worker exists");
                let _ = worker.handle.join();
                update.write_failed = true;
            }
        }
        if self.worker.is_none() && (self.load_pending || self.pending.is_some()) {
            self.start();
        }
        self.flush_pending();
        update
    }

    pub(super) fn queue(&mut self, snapshot: BurstSnapshot) -> bool {
        // Do not overwrite the older cache before the monitor has merged its
        // history with live samples. A stalled read leaves that cache intact.
        if self.load_pending {
            return false;
        }
        self.pending = Some(snapshot);
        self.start();
        self.flush_pending();
        true
    }

    fn flush_pending(&mut self) {
        if self.load_pending {
            return;
        }
        if let Some(worker) = &self.worker
            && let Some(snapshot) = self.pending.take()
        {
            self.pending = latest(&worker.snapshots, &worker.pending, snapshot);
        }
    }
}

// Dropping a JoinHandle detaches it. Dropping the only command sender closes
// the mailbox after its last queued snapshot, without waiting on native I/O.

#[cfg(test)]
mod tests {
    use super::super::{BurstStats, ReactionWindow, SNAPSHOT_FILE_NAME};
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn history(samples: usize) -> BurstSnapshot {
        let mut tracker = MountBurstTracker::default();
        for index in 0..samples {
            tracker.push_sample(f64::from(u32::try_from(index % 11).unwrap()) * 1_000.0);
        }
        BurstSnapshot {
            version: SNAPSHOT_VERSION,
            mounts: vec![(PathBuf::from("/data"), tracker)],
        }
    }

    fn write_unchecked(path: &Path, value: &BurstSnapshot) {
        fs::write(
            path,
            bincode::serde::encode_to_vec(value, bincode::config::standard()).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn burst_snapshot_preserves_v2_wire_format_and_private_atomic_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        let old = history(20);
        assert!(write(&path, &old));
        assert_eq!(
            fs::read(&path).unwrap(),
            bincode::serde::encode_to_vec(&old, bincode::config::standard()).unwrap(),
        );
        let newer = history(1_000);
        assert!(write(&path, &newer));
        let loaded = read(&path).unwrap();
        assert_eq!(loaded.mounts, newer.mounts);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn burst_snapshot_drops_legacy_global_reaction_history() {
        #[derive(serde::Serialize)]
        struct LegacyTracker {
            digest: super::super::TDigest,
            raw: VecDeque<f64>,
            windows: u64,
        }
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        let tracker = history(20).mounts.pop().unwrap().1;
        let legacy = (
            1_u32,
            ReactionWindow {
                ewma_secs: 5.0,
                observations: 100,
            },
            vec![(
                PathBuf::from("/data"),
                LegacyTracker {
                    digest: tracker.digest,
                    raw: tracker.raw,
                    windows: tracker.windows,
                },
            )],
        );
        fs::write(
            &path,
            bincode::serde::encode_to_vec(legacy, bincode::config::standard()).unwrap(),
        )
        .unwrap();
        assert!(read(&path).is_none());
        let stats = BurstStats::load_or_new(path);
        assert_eq!(stats.reaction_window(Path::new("/data")).observations(), 0);
        assert_eq!(stats.reaction_window(Path::new("/data")).secs(), 300.0);
    }

    #[test]
    fn burst_snapshot_ignores_oversized_trailing_and_forged_sequence_lengths() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        let oversized = File::create(&path).unwrap();
        oversized.set_len(MAX_BYTES as u64 + 1).unwrap();
        assert!(read(&path).is_none());
        drop(oversized);

        let mut trailing =
            bincode::serde::encode_to_vec(history(20), bincode::config::standard()).unwrap();
        trailing.push(0);
        fs::write(&path, trailing).unwrap();
        assert!(read(&path).is_none());

        // These tuples are the v2 prefix followed by a forged Vec length.
        // There are no payload elements to justify any large allocation.
        for bytes in [
            bincode::serde::encode_to_vec(
                (SNAPSHOT_VERSION, u64::MAX),
                bincode::config::standard(),
            )
            .unwrap(),
            bincode::serde::encode_to_vec(
                (
                    SNAPSHOT_VERSION,
                    1_u64,
                    PathBuf::from("/data"),
                    ReactionWindow::default(),
                    DIGEST_COMPRESSION,
                    u64::MAX,
                ),
                bincode::config::standard(),
            )
            .unwrap(),
        ] {
            fs::write(&path, bytes).unwrap();
            assert!(read(&path).is_none());
        }
    }

    #[test]
    fn burst_snapshot_rejects_numeric_poison_and_duplicate_mounts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        for poisoned in 0..8 {
            let mut value = history(1_000);
            match poisoned {
                0 => value.mounts[0].1.reaction.ewma_secs = f64::NAN,
                1 => value.mounts[0].1.digest.min = f64::NAN,
                2 => value.mounts[0].1.digest.min = value.mounts[0].1.digest.max + 1.0,
                3 => value.mounts[0].1.digest.count = f64::INFINITY,
                4 => value.mounts[0].1.digest.centroids[0].weight = -1.0,
                5 => value.mounts[0].1.digest.compression = usize::MAX,
                6 => value.mounts[0].1.digest.max = f64::MAX,
                _ => value.mounts.push(value.mounts[0].clone()),
            }
            write_unchecked(&path, &value);
            assert!(read(&path).is_none(), "poisoned case {poisoned}");
            assert!(!write(&path, &value), "cannot publish invalid live state");
        }
    }

    #[cfg(unix)]
    #[test]
    fn burst_snapshot_symlinks_fifos_and_legacy_temporary_names_are_safe() {
        use nix::sys::stat::Mode;
        use nix::unistd::mkfifo;
        use std::os::unix::fs::symlink;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        let target = directory.path().join("keep");
        fs::write(&target, b"unrelated data").unwrap();
        symlink(&target, &path).unwrap();
        assert!(read(&path).is_none());
        let legacy_temporary = path.with_extension("bin.tmp");
        symlink(&target, &legacy_temporary).unwrap();
        assert!(write(&path, &history(20)));
        assert_eq!(fs::read(&target).unwrap(), b"unrelated data");
        assert!(
            fs::symlink_metadata(&legacy_temporary)
                .unwrap()
                .is_symlink()
        );
        assert!(!fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(read(&path).unwrap().mounts[0].1.windows(), 20);

        let fifo = directory.path().join("fifo");
        mkfifo(&fifo, Mode::S_IRUSR | Mode::S_IWUSR).unwrap();
        let (completed, result) = bounded(1);
        let handle = std::thread::spawn(move || completed.send(read(&fifo).is_none()).unwrap());
        assert!(result.recv_timeout(Duration::from_secs(5)).unwrap());
        handle.join().unwrap();
        assert!(read(directory.path()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn burst_snapshot_failed_encoding_preserves_previous_history() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(SNAPSHOT_FILE_NAME);
        let old = history(20);
        assert!(write(&path, &old));
        let before = fs::read(&path).unwrap();
        let mut replacement = history(30);
        replacement.mounts[0].0 = PathBuf::from(OsString::from_vec(b"/data/\xff".to_vec()));
        assert!(!write(&path, &replacement));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[derive(Debug)]
    struct ControlledBackend {
        initial: Option<BurstSnapshot>,
        reads: AtomicUsize,
        writes: AtomicUsize,
        read_started: Sender<()>,
        read_release: Receiver<()>,
        write_started: Sender<BurstSnapshot>,
        write_release: Receiver<bool>,
        write_completed: Sender<()>,
    }

    impl Backend for ControlledBackend {
        fn read(&self, _path: &Path) -> Option<BurstSnapshot> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let _ = self.read_started.send(());
            let _ = self.read_release.recv();
            self.initial.clone()
        }

        fn write(&self, path: &Path, snapshot: &BurstSnapshot) -> bool {
            self.writes.fetch_add(1, Ordering::Relaxed);
            let _ = self.write_started.send(snapshot.clone());
            let success = self.write_release.recv().unwrap_or(false) && write(path, snapshot);
            let _ = self.write_completed.send(());
            success
        }
    }

    struct Fixture {
        _directory: tempfile::TempDir,
        path: PathBuf,
        backend: Arc<ControlledBackend>,
        read_started: Receiver<()>,
        read_release: Sender<()>,
        write_started: Receiver<BurstSnapshot>,
        write_release: Sender<bool>,
        write_completed: Receiver<()>,
    }

    impl Fixture {
        fn new(initial: Option<BurstSnapshot>) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join(SNAPSHOT_FILE_NAME);
            let (read_started_tx, read_started) = bounded(1);
            let (read_release, read_release_rx) = bounded(1);
            let (write_started_tx, write_started) = bounded(8);
            let (write_release, write_release_rx) = bounded(8);
            let (write_completed_tx, write_completed) = bounded(8);
            let backend = Arc::new(ControlledBackend {
                initial,
                reads: AtomicUsize::new(0),
                writes: AtomicUsize::new(0),
                read_started: read_started_tx,
                read_release: read_release_rx,
                write_started: write_started_tx,
                write_release: write_release_rx,
                write_completed: write_completed_tx,
            });
            Self {
                _directory: directory,
                path,
                backend,
                read_started,
                read_release,
                write_started,
                write_release,
                write_completed,
            }
        }

        fn stats(&self, load: bool) -> BurstStats {
            let mut stats = BurstStats::new(self.path.clone());
            let backend: Arc<dyn Backend> = self.backend.clone();
            stats.background = Some(Background::with_backend(self.path.clone(), load, backend));
            stats
        }

        fn next_write(&self) -> BurstSnapshot {
            self.write_started
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
        }

        fn finish_write(&self, success: bool) {
            self.write_release.send(success).unwrap();
            self.write_completed
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
    }

    fn poll_until(stats: &mut BurstStats, ready: impl Fn(&BurstStats) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            stats.poll_background();
            if ready(stats) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "burst worker did not publish its result"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn update_without_waiting(
        mut stats: BurstStats,
        update: impl FnOnce(&mut BurstStats) + Send + 'static,
    ) -> BurstStats {
        let (completed, result) = bounded(1);
        let handle = std::thread::spawn(move || {
            update(&mut stats);
            let _ = completed.send(stats);
        });
        let stats = result
            .recv_timeout(Duration::from_secs(5))
            .expect("live burst observation/persistence waited for blocked native I/O");
        handle.join().unwrap();
        stats
    }

    #[test]
    fn burst_cache_blocked_load_keeps_live_windows_and_cannot_restore_a_replaced_mount() {
        let mut initial = history(20);
        initial.mounts[0].1.reaction.record(Duration::from_secs(80));
        initial
            .mounts
            .push((PathBuf::from("/replaced"), initial.mounts[0].1.clone()));
        initial
            .mounts
            .push((PathBuf::from("/untouched"), initial.mounts[0].1.clone()));
        let fixture = Fixture::new(Some(initial));
        let stats = fixture.stats(true);
        fixture
            .read_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let now = Instant::now();
        let mount = Path::new("/data");
        let mut stats = update_without_waiting(stats, move |stats| {
            stats.record_cycle(mount, Duration::from_secs(10));
            stats.observe(mount, now, 1_000);
            stats.observe(mount, now + Duration::from_secs(10), 1_200);
            *stats.mount_mut(Path::new("/replaced")) = MountBurstTracker::default();
            stats.record_cycle(Path::new("/replaced"), Duration::from_secs(10));
            stats.observe(Path::new("/replaced"), now, 2_000);
            stats.observe(Path::new("/replaced"), now + Duration::from_secs(10), 2_500);
            for _ in 0..128 {
                stats.observe(mount, now + Duration::from_secs(10), 1_200);
                stats.persist_in_background();
            }
        });
        assert_eq!(fixture.backend.reads.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.backend.writes.load(Ordering::Relaxed), 0);
        assert!(stats.last_persist.is_none());
        assert!(stats.dirty);
        assert_eq!(stats.mount(mount).unwrap().windows(), 1);

        fixture.read_release.send(()).unwrap();
        poll_until(&mut stats, |stats| {
            !stats.background.as_ref().unwrap().loading()
        });
        assert_eq!(stats.reaction_window(mount).secs(), 10.0);
        assert_eq!(stats.reaction_window(mount).observations(), 1);
        assert_eq!(stats.mount(mount).unwrap().windows(), 21);
        assert_eq!(stats.mount(mount).unwrap().raw.back().copied(), Some(200.0));
        assert_eq!(stats.mount(Path::new("/replaced")).unwrap().windows(), 1);
        assert_eq!(stats.mount(Path::new("/untouched")).unwrap().windows(), 20);
        assert_eq!(stats.reaction_window(Path::new("/untouched")).secs(), 80.0);
        assert_eq!(stats.reaction_window(Path::new("/replaced")).secs(), 10.0);
        // The live window started at 1200, not the cached or first reading.
        stats.observe(mount, now + Duration::from_secs(20), 1_250);
        assert_eq!(stats.mount(mount).unwrap().windows(), 22);
        assert_eq!(stats.mount(mount).unwrap().raw.back().copied(), Some(50.0));
        for _ in 0..5 {
            stats.poll_background();
        }
        assert_eq!(
            stats.mount(mount).unwrap().windows(),
            22,
            "load is merged only once"
        );
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn burst_cache_blocked_load_cannot_restore_a_retired_mount() {
        let mut initial = history(20);
        initial
            .mounts
            .push((PathBuf::from("/reused"), initial.mounts[0].1.clone()));
        initial
            .mounts
            .push((PathBuf::from("/untouched"), initial.mounts[0].1.clone()));
        let fixture = Fixture::new(Some(initial));
        let stats = fixture.stats(true);
        fixture
            .read_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let mut stats = update_without_waiting(stats, |stats| {
            let now = Instant::now();
            for mount in [Path::new("/data"), Path::new("/reused")] {
                stats.record_cycle(mount, Duration::from_secs(10));
                stats.observe(mount, now, 100);
                stats.observe(mount, now + Duration::from_secs(10), 200);
                assert!(stats.automatic_estimate(mount, 8192).is_some());
                stats.forget_mount(mount);
                assert!(stats.mount(mount).is_none());
                assert!(stats.automatic_estimate(mount, 8192).is_none());
            }
            // A new filesystem can reuse the same spelling before the old
            // startup read returns. Its live baseline must stay independent.
            stats.observe(Path::new("/reused"), now + Duration::from_secs(20), 500);
        });
        fixture.read_release.send(()).unwrap();
        poll_until(&mut stats, |stats| {
            !stats.background.as_ref().unwrap().loading()
        });
        assert!(stats.mount(Path::new("/data")).is_none());
        assert!(stats.automatic_estimate(Path::new("/data"), 8192).is_none());
        assert_eq!(stats.mount(Path::new("/reused")).unwrap().windows(), 0);
        assert_eq!(stats.mount(Path::new("/untouched")).unwrap().windows(), 20);
        assert!(stats.load_invalidated.is_empty());
        assert!(stats.dirty, "retirement must be persisted");
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn burst_cache_retirement_tombstones_are_bounded_while_load_stalls() {
        let fixture = Fixture::new(Some(history(20)));
        let stats = fixture.stats(true);
        fixture
            .read_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        let mut stats = update_without_waiting(stats, |stats| {
            for index in 0..=MAX_MOUNTS * 2 {
                stats.forget_mount(&PathBuf::from(format!("/retired-{index}")));
                assert!(stats.load_invalidated.len() <= MAX_MOUNTS);
            }
            assert!(stats.load_discarded);
            assert!(stats.load_invalidated.is_empty());
            // Live observations remain useful even after the old optional
            // cache was abandoned to bound retirement metadata.
            let mount = Path::new("/data");
            let now = Instant::now();
            stats.record_cycle(mount, Duration::from_secs(10));
            stats.observe(mount, now, 100);
            stats.observe(mount, now + Duration::from_secs(10), 200);
        });
        fixture.read_release.send(()).unwrap();
        poll_until(&mut stats, |stats| {
            !stats.background.as_ref().unwrap().loading()
        });
        assert_eq!(stats.mount(Path::new("/data")).unwrap().windows(), 1);
        assert!(stats.automatic_estimate(Path::new("/data"), 8192).is_some());
        assert!(stats.load_invalidated.is_empty());
        assert!(!stats.load_discarded);
    }

    #[test]
    fn burst_cache_blocked_write_coalesces_latest_state_and_shutdown_never_waits() {
        let fixture = Fixture::new(None);
        let stats = fixture.stats(false);
        let mount = Path::new("/data");
        let stats = update_without_waiting(stats, move |stats| {
            stats.mount_mut(mount).push_sample(100.0);
            stats.persist();
        });
        assert_eq!(fixture.next_write().mounts[0].1.windows(), 1);
        let mut stats = update_without_waiting(stats, move |stats| {
            for sample in [200.0, 300.0, 400.0] {
                stats.mount_mut(mount).push_sample(sample);
                stats.persist();
            }
            for _ in 0..128 {
                stats.poll_background();
            }
        });
        assert_eq!(fixture.backend.writes.load(Ordering::Relaxed), 1);
        assert_eq!(fixture.backend.reads.load(Ordering::Relaxed), 0);
        let (stopped, stop_result) = bounded(1);
        let shutdown = std::thread::spawn(move || {
            stats.persist_in_background();
            drop(stats);
            let _ = stopped.send(());
        });
        stop_result
            .recv_timeout(Duration::from_secs(5))
            .expect("shutdown waited for the blocked burst-cache write");
        shutdown.join().unwrap();

        fixture.finish_write(true);
        let latest = fixture.next_write();
        assert_eq!(latest.mounts[0].1.windows(), 4);
        assert_eq!(
            latest.mounts[0].1.raw,
            VecDeque::from([100.0, 200.0, 300.0, 400.0])
        );
        fixture.finish_write(true);
        assert_eq!(fixture.backend.writes.load(Ordering::Relaxed), 2);
        assert_eq!(read(&fixture.path).unwrap().mounts[0].1.windows(), 4);
    }

    #[test]
    fn burst_cache_failed_write_retains_live_history_for_retry() {
        let fixture = Fixture::new(None);
        let mut stats = fixture.stats(false);
        stats.mount_mut(Path::new("/data")).push_sample(100.0);
        stats.persist();
        fixture.next_write();
        fixture.finish_write(false);
        poll_until(&mut stats, |stats| stats.dirty);
        assert!(!fixture.path.exists());
        assert_eq!(stats.mount(Path::new("/data")).unwrap().windows(), 1);
        stats.persist();
        assert_eq!(fixture.next_write().mounts[0].1.windows(), 1);
        fixture.finish_write(true);
        assert_eq!(read(&fixture.path).unwrap().mounts[0].1.windows(), 1);
    }

    #[test]
    fn burst_cache_weighted_history_merge_keeps_raw_tail_and_valid_quantiles_bounded() {
        let mut older = history(1_000).mounts.remove(0).1;
        let mut live = MountBurstTracker::default();
        let now = Instant::now();
        for _ in 0..400 {
            live.push_sample(20_000.0);
        }
        live.observe(now, 2_000, 10.0);
        let previous_window = live.window;
        live.merge_older(older.clone());
        assert_eq!(live.windows(), 1_400);
        assert_eq!(live.raw.len(), RAW_WINDOWS_KEPT);
        assert!(
            live.raw
                .iter()
                .all(|value| value.to_bits() == 20_000.0_f64.to_bits())
        );
        assert_eq!(live.window, previous_window);
        assert!(valid_tracker(&live));
        assert_eq!(live.digest.quantile(0.99), Some(20_000.0));
        assert!(live.digest.centroid_count() <= MAX_CENTROIDS);
        let count = older.windows();
        older.merge_older(MountBurstTracker::default());
        assert_eq!(older.windows(), count);
    }
}
