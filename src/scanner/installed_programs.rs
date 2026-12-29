//! Programs that are installed by a link into a build, and programs that a
//! service runs straight from one (bd-m5gu).
//!
//! `ln -s ~/project/target/release/tool ~/.local/bin/tool` makes a build
//! output the installed program. Nothing opens it between two runs, so an idle
//! build looks like any other and its removal leaves a dead link behind.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::core::paths::resolve_absolute_path;
use crate::daemon::coverage::{Silence, is_silent_mount_point};

/// Folders of installed programs. Only links in them matter: a copy does not
/// need the build it came from.
const PROGRAM_FOLDERS: [&str; 3] = ["/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin"];
const HOME_PROGRAM_FOLDERS: [&str; 5] = [".local/bin", "bin", ".cargo/bin", ".bun/bin", "go/bin"];

/// Folders of what systemd, launchd and cron run.
const SERVICE_FOLDERS: [&str; 6] = [
    "/etc/systemd/system",
    "/usr/local/lib/systemd/system",
    "/etc/cron.d",
    "/var/spool/cron/crontabs",
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
];
const HOME_SERVICE_FOLDERS: [&str; 2] = [".config/systemd/user", "Library/LaunchAgents"];

/// A larger file is not a service definition.
const MAX_DEFINITION_BYTES: u64 = 256 * 1024;

/// How long the scanner waits for one look at this host. On 18 hosts it took
/// 0.33 seconds at most (2026-12-29).
const LOOK_ENDS_WITHIN: Duration = Duration::from_secs(20);
/// How long a look counts, from its start. A slow server can need longer than
/// this for one, and the scanner comes back for the answer only later. So a look
/// counts for ten times as long as it took, but not for longer than that.
const LOOK_IS_GOOD_FOR: Duration = Duration::from_mins(1);
const SLOW_LOOK_IS_GOOD_FOR: Duration = Duration::from_mins(10);

/// One installed program: where it is installed, and the file that runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InstalledProgram {
    pub(super) installed_at: PathBuf,
    pub(super) program: PathBuf,
}

/// What a look at this host found.
#[derive(Debug, Default)]
pub(super) struct Installed {
    pub(super) programs: BTreeSet<InstalledProgram>,
    /// Why there may be more. Any build may then hold an installed program.
    pub(super) incomplete: Option<String>,
}

/// The programs installed on this host, as of the last minute, or of the last ten
/// where a look takes long. The scan and the last check before a deletion share
/// one look.
#[cfg(not(test))]
pub(super) fn known() -> Arc<Installed> {
    static SEARCH: Mutex<Search> = Mutex::new(Search::new());
    SEARCH
        .lock()
        .known(LOOK_ENDS_WITHIN, |at| look(Place::on_host(), at))
}

#[cfg(test)]
thread_local! {
    /// The only home a test looks at. One that does not exist stands for one
    /// on a server that does not answer.
    pub(crate) static TEST_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// A test must not depend on what is installed on its host.
#[cfg(test)]
pub(super) fn known() -> Arc<Installed> {
    TEST_HOME.with_borrow(|home| match home {
        None => Arc::default(),
        Some(home) if home.exists() => Arc::new(look(Place::in_home(home), &Mutex::default())),
        Some(home) => Arc::new(Installed::unknown(format!(
            "no answer from {}",
            home.display()
        ))),
    })
}

/// Whether an installed program runs from inside `tree`. `None` when it is not
/// known which programs are installed.
pub(super) fn is_installed_from(tree: &Path) -> Option<bool> {
    let tree = resolve_absolute_path(tree);
    let installed = known();
    let found = installed
        .programs
        .iter()
        .any(|installed| installed.program.starts_with(&tree));
    (found || installed.incomplete.is_none()).then_some(found)
}

impl Installed {
    fn unknown(why: String) -> Self {
        Self {
            incomplete: Some(why),
            ..Self::default()
        }
    }
}

/// The looks at this host, one at a time and each in a thread of its own.
///
/// A home, a link or a service can lead to a network or FUSE disk whose server
/// is gone. Whoever asks there hangs for good. If that were the scanner, all
/// cleanup of this host would hang with it.
struct Search {
    open: Option<Look>,
    /// Since the open look has kept somebody waiting in vain.
    silence: Option<Silence>,
    /// What the latest look found, and until when that counts.
    latest: Option<(Instant, Arc<Installed>)>,
}

/// A look that has not told yet what it found.
struct Look {
    since: Instant,
    /// Where it is now.
    at: Arc<Mutex<PathBuf>>,
    /// What it found, and how long that took.
    found: Receiver<(Installed, Duration)>,
}

impl Search {
    const fn new() -> Self {
        Self {
            open: None,
            silence: None,
            latest: None,
        }
    }

    fn known(
        &mut self,
        patience: Duration,
        look: impl FnOnce(&Mutex<PathBuf>) -> Installed + Clone + Send + 'static,
    ) -> Arc<Installed> {
        if let Some((until, installed)) = &self.latest
            && Instant::now() < *until
        {
            return Arc::clone(installed);
        }
        let (until, installed) = self.look(patience, look);
        let installed = Arc::new(installed);
        // One that is still open may tell more at any moment.
        if self.open.is_none() {
            self.latest = Some((until, Arc::clone(&installed)));
        }
        installed
    }

    fn look(
        &mut self,
        patience: Duration,
        look: impl FnOnce(&Mutex<PathBuf>) -> Installed + Clone + Send + 'static,
    ) -> (Instant, Installed) {
        if self.silence.as_mut().is_some_and(Silence::is_over) {
            self.open = None;
        }
        loop {
            // While one look hangs, another would only hang beside it.
            let open = self
                .open
                .take()
                .unwrap_or_else(|| Look::start(look.clone()));
            let left = patience.saturating_sub(open.since.elapsed());
            let why = match open.found.recv_timeout(left) {
                Ok((installed, took)) => {
                    self.silence = None;
                    let good_for = (took * 10).clamp(LOOK_IS_GOOD_FOR, SLOW_LOOK_IS_GOOD_FOR);
                    let until = open.since + good_for;
                    if Instant::now() < until {
                        return (until, installed);
                    }
                    // It hung for a while, and somebody may have installed a
                    // program since.
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {
                    let why = format!("no answer from {}", open.at.lock().display());
                    self.open = Some(open);
                    self.silence.get_or_insert_with(Silence::new);
                    why
                }
                Err(RecvTimeoutError::Disconnected) => "the search ended early".to_string(),
            };
            return (Instant::now() + LOOK_IS_GOOD_FOR, Installed::unknown(why));
        }
    }
}

impl Look {
    fn start(look: impl FnOnce(&Mutex<PathBuf>) -> Installed + Send + 'static) -> Self {
        let since = Instant::now();
        let (tell, found) = channel();
        let at = Arc::new(Mutex::new(PathBuf::from("/")));
        let now_at = Arc::clone(&at);
        // Without a thread nobody tells, and the look counts as ended early.
        let _thread = std::thread::Builder::new()
            .name("sbh-programs".to_string())
            .spawn(move || {
                let installed = look(&now_at);
                tell.send((installed, since.elapsed()))
            });
        Self { since, at, found }
    }
}

/// Every link in a program folder and every file a service names.
fn look(mut places: Vec<Place>, now_at: &Mutex<PathBuf>) -> Installed {
    let mut installed = Installed::default();
    // `$HOME` is in `/home`, too.
    let mut seen = BTreeSet::new();
    while let Some(place) = places.pop() {
        if !seen.insert(place.clone()) {
            continue;
        }
        let path = place.path().to_path_buf();
        now_at.lock().clone_from(&path);
        if let Err(error) = place.look(&mut installed.programs, &mut places) {
            installed
                .incomplete
                .get_or_insert_with(|| format!("{}: {error}", path.display()));
        }
    }
    installed
}

/// Where to look for programs. The home is what `%h` means there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// A folder with a home in each of its folders.
    Homes(PathBuf),
    /// A folder whose links are installed programs, and one of its links.
    Links(PathBuf),
    Link(PathBuf),
    /// A folder of service definitions, a `<unit>.service.d` in it, and one
    /// definition.
    Definitions(PathBuf, Option<PathBuf>),
    DropIns(PathBuf, Option<PathBuf>),
    Definition(PathBuf, Option<PathBuf>),
    /// What a definition names, and that definition.
    Named(PathBuf, PathBuf),
}

impl Place {
    fn on_host() -> Vec<Self> {
        let mut places = Vec::from(["/home", "/Users"].map(|parent| Self::Homes(parent.into())));
        places.extend(PROGRAM_FOLDERS.map(|folder| Self::Links(folder.into())));
        places.extend(SERVICE_FOLDERS.map(|folder| Self::Definitions(folder.into(), None)));
        places.extend(Self::in_home(Path::new("/root")));
        if let Some(home) = std::env::var_os("HOME") {
            places.extend(Self::in_home(Path::new(&home)));
        }
        places
    }

    fn in_home(home: &Path) -> Vec<Self> {
        let mut places = Vec::from(HOME_PROGRAM_FOLDERS.map(|below| Self::Links(home.join(below))));
        places.extend(
            HOME_SERVICE_FOLDERS
                .map(|below| Self::Definitions(home.join(below), Some(home.to_path_buf()))),
        );
        places
    }

    fn path(&self) -> &Path {
        match self {
            Self::Homes(path)
            | Self::Links(path)
            | Self::Link(path)
            | Self::Definitions(path, _)
            | Self::DropIns(path, _)
            | Self::Definition(path, _)
            | Self::Named(path, _) => path,
        }
    }

    /// Looks here. A program goes to `found`, and where to look next to `next`.
    fn look(self, found: &mut BTreeSet<InstalledProgram>, next: &mut Vec<Self>) -> io::Result<()> {
        match self {
            Self::Homes(parent) => {
                next.extend(entries(&parent)?.flat_map(|home| Self::in_home(&home.path())));
            }
            Self::Links(folder) => {
                for entry in entries(&folder)? {
                    if answer(entry.file_type())?.is_some_and(|kind| kind.is_symlink()) {
                        next.push(Self::Link(entry.path()));
                    }
                }
            }
            Self::Link(installed_at) => {
                if let Some(program) = program(fs::canonicalize(&installed_at))? {
                    found.insert(InstalledProgram {
                        installed_at,
                        program,
                    });
                }
            }
            Self::Definitions(folder, home) => next.extend(entries(&folder)?.map(|entry| {
                let path = entry.path();
                if path.extension().is_some_and(|kind| kind == "d") {
                    Self::DropIns(path, home.clone())
                } else {
                    Self::Definition(path, home.clone())
                }
            })),
            Self::DropIns(folder, home) => next.extend(
                entries(&folder)?.map(|entry| Self::Definition(entry.path(), home.clone())),
            ),
            Self::Definition(path, home) => {
                let named = named_in(&path, home.as_deref())?;
                next.extend(
                    named
                        .into_iter()
                        .map(|name| Self::Named(name, path.clone())),
                );
            }
            // A folder is where a service works or writes, not what it runs. A
            // service that mounts a disk names the folder for it, and must not
            // stop all cleanup when that server is gone.
            Self::Named(name, installed_at) => {
                if !is_silent_mount_point(&name)
                    && let Some(program) = program(fs::canonicalize(name))?
                    && answer(fs::metadata(&program))?.is_some_and(|meta| meta.is_file())
                {
                    found.insert(InstalledProgram {
                        installed_at,
                        program,
                    });
                }
            }
        }
        Ok(())
    }
}

/// `None` when nothing is there, or nothing that sbh may see. Any other error
/// leaves open what is there: the disk is broken, or its server is gone.
///
/// systemd answers `ENODEV` below an automount point whose disk cannot be
/// mounted. A unit can name a backup disk that is switched off for months.
fn answer<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(found) => Ok(Some(found)),
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::NotFound
                    | ErrorKind::NotADirectory
                    | ErrorKind::PermissionDenied
                    | ErrorKind::InvalidInput
            ) || matches!(
                error.raw_os_error(),
                Some(libc::ELOOP | libc::ENAMETOOLONG | libc::ENODEV)
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// [`answer`] for where one link leads, or one name in a definition. `None` on
/// a FUSE disk whose program has crashed, too: nothing runs from there, and it
/// can stay like that for days. A whole home there is another matter: its links
/// often lead back to this host.
fn program(real: io::Result<PathBuf>) -> io::Result<Option<PathBuf>> {
    match real {
        Err(error) if error.raw_os_error() == Some(libc::ENOTCONN) => Ok(None),
        real => answer(real),
    }
}

fn entries(folder: &Path) -> io::Result<std::vec::IntoIter<fs::DirEntry>> {
    let listed = fs::read_dir(folder).and_then(Iterator::collect::<io::Result<Vec<_>>>);
    Ok(answer(listed)?.unwrap_or_default().into_iter())
}

/// The absolute paths that a service definition names.
fn named_in(path: &Path, home: Option<&Path>) -> io::Result<Vec<PathBuf>> {
    // cron skips names with a dot; systemd and launchd go by the extension. A
    // `.bak` copy runs nothing.
    if !path
        .extension()
        .is_none_or(|kind| kind == "service" || kind == "conf" || kind == "plist")
        || !answer(fs::metadata(path))?.is_some_and(|meta| meta.is_file())
    {
        return Ok(Vec::new());
    }
    let mut bytes = Vec::new();
    let read =
        File::open(path).and_then(|file| file.take(MAX_DEFINITION_BYTES).read_to_end(&mut bytes));
    if answer(read)?.is_none() {
        return Ok(Vec::new());
    }
    Ok(String::from_utf8_lossy(&bytes)
        .split(|c: char| c.is_whitespace() || "\"'<>=;()|&,:@!".contains(c))
        .filter_map(|named| {
            let named = named.trim_start_matches(['-', '+']);
            match (named.strip_prefix("%h/"), home) {
                (Some(below), Some(home)) => Some(home.join(below)),
                _ => (named.len() > 1 && named.starts_with('/')).then(|| PathBuf::from(named)),
            }
        })
        .collect())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn links_and_service_definitions_lead_to_the_program_that_runs() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let build = home.join("project/target/release");
        fs::create_dir_all(&build).unwrap();
        for name in ["linked", "copied", "unit", "drop-in", "agent", "backup"] {
            fs::write(build.join(name), b"program").unwrap();
        }
        let write = |path: &str, text: String| {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        };
        let copied = write(".local/bin/copied", "a copy".into());
        let link = copied.with_file_name("linked");
        symlink(build.join("linked"), &link).unwrap();
        // None of these leads anywhere, and that is an answer.
        symlink(build.join("gone"), copied.with_file_name("dangling")).unwrap();
        symlink("loop", copied.with_file_name("loop")).unwrap();
        symlink("copied/below", copied.with_file_name("in-a-file")).unwrap();
        symlink("x".repeat(300), copied.with_file_name("too-long")).unwrap();
        write("go", "a file, so there is no go/bin".into());
        let shown = build.display();
        let unit = write(
            ".config/systemd/user/tool.service",
            format!(
                "[Service]\nExecStart=-%h/project/target/release/unit --once\n\
                 WorkingDirectory={shown}\nReadWritePaths={shown}/none\n\
                 Environment=\"A=/no\0name\"\n"
            ),
        );
        let drop_in = write(
            ".config/systemd/user/other.service.d/run.conf",
            format!("[Service]\nExecStart=/bin/sh -c 'exec \"{shown}/drop-in\"'\n"),
        );
        let agent = write(
            "Library/LaunchAgents/org.example.tool.plist",
            format!("<array><string>{shown}/agent</string></array>"),
        );
        write(
            ".config/systemd/user/tool.service.bak",
            format!("ExecStart={shown}/backup\n"),
        );

        let mut found = look(Place::in_home(&home), &Mutex::default());
        assert_eq!(found.incomplete, None);
        found
            .programs
            .retain(|installed| installed.program.starts_with(&home));
        let expected = [
            (link, "linked"),
            (unit, "unit"),
            (drop_in, "drop-in"),
            (agent, "agent"),
        ]
        .map(|(installed_at, name)| InstalledProgram {
            installed_at,
            program: build.join(name),
        });
        assert_eq!(found.programs, BTreeSet::from(expected));
    }

    /// A crashed FUSE program and a soft NFS mount fail instead of hanging.
    /// What they hold is as unknown then as before.
    #[test]
    fn a_disk_that_fails_has_not_said_that_nothing_is_there() {
        // For a home, and for one link or name.
        let answers = |code| {
            let error = || io::Error::from_raw_os_error(code);
            [answer(Err(error())), program(Err(error()))].map(Result::ok)
        };
        let (nothing, unknown) = (Some(None), None);
        for code in [
            libc::ENOENT,
            libc::ENOTDIR,
            libc::EACCES,
            libc::EPERM,
            libc::ENODEV,
        ] {
            assert_eq!(answers(code), [nothing.clone(), nothing.clone()], "{code}");
        }
        assert_eq!(answers(libc::ENOTCONN), [unknown.clone(), nothing]);
        for code in [
            libc::EIO,
            libc::ESTALE,
            libc::ETIMEDOUT,
            libc::EHOSTDOWN,
            libc::ENXIO,
        ] {
            assert_eq!(answers(code), [unknown.clone(), unknown.clone()], "{code}");
        }
        // The kernel refuses to read here, though everybody may open it.
        #[cfg(target_os = "linux")]
        {
            let broken = Place::Definition("/proc/self/mem".into(), None);
            let why = look(vec![broken], &Mutex::default()).incomplete.unwrap();
            assert!(why.starts_with("/proc/self/mem: "), "{why}");
        }
    }

    /// `ExecStart=sshfs host: /mnt/far` names a folder that fails when the
    /// connection does.
    #[test]
    fn a_service_that_mounts_a_disk_runs_nothing_from_its_mount_point() {
        let dir = tempfile::tempdir().unwrap();
        let far = dir.path().canonicalize().unwrap().join("far");
        fs::write(&far, b"stands for whatever that disk says").unwrap();
        let found = || {
            let named = Place::Named(far.clone(), "/etc/systemd/system/far.service".into());
            look(vec![named], &Mutex::default()).programs.len()
        };
        assert_eq!(found(), 1);
        assert_eq!(
            crate::daemon::coverage::with_a_network_disk(&far, found)[0],
            0
        );
    }

    /// One dead server used to stop all cleanup of its host: the scanner read
    /// the program folders of a home there itself.
    #[test]
    fn a_look_that_hangs_holds_nobody_up_and_no_other_starts_beside_it() {
        let found = |name: &str| Installed {
            programs: BTreeSet::from([InstalledProgram {
                installed_at: Path::new("/far/bin").join(name),
                program: Path::new("/build").join(name),
            }]),
            incomplete: None,
        };
        let mut search = Search::new();
        let (release, held) = channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let hangs = move |at: &Mutex<PathBuf>| {
            *at.lock() = "/far/bin".into();
            held.lock().recv().unwrap();
            found("early")
        };
        let another = |_: &Mutex<PathBuf>| -> Installed { panic!("one look is still open") };
        let ages = |search: &mut Search| {
            let long_ago = Instant::now().checked_sub(2 * LOOK_IS_GOOD_FOR).unwrap();
            if let Some((as_of, _)) = &mut search.latest {
                *as_of = long_ago;
            }
            if let Some(open) = &mut search.open {
                open.since = long_ago;
            }
        };

        let (_, unknown) = search.look(Duration::from_millis(200), hangs);
        assert_eq!(unknown.incomplete.unwrap(), "no answer from /far/bin");
        assert!(unknown.programs.is_empty());
        ages(&mut search);
        // It has waited for this one already. A second look would end early.
        let asked = Instant::now();
        let unknown = search.known(LOOK_ENDS_WITHIN, another);
        assert!(asked.elapsed() < LOOK_ENDS_WITHIN, "it waited again");
        let why = unknown.incomplete.as_deref();
        assert_eq!(why, Some("no answer from /far/bin"));

        // The answer comes at last, but it may be hours old by now.
        release.send(()).unwrap();
        ages(&mut search);
        let anew = move |_: &Mutex<PathBuf>| found("today");
        let deadline = Instant::now() + Duration::from_secs(60);
        let today = loop {
            let known = search.known(LOOK_ENDS_WITHIN, anew);
            if known.incomplete.is_none() {
                break known;
            }
            assert!(Instant::now() < deadline, "the answer never came");
            ages(&mut search);
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(today.programs, found("today").programs);
        // The next one within a minute needs no look.
        let same = search.known(Duration::ZERO, another);
        assert!(Arc::ptr_eq(&same, &today));
        // After that, somebody may have installed another program.
        ages(&mut search);
        let later = search.known(LOOK_ENDS_WITHIN, move |_| found("later"));
        assert_eq!(later.programs, found("later").programs);
    }

    /// The scanner comes back for the answer of a slow look only after a pause.
    /// It counted for nothing then, and the next look was as slow.
    #[test]
    fn a_look_counts_for_longer_when_it_took_longer() {
        const { assert!(LOOK_IS_GOOD_FOR.as_secs() >= 2 * LOOK_ENDS_WITHIN.as_secs()) };
        for (took, age, counts) in [
            (0, 50, true),
            (0, 70, false),
            (30, 250, true),
            (30, 350, false),
            (300, 550, true),
            (300, 650, false),
            (3600, 3601, false),
        ] {
            let (tell, found) = channel();
            let since = Instant::now().checked_sub(Duration::from_secs(age));
            tell.send((Installed::default(), Duration::from_secs(took)))
                .unwrap();
            let mut search = Search {
                open: Some(Look {
                    since: since.unwrap(),
                    at: Arc::default(),
                    found,
                }),
                silence: Some(Silence::new()),
                latest: None,
            };
            let anew = |_: &Mutex<PathBuf>| Installed::unknown("another look".into());
            let known = search.known(LOOK_ENDS_WITHIN, anew);
            assert_eq!(known.incomplete.is_none(), counts, "{took} {age}");
            assert!(search.silence.is_none());
            // Whoever comes next gets the same for the time that is left.
            let next = search.known(LOOK_ENDS_WITHIN, |_| unreachable!());
            assert!(Arc::ptr_eq(&known, &next), "{took} {age}");
        }
    }

    #[test]
    fn a_look_that_never_ends_gives_way_to_another_after_an_hour() {
        let mut search = Search::new();
        let (_release, held) = channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let hangs = move |_: &Mutex<PathBuf>| {
            let _ = held.lock().recv();
            Installed::default()
        };
        let another = |_: &Mutex<PathBuf>| -> Installed { panic!("one look is still open") };
        let wait = Duration::from_millis(50);
        assert!(search.known(wait, hangs).incomplete.is_some());
        for (minutes, looks_again) in [(50, false), (20, true)] {
            let silence = search.silence.as_mut().unwrap();
            silence.ages(Duration::from_mins(minutes));
            let known = if looks_again {
                search.known(LOOK_ENDS_WITHIN, |_| Installed::default())
            } else {
                search.known(wait, another)
            };
            assert_eq!(known.incomplete.is_none(), looks_again, "{minutes}");
        }
    }

    /// Nobody waits as long as this one takes.
    #[test]
    fn a_slow_look_counts_when_it_is_done() {
        let mut search = Search::new();
        let (release, held) = channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let slow = move |_: &Mutex<PathBuf>| {
            held.lock().recv().unwrap();
            Installed::default()
        };
        let another = |_: &Mutex<PathBuf>| -> Installed { panic!("one look is still open") };
        let early = search.known(Duration::from_millis(50), slow);
        assert!(early.incomplete.is_some());
        release.send(()).unwrap();
        let deadline = Instant::now() + LOOK_ENDS_WITHIN;
        while search.known(Duration::ZERO, another).incomplete.is_some() {
            assert!(Instant::now() < deadline, "its answer does not count");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Later checks compare these paths by name only: asking for one could
    /// hang on the disk it is on.
    #[test]
    fn the_programs_of_this_host_have_their_real_paths() {
        let installed = Search::new().known(LOOK_ENDS_WITHIN, |at| look(Place::on_host(), at));
        for InstalledProgram { program, .. } in &installed.programs {
            assert!(program.is_absolute(), "{}", program.display());
            assert!(program.components().all(|part| part.as_os_str() != ".."));
        }
    }
}
