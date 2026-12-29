//! Where a path that a process shows lies for sbh (bd-huh7).
//!
//! `/proc/PID/cwd`, `fd`, `exe` and `maps` name a file by its path under the
//! process's own mounts. A sandbox or a container can have `/data/tmp/job` at
//! `/work`: all it uses there reads `/work/...`, and nothing shows a use of
//! `/data/tmp/job`. This module finds the second path. It cannot tell from
//! which of its layers an overlay took a file.

use std::cell::Cell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::deleted_open::unescape_mount_point;
use super::reference_scan::{disappeared, read_proc_bytes};
use crate::core::paths::is_an_answer;
use crate::daemon::coverage::{ask_in_time, may_never_answer, on_silent_disk, silent_mounts};

/// The largest table seen on 19 hosts had 1,455 rows, about 0.5 MB.
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

/// What one process has mounted, and where sbh has it.
#[derive(Debug, Default)]
pub(super) struct View {
    /// Sorted, so that a mount comes before those in it.
    places: Vec<Place>,
    /// Where the process has a disk that may never answer, and where it has
    /// another one in there, which does. sbh need not have the first at all.
    disks: Vec<(PathBuf, bool)>,
    /// One of these processes works in a folder that gave no answer. A dead
    /// disk can be that of all, so the others are not asked in the same sweep.
    unanswered: Cell<bool>,
}

/// The process shows a folder as `shown`, and sbh finds it at `here`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Place {
    /// The mount of the process with that folder.
    mount: PathBuf,
    shown: PathBuf,
    here: PathBuf,
    /// Whether [`View::here`] tells it: `here` is another path than `shown`,
    /// and no mount around this one gives it, too.
    told: bool,
}

impl Place {
    fn of(&self, path: &Path) -> Option<PathBuf> {
        Some(below(&self.here, path.strip_prefix(&self.shown).ok()?))
    }
}

impl View {
    /// The paths under which sbh finds what the process shows as `path`, apart
    /// from `path` itself. Every mount at or above it gives some, the innermost
    /// last: a later mount can hide an earlier one, and the table does not say
    /// so.
    pub(super) fn here<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        self.places
            .iter()
            .filter(|place| place.told)
            .filter_map(|place| place.of(path))
    }

    /// Those of the innermost mount alone, `path` itself among them if sbh has
    /// the folder under the same name. The other mounts are hidden by that one:
    /// a volume also has a path in the image of its container, where nothing is.
    fn innermost<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        let mut inside_out = self.places.iter().rev();
        let mount = inside_out
            .find(|place| path.starts_with(&place.shown))
            .map(|place| &place.mount);
        self.places
            .iter()
            .filter(move |place| Some(&place.mount) == mount)
            .filter_map(|place| place.of(path))
    }

    /// Where sbh finds the folder in which `process`, its folder in `/proc`,
    /// works and which it shows as `shown`. Without an answer the error is the
    /// likeliest place.
    pub(super) fn working_directory(
        &self,
        process: &Path,
        shown: PathBuf,
    ) -> Result<PathBuf, PathBuf> {
        use std::os::unix::fs::MetadataExt as _;

        let mut places: Vec<_> = self.innermost(&shown).collect();
        if places.is_empty() || places.contains(&shown) {
            return Ok(shown);
        }
        let silent = silent_mounts();
        let id = |path: &Path| fs::metadata(path).map(|meta| (meta.dev(), meta.ino()));
        // A dead server would not say which folder this is, and it is found
        // without that. Its disk need not be in the mount table any more, so
        // sbh waits only so long in any case.
        let mut folder = None;
        if !self.may_never_answer(&shown) && !self.unanswered.get() {
            let cwd = process.join("cwd");
            let there = cwd.clone();
            match ask_in_time(&cwd, move || id(&there)) {
                Ok(found) => folder = Some(found),
                // It has ended, or sbh may not look.
                Err(error) if disappeared(&error) || is_an_answer(&error) => {}
                Err(_) => self.unanswered.set(true),
            }
        }
        let is_it = |path: &Path| {
            folder.is_some() && !on_silent_disk(path, &silent) && id(path).ok() == folder
        };
        if is_it(&shown) {
            return Ok(shown);
        }
        // sbh can have the folder of one mount in several places, and in some of
        // them another mount can hide it.
        let there = places.iter().position(|place| is_it(place)).or_else(|| {
            let mut places = places.iter();
            places.position(|place| on_silent_disk(place, &silent) || place.is_dir())
        });
        let place = places.swap_remove(there.unwrap_or(places.len() - 1));
        if self.unanswered.get() && !self.may_never_answer(&shown) {
            Err(place)
        } else {
            Ok(place)
        }
    }

    /// Whether who asks for the folder that the process shows as `path`, through
    /// its links in `/proc`, may wait for good.
    fn may_never_answer(&self, path: &Path) -> bool {
        self.disks
            .iter()
            .filter(|(point, _)| path.starts_with(point))
            // Of two at the same point, the later one covers the other.
            .max_by_key(|(point, _)| point.components().count())
            .is_some_and(|(_, silent)| *silent)
    }

    fn between(theirs: &[Mount], ours: &HashMap<Vec<u8>, Vec<Mount>>) -> Self {
        let mut places = Vec::new();
        for their in theirs {
            for our in ours.get(&their.device).into_iter().flatten() {
                let (shown, here) = if let Ok(rest) = their.root.strip_prefix(&our.root) {
                    (their.point.clone(), below(&our.point, rest))
                } else if let Ok(rest) = our.root.strip_prefix(&their.root) {
                    (below(&their.point, rest), our.point.clone())
                } else {
                    continue;
                };
                places.push(Place {
                    mount: their.point.clone(),
                    told: shown != here,
                    shown,
                    here,
                });
            }
        }
        places.sort_unstable();
        places.dedup();
        let mut view = Self::default();
        for mount in places.chunk_by(|a, b| a.mount == b.mount) {
            // sbh's own service has folders of a disk mounted where they are
            // anyway. Such a place would only name each file twice.
            let mut own: Vec<Place> = Vec::new();
            for place in mount {
                let known = |known: &Place| known.of(&place.shown).as_ref() == Some(&place.here);
                if !own.iter().any(known) {
                    own.push(place.clone());
                }
            }
            // So would a mount that is where the one around it already says.
            // Most are, and a host can have over a thousand.
            let itself = own.iter().filter(|place| place.shown == place.mount);
            let repeats = itself.count() == view.innermost(&mount[0].mount).count()
                && own
                    .iter()
                    .all(|place| view.innermost(&place.shown).any(|here| here == place.here));
            if !repeats {
                for place in &mut own {
                    place.told &= !view.here(&place.shown).any(|here| here == place.here);
                }
                view.places.append(&mut own);
            }
        }
        let silent: Vec<_> = theirs.iter().filter(|m| m.may_never_answer).collect();
        let inside = |mount: &&Mount| silent.iter().any(|m| mount.point.starts_with(&m.point));
        view.disks = theirs
            .iter()
            .filter(inside)
            .map(|mount| (mount.point.clone(), mount.may_never_answer))
            .collect();
        view
    }
}

fn below(folder: &Path, rest: &Path) -> PathBuf {
    if rest.as_os_str().is_empty() {
        folder.to_path_buf()
    } else {
        folder.join(rest)
    }
}

/// The folder `root` of the file system `device`, mounted at `point`.
struct Mount {
    device: Vec<u8>,
    root: PathBuf,
    point: PathBuf,
    may_never_answer: bool,
}

/// The views of the processes of one sweep. Processes share mount namespaces, so
/// each table is read once. A new sweep starts with a new value: mounts change.
#[derive(Default)]
pub(super) struct MountViews {
    ours: Option<HashMap<Vec<u8>, Vec<Mount>>>,
    /// By mount namespace and root folder: `mountinfo` leaves out what lies
    /// outside the root folder.
    views: HashMap<(PathBuf, PathBuf), Rc<View>>,
}

impl MountViews {
    /// The view of `process`, its folder in `/proc`. It is empty for a process
    /// that is gone, and for one that sbh may not inspect: the kernel then
    /// refuses its `cwd`, `fd`, `exe` and `maps` as well, and the sweep counts
    /// that. On an error its files may lie elsewhere than it shows.
    pub(super) fn of(&mut self, process: &Path) -> io::Result<Rc<View>> {
        let link = |name: &str| match fs::read_link(process.join(name)) {
            Ok(target) => Ok(Some(target)),
            Err(error)
                if disappeared(&error) || error.kind() == io::ErrorKind::PermissionDenied =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        };
        let (Some(namespace), Some(root)) = (link("ns/mnt")?, link("root")?) else {
            return Ok(Rc::default());
        };
        let key = (namespace, root);
        if let Some(view) = self.views.get(&key) {
            return Ok(Rc::clone(view));
        }
        if self.ours.is_none() {
            let mut ours = HashMap::<_, Vec<_>>::new();
            for mount in mounts(&process.with_file_name("self"), Path::new("/"))? {
                ours.entry(mount.device.clone()).or_default().push(mount);
            }
            self.ours = Some(ours);
        }
        let theirs = match mounts(process, &key.1) {
            Ok(theirs) => theirs,
            // EINVAL: it has given up its namespaces, after its files.
            Err(error) if disappeared(&error) || error.raw_os_error() == Some(libc::EINVAL) => {
                return Ok(Rc::default());
            }
            Err(error) => return Err(error),
        };
        let view = Rc::new(View::between(&theirs, self.ours.get_or_insert_default()));
        self.views.insert(key, Rc::clone(&view));
        Ok(view)
    }
}

/// The mounts below the root folder of `process`. The links in `/proc` start at
/// the root of the namespace instead, so `root` goes in front of each point.
fn mounts(process: &Path, root: &Path) -> io::Result<Vec<Mount>> {
    let path = |raw: &[u8]| {
        unescape_mount_point(raw).map(|bytes| PathBuf::from(OsString::from_vec(bytes)))
    };
    let raw = read_proc_bytes(&process.join("mountinfo"), MAX_TABLE_BYTES)?;
    let mut mounts = Vec::new();
    for line in raw.split(|byte| *byte == b'\n').filter(|l| !l.is_empty()) {
        // 36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw
        let mut fields = line.split(|byte| *byte == b' ').skip(2);
        let (Some(device), Some(folder), Some(point), Some(fs_type)) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.skip_while(|field| *field != b"-").nth(1),
        ) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete mountinfo record",
            ));
        };
        // Some have no folders: a pinned namespace reads `net:[4026532281]`.
        if !folder.starts_with(b"/") {
            continue;
        }
        let folder = folder.strip_suffix(b"//deleted").unwrap_or(folder);
        let point = path(point)?;
        mounts.push(Mount {
            device: device.to_vec(),
            root: path(folder)?,
            point: point
                .strip_prefix("/")
                .map_or_else(|_| point.clone(), |rest| below(root, rest)),
            may_never_answer: may_never_answer(&String::from_utf8_lossy(fs_type)),
        });
    }
    Ok(mounts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn process(proc_root: &Path, name: &str, namespace: &str, root: &str, table: &str) -> PathBuf {
        let process = proc_root.join(name);
        fs::create_dir_all(process.join("ns")).unwrap();
        symlink(namespace, process.join("ns/mnt")).unwrap();
        symlink(root, process.join("root")).unwrap();
        fs::write(process.join("mountinfo"), table).unwrap();
        process
    }

    /// Lines as Linux 6.17 wrote them for bubblewrap, a container, a service
    /// with a private /tmp, and a Btrfs subvolume.
    #[test]
    fn a_path_under_another_mount_is_found_where_sbh_has_it() {
        let temp = tempfile::tempdir().unwrap();
        process(
            temp.path(),
            "self",
            "mnt:[1]",
            "/",
            "22 1 0:30 /@ / rw - btrfs /dev/sda rw,subvol=/@\n\
             23 22 8:2 / /data rw shared:2 - ext4 /dev/sdb rw\n\
             24 22 0:44 / /tmp rw shared:3 - tmpfs tmpfs rw\n\
             25 23 8:2 /tmp /data/tmp rw - ext4 /dev/sdb rw\n\
             26 22 0:4 net:[4026532281] /run/netns/a rw - nsfs nsfs rw\n",
        );
        let cases = [
            ("/work/src", "/data/tmp/job/src"),
            ("/work", "/data/tmp/job"),
            ("/work (deleted)", ""),
            ("/workshop", ""),
            ("/with space/x", "/data/tmp/a b/x"),
            ("/tmp/upload", "/tmp/systemd-private-1/tmp/upload"),
            (
                "/tmp/old (deleted)",
                "/tmp/systemd-private-1/tmp/old (deleted)",
            ),
            ("/home/x", "/home/x"),
            // The whole disk below another name, and sbh's own mount in it.
            ("/host/tmp/x", "/data/tmp/x"),
            ("/gone/x", "/data/tmp/gone/x"),
            ("/overlay/x", ""),
        ];
        let sandbox = process(
            temp.path(),
            "7",
            "mnt:[2]",
            "/",
            "90 80 8:2 /tmp/job /work rw - ext4 /dev/sdb rw\n\
             91 80 8:2 /tmp/a\\040b /with\\040space rw - ext4 /dev/sdb rw\n\
             92 80 0:44 /systemd-private-1/tmp /tmp rw - tmpfs tmpfs rw\n\
             93 80 0:30 /@/home /home rw - btrfs /dev/sda rw,subvol=/@\n\
             94 80 8:2 / /host rw - ext4 /dev/sdb rw\n\
             95 80 8:2 /tmp/gone//deleted /gone rw - ext4 /dev/sdb rw\n\
             96 80 0:99 / /overlay rw - overlay overlay rw,lowerdir=/l\n",
        );
        let view = MountViews::default().of(&sandbox).unwrap();
        for (shown, here) in cases {
            let found: Vec<_> = view.here(Path::new(shown)).collect();
            // A path that sbh has under the same name needs no second one.
            let wanted: Vec<_> = Some(PathBuf::from(here))
                .filter(|here| !here.as_os_str().is_empty() && here != Path::new(shown))
                .into_iter()
                .collect();
            assert_eq!(found, wanted, "{shown}");
        }
    }

    /// bd-2x39: a container can work on a server that sbh has not mounted. Its
    /// volumes have a path in the folder of its image, too, where nothing is.
    #[test]
    fn a_process_works_in_its_innermost_mount_and_no_server_is_asked_about_it() {
        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().canonicalize().unwrap();
        let shown = host.display();
        for folder in ["near", "far", "job/src"] {
            fs::create_dir_all(host.join(folder)).unwrap();
        }
        // Something else is mounted over the last two by now.
        let ours = format!(
            "22 1 8:2 / / rw - ext4 /dev/sdb rw\n\
             23 22 0:50 / {shown}/image rw - overlay overlay rw\n\
             24 22 0:60 / {shown}/nas rw - nfs4 server:/ rw\n\
             25 22 0:60 / {shown}/nas2 rw - nfs4 server:/ rw\n\
             26 22 8:2 {shown}/job {shown}/hidden rw - ext4 /dev/sdb rw\n\
             27 22 8:2 {shown}/job {shown}/shadow rw - ext4 /dev/sdb rw\n"
        );
        process(&host.join("proc"), "self", "mnt:[1]", "/", &ours);
        let far = host.join("far/src");
        let cases = [
            ("/work/src".into(), host.join("job/src"), false),
            // The path leads there for sbh as well.
            (host.join("near"), host.join("near"), false),
            // That one would, too, but who asks may hang.
            (host.join("far"), host.join("nas2"), true),
            (far, host.join("nas2/src"), true),
            ("/own/src".into(), host.join("image/own/src"), true),
            // Volumes with the name that they have on the host.
            (host.join("nas/job/src"), host.join("nas/job/src"), true),
            (host.join("disk/src"), host.join("disk/src"), false),
            (host.join("disk/in/src"), host.join("job/src"), false),
            // What the outermost of these three says is true again.
            (host.join("disk/in/s"), host.join("disk/in/s"), false),
        ];
        // The image itself can be on a FUSE disk, and only what is in it then.
        for (n, (image, in_the_image)) in [("overlay", false), ("fuse.fuse-overlayfs", true)]
            .into_iter()
            .enumerate()
        {
            let theirs = format!(
                "90 80 0:50 / / rw - {image} image rw\n\
                 91 90 8:2 {shown}/job /work rw shared:1 - ext4 /dev/sdb rw\n\
                 92 90 0:60 / {shown}/far rw - nfs4 server:/ rw\n\
                 93 90 0:70 / /own rw - fuse.sshfs other: rw\n\
                 94 90 0:60 /job {shown}/nas/job rw - nfs4 server:/ rw\n\
                 95 90 8:2 {shown}/disk {shown}/disk rw - ext4 /dev/sdb rw\n\
                 96 95 8:2 {shown}/job {shown}/disk/in rw - ext4 /dev/sdb rw\n\
                 97 96 8:2 {shown}/disk/in/s {shown}/disk/in/s rw - ext4 /dev/sdb rw\n"
            );
            for (m, (cwd, works_in, on_a_server)) in cases.iter().enumerate() {
                let pid = (n * cases.len() + m + 2).to_string();
                let process = process(&host.join("proc"), &pid, "mnt:[2]", "/", &theirs);
                symlink(cwd, process.join("cwd")).unwrap();
                let mut views = MountViews::default();
                let view = views.of(&process).unwrap();
                let found = super::super::working_directory(&process, &mut views);
                if cwd.ends_with("near") {
                    let in_image = host.join("image").join(cwd.strip_prefix("/").unwrap());
                    // The disk of the folder can be gone from the table. What
                    // sbh finds then is only a guess, except where it never asks.
                    let link = process.join("cwd");
                    let look = || view.working_directory(&process, cwd.clone());
                    let guess = if in_the_image {
                        Ok(in_image.clone())
                    } else {
                        Err(in_image.clone())
                    };
                    let gone = crate::daemon::coverage::with_a_network_disk(&link, look);
                    assert_eq!(gone, [Ok(found.clone().unwrap()), guess.clone()]);
                    // Nobody else in this container is asked in this sweep.
                    assert_eq!(look(), guess);
                    // Who works on a server never was, and is no guess.
                    let on_a_server = view.working_directory(&process, host.join("far"));
                    assert_eq!(on_a_server, Ok(host.join("nas2")));
                    if in_the_image {
                        assert_eq!(found, Some(in_image));
                        assert!(view.may_never_answer(cwd));
                        continue;
                    }
                }
                assert_eq!(found.as_ref(), Some(works_in), "{image} {cwd:?}");
                let hangs = view.may_never_answer(cwd);
                assert_eq!(hangs, *on_a_server, "{image} {cwd:?}");
            }
        }
    }

    /// Another disk can cover one of the places, and have a folder of the same
    /// name there. The settings in it are not those of the build.
    #[test]
    fn of_two_places_the_one_with_the_folder_of_the_process_counts() {
        use nix::mount::{MsFlags, mount};
        use std::io::Read as _;
        use std::process::{Command, Stdio};
        crate::mount_test::isolate!(of_two_places_the_one_with_the_folder_of_the_process_counts);

        let temp = tempfile::tempdir().unwrap();
        let host = temp.path().canonicalize().unwrap();
        for folder in ["covered", "job/src", "other/src", "work"] {
            fs::create_dir_all(host.join(folder)).unwrap();
        }
        for over in ["job", "other"] {
            let (over, point) = (host.join(over), host.join("covered"));
            let bind = MsFlags::MS_BIND;
            mount(Some(&over), &point, None::<&str>, bind, None::<&str>).unwrap();
        }
        let mut works = Command::new("unshare")
            .args(["--mount", "--", "sh", "-c"])
            .arg("mount --bind job work && cd work/src && echo ready && exec sleep 60")
            .current_dir(&host)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0; 5];
        works.stdout.take().unwrap().read_exact(&mut ready).unwrap();
        let process = Path::new("/proc").join(works.id().to_string());
        let mut views = MountViews::default();
        let found = super::super::working_directory(&process, &mut views);
        let places = views.of(&process).unwrap();
        let shown = host.join("work/src");
        let places: Vec<_> = places.innermost(&shown).collect();
        works.kill().unwrap();
        works.wait().unwrap();
        assert!(places.contains(&host.join("covered/src")), "{places:?}");
        assert_eq!(found, Some(host.join("job/src")));
    }

    #[test]
    fn a_table_that_sbh_cannot_read_is_an_error_and_a_process_that_left_is_none() {
        let temp = tempfile::tempdir().unwrap();
        let mut views = MountViews::default();
        let ours = "22 1 8:2 / / rw - ext4 /dev/sdb rw\n";
        process(temp.path(), "self", "mnt:[1]", "/", ours);
        // sshd keeps its helper in a folder of its own: the table starts there.
        let table = "30 22 8:2 /data/tmp/job /work rw - ext4 /dev/sdb rw\n";
        let confined = process(temp.path(), "7", "mnt:[2]", "/run/sshd", table);
        let view = views.of(&confined).unwrap();
        let found: Vec<_> = view.here(Path::new("/run/sshd/work/a")).collect();
        assert_eq!(found, [Path::new("/data/tmp/job/a")]);
        // The same namespace from its real root is another table.
        let open = process(temp.path(), "8", "mnt:[2]", "/", table);
        let view = views.of(&open).unwrap();
        let found: Vec<_> = view.here(Path::new("/work/a")).collect();
        assert_eq!(found, [Path::new("/data/tmp/job/a")]);

        let broken = process(temp.path(), "9", "mnt:[3]", "/", "30 22 8:2\n");
        assert_eq!(
            views.of(&broken).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let gone = views.of(&temp.path().join("10")).unwrap();
        assert_eq!(gone.here(Path::new("/work")).count(), 0);
    }
}
