//! Where a path that a process shows lies for sbh (bd-huh7).
//!
//! `/proc/PID/cwd`, `fd`, `exe` and `maps` name a file by its path under the
//! process's own mounts. A sandbox or a container can have `/data/tmp/job` at
//! `/work`: all it uses there reads `/work/...`, and nothing shows a use of
//! `/data/tmp/job`. This module finds the second path. It cannot tell from
//! which of its layers an overlay took a file.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use super::deleted_open::unescape_mount_point;
use super::reference_scan::{disappeared, read_proc_bytes};

/// The largest table seen on 19 hosts had 1,455 rows, about 0.5 MB.
const MAX_TABLE_BYTES: usize = 16 * 1024 * 1024;

/// Folders as one process shows them, each with its path for sbh, where the two
/// differ.
#[derive(Debug, Default)]
pub(super) struct View(Vec<(PathBuf, PathBuf)>);

impl View {
    /// The paths under which sbh finds what the process shows as `path`, apart
    /// from `path` itself. Every mount at or above it gives one: a later mount
    /// can hide an earlier one, and the table does not say so.
    pub(super) fn here<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = PathBuf> + 'a {
        self.0
            .iter()
            .filter_map(move |(shown, here)| Some(below(here, path.strip_prefix(shown).ok()?)))
    }

    fn between(theirs: &[Mount], ours: &HashMap<Vec<u8>, Vec<Mount>>) -> Self {
        let mut pairs = Vec::new();
        for their in theirs {
            for our in ours.get(&their.device).into_iter().flatten() {
                let (shown, here) = if let Ok(rest) = their.root.strip_prefix(&our.root) {
                    (their.point.clone(), below(&our.point, rest))
                } else if let Ok(rest) = our.root.strip_prefix(&their.root) {
                    (below(&their.point, rest), our.point.clone())
                } else {
                    continue;
                };
                if shown != here {
                    pairs.push((shown, here));
                }
            }
        }
        // A folder comes before what lies in it. A pair that only repeats an
        // earlier one further down would name each file twice.
        pairs.sort_unstable();
        let mut view = Self::default();
        for (shown, here) in pairs {
            if !view.here(&shown).any(|known| known == here) {
                view.0.push((shown, here));
            }
        }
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
        let (Some(device), Some(folder), Some(point)) =
            (fields.next(), fields.next(), fields.next())
        else {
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
