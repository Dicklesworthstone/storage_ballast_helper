//! Programs that are installed by a link into a build, and programs that a
//! service runs straight from one (bd-m5gu).
//!
//! `ln -s ~/project/target/release/tool ~/.local/bin/tool` makes a build
//! output the installed program. Nothing opens it between two runs, so an idle
//! build looks like any other and its removal leaves a dead link behind.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::core::paths::resolve_absolute_path;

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

/// One installed program: where it is installed, and the file that runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct InstalledProgram {
    pub(super) installed_at: PathBuf,
    pub(super) program: PathBuf,
}

/// The latest look, shared by the scan and the last check before a deletion.
static LATEST: Mutex<Option<(Instant, Arc<BTreeSet<InstalledProgram>>)>> = Mutex::new(None);
const LATEST_IS_GOOD_FOR: Duration = Duration::from_secs(30);

#[cfg(test)]
thread_local! {
    /// The only home a test looks at, instead of those of its host.
    pub(crate) static TEST_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// The programs installed on this host, as of the last 30 seconds.
pub(super) fn known() -> Arc<BTreeSet<InstalledProgram>> {
    #[cfg(test)]
    if let Some(home) = TEST_HOME.with_borrow(Clone::clone) {
        let mut found = BTreeSet::new();
        collect_home(&home, &mut found);
        return Arc::new(found);
    }
    let mut latest = LATEST.lock();
    if let Some((looked_at, programs)) = &*latest
        && looked_at.elapsed() < LATEST_IS_GOOD_FOR
    {
        return Arc::clone(programs);
    }
    let programs = Arc::new(installed_programs());
    *latest = Some((Instant::now(), Arc::clone(&programs)));
    programs
}

/// Whether an installed program runs from inside `tree`.
pub(super) fn is_installed_from(tree: &Path) -> bool {
    let tree = resolve_absolute_path(tree);
    known()
        .iter()
        .any(|installed| installed.program.starts_with(&tree))
}

/// Every link in a program folder and every file a service names.
fn installed_programs() -> BTreeSet<InstalledProgram> {
    let homes: BTreeSet<PathBuf> = ["/home", "/Users"]
        .iter()
        .flat_map(|parent| paths_in(Path::new(parent)))
        .chain([PathBuf::from("/root")])
        .chain(std::env::var_os("HOME").map(PathBuf::from))
        .collect();
    let mut found = BTreeSet::new();
    for folder in PROGRAM_FOLDERS {
        collect_links(Path::new(folder), &mut found);
    }
    for folder in SERVICE_FOLDERS {
        collect_definitions(Path::new(folder), None, &mut found);
    }
    for home in &homes {
        collect_home(home, &mut found);
    }
    found
}

fn collect_home(home: &Path, found: &mut BTreeSet<InstalledProgram>) {
    for folder in HOME_PROGRAM_FOLDERS {
        collect_links(&home.join(folder), found);
    }
    for folder in HOME_SERVICE_FOLDERS {
        collect_definitions(&home.join(folder), Some(home), found);
    }
}

fn paths_in(folder: &Path) -> impl Iterator<Item = PathBuf> {
    fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
}

fn collect_links(folder: &Path, found: &mut BTreeSet<InstalledProgram>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_symlink())
            && let Ok(program) = fs::canonicalize(entry.path())
        {
            found.insert(InstalledProgram {
                installed_at: entry.path(),
                program,
            });
        }
    }
}

/// Definitions lie in the folder itself or in a `<unit>.service.d` below it.
fn collect_definitions(folder: &Path, home: Option<&Path>, found: &mut BTreeSet<InstalledProgram>) {
    for path in paths_in(folder) {
        if path.extension().is_some_and(|kind| kind == "d") {
            for drop_in in paths_in(&path) {
                collect_definition(&drop_in, home, found);
            }
        } else {
            collect_definition(&path, home, found);
        }
    }
}

fn collect_definition(path: &Path, home: Option<&Path>, found: &mut BTreeSet<InstalledProgram>) {
    // cron skips names with a dot; systemd and launchd go by the extension. A
    // `.bak` copy runs nothing.
    if !path
        .extension()
        .is_none_or(|kind| kind == "service" || kind == "conf" || kind == "plist")
        || !fs::metadata(path).is_ok_and(|meta| meta.is_file())
    {
        return;
    }
    let mut bytes = Vec::new();
    if File::open(path)
        .and_then(|file| file.take(MAX_DEFINITION_BYTES).read_to_end(&mut bytes))
        .is_err()
    {
        return;
    }
    let text = String::from_utf8_lossy(&bytes);
    for named in text.split(|c: char| c.is_whitespace() || "\"'<>=;()|&,:@!".contains(c)) {
        let named = named.trim_start_matches(['-', '+']);
        let program = match (named.strip_prefix("%h/"), home) {
            (Some(below), Some(home)) => home.join(below),
            _ if named.len() > 1 && named.starts_with('/') => PathBuf::from(named),
            _ => continue,
        };
        // A folder is where a service works or writes, not what it runs.
        if let Ok(program) = fs::canonicalize(program)
            && program.is_file()
        {
            found.insert(InstalledProgram {
                installed_at: path.to_path_buf(),
                program,
            });
        }
    }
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
        symlink(build.join("gone"), copied.with_file_name("dangling")).unwrap();
        let shown = build.display();
        let unit = write(
            ".config/systemd/user/tool.service",
            format!(
                "[Service]\nExecStart=-%h/project/target/release/unit --once\n\
                 WorkingDirectory={shown}\nReadWritePaths={shown}/none\n"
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

        let mut found = BTreeSet::new();
        collect_home(&home, &mut found);
        found.retain(|installed| installed.program.starts_with(&home));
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
        assert_eq!(found, BTreeSet::from(expected));
    }
}
