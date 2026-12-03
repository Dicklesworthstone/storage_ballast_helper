//! Evidence for reclaiming the whole Cargo Git checkout store.
//!
//! A source checkout is disposable here only when Cargo finished it, its
//! revision still exists in the sibling Git database, and it contains no
//! changes or local history. Every caller renews this evidence.

#[cfg(unix)]
use std::fs;
use std::path::Path;
use std::time::Instant;

use super::GIT_QUERY_TIMEOUT;
#[cfg(unix)]
use super::{git_query_command, git_query_output};

#[cfg(unix)]
const MAX_QUERY_OUTPUT: usize = 4 * 1024 * 1024;

/// Each traversal shares one deadline across all checkout proofs. A cache
/// containing many repositories cannot multiply the subprocess allowance.
pub fn managed_checkout_deadline() -> Instant {
    Instant::now() + GIT_QUERY_TIMEOUT
}

/// Cargo reclaims its entire git/db store, not individual refs or objects.
/// Confirm the database belongs to that physical store and has no attached
/// worktree before treating its HEAD as cache metadata. Use the same bounded,
/// owner-isolated Git query and shared traversal deadline as checkout proofs.
#[cfg(unix)]
pub(super) fn managed_database(scope: &Path, dir: &Path, deadline: Instant) -> bool {
    let name_matches = dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            name.rsplit_once('-').is_some_and(|(name, hash)| {
                !name.is_empty()
                    && hash.len() == 16
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        });
    if dir.parent() != Some(scope)
        || !scope.ends_with("git/db")
        || !name_matches
        || Instant::now() >= deadline
    {
        return false;
    }
    let (Ok(store), Ok(database)) = (fs::canonicalize(scope), fs::canonicalize(dir)) else {
        return false;
    };
    if !store.ends_with("git/db")
        || !crate::scanner::patterns::is_cargo_cache_store(&store)
        || database.parent() != Some(store.as_path())
        || ["worktrees", "index", "commondir", "gitdir"]
            .iter()
            .any(|name| !absent(&database.join(name)))
    {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(&database) else {
        return false;
    };
    let Some(mut git) = git_query_command(&database, &database, &meta) else {
        return false;
    };
    git.arg("--git-dir")
        .arg(&database)
        .args(["rev-parse", "--is-bare-repository"]);
    git_query_output(&mut git, deadline, 128)
        .is_some_and(|output| output.status.success() && output.stdout == b"true\n")
}

#[cfg(not(unix))]
pub(super) fn managed_database(_scope: &Path, _dir: &Path, _deadline: Instant) -> bool {
    false
}

pub fn managed_checkout_marker(root: &Path, marker: &Path, deadline: Instant) -> bool {
    Instant::now() < deadline && checked_checkout(root, marker, deadline).is_some()
}

#[cfg(not(unix))]
fn checked_checkout(_root: &Path, _marker: &Path, _deadline: Instant) -> Option<()> {
    None
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn checked_checkout(root: &Path, marker: &Path, deadline: Instant) -> Option<()> {
    if root.file_name()? != "checkouts"
        || !crate::scanner::patterns::is_cargo_cache_store(root)
        || marker.file_name()? != ".git"
    {
        return None;
    }
    let checkout = marker.parent()?;
    let repository = checkout.parent()?;
    if repository.parent()? != root {
        return None;
    }
    let revision = checkout.file_name()?.to_str()?;
    if !(7..=40).contains(&revision.len())
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let database = root.parent()?.join("db").join(repository.file_name()?);
    let mut paths = vec![
        checkout.to_path_buf(),
        marker.to_path_buf(),
        checkout.join(".cargo-ok"),
        marker.join("HEAD"),
        marker.join("index"),
        marker.join("config"),
        database.clone(),
        root.to_path_buf(),
        repository.to_path_buf(),
        marker.join("objects"),
        database.join("objects"),
    ];
    // Refuse alternate worktrees, shallow/grafted/replaced object graphs and
    // alternate object stores. They can hide local history or read the very
    // store this candidate is about to delete as its supposed backup.
    let forbidden = [
        "commondir",
        "config.worktree",
        "shallow",
        "info/grafts",
        "refs/replace",
        "objects/info/alternates",
        "objects/info/http-alternates",
        "MERGE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "rebase-apply",
        "rebase-merge",
        "sequencer",
        "AUTO_MERGE",
        "MERGE_AUTOSTASH",
        "REBASE_HEAD",
        "BISECT_HEAD",
        "logs/refs/tags",
    ];
    if !ordinary_git_metadata(marker)
        || forbidden
            .iter()
            .any(|name| !absent(&marker.join(name)) || !absent(&database.join(name)))
        || fs::canonicalize(&database)
            .ok()?
            .starts_with(fs::canonicalize(root).ok()?)
    {
        return None;
    }
    let pseudo_refs = [marker.join("ORIG_HEAD"), marker.join("FETCH_HEAD")];
    for pseudo_ref in &pseudo_refs {
        match fs::symlink_metadata(pseudo_ref) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_QUERY_OUTPUT as u64 => {
                paths.push(pseudo_ref.clone());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    let before = paths
        .iter()
        .map(fs::symlink_metadata)
        .collect::<std::io::Result<Vec<_>>>()
        .ok()?;
    if !before[0].is_dir()
        || !before[1].is_dir()
        || before[2..6].iter().any(|metadata| !metadata.is_file())
        || before[2].len() != 0
        || before[6..11].iter().any(|metadata| !metadata.is_dir())
        || before[11..]
            .iter()
            .any(|metadata| !metadata.is_file() || metadata.len() > MAX_QUERY_OUTPUT as u64)
    {
        return None;
    }
    let git_command = || {
        let mut git = git_query_command(checkout, marker, &before[1])?;
        git.arg("--git-dir")
            .arg(marker)
            .arg("--work-tree")
            .arg(checkout)
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", "/dev/null");
        git.args([
            "-c",
            "core.bare=false",
            "-c",
            "core.ignoreCase=false",
            "-c",
            "core.symlinks=true",
            "-c",
            "core.ignoreStat=false",
            "-c",
            "core.checkStat=default",
            "-c",
            "core.trustctime=true",
            "-c",
            "core.filemode=true",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.hooksPath=/dev/null",
        ]);
        Some(git)
    };
    let query = |arguments: &[&str]| {
        let mut git = git_command()?;
        git.args(arguments);
        git_query_output(&mut git, deadline, MAX_QUERY_OUTPUT)
    };

    // Local attributes can name executable filters. Refuse filters and config
    // includes before asking Git to compare any worktree content.
    let config = query(&[
        "config",
        "--local",
        "--no-includes",
        "--name-only",
        "--get-regexp",
        r"^(filter\.|include\.|includeif\.|extensions\.)",
    ])?;
    if config.status.code() != Some(1) || !config.stdout.is_empty() {
        return None;
    }
    let index = query(&["ls-files", "-v", "--stage", "-z"])?;
    if !index.status.success() || !ordinary_index(&index.stdout) {
        return None;
    }
    let head_result = query(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if !head_result.status.success() {
        return None;
    }
    let head = std::str::from_utf8(head_result.stdout.strip_suffix(b"\n")?).ok()?;
    if head.len() != 40
        || !head.bytes().all(|byte| byte.is_ascii_hexdigit())
        || !head.starts_with(revision)
    {
        return None;
    }
    let staged = query(&[
        "diff-index",
        "--cached",
        "--quiet",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=none",
        "HEAD",
        "--",
    ])?;
    if !staged.status.success() {
        return None;
    }
    // Do not activate ignore rules: ignored files are user changes too.
    let others = query(&["ls-files", "--others", "-z"])?;
    if !others.status.success() || others.stdout != b".cargo-ok\0" {
        return None;
    }
    // Status may run an attribute filter added after the config guard.
    // Raw hashing never runs filters, including in that concurrent window.
    raw_worktree_matches(checkout, &index.stdout, deadline, git_command)?;
    // Clean HEAD alone can hide a local commit on another branch, in a tag,
    // a stash, or in the reflog after switching back to Cargo's revision.
    let history = query(&[
        "rev-list",
        "--max-count=1",
        "--all",
        "--reflog",
        "--not",
        "HEAD",
    ])?;
    if !history.status.success() || !history.stdout.is_empty() {
        return None;
    }
    let references = query(&["for-each-ref", "--format=%(objectname)"])?;
    if !references.status.success() {
        return None;
    }
    let mut objects = vec![head.to_owned()];
    for oid in std::str::from_utf8(&references.stdout).ok()?.lines() {
        if oid.len() != 40 || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        objects.push(oid.to_owned());
    }
    // A reset or fetch may leave the sole reference to local work outside
    // refs/ and reflogs. Check every recorded object, not only FETCH_HEAD's
    // first entry. Open no-follow/nonblocking before parsing bounded bytes.
    for (path, metadata) in paths[11..].iter().zip(&before[11..]) {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        if !same_metadata(metadata, &file.metadata().ok()?) {
            return None;
        }
        let mut bytes = Vec::new();
        file.take((MAX_QUERY_OUTPUT + 1) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > MAX_QUERY_OUTPUT
            || (!bytes.is_empty() && !bytes.ends_with(b"\n"))
            || (path.file_name()? == "ORIG_HEAD" && bytes.len() != 41)
        {
            return None;
        }
        for line in bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
        {
            let oid = std::str::from_utf8(line.split(|byte| *byte == b'\t').next()?).ok()?;
            if oid.len() != 40 || !oid.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            objects.push(oid.to_owned());
        }
    }
    objects.sort_unstable();
    objects.dedup();
    for object in objects {
        let mut git = git_query_command(&database, &database, &before[6])?;
        git.arg("--git-dir")
            .arg(&database)
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_GRAFT_FILE", "/dev/null")
            .args(["cat-file", "-e"])
            .arg(object);
        if !git_query_output(&mut git, deadline, MAX_QUERY_OUTPUT)?
            .status
            .success()
        {
            return None;
        }
    }

    let head_now = query(&["rev-parse", "--verify", "HEAD^{commit}"])?;
    if !head_now.status.success() || std::str::from_utf8(&head_now.stdout).ok()?.trim() != head {
        return None;
    }

    let references_now = query(&["for-each-ref", "--format=%(objectname)"])?;
    let history_now = query(&[
        "rev-list",
        "--max-count=1",
        "--all",
        "--reflog",
        "--not",
        "HEAD",
    ])?;
    if !references_now.status.success()
        || references_now.stdout != references.stdout
        || !history_now.status.success()
        || !history_now.stdout.is_empty()
        || !ordinary_git_metadata(marker)
        || pseudo_refs
            .iter()
            .any(|path| !paths.contains(path) && !absent(path))
        || forbidden
            .iter()
            .any(|name| !absent(&marker.join(name)) || !absent(&database.join(name)))
    {
        return None;
    }
    // A replacement or mutation during the queries revokes the proof. Git is
    // read with optional locks disabled, so it need not rewrite the index.
    for (path, original) in paths.iter().zip(before) {
        let current = fs::symlink_metadata(path).ok()?;
        if !same_metadata(&original, &current) {
            return None;
        }
    }
    Some(())
}

#[cfg(unix)]
fn ordinary_git_metadata(marker: &Path) -> bool {
    let Ok(entries) = fs::read_dir(marker) else {
        return false;
    };
    for (index, entry) in entries.enumerate() {
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        if index >= 64
            || !matches!(
                name.to_str(),
                Some(
                    "HEAD"
                        | "ORIG_HEAD"
                        | "FETCH_HEAD"
                        | "config"
                        | "description"
                        | "index"
                        | "objects"
                        | "refs"
                        | "logs"
                        | "info"
                        | "hooks"
                        | "branches"
                        | "packed-refs"
                )
            )
        {
            return false;
        }
    }
    let hooks = marker.join("hooks");
    match fs::symlink_metadata(&hooks) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Ok(metadata) if metadata.is_dir() => {}
        _ => return false,
    }
    let Ok(entries) = fs::read_dir(hooks) else {
        return false;
    };
    for (index, entry) in entries.enumerate() {
        let Ok(entry) = entry else {
            return false;
        };
        if index >= 64
            || !entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.ends_with(".sample"))
            || !entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn same_metadata(original: &fs::Metadata, current: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    original.dev() == current.dev()
        && original.ino() == current.ino()
        && original.mode() == current.mode()
        && original.uid() == current.uid()
        && original.gid() == current.gid()
        && original.len() == current.len()
        && original.mtime() == current.mtime()
        && original.mtime_nsec() == current.mtime_nsec()
        && original.ctime() == current.ctime()
        && original.ctime_nsec() == current.ctime_nsec()
}

#[cfg(unix)]
fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
}

/// Lowercase tags hide assume-unchanged entries, S hides skip-worktree, and
/// gitlinks belong to separate repositories. Symlinks and normalization-
/// dependent checkouts cannot establish the raw-file proof either. Cargo's
/// own completion marker is untracked.
#[cfg(unix)]
fn ordinary_index(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.ends_with(&[0])
        && bytes
            .split(|byte| *byte == 0)
            .filter(|line| !line.is_empty())
            .all(|line| {
                let Some(tab) = line.iter().position(|byte| *byte == b'\t') else {
                    return false;
                };
                let (entry, path) = line.split_at(tab);
                (entry.starts_with(b"H 100644 ") || entry.starts_with(b"H 100755 "))
                    && entry.ends_with(b" 0")
                    && path != b"\t.cargo-ok"
            })
}

/// Compare every ordinary indexed file with its raw blob ID. Neither the
/// cached tree comparison nor --no-filters can execute worktree filters.
/// Absolute paths are passed as separate arguments in bounded batches.
#[cfg(unix)]
#[allow(clippy::too_many_lines)]
fn raw_worktree_matches(
    checkout: &Path,
    index: &[u8],
    deadline: Instant,
    mut command: impl FnMut() -> Option<std::process::Command>,
) -> Option<()> {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    const MAX_ARGUMENT_BYTES: usize = 64 * 1024;
    let mut files = Vec::new();
    let mut directories = BTreeMap::new();
    if index.is_empty() || !index.ends_with(&[0]) {
        return None;
    }
    for line in index[..index.len() - 1].split(|byte| *byte == 0) {
        if Instant::now() >= deadline {
            return None;
        }
        let tab = line.iter().position(|byte| *byte == b'\t')?;
        let header: Vec<_> = line[..tab].split(|byte| *byte == b' ').collect();
        if header.len() != 4
            || header[0] != b"H"
            || !matches!(header[1], b"100644" | b"100755")
            || header[2].len() != 40
            || !header[2].iter().all(u8::is_ascii_hexdigit)
            || header[3] != b"0"
        {
            return None;
        }
        let relative = &line[tab + 1..];
        if relative.is_empty()
            || relative == b".cargo-ok"
            || relative.split(|byte| *byte == b'/').any(|part| {
                part.is_empty()
                    || part == b"."
                    || part == b".."
                    || part.eq_ignore_ascii_case(b".git")
            })
        {
            return None;
        }
        let path = checkout.join(OsStr::from_bytes(relative));
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || (metadata.mode() & 0o100 != 0) != (header[1] == b"100755") {
            return None;
        }
        // A symlink replacing a tracked parent directory is also a change.
        // Inspect each shared parent once and retain its identity until exit.
        let mut parent = path.parent()?;
        while parent != checkout {
            if !parent.starts_with(checkout) {
                return None;
            }
            if !directories.contains_key(parent) {
                let metadata = fs::symlink_metadata(parent).ok()?;
                if !metadata.is_dir() {
                    return None;
                }
                directories.insert(parent.to_path_buf(), metadata);
            }
            parent = parent.parent()?;
        }
        files.push((path, header[2], metadata));
    }
    let overhead = checkout
        .as_os_str()
        .as_bytes()
        .len()
        .saturating_mul(3)
        .saturating_add(1024);
    let mut start = 0;
    while start < files.len() {
        let mut bytes = overhead;
        let mut end = start;
        while end < files.len() {
            let argument = files[end]
                .0
                .as_os_str()
                .as_bytes()
                .len()
                .saturating_add(1 + std::mem::size_of::<usize>());
            if bytes.saturating_add(argument) > MAX_ARGUMENT_BYTES {
                break;
            }
            bytes += argument;
            end += 1;
        }
        if start == end {
            return None;
        }
        let mut git = command()?;
        git.args(["hash-object", "--no-filters", "--"])
            .args(files[start..end].iter().map(|(path, _, _)| path));
        let output = git_query_output(&mut git, deadline, MAX_QUERY_OUTPUT)?;
        if !output.status.success() {
            return None;
        }
        let hashes: Vec<_> = output
            .stdout
            .strip_suffix(b"\n")?
            .split(|byte| *byte == b'\n')
            .collect();
        if hashes.len() != end - start
            || hashes
                .iter()
                .zip(&files[start..end])
                .any(|(hash, (_, expected, _))| hash != expected)
        {
            return None;
        }
        start = end;
    }
    for (path, _, original) in files {
        if Instant::now() >= deadline
            || !same_metadata(&original, &fs::symlink_metadata(path).ok()?)
        {
            return None;
        }
    }
    for (path, original) in directories {
        if Instant::now() >= deadline
            || !same_metadata(&original, &fs::symlink_metadata(path).ok()?)
        {
            return None;
        }
    }
    Some(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    struct Fixture {
        _temp: tempfile::TempDir,
        seed: PathBuf,
        root: PathBuf,
        checkout: PathBuf,
    }

    fn git(path: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "user.name=Cache fixture",
                "-c",
                "user.email=cache@example.invalid",
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-C",
            ])
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::tempdir_in("/tmp").unwrap();
            let base = temp.path().canonicalize().unwrap();
            let seed = base.join("seed");
            fs::create_dir_all(seed.join("src")).unwrap();
            fs::write(
                seed.join("Cargo.toml"),
                "[package]\nname='cache_fixture'\nversion='0.1.0'\n",
            )
            .unwrap();
            fs::write(seed.join("src/lib.rs"), b"pub fn pristine() {}\n").unwrap();
            fs::write(seed.join(".gitignore"), b"ignored.bin\n").unwrap();
            fs::write(seed.join(".gitattributes"), b"src/lib.rs filter=proof\n").unwrap();
            git(
                &seed,
                &["init", "--quiet", "--initial-branch=main", "--template="],
            );
            git(&seed, &["add", "."]);
            git(&seed, &["commit", "--quiet", "-m", "published dependency"]);
            let head = git(&seed, &["rev-parse", "HEAD"]);
            let root = base.join(".cargo/git/checkouts");
            let database = base.join(".cargo/git/db/dependency-0123456789abcdef");
            let checkout = root.join("dependency-0123456789abcdef").join(&head[..7]);
            fs::create_dir_all(database.parent().unwrap()).unwrap();
            fs::create_dir_all(checkout.parent().unwrap()).unwrap();
            git(
                &base,
                &[
                    "clone",
                    "--quiet",
                    "--bare",
                    seed.to_str().unwrap(),
                    database.to_str().unwrap(),
                ],
            );
            git(
                &base,
                &[
                    "clone",
                    "--quiet",
                    database.to_str().unwrap(),
                    checkout.to_str().unwrap(),
                ],
            );
            fs::write(checkout.join(".cargo-ok"), b"").unwrap();
            Self {
                _temp: temp,
                seed,
                root,
                checkout,
            }
        }

        fn accepted(&self) -> bool {
            managed_checkout_marker(
                &self.root,
                &self.checkout.join(".git"),
                managed_checkout_deadline(),
            )
        }

        fn commit_local(&self) {
            fs::write(self.checkout.join("src/lib.rs"), b"pub fn user_work() {}\n").unwrap();
            git(&self.checkout, &["add", "src/lib.rs"]);
            git(
                &self.checkout,
                &["commit", "--quiet", "-m", "unpublished user work"],
            );
        }
    }

    #[test]
    fn managed_cargo_checkout_requires_clean_complete_recoverable_git_state() {
        let fixture = Fixture::new();
        assert!(
            fixture.accepted(),
            "a completed ordinary Cargo checkout should qualify"
        );
        assert!(!managed_checkout_marker(
            &fixture.root,
            &fixture.checkout.join(".git"),
            Instant::now()
        ));
        assert!(!managed_checkout_marker(
            fixture.root.parent().unwrap(),
            &fixture.checkout.join(".git"),
            managed_checkout_deadline()
        ));
        for flag in ["--assume-unchanged", "--skip-worktree"] {
            git(&fixture.checkout, &["update-index", flag, "src/lib.rs"]);
            fs::write(
                fixture.checkout.join("src/lib.rs"),
                b"irreplaceable local edits\n",
            )
            .unwrap();
            assert!(
                !fixture.accepted(),
                "index flag {flag} cannot hide a local change"
            );
            let clear = if flag == "--assume-unchanged" {
                "--no-assume-unchanged"
            } else {
                "--no-skip-worktree"
            };
            git(&fixture.checkout, &["update-index", clear, "src/lib.rs"]);
            git(&fixture.checkout, &["restore", "src/lib.rs"]);
        }
        for name in ["untracked.txt", "ignored.bin"] {
            fs::write(fixture.checkout.join(name), b"local file").unwrap();
            assert!(!fixture.accepted(), "keep {name}");
            fs::remove_file(fixture.checkout.join(name)).unwrap();
        }
        fs::write(fixture.checkout.join("src/lib.rs"), b"edited source\n").unwrap();
        assert!(!fixture.accepted());
        git(&fixture.checkout, &["restore", "src/lib.rs"]);
        assert!(fixture.accepted());
        fs::write(
            fixture.checkout.join("src/lib.rs"),
            b"staged local source\n",
        )
        .unwrap();
        git(&fixture.checkout, &["add", "src/lib.rs"]);
        assert!(
            !fixture.accepted(),
            "a clean worktree may still contain staged changes"
        );
        git(
            &fixture.checkout,
            &["restore", "--staged", "--worktree", "src/lib.rs"],
        );
        assert!(fixture.accepted());
        fs::remove_file(fixture.checkout.join(".cargo-ok")).unwrap();
        assert!(
            !fixture.accepted(),
            "unfinished Cargo work is not disposable"
        );
    }

    #[test]
    fn managed_cargo_ancestor_removal_cannot_consume_the_recovery_database() {
        use super::super::{DEEP_CONTAINMENT_MAX_DIRS, DeepContainment, deep_containment};

        let fixture = Fixture::new();
        assert!(
            fixture.accepted(),
            "the checkout store has an independent backup"
        );
        assert_eq!(
            deep_containment(&fixture.root, DEEP_CONTAINMENT_MAX_DIRS, &[]),
            DeepContainment::Clear
        );
        let git_root = fixture.root.parent().unwrap();
        let cargo_home = git_root.parent().unwrap();
        for ancestor in [git_root, cargo_home] {
            assert_eq!(
                deep_containment(ancestor, DEEP_CONTAINMENT_MAX_DIRS, &[]),
                DeepContainment::Repository,
                "removing {} would also remove the checkout's recovery database",
                ancestor.display()
            );
        }
        assert!(
            git_root
                .join("db/dependency-0123456789abcdef/HEAD")
                .is_file()
        );
        assert!(fixture.checkout.join("src/lib.rs").is_file());
    }

    #[test]
    fn managed_cargo_ancestors_keep_local_changes_despite_a_completion_marker() {
        use super::super::{DEEP_CONTAINMENT_MAX_DIRS, DeepContainment, deep_containment};

        for change in ["tracked", "untracked", "ignored", "local-history"] {
            let fixture = Fixture::new();
            match change {
                "tracked" => {
                    fs::write(fixture.checkout.join("src/lib.rs"), b"local source\n").unwrap();
                }
                "untracked" => {
                    fs::write(fixture.checkout.join("notes.txt"), b"local notes\n").unwrap();
                }
                "ignored" => {
                    fs::write(fixture.checkout.join("ignored.bin"), b"local payload\n").unwrap();
                }
                "local-history" => fixture.commit_local(),
                _ => unreachable!(),
            }
            assert!(
                !fixture.accepted(),
                "the narrow store correctly holds {change}"
            );
            assert_eq!(
                deep_containment(
                    fixture.root.parent().unwrap().parent().unwrap(),
                    DEEP_CONTAINMENT_MAX_DIRS,
                    &[]
                ),
                DeepContainment::Repository,
                "selecting the Cargo home cannot bypass protection of {change}"
            );
            assert!(fixture.checkout.join(".cargo-ok").is_file());
            assert!(fixture.checkout.join("src/lib.rs").is_file());
        }
    }

    #[test]
    fn managed_cargo_checkout_keeps_local_tags_branches_reflogs_and_pseudo_refs() {
        for recovery in ["branch", "tag", "reflog", "orig-head", "fetch-head"] {
            let fixture = Fixture::new();
            if recovery == "tag" {
                git(
                    &fixture.checkout,
                    &["tag", "-a", "user-note", "-m", "unique annotation"],
                );
            } else {
                if matches!(recovery, "orig-head" | "fetch-head") {
                    git(
                        &fixture.checkout,
                        &["config", "core.logAllRefUpdates", "false"],
                    );
                    let logs = fixture.checkout.join(".git/logs");
                    fs::remove_dir_all(logs).unwrap();
                }
                git(&fixture.checkout, &["switch", "--quiet", "--detach"]);
                fixture.commit_local();
                let local = git(&fixture.checkout, &["rev-parse", "HEAD"]);
                if recovery == "branch" {
                    git(&fixture.checkout, &["branch", "user-work"]);
                }
                git(&fixture.checkout, &["reset", "--quiet", "--hard", "HEAD^"]);
                if recovery == "fetch-head" {
                    fs::remove_file(fixture.checkout.join(".git/ORIG_HEAD")).unwrap();
                    fs::write(
                        fixture.checkout.join(".git/FETCH_HEAD"),
                        format!("{}\t\tlocal unpublished work\n", local.trim()),
                    )
                    .unwrap();
                }
            }
            assert!(!fixture.accepted(), "preserve unique {recovery} evidence");
            assert!(fixture.checkout.is_dir());
        }
    }

    #[test]
    fn managed_cargo_checkout_refuses_config_filters_and_redirected_worktrees() {
        let fixture = Fixture::new();
        assert!(fixture.accepted());
        let sentinel = fixture.seed.join("filter-ran");
        git(
            &fixture.checkout,
            &["config", "extensions.worktreeConfig", "true"],
        );
        fs::write(
            fixture.checkout.join(".git/config.worktree"),
            format!(
                "[filter \"proof\"]\nclean = touch '{}'; cat '{}'\nrequired = true\n",
                sentinel.display(),
                fixture.seed.join("src/lib.rs").display()
            ),
        )
        .unwrap();
        fs::write(
            fixture.checkout.join("src/lib.rs"),
            b"secret local source\n",
        )
        .unwrap();
        assert!(!fixture.accepted());
        assert!(
            !sentinel.exists(),
            "inspection must never execute the checkout's filter"
        );
        fs::remove_file(fixture.checkout.join(".git/config.worktree")).unwrap();
        git(
            &fixture.checkout,
            &["config", "--unset", "extensions.worktreeConfig"],
        );
        git(
            &fixture.checkout,
            &["config", "core.worktree", fixture.seed.to_str().unwrap()],
        );
        assert!(
            !fixture.accepted(),
            "status must inspect this candidate, not core.worktree"
        );
    }

    #[test]
    fn managed_cargo_checkout_refuses_hidden_case_paths_and_history_indirection() {
        let fixture = Fixture::new();
        git(&fixture.checkout, &["config", "core.ignoreCase", "true"]);
        fs::write(
            fixture.checkout.join("src/LIB.rs"),
            b"case-distinct local source\n",
        )
        .unwrap();
        assert!(!fixture.accepted());
        fs::remove_file(fixture.checkout.join("src/LIB.rs")).unwrap();
        // On a case-insensitive filesystem removing LIB.rs also removes
        // lib.rs; restore it before the independent history assertion.
        git(&fixture.checkout, &["restore", "src/lib.rs"]);
        assert!(fixture.accepted());
        let hooks = fixture.checkout.join(".git/hooks");
        fs::create_dir_all(&hooks).unwrap();
        fs::write(hooks.join("pre-commit"), b"#!/bin/sh\necho user hook\n").unwrap();
        assert!(!fixture.accepted(), "keep a user's active Git hook");
        fs::remove_file(hooks.join("pre-commit")).unwrap();
        fs::write(fixture.checkout.join(".git/notes.txt"), b"user notes\n").unwrap();
        assert!(!fixture.accepted(), "keep unexpected local Git metadata");
        fs::remove_file(fixture.checkout.join(".git/notes.txt")).unwrap();
        assert!(fixture.accepted());
        fs::write(fixture.checkout.join(".git/info/grafts"), b"").unwrap();
        assert!(!fixture.accepted());
    }

    #[test]
    fn managed_cargo_raw_hash_does_not_execute_filters_and_holds_symlinked_parents() {
        use std::os::unix::fs::PermissionsExt as _;
        let fixture = Fixture::new();
        let index = git(&fixture.checkout, &["ls-files", "-v", "--stage", "-z"]);
        let marker = fixture.checkout.join(".git");
        let metadata = fs::symlink_metadata(&marker).unwrap();
        let command = || {
            let mut git = git_query_command(&fixture.checkout, &marker, &metadata)?;
            git.arg("--git-dir")
                .arg(&marker)
                .arg("--work-tree")
                .arg(&fixture.checkout);
            Some(git)
        };
        let sentinel = fixture.seed.join("filter-ran");
        git(
            &fixture.checkout,
            &["config", "extensions.worktreeConfig", "true"],
        );
        fs::write(
            marker.join("config.worktree"),
            format!(
                "[filter \"proof\"]\nclean = touch '{}'; cat '{}'\nrequired = true\n",
                sentinel.display(),
                fixture.seed.join("src/lib.rs").display()
            ),
        )
        .unwrap();
        // Bypass the config guard deliberately: a writer could install this
        // configuration after that guard but before content inspection.
        assert!(
            raw_worktree_matches(
                &fixture.checkout,
                index.as_bytes(),
                managed_checkout_deadline(),
                command
            )
            .is_some()
        );
        // Git stores the owner's executable bit, not "any execute bit".
        let source = fixture.checkout.join("src/lib.rs");
        let object = git(&fixture.checkout, &["rev-parse", "HEAD:src/lib.rs"]);
        let executable = format!("H 100755 {} 0\tsrc/lib.rs\0", object.trim());
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            raw_worktree_matches(
                &fixture.checkout,
                executable.as_bytes(),
                managed_checkout_deadline(),
                command
            )
            .is_some()
        );
        fs::set_permissions(&source, fs::Permissions::from_mode(0o641)).unwrap();
        assert!(
            raw_worktree_matches(
                &fixture.checkout,
                executable.as_bytes(),
                managed_checkout_deadline(),
                command
            )
            .is_none(),
            "removing owner execute is a tracked mode change"
        );
        fs::set_permissions(&source, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(
            fixture.checkout.join("src/lib.rs"),
            b"filter-hidden user changes\n",
        )
        .unwrap();
        assert!(
            raw_worktree_matches(
                &fixture.checkout,
                index.as_bytes(),
                managed_checkout_deadline(),
                command
            )
            .is_none()
        );
        assert!(
            !sentinel.exists(),
            "raw inspection must never execute a filter"
        );
        fs::write(
            fixture.checkout.join("src/lib.rs"),
            b"pub fn pristine() {}\n",
        )
        .unwrap();
        let relocated = fixture.seed.join("relocated-source");
        fs::rename(fixture.checkout.join("src"), &relocated).unwrap();
        std::os::unix::fs::symlink(&relocated, fixture.checkout.join("src")).unwrap();
        assert!(
            raw_worktree_matches(
                &fixture.checkout,
                index.as_bytes(),
                managed_checkout_deadline(),
                command
            )
            .is_none(),
            "a symlink replacing a tracked directory is a local change"
        );
        assert!(relocated.join("lib.rs").is_file());
    }

    #[test]
    fn managed_cargo_raw_hash_rejects_malformed_or_escaping_index_paths() {
        let fixture = Fixture::new();
        let object = git(&fixture.checkout, &["rev-parse", "HEAD:src/lib.rs"]);
        for path in [
            "../outside",
            "/absolute",
            "src//lib.rs",
            "src/../lib.rs",
            "src/./lib.rs",
            ".git/config",
            "",
        ] {
            let index = format!("H 100644 {} 0\t{path}\0", object.trim());
            assert!(
                raw_worktree_matches(
                    &fixture.checkout,
                    index.as_bytes(),
                    managed_checkout_deadline(),
                    || panic!("malformed paths must be rejected before hashing")
                )
                .is_none(),
                "{path:?}"
            );
        }
    }
}
