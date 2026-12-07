//! Structural recognition of Cargo's unit-based build-directory layout.
//!
//! Cargo 1.100 moved fingerprints from `<profile>/.fingerprint` to
//! `<profile>/build/<package>/<unit-hash>/fingerprint`. A profile may have any
//! name and live in a separate `build.build-dir`; neither `target` nor
//! `incremental` is required. Cargo's `compiler/layout.rs` places
//! `.cargo-build-lock` in that build profile (the legacy `.cargo-lock` belongs
//! to the artifact directory). `compiler/build_runner/compilation_files.rs`
//! formats unit hashes as 16 lowercase hex digits, and `compiler/fingerprint`
//! writes a completed fingerprint hash alongside its `.json` explanation.
//!
//! The lock is only a cheap structural gate, never opened or acquired here.
//! A bounded descriptor-relative probe corroborates one completed unit without
//! following witness symlinks. Source markers, I/O errors and exhausted budgets
//! fail closed. This classification does not replace age, active-reference,
//! source, or sacred-content checks; mutation renews the same live proof.

use std::path::Path;

pub(crate) const PATTERN_NAME: &str = "cargo-unit-build-profile";

pub(crate) fn is_profile(path: &Path) -> bool {
    #[cfg(unix)]
    {
        native::inspect(path, 4096).unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(unix)]
mod native {
    use std::ffi::OsStr;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};
    use std::time::{Duration, Instant};

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, fstat, openat, statat};

    const PROBE_TIME: Duration = Duration::from_millis(100);
    const BUILD_LOCK: &str = ".cargo-build-lock";

    struct Budget {
        remaining: usize,
        started: Instant,
    }

    impl Budget {
        fn step(&mut self) -> Option<()> {
            self.remaining = self.remaining.checked_sub(1)?;
            (self.started.elapsed() < PROBE_TIME).then_some(())
        }
    }

    #[derive(Clone, PartialEq, Eq)]
    struct Snapshot {
        device: u64,
        inode: u64,
        kind: FileType,
        size: u64,
        modified: (i64, u32),
        changed: (i64, u32),
    }

    // Native Stat field widths differ between Linux and macOS.
    #[allow(clippy::useless_conversion)]
    fn snapshot(stat: &Stat) -> Option<Snapshot> {
        Some(Snapshot {
            device: stat.st_dev.try_into().ok()?,
            inode: stat.st_ino.try_into().ok()?,
            kind: FileType::from_raw_mode(stat.st_mode),
            size: stat.st_size.try_into().ok()?,
            modified: (
                stat.st_mtime.try_into().ok()?,
                stat.st_mtime_nsec.try_into().ok()?,
            ),
            changed: (
                stat.st_ctime.try_into().ok()?,
                stat.st_ctime_nsec.try_into().ok()?,
            ),
        })
    }

    fn named(parent: &File, name: &OsStr) -> Option<Snapshot> {
        snapshot(&statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).ok()?)
    }

    struct Directory {
        file: File,
        before: Snapshot,
    }

    impl Directory {
        fn open(parent: &File, name: &OsStr, budget: &mut Budget) -> Option<Self> {
            budget.step()?;
            let before = named(parent, name)?;
            if before.kind != FileType::Directory {
                return None;
            }
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let file = File::from(openat(parent, name, flags, Mode::empty()).ok()?);
            (snapshot(&fstat(&file).ok()?)? == before).then_some(Self { file, before })
        }

        fn unchanged(&self, parent: &File, name: &OsStr) -> Option<()> {
            (snapshot(&fstat(&self.file).ok()?)? == self.before
                && named(parent, name)? == self.before)
                .then_some(())
        }
    }

    pub(super) fn inspect(path: &Path, limit: usize) -> Option<bool> {
        let mut budget = Budget {
            remaining: limit,
            started: Instant::now(),
        };
        // Most directories cost one metadata lookup, never an enumeration.
        // The descriptor-relative check below repeats this cheap hint safely.
        if !fs::symlink_metadata(path.join(BUILD_LOCK)).is_ok_and(|metadata| metadata.is_file())
            || path.components().any(|part| part == Component::ParentDir)
        {
            return Some(false);
        }
        let name = path.file_name()?;
        let original_parent = path.parent().filter(|p| !p.as_os_str().is_empty());
        let original_parent = original_parent.unwrap_or_else(|| Path::new("."));
        // Intentional ancestor aliases, including macOS /tmp, are allowed.
        // The candidate leaf and every witness below it must remain physical.
        let parent_path = fs::canonicalize(original_parent).ok()?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let parent = File::from(rustix::fs::open(&parent_path, flags, Mode::empty()).ok()?);
        let parent_identity = snapshot(&fstat(&parent).ok()?)?;
        let root = Directory::open(&parent, name, &mut budget)?;
        let lock = named(&root.file, OsStr::new(BUILD_LOCK))?;
        if lock.kind != FileType::RegularFile || !source_markers_absent(&root.file, &mut budget)? {
            return Some(false);
        }
        let build = Directory::open(&root.file, OsStr::new("build"), &mut budget)?;
        if !has_completed_unit(&build.file, &mut budget)? {
            return Some(false);
        }
        build.unchanged(&root.file, OsStr::new("build"))?;
        root.unchanged(&parent, name)?;
        budget.step()?;
        if named(&root.file, OsStr::new(BUILD_LOCK))? != lock
            || fs::canonicalize(original_parent).ok()? != parent_path
        {
            return Some(false);
        }
        let current_parent = snapshot(&rustix::fs::stat(&parent_path).ok()?)?;
        budget.step()?;
        Some(
            current_parent.device == parent_identity.device
                && current_parent.inode == parent_identity.inode,
        )
    }

    fn source_markers_absent(root: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(root).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = entry.file_name().to_bytes();
            if [
                b".git".as_slice(),
                b"Cargo.toml",
                b"pyvenv.cfg",
                b".sbh-protect",
            ]
            .iter()
            .any(|marker| name.eq_ignore_ascii_case(marker))
            {
                return Some(false);
            }
        }
        Some(true)
    }

    fn unit_hash(name: &[u8]) -> bool {
        name.len() == 16
            && name
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    }

    fn has_completed_unit(build: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(build).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            let Some(package) = Directory::open(build, name, budget) else {
                continue;
            };
            if package_has_completed_unit(&package.file, budget)? {
                package.unchanged(build, name)?;
                return Some(true);
            }
        }
        Some(false)
    }

    fn package_has_completed_unit(package: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(package).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if !unit_hash(name.as_bytes()) {
                continue;
            }
            let Some(unit) = Directory::open(package, name, budget) else {
                continue;
            };
            let Some(output) = Directory::open(&unit.file, OsStr::new("out"), budget) else {
                continue;
            };
            let Some(fingerprint) = Directory::open(&unit.file, OsStr::new("fingerprint"), budget)
            else {
                continue;
            };
            if completed_fingerprint(&fingerprint.file, budget)? {
                fingerprint.unchanged(&unit.file, OsStr::new("fingerprint"))?;
                output.unchanged(&unit.file, OsStr::new("out"))?;
                unit.unchanged(package, name)?;
                return Some(true);
            }
        }
        Some(false)
    }

    fn completed_fingerprint(directory: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(directory).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            let before = named(directory, name)?;
            if before.kind != FileType::RegularFile || before.size != 16 {
                continue;
            }
            let mut json_name = name.to_os_string();
            json_name.push(".json");
            let Some(json) = named(directory, &json_name) else {
                continue;
            };
            if json.kind != FileType::RegularFile || json.size == 0 {
                continue;
            }
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
            let mut file = File::from(openat(directory, name, flags, Mode::empty()).ok()?);
            if snapshot(&fstat(&file).ok()?)? != before {
                return None;
            }
            let mut bytes = [0_u8; 16];
            file.read_exact(&mut bytes).ok()?;
            if unit_hash(&bytes)
                && snapshot(&fstat(&file).ok()?)? == before
                && named(directory, name)? == before
                && named(directory, &json_name)? == json
            {
                return Some(true);
            }
        }
        Some(false)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::{Path, PathBuf};

    use super::is_profile;

    fn profile(parent: &Path, name: &str) -> PathBuf {
        let root = parent.join(name);
        let unit = root.join("build/example/0123456789abcdef");
        fs::create_dir_all(unit.join("out")).unwrap();
        fs::create_dir_all(unit.join("fingerprint")).unwrap();
        fs::write(root.join(".cargo-build-lock"), b"").unwrap();
        fs::write(unit.join("fingerprint/lib-example"), b"0123456789abcdef").unwrap();
        fs::write(unit.join("fingerprint/lib-example.json"), b"{}").unwrap();
        root
    }

    #[test]
    fn recognizes_custom_and_cross_target_profiles_without_incremental_or_target_name() {
        let temp = tempfile::tempdir().unwrap();
        for name in [
            "debug",
            "release",
            "shared-intermediates/ci",
            "aarch64-apple-darwin/optimized",
        ] {
            assert!(is_profile(&profile(temp.path(), name)), "{name}");
        }
    }

    #[test]
    fn empty_unit_shapes_and_wrong_hashes_do_not_supply_completed_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let root = profile(temp.path(), "release");
        let unit = root.join("build/example/0123456789abcdef");
        fs::write(unit.join("fingerprint/lib-example"), b"").unwrap();
        assert!(!is_profile(&root));
        fs::write(unit.join("fingerprint/lib-example"), b"0123456789abcdef").unwrap();
        fs::rename(&unit, root.join("build/example/not-a-unit-hash")).unwrap();
        assert!(!is_profile(&root));
    }

    #[test]
    fn ordinary_build_incremental_and_legacy_layout_are_not_this_proof() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("release");
        for name in ["build", "incremental", "deps", ".fingerprint"] {
            fs::create_dir_all(root.join(name)).unwrap();
        }
        fs::write(root.join(".cargo-build-lock"), b"").unwrap();
        assert!(!is_profile(&root));
    }

    #[test]
    fn source_markers_and_incomplete_budgets_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        for marker in [
            "Cargo.toml",
            "CARGO.TOML",
            ".git",
            "pyvenv.cfg",
            ".sbh-protect",
        ] {
            let root = profile(temp.path(), marker);
            fs::write(root.join(marker), b"source").unwrap();
            assert!(!is_profile(&root), "{marker}");
        }
        let root = profile(temp.path(), "bounded");
        assert!(!super::native::inspect(&root, 0).unwrap_or(false));
        assert!(!super::native::inspect(&root, 6).unwrap_or(false));
        assert!(is_profile(&root));
    }

    #[test]
    fn symlinked_witnesses_never_establish_profile_authority() {
        let temp = tempfile::tempdir().unwrap();
        for (index, relative) in [
            ".cargo-build-lock",
            "build",
            "build/example",
            "build/example/0123456789abcdef",
            "build/example/0123456789abcdef/out",
            "build/example/0123456789abcdef/fingerprint",
            "build/example/0123456789abcdef/fingerprint/lib-example",
            "build/example/0123456789abcdef/fingerprint/lib-example.json",
        ]
        .into_iter()
        .enumerate()
        {
            let root = profile(temp.path(), &format!("case-{index}"));
            let original = root.join(relative);
            let moved = temp.path().join(format!("witness-{index}"));
            fs::rename(&original, &moved).unwrap();
            symlink(&moved, &original).unwrap();
            assert!(!is_profile(&root), "{relative}");
        }
        let root = profile(temp.path(), "physical");
        let alias = temp.path().join("linked-profile");
        symlink(&root, &alias).unwrap();
        assert!(!is_profile(&alias));
    }

    #[test]
    fn an_ancestor_alias_is_allowed_but_proof_withdrawal_is_observed() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("physical");
        let root = profile(&parent, "release");
        let alias = temp.path().join("alias");
        symlink(&parent, &alias).unwrap();
        assert!(is_profile(&alias.join("release")));
        fs::rename(root.join(".cargo-build-lock"), root.join("old-lock")).unwrap();
        assert!(!is_profile(&alias.join("release")));
    }
}
