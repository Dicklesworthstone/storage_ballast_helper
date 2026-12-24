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
//!
//! A tagless build root needs separate evidence: a physical `.rustc_info.json`,
//! the target-only tier's complete root purity policy, and a completed profile
//! directly below it or below a recognized target triple. All of that work
//! shares one probe budget; finding one profile never excuses a mixed parent,
//! a source-bearing sibling profile, or an impure target-triple container.
//! A root with multiple profiles remains a traversal container, so activity in
//! one profile does not prevent reclaiming another independently idle profile.

use std::path::{Path, PathBuf};

pub const PATTERN_NAME: &str = "cargo-unit-build-profile";
pub const ROOT_PATTERN_NAME: &str = "cargo-unit-build-root";
pub const CONTAINER_PATTERN_NAME: &str = "cargo-unit-build-container";

/// A shared root's profiles have independent activity and reclaim decisions.
/// Its completed structural proof permits descent, never whole-root removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildRootKind {
    SingleProfile,
    SharedProfiles,
}

pub fn is_profile(path: &Path) -> bool {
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

/// Whether a pure Cargo root is eligible as one cleanup unit. Shared roots
/// remain containers whose profiles must qualify independently.
pub fn is_build_root(path: &Path) -> bool {
    build_root_kind(path) == Some(BuildRootKind::SingleProfile)
}

pub fn build_root_kind(path: &Path) -> Option<BuildRootKind> {
    #[cfg(unix)]
    {
        native::inspect_build_root(path, 4096)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Bind one independently reclaimable profile to its pure Cargo root. This
/// target-only permission envelope also accepts physical legacy marker pairs,
/// so removing a unit-layout sibling does not strand an older profile. It
/// grants no authority to remove the owning root and must be renewed before
/// mutation, not while recursive removal consumes the profile's evidence.
pub fn owned_profile_root(path: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        native::inspect_owned_profile(path, 4096)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// A target triple inside a shared root is also only a traversal container.
/// Bind that exact child through the parent's complete structural proof; its
/// name alone cannot authorize skipping an ordinary directory's candidacy.
pub fn is_shared_target_container(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    if !name.to_str().is_some_and(is_target_triple) {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    #[cfg(unix)]
    {
        native::inspect_shared_target_container(parent, name, 4096)
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
        false
    }
}

/// Whether a root entry is Cargo output or a file macOS writes in directories.
/// The target-only tier and the structural root proof share this deliberately
/// narrow policy: benchmark baselines and test reports remain operator work.
pub fn is_cargo_entry(name: &str, is_dir: bool) -> bool {
    if is_dir {
        matches!(name, "debug" | "release" | "doc" | "tmp" | "package")
            || is_release_profile(name)
            || is_target_triple(name)
    } else {
        matches!(
            name,
            "CACHEDIR.TAG"
                | ".rustc_info.json"
                | ".rustdoc_fingerprint.json"
                | ".future-incompat-report.json"
                | ".cargo-lock"
                | ".DS_Store"
                | ".metadata_never_index"
        )
    }
}

/// A custom release profile name; callers must also corroborate its contents.
pub fn is_release_profile(name: &str) -> bool {
    name.strip_prefix("release-").is_some_and(|profile| {
        !profile.is_empty()
            && profile
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// A rustc target triple, not an arbitrary hyphenated directory or custom
/// target-spec name. Keep this aligned with the target-only protection scope.
pub fn is_target_triple(name: &str) -> bool {
    const VENDORS_AND_SYSTEMS: &[&str] = &[
        "unknown", "apple", "pc", "none", "linux", "wasi", "wasip1", "wasip2", "uwp", "fortanix",
        "nvidia", "sun", "ibm", "esp", "esp32", "kmc", "sony", "nintendo", "win7", "wrs",
        "unikraft", "lynx", "amd", "openwrt", "fuchsia",
    ];
    const ARCHES: &[&str] = &[
        "x86_64",
        "i386",
        "i586",
        "i686",
        "aarch64",
        "aarch64_be",
        "arm64",
        "arm64e",
        "arm",
        "wasm32",
        "wasm32v1",
        "wasm64",
        "s390x",
        "loongarch64",
        "sparc64",
        "sparcv9",
        "nvptx64",
        "powerpc",
        "powerpc64",
        "powerpc64le",
        "mips",
        "mipsel",
        "mips64",
        "mips64el",
    ];
    let mut parts = name.split('-');
    let arch = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    let known_arch = ARCHES.contains(&arch)
        || ["armv", "thumbv", "riscv32", "riscv64"]
            .iter()
            .any(|prefix| arch.starts_with(prefix));
    known_arch
        && rest
            .first()
            .is_some_and(|second| VENDORS_AND_SYSTEMS.contains(second))
        && rest.iter().all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
        })
}

#[cfg(unix)]
mod native {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};
    use std::time::{Duration, Instant};

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, fstat, openat, statat};

    use super::{BuildRootKind, is_cargo_entry, is_release_profile, is_target_triple};

    /// A folder that takes longer waits for the next scan. Tests need its answer
    /// even where one stall outlasts the limit.
    const PROBE_TIME: Duration = Duration::from_millis(if cfg!(test) { 60_000 } else { 100 });
    const BUILD_LOCK: &str = ".cargo-build-lock";
    const RUSTC_INFO: &str = ".rustc_info.json";

    struct Budget {
        remaining: usize,
        started: Instant,
        witnesses: Vec<Witness>,
        root_witness: Option<RootWitness>,
    }

    impl Budget {
        fn step(&mut self) -> Option<()> {
            self.remaining = self.remaining.checked_sub(1)?;
            (self.started.elapsed() < PROBE_TIME).then_some(())
        }

        fn remember(&mut self, parent: &File, name: &OsStr, before: &Snapshot) -> Option<()> {
            self.step()?;
            self.witnesses.push(Witness {
                parent: parent.try_clone().ok()?,
                name: name.to_os_string(),
                before: before.clone(),
            });
            Some(())
        }

        fn witnesses_unchanged(&mut self) -> Option<()> {
            let mut roots: Vec<_> = self.root_witness.take().into_iter().collect();
            while let Some(root) = roots.pop() {
                for child in root.children {
                    self.step()?;
                    if named(&root.parent, &child.name)? != child.before {
                        return None;
                    }
                    if let Some(nested) = child.nested {
                        roots.push(nested);
                    }
                }
            }
            for witness in std::mem::take(&mut self.witnesses) {
                self.step()?;
                if named(&witness.parent, &witness.name)? != witness.before {
                    return None;
                }
            }
            Some(())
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

    /// Retain only a completed unit's proof, never descriptors for every
    /// package visited while searching. The final check stays bounded even
    /// when a root has many profiles or a profile has many incomplete units.
    struct Witness {
        parent: File,
        name: OsString,
        before: Snapshot,
    }

    /// One retained descriptor per container covers all of its shallow
    /// purity witnesses. Profiles share their parent's descriptor; only a
    /// recognized target triple needs another container descriptor.
    struct RootWitness {
        parent: File,
        children: Vec<RootChild>,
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

    fn named_if_present(parent: &File, name: &OsStr) -> rustix::io::Result<Option<Snapshot>> {
        match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => snapshot(&stat).map(Some).ok_or(rustix::io::Errno::OVERFLOW),
            Err(rustix::io::Errno::NOENT) => Ok(None),
            Err(error) => Err(error),
        }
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
        inspect_path(path, limit, BUILD_LOCK, profile_evidence)
    }

    pub(super) fn inspect_build_root(path: &Path, limit: usize) -> Option<BuildRootKind> {
        inspect_build_root_with_hook(path, limit, None, || {})
    }

    pub(super) fn inspect_owned_profile(path: &Path, limit: usize) -> Option<PathBuf> {
        inspect_owned_profile_with_hook(path, limit, || {})
    }

    fn inspect_owned_profile_with_hook(
        path: &Path,
        limit: usize,
        before_final_check: impl FnOnce(),
    ) -> Option<PathBuf> {
        let profile = path.file_name()?;
        if !profile.to_str().is_some_and(supported_profile) {
            return None;
        }
        let parent = path.parent()?;
        // Select only one envelope before spending the shared probe budget.
        // An existing but invalid marker fails closed in inspect_path; it
        // must not make us seek a different, more permissive ancestor.
        let (root, target) = match fs::symlink_metadata(parent.join(RUSTC_INFO)) {
            Ok(_) => (parent, None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let target = parent.file_name()?;
                if !target.to_str().is_some_and(is_target_triple) {
                    return None;
                }
                (parent.parent()?, Some(target))
            }
            Err(_) => return None,
        };
        inspect_path_with_hook(
            root,
            limit,
            RUSTC_INFO,
            |directory, budget| owned_profile_evidence(directory, profile, target, budget),
            before_final_check,
        )?
        .then(|| root.to_path_buf())
    }

    pub(super) fn inspect_shared_target_container(
        parent: &Path,
        name: &OsStr,
        limit: usize,
    ) -> bool {
        inspect_build_root_with_hook(parent, limit, Some(name), || {})
            == Some(BuildRootKind::SharedProfiles)
    }

    fn inspect_build_root_with_hook(
        path: &Path,
        limit: usize,
        required_target: Option<&OsStr>,
        before_final_check: impl FnOnce(),
    ) -> Option<BuildRootKind> {
        let mut kind = None;
        let verified = inspect_path_with_hook(
            path,
            limit,
            RUSTC_INFO,
            |root, budget| {
                kind = build_root_evidence(root, budget, required_target);
                Some(kind.is_some())
            },
            before_final_check,
        )?;
        verified.then_some(kind).flatten()
    }

    fn inspect_path(
        path: &Path,
        limit: usize,
        marker: &str,
        inspect_directory: impl FnOnce(&File, &mut Budget) -> Option<bool>,
    ) -> Option<bool> {
        inspect_path_with_hook(path, limit, marker, inspect_directory, || {})
    }

    fn inspect_path_with_hook(
        path: &Path,
        limit: usize,
        marker: &str,
        inspect_directory: impl FnOnce(&File, &mut Budget) -> Option<bool>,
        before_final_check: impl FnOnce(),
    ) -> Option<bool> {
        let mut budget = Budget {
            remaining: limit,
            started: Instant::now(),
            witnesses: Vec::new(),
            root_witness: None,
        };
        // Most directories cost one metadata lookup, never an enumeration.
        // The descriptor-relative check below repeats this cheap hint safely.
        if !fs::symlink_metadata(path.join(marker)).is_ok_and(|metadata| metadata.is_file())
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
        let marker_before = named(&root.file, OsStr::new(marker))?;
        if marker_before.kind != FileType::RegularFile
            || !inspect_directory(&root.file, &mut budget)?
        {
            return Some(false);
        }
        before_final_check();
        budget.witnesses_unchanged()?;
        root.unchanged(&parent, name)?;
        budget.step()?;
        if named(&root.file, OsStr::new(marker))? != marker_before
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

    #[cfg(test)]
    pub(super) fn inspect_build_root_before_final_check(
        path: &Path,
        change: impl FnOnce(),
    ) -> Option<BuildRootKind> {
        inspect_build_root_with_hook(path, 4096, None, change)
    }

    #[cfg(test)]
    pub(super) fn inspect_owned_profile_before_final_check(
        path: &Path,
        change: impl FnOnce(),
    ) -> Option<PathBuf> {
        inspect_owned_profile_with_hook(path, 4096, change)
    }

    /// The same profile proof under an already-bound parent descriptor. A
    /// root scan must never reset its allowance by calling the pathname API
    /// separately for each profile or target triple.
    fn profile_evidence(root: &File, budget: &mut Budget) -> Option<bool> {
        budget.step()?;
        let Some(lock) = named_if_present(root, OsStr::new(BUILD_LOCK)).ok()? else {
            return Some(false);
        };
        if lock.kind != FileType::RegularFile || !source_markers_absent(root, budget)? {
            return Some(false);
        }
        let Some(build_before) = named_if_present(root, OsStr::new("build")).ok()? else {
            return Some(false);
        };
        if build_before.kind != FileType::Directory {
            return Some(false);
        }
        let build = Directory::open(root, OsStr::new("build"), budget)?;
        if build.before != build_before || !has_completed_unit(&build.file, budget)? {
            return Some(false);
        }
        build.unchanged(root, OsStr::new("build"))?;
        budget.step()?;
        if named(root, OsStr::new(BUILD_LOCK))? != lock {
            return None;
        }
        budget.remember(root, OsStr::new("build"), &build.before)?;
        budget.remember(root, OsStr::new(BUILD_LOCK), &lock)?;
        Some(true)
    }

    struct RootChild {
        name: OsString,
        before: Snapshot,
        nested: Option<RootWitness>,
    }

    fn owned_profile_evidence(
        root: &File,
        profile: &OsStr,
        target: Option<&OsStr>,
        budget: &mut Budget,
    ) -> Option<bool> {
        let children = pure_root_children(root, true, budget)?;
        let qualified = if let Some(name) = target {
            let child = children.iter().find(|child| child.name == name)?;
            let nested = child.nested.as_ref()?;
            let directory = Directory::open(root, name, budget)?;
            if directory.before != child.before {
                return None;
            }
            let found = owned_profile_in(&directory.file, &nested.children, profile, budget)?;
            directory.unchanged(root, name)?;
            found
        } else {
            owned_profile_in(root, &children, profile, budget)?
        };
        if !qualified {
            return Some(false);
        }
        budget.step()?;
        budget.root_witness = Some(RootWitness {
            parent: root.try_clone().ok()?,
            children,
        });
        Some(true)
    }

    fn owned_profile_in(
        root: &File,
        children: &[RootChild],
        name: &OsStr,
        budget: &mut Budget,
    ) -> Option<bool> {
        let child = children.iter().find(|child| child.name == name)?;
        let directory = Directory::open(root, name, budget)?;
        if directory.before != child.before {
            return None;
        }
        let qualified = profile_evidence(&directory.file, budget)?
            || legacy_profile_evidence(&directory.file, budget)?;
        directory.unchanged(root, name)?;
        Some(qualified)
    }

    fn legacy_profile_evidence(root: &File, budget: &mut Budget) -> Option<bool> {
        budget.step()?;
        let Some(deps) = named_if_present(root, OsStr::new("deps")).ok()? else {
            return Some(false);
        };
        if deps.kind != FileType::Directory {
            return Some(false);
        }
        for marker in [".fingerprint", "incremental"] {
            budget.step()?;
            let Some(evidence) = named_if_present(root, OsStr::new(marker)).ok()? else {
                continue;
            };
            if evidence.kind == FileType::Directory {
                budget.remember(root, OsStr::new("deps"), &deps)?;
                budget.remember(root, OsStr::new(marker), &evidence)?;
                return Some(true);
            }
        }
        Some(false)
    }

    fn build_root_evidence(
        root: &File,
        budget: &mut Budget,
        required_target: Option<&OsStr>,
    ) -> Option<BuildRootKind> {
        // Finish the whole purity listing before seeking a positive witness:
        // a late notes directory or occupied tmp must still keep this root.
        let children = pure_root_children(root, true, budget)?;
        if required_target.is_some_and(|name| {
            !children
                .iter()
                .any(|child| child.name == name && child.nested.is_some())
        }) || !completed_profile_in(root, &children, true, budget)?
        {
            return None;
        }
        // Count the already-bound, complete listing, including an empty or
        // in-progress profile. Shared roots must not hide an idle release
        // behind activity in debug or a different target triple. Auxiliary
        // doc/package/tmp directories do not add independent build profiles.
        let kind = if profile_count(&children) > 1 {
            BuildRootKind::SharedProfiles
        } else {
            BuildRootKind::SingleProfile
        };
        // Empty tmp and source-free sibling profiles can change without
        // changing their parent's metadata. Retain every shallow witness,
        // including those below target triples, until the same final check
        // that renews the completed unit's evidence.
        budget.step()?;
        budget.root_witness = Some(RootWitness {
            parent: root.try_clone().ok()?,
            children,
        });
        Some(kind)
    }

    fn profile_count(children: &[RootChild]) -> usize {
        children
            .iter()
            .map(|child| {
                usize::from(child.name.to_str().is_some_and(supported_profile))
                    + child
                        .nested
                        .as_ref()
                        .map_or(0, |nested| profile_count(&nested.children))
            })
            .sum()
    }

    fn pure_root_children(
        root: &File,
        allow_target: bool,
        budget: &mut Budget,
    ) -> Option<Vec<RootChild>> {
        let mut children = Vec::new();
        for entry in Dir::read_from(root).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if matches!(name.as_bytes(), b"." | b"..") {
                continue;
            }
            let spelling = name.to_str()?;
            let before = named(root, name)?;
            let is_dir = before.kind == FileType::Directory;
            if (!is_dir && before.kind != FileType::RegularFile)
                || !is_cargo_entry(spelling, is_dir)
                || (is_dir && !allow_target && is_target_triple(spelling))
            {
                return None;
            }
            if is_dir {
                let child = Directory::open(root, name, budget)?;
                if child.before != before
                    || (spelling == "tmp" && !directory_empty(&child.file, budget)?)
                    || (is_release_profile(spelling) && !has_profile_marker(&child.file, budget)?)
                    || (supported_profile(spelling) && !source_markers_absent(&child.file, budget)?)
                {
                    return None;
                }
                // Check every target container before seeking any positive
                // unit. A completed host profile must not hide a source or
                // unsupported sibling below a different target triple.
                let nested = if is_target_triple(spelling) {
                    let children = pure_root_children(&child.file, false, budget)?;
                    budget.step()?;
                    Some(RootWitness {
                        parent: child.file.try_clone().ok()?,
                        children,
                    })
                } else {
                    None
                };
                child.unchanged(root, name)?;
                children.push(RootChild {
                    name: name.to_os_string(),
                    before,
                    nested,
                });
            }
        }
        Some(children)
    }

    fn directory_empty(directory: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(directory).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                return Some(false);
            }
        }
        Some(true)
    }

    fn has_profile_marker(directory: &File, budget: &mut Budget) -> Option<bool> {
        for marker in ["deps", "build", ".fingerprint", "incremental"] {
            budget.step()?;
            if named_if_present(directory, OsStr::new(marker))
                .ok()?
                .is_some_and(|entry| entry.kind == FileType::Directory)
            {
                return Some(true);
            }
        }
        Some(false)
    }

    fn supported_profile(name: &str) -> bool {
        matches!(name, "debug" | "release") || is_release_profile(name)
    }

    fn completed_profile_in(
        root: &File,
        children: &[RootChild],
        allow_target: bool,
        budget: &mut Budget,
    ) -> Option<bool> {
        for child in children {
            let name = child.name.to_str()?;
            let is_profile = supported_profile(name);
            if !(is_profile || allow_target && is_target_triple(name)) {
                continue;
            }
            let directory = Directory::open(root, &child.name, budget)?;
            if directory.before != child.before {
                return None;
            }
            let completed = if is_profile {
                profile_evidence(&directory.file, budget)?
            } else {
                let nested = child.nested.as_ref()?;
                completed_profile_in(&directory.file, &nested.children, false, budget)?
            };
            directory.unchanged(root, &child.name)?;
            if completed {
                budget.remember(root, &child.name, &directory.before)?;
                return Some(true);
            }
        }
        Some(false)
    }

    fn source_markers_absent(root: &File, budget: &mut Budget) -> Option<bool> {
        for entry in Dir::read_from(root).ok()? {
            budget.step()?;
            let entry = entry.ok()?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            let spelling = name.to_string_lossy();
            if [b".git".as_slice(), b"pyvenv.cfg", b".sbh-protect"]
                .iter()
                .any(|marker| name.as_bytes().eq_ignore_ascii_case(marker))
                || crate::scanner::protection::is_source_entry(&spelling, false)
            {
                return Some(false);
            }
            // Match the executor's direct-source policy without following
            // symlinks or statting every ordinary build artifact. Generated
            // source below a unit's out/ directory remains outside this check.
            if crate::scanner::protection::is_source_entry(&spelling, true) {
                budget.step()?;
                if named(root, name)?.kind == FileType::RegularFile {
                    return Some(false);
                }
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
                budget.remember(build, name, &package.before)?;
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
                budget.remember(&unit.file, OsStr::new("fingerprint"), &fingerprint.before)?;
                budget.remember(&unit.file, OsStr::new("out"), &output.before)?;
                budget.remember(package, name, &unit.before)?;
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
                budget.remember(directory, name, &before)?;
                budget.remember(directory, &json_name, &json)?;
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

    use super::{
        BuildRootKind, build_root_kind, is_build_root, is_profile, is_shared_target_container,
        owned_profile_root,
    };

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

    fn build_root(parent: &Path, name: &str, profile_name: &str) -> PathBuf {
        let root = parent.join(name);
        profile(&root, profile_name);
        fs::write(root.join(".rustc_info.json"), b"{\"outputs\":{}}").unwrap();
        root
    }

    #[test]
    fn owned_profiles_bind_exact_direct_and_target_triple_children() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in [
            "debug",
            "release-lto",
            "wasm32-wasip1/release",
            "x86_64-unknown-linux-gnu/release-lto",
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(temp.path(), &format!("owned-{index}"), relative);
            assert_eq!(owned_profile_root(&root.join(relative)), Some(root.clone()));
            assert!(owned_profile_root(&root).is_none());
            assert!(owned_profile_root(&root.join("release-absent")).is_none());
            let unbuilt = root.join("release-unbuilt");
            fs::create_dir_all(unbuilt.join("build")).unwrap();
            assert!(owned_profile_root(&unbuilt).is_none());
            assert_eq!(owned_profile_root(&root.join(relative)), Some(root));
        }
    }

    #[test]
    fn legacy_profile_ownership_survives_removing_the_last_unit_layout_sibling() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in ["release", "wasm32-wasip1/release-lto"]
            .into_iter()
            .enumerate()
        {
            for marker in [".fingerprint", "incremental"] {
                let root = build_root(temp.path(), &format!("mixed-{index}-{marker}"), "debug");
                let legacy = root.join(relative);
                fs::create_dir_all(legacy.join("deps")).unwrap();
                fs::create_dir(legacy.join(marker)).unwrap();
                assert!(!is_profile(&legacy));
                assert_eq!(owned_profile_root(&legacy), Some(root.clone()));
                assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));

                fs::rename(
                    root.join("debug"),
                    temp.path().join(format!("finished-{index}-{marker}")),
                )
                .unwrap();
                assert!(build_root_kind(&root).is_none());
                assert!(!is_build_root(&root));
                assert_eq!(owned_profile_root(&legacy), Some(root));
            }
        }
    }

    #[test]
    fn profile_ownership_requires_pure_parents_and_physical_legacy_markers() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in [
            "notes.txt",
            "debug/Cargo.toml",
            "wasm32-wasip1/debug/customer.rs",
            "wasm32-wasip1/tmp/report.txt",
        ]
        .into_iter()
        .enumerate()
        {
            let root = temp.path().join(format!("impure-{index}"));
            let legacy = root.join("release");
            fs::create_dir_all(legacy.join("deps")).unwrap();
            fs::create_dir(legacy.join(".fingerprint")).unwrap();
            fs::write(root.join(".rustc_info.json"), b"{}").unwrap();
            assert_eq!(owned_profile_root(&legacy), Some(root.clone()));
            let impurity = root.join(relative);
            fs::create_dir_all(impurity.parent().unwrap()).unwrap();
            fs::write(&impurity, b"operator work").unwrap();
            assert!(owned_profile_root(&legacy).is_none(), "{relative}");
        }

        for marker in ["deps", ".fingerprint"] {
            let root = temp.path().join(format!("linked-{marker}"));
            let legacy = root.join("release");
            fs::create_dir_all(legacy.join("deps")).unwrap();
            fs::create_dir(legacy.join(".fingerprint")).unwrap();
            fs::write(root.join(".rustc_info.json"), b"{}").unwrap();
            let moved = temp.path().join(format!("physical-{marker}"));
            fs::rename(legacy.join(marker), &moved).unwrap();
            symlink(&moved, legacy.join(marker)).unwrap();
            assert!(owned_profile_root(&legacy).is_none(), "{marker}");
        }

        let root = build_root(temp.path(), "unsupported-custom", "ci");
        assert!(is_profile(&root.join("ci")));
        assert!(owned_profile_root(&root.join("ci")).is_none());
    }

    #[test]
    fn profile_ownership_renews_parent_and_legacy_witnesses_with_one_budget() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in ["notes.txt", "debug/Cargo.toml", "release/deps/replaced"]
            .into_iter()
            .enumerate()
        {
            let root = temp.path().join(format!("renew-{index}"));
            let legacy = root.join("release");
            fs::create_dir_all(legacy.join("deps")).unwrap();
            fs::create_dir(legacy.join(".fingerprint")).unwrap();
            fs::create_dir(root.join("debug")).unwrap();
            fs::write(root.join(".rustc_info.json"), b"{}").unwrap();
            assert_eq!(owned_profile_root(&legacy), Some(root.clone()));
            let result = super::native::inspect_owned_profile_before_final_check(&legacy, || {
                fs::write(root.join(relative), b"changed after inspection").unwrap();
            });
            assert!(result.is_none(), "{relative}");
        }

        let root = build_root(temp.path(), "bounded-owned", "release");
        let selected = root.join("release");
        assert_eq!(
            super::native::inspect_owned_profile(&selected, 128),
            Some(root.clone())
        );
        for index in 0..64 {
            fs::create_dir_all(root.join(format!("release-unbuilt-{index}/build"))).unwrap();
        }
        assert!(super::native::inspect_owned_profile(&selected, 128).is_none());
        assert_eq!(owned_profile_root(&selected), Some(root));
        assert!(super::native::inspect_owned_profile(&selected, 0).is_none());
    }

    #[test]
    fn tagless_build_roots_use_completed_profiles_without_legacy_markers() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, profile_name) in [
            "debug",
            "release",
            "release-lto",
            "x86_64-unknown-linux-gnu/debug",
            "wasm32-wasip1/release",
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(temp.path(), &format!("shared-{index}"), profile_name);
            assert!(!root.join("CACHEDIR.TAG").exists());
            assert!(!root.join(profile_name).join("deps").exists());
            assert!(!root.join(profile_name).join(".fingerprint").exists());
            assert!(!root.join(profile_name).join("incremental").exists());
            assert!(is_build_root(&root), "{profile_name}");
            assert!(!is_profile(&root));
        }
    }

    #[test]
    fn shared_profile_layouts_revoke_whole_root_authority() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, (first, second)) in [
            ("release", "debug"),
            (
                "x86_64-unknown-linux-gnu/release",
                "x86_64-unknown-linux-gnu/debug",
            ),
            ("release", "wasm32-wasip1/debug"),
            (
                "aarch64-apple-darwin/release",
                "x86_64-unknown-linux-gnu/debug",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            for completed in [false, true] {
                let root = build_root(temp.path(), &format!("shared-{index}-{completed}"), first);
                assert_eq!(build_root_kind(&root), Some(BuildRootKind::SingleProfile));
                assert!(is_build_root(&root));
                if completed {
                    profile(&root, second);
                } else {
                    fs::create_dir_all(root.join(second)).unwrap();
                }
                assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));
                assert!(!is_build_root(&root));
                assert!(is_profile(&root.join(first)));
                for relative in [first, second] {
                    if let Some((triple, _)) = relative.split_once('/') {
                        assert!(is_shared_target_container(&root.join(triple)));
                    }
                }
                // A plausible but absent target name was not in the bound
                // listing, and an unrelated parent has no container proof.
                assert!(!is_shared_target_container(
                    &root.join("riscv64gc-unknown-linux-gnu")
                ));
                assert!(!is_shared_target_container(
                    &temp.path().join("wasm32-wasip1")
                ));
            }
        }
    }

    #[test]
    fn auxiliary_output_does_not_split_a_single_profile_root() {
        use std::cell::Cell;

        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = build_root(temp.path(), "single-profile", "release");
        for name in ["doc", "package", "tmp"] {
            fs::create_dir(root.join(name)).unwrap();
        }
        assert_eq!(build_root_kind(&root), Some(BuildRootKind::SingleProfile));
        assert!(is_build_root(&root));

        let changed = Cell::new(false);
        let result = super::native::inspect_build_root_before_final_check(&root, || {
            fs::create_dir(root.join("debug")).unwrap();
            changed.set(true);
        });
        assert!(
            changed.get(),
            "structural probe did not reach the mutation hook"
        );
        assert!(result.is_none());
        assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));
        assert!(!is_build_root(&root));
    }

    #[test]
    fn completed_child_profiles_do_not_authorize_mixed_or_unmarked_roots() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, (name, directory)) in [
            ("Cargo.toml", false),
            ("Package.swift", false),
            (".git", true),
            (".sbh-protect", false),
            ("notes.txt", false),
            ("criterion", true),
            ("ci", true),
            ("release-notes", true),
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(temp.path(), &format!("mixed-{index}"), "release");
            if directory {
                fs::create_dir(root.join(name)).unwrap();
            } else {
                fs::write(root.join(name), b"operator work").unwrap();
            }
            assert!(!is_build_root(&root), "{name}");
            assert!(is_profile(&root.join("release")), "{name}");
        }
        let root = temp.path().join("unmarked");
        profile(&root, "release");
        assert!(!is_build_root(&root));

        let root = build_root(temp.path(), "source-profile", "release");
        fs::write(root.join("release/Cargo.toml"), b"[package]").unwrap();
        assert!(!is_build_root(&root));

        let root = build_root(temp.path(), "source-triple", "wasm32-wasip1/release");
        fs::create_dir(root.join("wasm32-wasip1/.git")).unwrap();
        assert!(!is_build_root(&root));
    }

    #[test]
    fn completed_profiles_do_not_excuse_source_bearing_siblings() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for source_first in [false, true] {
            for sibling in ["debug", "x86_64-unknown-linux-gnu/debug"] {
                for marker in [
                    "Cargo.toml",
                    "Package.swift",
                    "package.json",
                    "pyproject.toml",
                    "customer.rs",
                ] {
                    let root = temp
                        .path()
                        .join(format!("{source_first}-{sibling}-{marker}"));
                    let source = root.join(sibling);
                    if source_first {
                        fs::create_dir_all(&source).unwrap();
                    }
                    let valid = profile(&root, "release");
                    fs::write(root.join(".rustc_info.json"), b"{}").unwrap();
                    if !source_first {
                        fs::create_dir_all(&source).unwrap();
                    }
                    // The sibling need not hold a Cargo lock or completed
                    // unit: negative source evidence applies to all profiles.
                    fs::write(source.join(marker), b"operator source").unwrap();
                    assert!(
                        build_root_kind(&root).is_none(),
                        "{source_first} {sibling} {marker}"
                    );
                    assert!(is_profile(&valid));
                }
            }
        }
    }

    #[test]
    fn every_target_container_uses_the_complete_root_purity_policy() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, (name, directory)) in [
            ("Cargo.toml", false),
            ("Package.swift", false),
            ("notes.txt", false),
            ("ci", true),
            ("release-notes", true),
            ("tmp/test-report.txt", false),
            ("aarch64-apple-darwin", true),
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(temp.path(), &format!("mixed-triple-{index}"), "release");
            let triple = root.join("wasm32-wasip1");
            let valid = profile(&triple, "release");
            fs::create_dir(triple.join("tmp")).unwrap();
            fs::create_dir_all(triple.join("release-lto/build")).unwrap();
            assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));
            if directory {
                fs::create_dir_all(triple.join(name)).unwrap();
            } else {
                fs::write(triple.join(name), b"operator work").unwrap();
            }
            assert!(build_root_kind(&root).is_none(), "{name}");
            assert!(is_profile(&valid), "{name}");
            assert!(is_profile(&root.join("release")), "{name}");
        }
    }

    #[test]
    fn nonselected_profile_and_target_purity_is_renewed_after_inspection() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in [
            "debug/Cargo.toml",
            "debug/Package.swift",
            "debug/customer.rs",
            "wasm32-wasip1/debug/Cargo.toml",
            "wasm32-wasip1/debug/Package.swift",
            "wasm32-wasip1/debug/package.json",
            "wasm32-wasip1/debug/customer.rs",
            "wasm32-wasip1/notes.txt",
            "wasm32-wasip1/tmp/test-report.txt",
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(temp.path(), &format!("late-source-{index}"), "release");
            let source = root.join(relative);
            fs::create_dir_all(source.parent().unwrap()).unwrap();
            assert!(build_root_kind(&root).is_some(), "{relative}");
            let result = super::native::inspect_build_root_before_final_check(&root, || {
                fs::write(&source, b"preserve this evidence").unwrap();
            });
            assert!(result.is_none(), "{relative}");
            assert_eq!(fs::read(&source).unwrap(), b"preserve this evidence");
            assert!(is_profile(&root.join("release")));
        }
    }

    #[test]
    fn generated_unit_sources_and_source_named_directories_remain_build_output() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = build_root(temp.path(), "generated", "wasm32-wasip1/release");
        let output = root.join("wasm32-wasip1/release");
        fs::create_dir(output.join("customer.rs")).unwrap();
        fs::write(
            output.join("build/example/0123456789abcdef/out/generated.rs"),
            b"pub const GENERATED: bool = true;",
        )
        .unwrap();
        assert!(is_profile(&output));
        assert!(is_build_root(&root));
    }

    #[test]
    fn root_purity_keeps_occupied_tmp_and_uncorroborated_release_names() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = build_root(temp.path(), "empty-tmp", "release");
        fs::create_dir(root.join("tmp")).unwrap();
        fs::create_dir_all(root.join("release-lto/build")).unwrap();
        assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));
        fs::write(root.join("tmp/test-report.txt"), b"preserve evidence").unwrap();
        assert!(build_root_kind(&root).is_none());

        let root = build_root(temp.path(), "uncorroborated", "release");
        fs::create_dir(root.join("release-notes")).unwrap();
        assert!(!is_build_root(&root));
    }

    #[test]
    fn build_root_authority_never_follows_marker_profile_or_triple_symlinks() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for (index, relative) in [
            ".rustc_info.json",
            "wasm32-wasip1",
            "wasm32-wasip1/release",
            "wasm32-wasip1/release/.cargo-build-lock",
            "wasm32-wasip1/release/build/example/0123456789abcdef/fingerprint",
        ]
        .into_iter()
        .enumerate()
        {
            let root = build_root(
                temp.path(),
                &format!("case-{index}"),
                "wasm32-wasip1/release",
            );
            let original = root.join(relative);
            let moved = temp.path().join(format!("witness-{index}"));
            fs::rename(&original, &moved).unwrap();
            symlink(&moved, &original).unwrap();
            assert!(!is_build_root(&root), "{relative}");
        }
        let root = build_root(temp.path(), "physical", "release");
        let alias = temp.path().join("linked-root");
        symlink(&root, &alias).unwrap();
        assert!(!is_build_root(&alias));
    }

    #[test]
    fn build_root_budget_covers_the_complete_listing_and_all_profiles() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        let root = build_root(temp.path(), "bounded", "release");
        assert_eq!(
            super::native::inspect_build_root(&root, 128),
            Some(BuildRootKind::SingleProfile)
        );
        for index in 0..64 {
            fs::create_dir_all(root.join(format!("release-unbuilt-{index}/build"))).unwrap();
        }
        // Each child would fit an independent profile allowance. The whole
        // root must instead finish purity, discovery and evidence together.
        assert!(super::native::inspect_build_root(&root, 128).is_none());
        assert_eq!(build_root_kind(&root), Some(BuildRootKind::SharedProfiles));
        assert!(super::native::inspect_build_root(&root, 0).is_none());
    }

    #[test]
    fn root_purity_and_nested_unit_witnesses_are_renewed_after_inspection() {
        let temp = tempfile::tempdir_in("/tmp").unwrap();
        for change in ["tmp", "fingerprint", "lock", "profile-source"] {
            let root = build_root(temp.path(), change, "release");
            fs::create_dir(root.join("tmp")).unwrap();
            assert!(is_build_root(&root));
            let result =
                super::native::inspect_build_root_before_final_check(&root, || match change {
                    "tmp" => fs::write(root.join("tmp/trace.txt"), b"keep").unwrap(),
                    "fingerprint" => fs::write(
                        root.join("release/build/example/0123456789abcdef/fingerprint/lib-example"),
                        b"",
                    )
                    .unwrap(),
                    "lock" => fs::rename(
                        root.join("release/.cargo-build-lock"),
                        root.join("release/old-lock"),
                    )
                    .unwrap(),
                    "profile-source" => {
                        fs::write(root.join("release/Cargo.toml"), b"[package]").unwrap();
                    }
                    _ => unreachable!(),
                });
            assert!(result.is_none(), "{change}");
            assert!(root.is_dir());
        }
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
            "Package.swift",
            "package.json",
            "customer.rs",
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
