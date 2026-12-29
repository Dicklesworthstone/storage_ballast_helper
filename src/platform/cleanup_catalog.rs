//! Shared cleanup rule model and path-matching engine.

#![allow(missing_docs)]

use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupConfidence {
    Definite,
    Likely,
    Unclear,
    ReportOnly,
    Sacred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckRequirement {
    Required,
    NotRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimCommand {
    RemoveTree,
    RemoveMatchingFiles,
    ThinLocalSnapshots,
    PromptBeforeRemove,
    ReportOnly,
    Refuse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeThreshold {
    pub minimum_age: Duration,
}

impl AgeThreshold {
    pub const NONE: Self = Self {
        minimum_age: Duration::ZERO,
    };

    pub const fn from_hours(hours: u64) -> Self {
        Self {
            minimum_age: Duration::from_secs(hours * 60 * 60),
        }
    }

    pub const fn from_days(days: u64) -> Self {
        Self::from_hours(days * 24)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupRule {
    pub name: &'static str,
    pub path_glob: &'static str,
    pub age_threshold: AgeThreshold,
    pub fd_check: CheckRequirement,
    pub parent_check: CheckRequirement,
    pub sacred_overlaps_check: CheckRequirement,
    pub reclaim_command: ReclaimCommand,
    pub confidence: CleanupConfidence,
}

impl CleanupRule {
    #[must_use]
    pub const fn is_destructive(&self) -> bool {
        matches!(
            self.reclaim_command,
            ReclaimCommand::RemoveTree
                | ReclaimCommand::RemoveMatchingFiles
                | ReclaimCommand::ThinLocalSnapshots
                | ReclaimCommand::PromptBeforeRemove
        )
    }

    #[must_use]
    pub const fn is_path_scanner_candidate(&self) -> bool {
        matches!(
            self.reclaim_command,
            ReclaimCommand::RemoveTree
                | ReclaimCommand::RemoveMatchingFiles
                | ReclaimCommand::PromptBeforeRemove
        )
    }

    #[must_use]
    pub const fn is_report_only(&self) -> bool {
        matches!(self.reclaim_command, ReclaimCommand::ReportOnly)
    }

    #[must_use]
    pub const fn is_scan_visible_candidate(&self) -> bool {
        self.is_path_scanner_candidate() || self.is_report_only()
    }

    #[must_use]
    pub const fn scanner_label(&self) -> &'static str {
        if str_starts_with(self.name, "user-named-trash") {
            "user-named-trash"
        } else if str_starts_with(self.name, "electron-cache-root") {
            "electron-cache"
        } else if str_starts_with(self.name, "electron-code-cache-root") {
            "electron-code-cache"
        } else if str_starts_with(self.name, "electron-gpu-cache-root") {
            "electron-gpu-cache"
        } else if str_starts_with(self.name, "electron-indexed-db-root") {
            "electron-indexed-db"
        } else if str_starts_with(self.name, "electron-vm-bundles-root") {
            "electron-vm-bundles"
        } else if str_starts_with(self.name, "electron-service-worker-cache-root") {
            "electron-service-worker-cache"
        } else {
            self.name
        }
    }
}

#[must_use]
pub fn find_rule<'a>(rules: &'a [CleanupRule], name: &str) -> Option<&'a CleanupRule> {
    rules
        .iter()
        .find(|rule| rule.name == name || rule.scanner_label() == name)
}

// ──────────────────── catalog roots ────────────────────

/// A known-safe cache location the daemon may scan on a pressured device that
/// has no configured `root_path` (W1 catalog roots).
///
/// Each expanded root becomes one opaque candidate unit: sized and dated by a
/// bounded probe, classified with `confidence` as its name evidence, and run
/// through every existing veto and the executor pre-flight like any other
/// candidate. Templates may start with `$HOME` (expanded for every real user
/// home on the device) and may end in a single `*` component, which is
/// resolved one level deep and never recursed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogRoot {
    /// Stable rule name (the candidate's pattern name in scans and events).
    pub name: &'static str,
    /// Path template: `$HOME/...` or absolute, optional trailing `*`.
    pub template: &'static str,
    /// Idle time the whole tree must show before it is a candidate.
    pub min_age: AgeThreshold,
    /// Name-evidence confidence for scoring.
    pub confidence: CleanupConfidence,
}

/// One concrete catalog root on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedCatalogRoot {
    pub path: std::path::PathBuf,
    pub rule: &'static str,
    pub confidence: CleanupConfidence,
    pub min_age: Duration,
}

impl CleanupConfidence {
    /// The name-evidence weight a catalog rule contributes to scoring.
    #[must_use]
    pub const fn as_name_confidence(self) -> f64 {
        match self {
            Self::Definite => 0.95,
            Self::Likely => 0.8,
            Self::Unclear => 0.5,
            Self::ReportOnly | Self::Sacred => 0.0,
        }
    }

    /// Lowercase label for output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Definite => "definite",
            Self::Likely => "likely",
            Self::Unclear => "unclear",
            Self::ReportOnly => "report_only",
            Self::Sacred => "sacred",
        }
    }
}

const fn catalog_root(
    name: &'static str,
    template: &'static str,
    min_age: AgeThreshold,
    confidence: CleanupConfidence,
) -> CatalogRoot {
    CatalogRoot {
        name,
        template,
        min_age,
        confidence,
    }
}

/// Known-safe cache locations, most specific first.
///
/// Specific rules win over the one-level `$HOME/.cache/*` catch-all for the
/// same path. Toolchains (`~/.rustup/toolchains`), project trees and anything
/// not listed here are never derived.
pub const CATALOG_ROOTS: &[CatalogRoot] = &[
    catalog_root(
        "catalog-pip-cache",
        "$HOME/.cache/pip",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-go-build-cache",
        "$HOME/.cache/go-build",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-cargo-registry-cache",
        "$HOME/.cargo/registry/cache",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-cargo-registry-src",
        "$HOME/.cargo/registry/src",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-cargo-git-checkouts",
        "$HOME/.cargo/git/checkouts",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-npm-cacache",
        "$HOME/.npm/_cacache",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-yarn-cache",
        "$HOME/.cache/yarn",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-pnpm-store",
        "$HOME/.local/share/pnpm/store",
        AgeThreshold::from_days(7),
        CleanupConfidence::Unclear,
    ),
    catalog_root(
        "catalog-user-trash",
        "$HOME/.local/share/Trash/files",
        AgeThreshold::from_days(3),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-homebrew-cache",
        "$HOME/Library/Caches/Homebrew",
        AgeThreshold::from_days(7),
        CleanupConfidence::Likely,
    ),
    catalog_root(
        "catalog-user-cache-entry",
        "$HOME/.cache/*",
        AgeThreshold::from_days(14),
        CleanupConfidence::Unclear,
    ),
    catalog_root(
        "catalog-user-library-cache-entry",
        "$HOME/Library/Caches/*",
        AgeThreshold::from_days(7),
        CleanupConfidence::Unclear,
    ),
    catalog_root(
        "catalog-var-tmp-entry",
        "/var/tmp/*",
        AgeThreshold::from_days(7),
        CleanupConfidence::Unclear,
    ),
    catalog_root(
        "catalog-apt-archive-entry",
        "/var/cache/apt/archives/*",
        AgeThreshold::from_days(7),
        CleanupConfidence::Unclear,
    ),
];

/// Real user homes to expand `$HOME` templates for.
///
/// The daemon's own home plus, on Unix, every `/etc/passwd` account with
/// UID >= 1000 whose home directory exists. Homes the process cannot read
/// simply expand to nothing. One that is `left_out` is not even looked at.
#[must_use]
pub fn user_homes(
    current_home: &Path,
    left_out: impl Fn(&Path) -> bool,
) -> Vec<std::path::PathBuf> {
    let mut homes = vec![current_home.to_path_buf()];
    #[cfg(unix)]
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() < 6 {
                continue;
            }
            let Ok(uid) = fields[2].parse::<u32>() else {
                continue;
            };
            if uid < 1000 || uid == 65534 {
                continue;
            }
            let home = std::path::PathBuf::from(fields[5]);
            if !homes.contains(&home) {
                homes.push(home);
            }
        }
    }
    homes.retain(|home| home != Path::new("/") && !left_out(home) && home.is_dir());
    homes
}

/// Whether a `*` child is the private `/var/tmp` systemd gave a service
/// (`PrivateTmp=`).
///
/// A service that writes nothing there leaves it empty, untouched since the
/// service started and open in no process, so nothing later can tell it from
/// an abandoned directory. Deleting it takes the running service's `/var/tmp`
/// away. systemd's own temp cleanup leaves these alone too, and clears the
/// ones an earlier boot left behind.
fn is_service_private_tmp(name: &std::ffi::OsStr) -> bool {
    name.as_encoded_bytes().starts_with(b"systemd-private-")
}

/// Expand every template for every home into existing directories.
///
/// A template's trailing `*` is resolved one level (directories only, and
/// never a service's private temp directory); a path already produced by an
/// earlier (more specific) rule is not produced again by a later one. A path
/// that is `left_out` is not even looked at.
#[must_use]
pub fn expand_catalog_roots(
    roots: &[CatalogRoot],
    homes: &[std::path::PathBuf],
    left_out: impl Fn(&Path) -> bool,
) -> Vec<ExpandedCatalogRoot> {
    expand(roots, homes, left_out, None)
}

/// The catalog root that the directory `path` is, if it is one.
///
/// It looks only at directories of that name, not at every cache of every
/// home. `path` must be canonical.
#[must_use]
pub fn catalog_root_at(
    roots: &[CatalogRoot],
    homes: &[std::path::PathBuf],
    left_out: impl Fn(&Path) -> bool,
    path: &Path,
) -> Option<ExpandedCatalogRoot> {
    let name = path.file_name()?;
    expand(roots, homes, left_out, Some(name))
        .into_iter()
        .find(|root| root.path.canonicalize().is_ok_and(|real| real == path))
}

/// [`expand_catalog_roots`], or only the directories that are called `only`.
fn expand(
    roots: &[CatalogRoot],
    homes: &[std::path::PathBuf],
    left_out: impl Fn(&Path) -> bool,
    only: Option<&std::ffi::OsStr>,
) -> Vec<ExpandedCatalogRoot> {
    let mut expanded: Vec<ExpandedCatalogRoot> = Vec::new();
    let mut push = |path: std::path::PathBuf, root: &CatalogRoot, follow: bool| {
        // A question to a path that is left out may never be answered.
        if left_out(&path) {
            return;
        }
        let is_dir = if follow {
            path.is_dir()
        } else {
            std::fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir())
        };
        if is_dir && !expanded.iter().any(|seen| seen.path == path) {
            expanded.push(ExpandedCatalogRoot {
                path,
                rule: root.name,
                confidence: root.confidence,
                min_age: root.min_age.minimum_age,
            });
        }
    };
    for root in roots {
        let bases: Vec<std::path::PathBuf> = root.template.strip_prefix("$HOME/").map_or_else(
            || vec![std::path::PathBuf::from(root.template)],
            |rest| homes.iter().map(|home| home.join(rest)).collect(),
        );
        for base in bases {
            if base.file_name().is_some_and(|name| name == "*") {
                let Some(parent) = base.parent() else {
                    continue;
                };
                if let Some(name) = only {
                    if !is_service_private_tmp(name) {
                        push(parent.join(name), root, false);
                    }
                    continue;
                }
                if left_out(parent) {
                    continue;
                }
                let Ok(entries) = std::fs::read_dir(parent) else {
                    continue;
                };
                let mut children: Vec<std::path::PathBuf> = entries
                    .filter_map(Result::ok)
                    .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
                    .filter(|entry| !is_service_private_tmp(&entry.file_name()))
                    .map(|entry| entry.path())
                    .collect();
                children.sort();
                for child in children {
                    push(child, root, false);
                }
            } else if only.is_none_or(|name| base.file_name() == Some(name)) {
                push(base, root, true);
            }
        }
    }
    expanded
}

/// Catalog roots that live on the device `mount_device` (as reported by
/// `stat` for the mount point), so a scan for a pressured mount never
/// touches another volume.
#[must_use]
pub fn catalog_roots_for_mount(
    roots: &[CatalogRoot],
    homes: &[std::path::PathBuf],
    left_out: impl Fn(&Path) -> bool,
    mount_device: u64,
) -> Vec<ExpandedCatalogRoot> {
    expand_catalog_roots(roots, homes, left_out)
        .into_iter()
        .filter(|root| device_of(&root.path) == Some(mount_device))
        .collect()
}

/// Whether a mount shows that a file was read, through its access time.
///
/// `noatime` mounts keep none. macOS moves one only for the first read after a
/// write, so a cache that is read every day looks unread there as well.
#[must_use]
pub fn mount_records_reads(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        use nix::sys::statvfs::{FsFlags, statvfs};
        statvfs(path).is_ok_and(|stats| !stats.flags().contains(FsFlags::ST_NOATIME))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

/// Device id of a path, for same-volume checks.
#[must_use]
pub fn device_of(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).ok().map(|meta| meta.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[must_use]
pub fn match_rule(path: &Path, rules: &'static [CleanupRule]) -> Option<&'static CleanupRule> {
    match_filtered_rule(path, rules, None, |_| true)
}

#[must_use]
pub fn match_rule_with_home(
    path: &Path,
    rules: &'static [CleanupRule],
    home: &Path,
) -> Option<&'static CleanupRule> {
    match_filtered_rule(path, rules, Some(home), |_| true)
}

#[must_use]
pub fn match_path_scanner_rule(
    path: &Path,
    rules: &'static [CleanupRule],
) -> Option<&'static CleanupRule> {
    match_filtered_rule(path, rules, None, CleanupRule::is_path_scanner_candidate)
}

#[must_use]
pub fn match_path_scanner_rule_with_home(
    path: &Path,
    rules: &'static [CleanupRule],
    home: &Path,
) -> Option<&'static CleanupRule> {
    match_filtered_rule(
        path,
        rules,
        Some(home),
        CleanupRule::is_path_scanner_candidate,
    )
}

#[must_use]
pub fn match_scan_visible_rule(
    path: &Path,
    rules: &'static [CleanupRule],
) -> Option<&'static CleanupRule> {
    match_filtered_rule(path, rules, None, CleanupRule::is_scan_visible_candidate)
}

#[must_use]
pub fn match_scan_visible_rule_with_home(
    path: &Path,
    rules: &'static [CleanupRule],
    home: &Path,
) -> Option<&'static CleanupRule> {
    match_filtered_rule(
        path,
        rules,
        Some(home),
        CleanupRule::is_scan_visible_candidate,
    )
}

fn match_filtered_rule(
    path: &Path,
    rules: &'static [CleanupRule],
    home: Option<&Path>,
    eligible: impl Fn(&CleanupRule) -> bool,
) -> Option<&'static CleanupRule> {
    if rules.is_empty() {
        return None;
    }
    let globs = rules
        .iter()
        .filter(|rule| eligible(rule))
        .map(|rule| (rule.path_glob, rule));
    first_matching_glob(path, home, globs)
}

#[must_use]
pub fn path_matches_glob(path: &Path, path_glob: &str) -> bool {
    first_matching_glob(path, None, [(path_glob, ())]).is_some()
}

#[must_use]
pub fn path_matches_glob_with_home(path: &Path, path_glob: &str, home: &Path) -> bool {
    first_matching_glob(path, Some(home), [(path_glob, ())]).is_some()
}

// Preserve catalog order across both spellings of /tmp. Prepare paths once per
// directory, and skip home lookup entirely for catalogs of absolute globs.
fn first_matching_glob<'a, T>(
    path: &Path,
    home: Option<&Path>,
    globs: impl IntoIterator<Item = (&'a str, T)>,
) -> Option<T> {
    let path = normalize_path_text(path);
    let alias = (path == "/tmp" || path.starts_with("/tmp/")).then(|| format!("/private{path}"));
    let paths = [Some(path.as_ref()), alias.as_deref()];
    let mut home_paths = None;
    for (glob, value) in globs {
        let (pattern, candidates) = glob.strip_prefix("~/").map_or((glob, paths), |pattern| {
            let relative = home_paths.get_or_insert_with(|| home_relative_paths(paths, home));
            (pattern, *relative)
        });
        if candidates
            .into_iter()
            .flatten()
            .any(|p| glob_match(pattern, p))
        {
            return Some(value);
        }
    }
    None
}

fn normalize_path_text(path: &Path) -> Cow<'_, str> {
    let mut text = path.to_string_lossy();
    if text.contains('\\') || text.contains("//") {
        let mut normalized = String::with_capacity(text.len());
        for ch in text.chars() {
            if matches!(ch, '/' | '\\') {
                if !normalized.ends_with('/') {
                    normalized.push('/');
                }
            } else {
                normalized.push(ch.to_ascii_lowercase());
            }
        }
        return Cow::Owned(normalized);
    }
    if text.as_bytes().iter().any(u8::is_ascii_uppercase) {
        text.to_mut().make_ascii_lowercase();
    }
    text
}

fn home_relative_paths<'a>(
    paths: [Option<&'a str>; 2],
    explicit_home: Option<&Path>,
) -> [Option<&'a str>; 2] {
    let explicit = explicit_home.map(normalize_path_text);
    let mut environment = None;
    paths.map(|path| {
        let path = path?;
        if let Some(home) = explicit.as_deref()
            && let Some(relative) = strip_home_prefix(path, home)
        {
            return Some(relative);
        }

        let current_home = environment.get_or_insert_with(|| {
            std::env::var_os("HOME").map(|home| {
                let mut home = home.to_string_lossy().replace('\\', "/");
                home.make_ascii_lowercase();
                home
            })
        });
        if let Some(home) = current_home.as_deref()
            && let Some(relative) = strip_home_prefix(path, home)
        {
            return Some(relative);
        }

        let relative = path
            .strip_prefix("/users/")
            .or_else(|| path.strip_prefix("/home/"))?;
        relative.split_once('/').map(|(_, rest)| rest)
    })
}

fn strip_home_prefix<'a>(path_text: &'a str, home: &str) -> Option<&'a str> {
    if path_text == home {
        return Some("");
    }
    path_text.strip_prefix(home)?.strip_prefix('/')
}

// Paths are normalized once. Fold ASCII and collapse separators in the glob
// as we consume it so even mixed-case catalog entries need no scratch String.
fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_bytes(pattern.as_bytes(), text.as_bytes())
}

fn glob_match_bytes(pattern: &[u8], text: &[u8]) -> bool {
    let mut pattern_index = 0;
    let mut text_index = 0;

    while pattern_index < pattern.len() {
        match pattern[pattern_index] {
            b'/' | b'\\' => {
                if text.get(text_index) != Some(&b'/') {
                    return false;
                }
                while matches!(pattern.get(pattern_index), Some(b'/' | b'\\')) {
                    pattern_index += 1;
                }
                text_index += 1;
            }
            b'*' => {
                while pattern.get(pattern_index + 1) == Some(&b'*') {
                    pattern_index += 1;
                }
                let rest = &pattern[pattern_index + 1..];
                let slash_offset = text[text_index..]
                    .iter()
                    .position(|byte| *byte == b'/')
                    .unwrap_or(text.len() - text_index);
                for offset in 0..=slash_offset {
                    if glob_match_bytes(rest, &text[text_index + offset..]) {
                        return true;
                    }
                }
                return false;
            }
            b'?' => {
                if text.get(text_index).is_none_or(|byte| *byte == b'/') {
                    return false;
                }
                pattern_index += 1;
                text_index += 1;
            }
            b'[' => {
                let Some(class_end) = pattern[pattern_index + 1..]
                    .iter()
                    .position(|byte| *byte == b']')
                    .map(|offset| pattern_index + 1 + offset)
                else {
                    if text.get(text_index) != Some(&b'[') {
                        return false;
                    }
                    pattern_index += 1;
                    text_index += 1;
                    continue;
                };
                let Some(text_byte) = text.get(text_index) else {
                    return false;
                };
                if *text_byte == b'/'
                    || !pattern[pattern_index + 1..class_end]
                        .iter()
                        .any(|byte| byte.to_ascii_lowercase() == *text_byte)
                {
                    return false;
                }
                pattern_index = class_end + 1;
                text_index += 1;
            }
            expected => {
                if text.get(text_index) != Some(&expected.to_ascii_lowercase()) {
                    return false;
                }
                pattern_index += 1;
                text_index += 1;
            }
        }
    }

    text_index == text.len()
}

const fn str_starts_with(text: &str, prefix: &str) -> bool {
    let text = text.as_bytes();
    let prefix = prefix.as_bytes();
    if prefix.len() > text.len() {
        return false;
    }
    let mut index = 0;
    while index < prefix.len() {
        if text[index] != prefix[index] {
            return false;
        }
        index += 1;
    }
    true
}

#[cfg(test)]
mod catalog_root_tests {
    use super::{
        AgeThreshold, CATALOG_ROOTS, CatalogRoot, CleanupConfidence, catalog_root_at,
        catalog_roots_for_mount, device_of, expand_catalog_roots, mount_records_reads, user_homes,
    };
    use std::fs;
    use std::path::Path;

    fn fixture_home() -> tempfile::TempDir {
        let home = tempfile::tempdir().unwrap();
        for rel in [
            ".cache/pip",
            ".cache/go-build",
            ".cache/somethingelse",
            ".cargo/registry/cache",
            ".cargo/registry/src",
            ".npm/_cacache",
            ".rustup/toolchains/stable",
            "projects/foo/src",
        ] {
            fs::create_dir_all(home.path().join(rel)).unwrap();
        }
        fs::write(home.path().join("projects/foo/Cargo.toml"), "[package]").unwrap();
        fs::write(home.path().join(".cache/loose-file"), b"x").unwrap();
        home
    }

    #[test]
    fn expansion_returns_only_existing_catalog_dirs_and_never_projects_or_toolchains() {
        let home = fixture_home();
        let roots = expand_catalog_roots(CATALOG_ROOTS, &[home.path().to_path_buf()], |_| false);
        let paths: Vec<&Path> = roots.iter().map(|r| r.path.as_path()).collect();

        for expected in [
            ".cache/pip",
            ".cache/go-build",
            ".cargo/registry/cache",
            ".cargo/registry/src",
            ".npm/_cacache",
            ".cache/somethingelse",
        ] {
            assert!(
                paths.contains(&home.path().join(expected).as_path()),
                "missing {expected} in {paths:?}"
            );
        }
        for forbidden in [
            "projects",
            "projects/foo",
            ".rustup",
            ".rustup/toolchains",
            ".rustup/toolchains/stable",
            ".cache/loose-file",
            ".cargo/git/checkouts",
        ] {
            assert!(
                !paths.contains(&home.path().join(forbidden).as_path()),
                "{forbidden} must not be derived: {paths:?}"
            );
        }

        // Specific rules win over the `.cache/*` catch-all for the same path.
        let pip = roots
            .iter()
            .find(|r| r.path == home.path().join(".cache/pip"))
            .unwrap();
        assert_eq!(pip.rule, "catalog-pip-cache");
        assert_eq!(pip.confidence, CleanupConfidence::Likely);
        let other = roots
            .iter()
            .find(|r| r.path == home.path().join(".cache/somethingelse"))
            .unwrap();
        assert_eq!(other.rule, "catalog-user-cache-entry");
        assert_eq!(other.confidence, CleanupConfidence::Unclear);
        assert_eq!(
            other.min_age,
            AgeThreshold::from_days(14).minimum_age,
            "catch-all entries need two weeks of idleness"
        );
        // Only the fixture home is stable: absolute templates such as
        // `/var/tmp/*` expand over live system directories that other tests
        // (and other processes) create and delete concurrently, so a child
        // can vanish between expansion and this check.
        assert!(
            roots
                .iter()
                .filter(|r| r.path.starts_with(home.path()))
                .all(|r| r.path.is_dir()),
            "only existing directories are roots"
        );
    }

    #[test]
    fn expansion_covers_every_home_and_the_glob_stays_one_level_deep() {
        let a = fixture_home();
        let b = tempfile::tempdir().unwrap();
        fs::create_dir_all(b.path().join(".cache/deep/deeper")).unwrap();
        let homes = vec![a.path().to_path_buf(), b.path().to_path_buf()];
        let roots = expand_catalog_roots(CATALOG_ROOTS, &homes, |_| false);
        assert!(roots.iter().any(|r| r.path == a.path().join(".cache/pip")));
        assert!(roots.iter().any(|r| r.path == b.path().join(".cache/deep")));
        assert!(
            !roots
                .iter()
                .any(|r| r.path == b.path().join(".cache/deep/deeper")),
            "a trailing * resolves one level only"
        );
        // Paths are unique across rules and homes.
        let mut seen = std::collections::HashSet::new();
        assert!(roots.iter().all(|r| seen.insert(r.path.clone())));
    }

    /// On trj the `/var/tmp/*` rule listed twelve of these, ten of them the
    /// `/var/tmp` of services that were running.
    #[test]
    fn a_services_private_temp_directory_is_never_a_cleanup_root() {
        let home = tempfile::tempdir().unwrap();
        let service = "systemd-private-2f1c9a-redis-server.service-Xy12Ab";
        for name in [service, "systemd-build", "old-job"] {
            fs::create_dir_all(home.path().join("tmp").join(name).join("tmp")).unwrap();
        }
        let rule = CATALOG_ROOTS
            .iter()
            .find(|root| root.name == "catalog-var-tmp-entry")
            .unwrap();
        assert_eq!(rule.template, "/var/tmp/*");
        let rule = CatalogRoot {
            template: "$HOME/tmp/*",
            ..*rule
        };
        let roots = expand_catalog_roots(&[rule], &[home.path().to_path_buf()], |_| false);
        let names: Vec<_> = roots
            .iter()
            .filter_map(|root| root.path.file_name())
            .collect();
        assert_eq!(names, ["old-job", "systemd-build"]);
    }

    /// `explain --why-not` asks for one directory: it must get the rule that
    /// the search in all the homes gives, and none for a directory inside.
    #[test]
    fn one_directory_has_the_catalog_root_that_the_whole_search_finds() {
        let home = fixture_home();
        let homes = [home.path().canonicalize().unwrap()];
        let found: Vec<_> = expand_catalog_roots(CATALOG_ROOTS, &homes, |_| false)
            .into_iter()
            .filter(|root| root.path.starts_with(&homes[0]))
            .collect();
        assert!(!found.is_empty());
        let at = |path: &Path| catalog_root_at(CATALOG_ROOTS, &homes, |_| false, path);
        for root in found {
            let inside = root.path.join("inside");
            fs::create_dir_all(&inside).unwrap();
            let path = root.path.clone();
            assert_eq!(at(&path), Some(root));
            assert_eq!(at(&inside), None);
        }
        assert_eq!(at(Path::new("/")), None);

        // The search in all the homes takes no link in a cache folder, so the
        // folder that one leads to is no cache.
        #[cfg(unix)]
        {
            let linked = homes[0].join("projects/linked");
            fs::create_dir(&linked).unwrap();
            std::os::unix::fs::symlink(&linked, homes[0].join(".cache/linked")).unwrap();
            assert_eq!(at(&linked), None);
        }
    }

    /// A `.cache` on a dead server hung every search. Whoever leaves a path out
    /// must be asked about it before the disk is.
    #[test]
    fn a_catalog_path_that_is_left_out_is_not_searched() {
        let home = fixture_home();
        let homes = [home.path().canonicalize().unwrap()];
        let pip = homes[0].join(".cache/pip");
        let asked = std::cell::RefCell::new(Vec::new());
        for (dead, others_stay) in [(".cache", false), (".cache/pip", true)] {
            let dead = homes[0].join(dead);
            let left_out = |path: &Path| {
                asked.borrow_mut().push(path.to_path_buf());
                path.starts_with(&dead)
            };
            let found = expand_catalog_roots(CATALOG_ROOTS, &homes, left_out);
            assert!(!found.iter().any(|root| root.path.starts_with(&dead)));
            let other = homes[0].join(".cache/go-build");
            assert_eq!(found.iter().any(|root| root.path == other), others_stay);
            assert_eq!(catalog_root_at(CATALOG_ROOTS, &homes, left_out, &pip), None);
        }
        // Reading a folder on that disk would hang already.
        assert!(asked.borrow().contains(&homes[0].join(".cache")));
    }

    #[test]
    fn mount_filter_keeps_only_roots_on_that_device() {
        let home = fixture_home();
        let device = device_of(home.path()).expect("device id");
        let homes = [home.path().to_path_buf()];
        let on = |device| catalog_roots_for_mount(CATALOG_ROOTS, &homes, |_| false, device);
        assert!(
            !on(device).is_empty(),
            "fixture roots live on the home's device"
        );
        let other = on(device.wrapping_add(1));
        assert!(
            other.is_empty(),
            "roots on another device are never derived"
        );
    }

    #[test]
    fn user_homes_includes_the_current_home_and_only_existing_dirs() {
        let home = tempfile::tempdir().unwrap();
        let homes = user_homes(home.path(), |_| false);
        assert_eq!(
            homes.first().map(std::path::PathBuf::as_path),
            Some(home.path())
        );
        assert!(homes.iter().all(|h| h.is_dir()));
        assert!(!homes.iter().any(|h| h == Path::new("/")));
        assert!(
            user_homes(Path::new("/nonexistent-home-xyz"), |_| false)
                .iter()
                .all(|h| h.is_dir())
        );
        let without = user_homes(home.path(), |asked| asked == home.path());
        assert_eq!(without, homes[1..]);
    }

    #[test]
    fn catalog_templates_are_well_formed() {
        for root in CATALOG_ROOTS {
            assert!(
                root.template.starts_with("$HOME/") || root.template.starts_with('/'),
                "{}",
                root.template
            );
            let star_components = root.template.matches('*').count();
            assert!(star_components <= 1, "{}", root.template);
            if star_components == 1 {
                assert!(root.template.ends_with("/*"), "{}", root.template);
            }
            assert!(
                !root.template.contains("rustup"),
                "toolchains are never roots"
            );
            assert!(
                !root.template.contains("projects"),
                "project trees are never roots"
            );
            assert!(root.min_age.minimum_age >= AgeThreshold::from_days(3).minimum_age);
        }
        let _: &CatalogRoot = &CATALOG_ROOTS[0];
        assert!((CleanupConfidence::Likely.as_name_confidence() - 0.8).abs() < f64::EPSILON);
    }

    #[cfg(unix)]
    #[test]
    fn a_mount_records_reads_exactly_when_one_moves_an_old_access_time() {
        use std::time::SystemTime;

        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("model.bin");
        std::fs::write(&file, b"weights").unwrap();
        let days_ago = |days: u64| {
            filetime::FileTime::from(SystemTime::now() - AgeThreshold::from_days(days).minimum_age)
        };
        // Read once after it was written, as any cache in use has been.
        filetime::set_file_times(&file, days_ago(40), days_ago(60)).unwrap();
        std::fs::read(&file).unwrap();
        let accessed = std::fs::metadata(&file).unwrap().accessed().unwrap();
        assert_eq!(
            mount_records_reads(directory.path()),
            accessed.elapsed().unwrap() < AgeThreshold::from_days(1).minimum_age,
            "last read is given as {accessed:?}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{CleanupRule, ReclaimCommand, path_matches_glob, path_matches_glob_with_home};
    use std::path::Path;

    const REMOVE: CleanupRule = CleanupRule {
        name: "remove",
        path_glob: "/tmp/*",
        age_threshold: super::AgeThreshold::NONE,
        fd_check: super::CheckRequirement::Required,
        parent_check: super::CheckRequirement::Required,
        sacred_overlaps_check: super::CheckRequirement::Required,
        reclaim_command: ReclaimCommand::RemoveTree,
        confidence: super::CleanupConfidence::Likely,
    };

    #[test]
    fn catalog_order_and_command_filters_apply_across_path_aliases() {
        const RULES: &[CleanupRule] = &[
            CleanupRule {
                path_glob: "~/Cache/*",
                reclaim_command: ReclaimCommand::Refuse,
                ..REMOVE
            },
            CleanupRule {
                path_glob: "~/Cache/*",
                reclaim_command: ReclaimCommand::ReportOnly,
                ..REMOVE
            },
            CleanupRule {
                path_glob: "/private/tmp/agent/cache/*",
                ..REMOVE
            },
            CleanupRule {
                path_glob: "/tmp/agent/cache/*",
                ..REMOVE
            },
            CleanupRule {
                path_glob: "~/Cache/*",
                ..REMOVE
            },
        ];

        let path = Path::new("/Users/agent/cache/build");
        assert_eq!(super::match_rule(path, RULES), Some(&RULES[0]));
        assert_eq!(super::match_scan_visible_rule(path, RULES), Some(&RULES[1]));
        assert_eq!(super::match_path_scanner_rule(path, RULES), Some(&RULES[4]));

        let path = Path::new(r"/TMP\\agent//Cache/build");
        let home = Path::new(r"/PRIVATE//tmp\agent");
        assert_eq!(
            super::match_rule_with_home(path, RULES, home),
            Some(&RULES[0])
        );
        assert_eq!(
            super::match_scan_visible_rule_with_home(path, RULES, home),
            Some(&RULES[1])
        );
        assert_eq!(
            super::match_path_scanner_rule_with_home(path, RULES, home),
            Some(&RULES[2])
        );
    }

    #[test]
    fn mixed_globs_fold_ascii_and_separators_but_preserve_byte_wildcards() {
        let pattern = r"/dAta\/TMP///[Ab]?**\FILE[";
        assert!(path_matches_glob(Path::new("/data/tmp/aBc/file["), pattern));
        assert!(!path_matches_glob(Path::new("/data/tmp/a/file["), pattern));
        assert!(!path_matches_glob(
            Path::new("/data/tmp/ab/c/file["),
            pattern
        ));
        assert!(!path_matches_glob(Path::new("/data/É"), "/DATA/é"));
        assert!(path_matches_glob(Path::new("/data/É"), "/DATA/??"));
        assert!(!path_matches_glob(Path::new("/data/É"), "/DATA/?"));
    }

    #[test]
    fn aliases_respect_direction_and_home_component_boundaries() {
        assert!(path_matches_glob(Path::new("/tmp"), "/private/tmp"));
        assert!(!path_matches_glob(Path::new("/private/tmp/x"), "/tmp/*"));
        assert!(!path_matches_glob(Path::new("/tmp2/x"), "/private/tmp2/*"));
        let home = Path::new("/home/operator/nested");
        assert!(path_matches_glob_with_home(home, "~/", home));
        let file = home.join("cache");
        assert!(path_matches_glob_with_home(&file, "~/cache", home));
        assert!(!path_matches_glob_with_home(&file, "~/nested/cache", home));
        assert!(!path_matches_glob_with_home(
            Path::new("/home/operator/nested2/cache"),
            "~/cache",
            home,
        ));
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_paths_keep_lossy_matching_for_absolute_and_home_rules() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let path = Path::new(OsStr::from_bytes(b"/tmp/agent-\xff/Cache/\xfe"));
        let home = Path::new(OsStr::from_bytes(b"/private/tmp/agent-\xff"));
        assert!(path_matches_glob(
            path,
            "/private/tmp/agent-\u{fffd}/cache/*"
        ));
        assert!(path_matches_glob_with_home(path, "~/cache/???", home));
        assert!(!path_matches_glob_with_home(path, "~/cache/?", home));
    }

    #[test]
    fn home_globs_match_users_and_home_roots_without_current_home() {
        assert!(path_matches_glob(
            Path::new("/Users/operator/Library/Developer/Xcode/DerivedData/app-abc"),
            "~/Library/Developer/Xcode/DerivedData/*",
        ));
        assert!(path_matches_glob(
            Path::new("/home/operator/.Trash/session"),
            "~/.Trash/*",
        ));
    }

    #[test]
    fn segment_wildcards_do_not_cross_path_separators() {
        assert!(path_matches_glob(
            Path::new("/Users/operator/Library/Logs/sbh.log"),
            "~/Library/Logs/*",
        ));
        assert!(!path_matches_glob(
            Path::new("/Users/operator/Library/Logs/sbh/nested.log"),
            "~/Library/Logs/*",
        ));
    }

    #[test]
    fn tmp_aliases_match_private_tmp_rules() {
        assert!(path_matches_glob(
            Path::new("/tmp/agent-trash-20260507"),
            "/private/tmp/*-trash-*",
        ));
        assert!(path_matches_glob(
            Path::new("/private/tmp/agent-target"),
            "/private/tmp/*-target",
        ));
    }

    #[test]
    fn bracket_classes_cover_dash_and_underscore_buildroots() {
        assert!(path_matches_glob(
            Path::new("/Users/operator/release-work/tool-buildroot"),
            "~/release-work/*[-_]buildroot",
        ));
        assert!(path_matches_glob(
            Path::new("/Users/operator/release-work/tool_buildroot"),
            "~/release-work/*[-_]buildroot",
        ));
        assert!(!path_matches_glob(
            Path::new("/Users/operator/projects/tool_buildroot"),
            "~/release-work/*[-_]buildroot",
        ));
    }

    #[test]
    fn explicit_home_globs_match_temp_home_fixtures() {
        let home = Path::new("/tmp/sbh-fixture/Users/operator");
        assert!(path_matches_glob_with_home(
            Path::new("/tmp/sbh-fixture/Users/operator/Library/Logs/sbh.log"),
            "~/Library/Logs/*",
            home,
        ));
        assert!(!path_matches_glob(
            Path::new("/tmp/sbh-fixture/Users/operator/Library/Logs/sbh.log"),
            "~/Library/Logs/*",
        ));
    }

    #[test]
    fn cleanup_rules_distinguish_path_scanner_commands() {
        let remove = REMOVE;
        let report = CleanupRule {
            reclaim_command: ReclaimCommand::ReportOnly,
            ..remove
        };

        assert!(remove.is_path_scanner_candidate());
        assert!(remove.is_scan_visible_candidate());
        assert!(!report.is_path_scanner_candidate());
        assert!(report.is_report_only());
        assert!(report.is_scan_visible_candidate());
    }
}
