//! Project protection: `.sbh-protect` marker files and config-level glob patterns.
//!
//! Two modes of operation:
//! - **Full mode** (with config): reads `scanner.protected_paths` from config AND discovers
//!   `.sbh-protect` marker files during walker traversal.
//! - **Marker-only mode** (without config): only discovers `.sbh-protect` marker files.
//!   Used by emergency recovery mode which operates without a config file.

#![allow(missing_docs)]

use std::collections::HashMap;
use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::core::errors::{Result, SbhError};
use crate::platform::pal::detect_platform;
use crate::platform::types::{SacredPath, SacredPathKind, SacredPathSource};
use crate::scanner::walker::other_disks_to_skip;

/// Filename placed in directories to protect them from sbh cleanup.
pub const MARKER_FILENAME: &str = ".sbh-protect";
/// A receipt's name protects it even in a general-purpose private directory.
pub(crate) const EMERGENCY_RECEIPT_SUFFIX: &str = ".sbh-emergency.jsonl";
pub const DEFAULT_STOWAWAY_SCAN_DEPTH: usize = 3;

/// Shared source evidence for a directory entry. Manifests protect regardless
/// of entry type; source extensions protect regular files only. Structural
/// Cargo proofs and final deletion checks must apply the same source policy.
pub(crate) fn is_source_entry(name: &str, is_regular_file: bool) -> bool {
    const MANIFEST_FILES: &[&str] = &[
        "Cargo.toml",
        "Package.swift",
        "package.json",
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "Gemfile",
        "Pipfile",
        "requirements.txt",
        "tsconfig.json",
        "deno.json",
        "mix.exs",
        "Project.toml",
    ];
    // Include the ESM/CommonJS variants: source containing only .mjs files
    // previously passed the final source veto (bd-8nol).
    const SOURCE_EXTS: &[&str] = &[
        "rs", "py", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "go", "java", "kt", "rb",
        "ex", "exs", "ml", "hs", "cpp", "cc", "c", "h", "hpp", "swift", "scala", "clj", "cljs",
        "lua", "jl", "lean",
    ];

    MANIFEST_FILES
        .iter()
        .any(|marker| name.eq_ignore_ascii_case(marker))
        || (is_regular_file
            && Path::new(name)
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    SOURCE_EXTS
                        .iter()
                        .any(|source| extension.eq_ignore_ascii_case(source))
                }))
}

/// Whether `path` has the name of the folder that Next.js builds into.
pub(crate) fn is_next_build(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == ".next")
}

/// Whether `path` has the name of a folder from which the programs of its
/// project load files while they run (bd-7ou5).
pub(crate) fn is_loaded_by_its_project(path: &Path) -> bool {
    let name = path.file_name().and_then(std::ffi::OsStr::to_str);
    is_next_build(path) || matches!(name, Some("node_modules" | "dist" | "build"))
}

/// Whether the entry `name` of `folder` is one that `next build` writes itself,
/// so no sign of source, though [`is_source_entry`] says so (bd-huis).
///
/// Every finished `.next` has two: `required-server-files.js`, and a
/// `package.json` that says `{"type": "commonjs"}` and nothing else. A manifest
/// that says more was written by somebody.
pub(crate) fn is_written_by_next_build(folder: &Path, name: &str) -> bool {
    is_next_build(folder)
        && match name {
            "required-server-files.js" => true,
            "package.json" => says_only_commonjs(&folder.join(name)),
            _ => false,
        }
}

fn says_only_commonjs(manifest: &Path) -> bool {
    const LONGEST: u64 = 64;
    manifest
        .symlink_metadata()
        .is_ok_and(|meta| meta.is_file() && meta.len() <= LONGEST)
        && fs::read(manifest)
            .ok()
            .and_then(|text| serde_json::from_slice::<serde_json::Value>(&text).ok())
            .is_some_and(|value| value == serde_json::json!({"type": "commonjs"}))
}

/// Whether `dir` itself, not a folder in it, holds a document or a patch: a
/// report, notes, a diff. Not part of [`is_source_entry`], because build output
/// has such files too (pytest writes a `README.md` into its cache).
pub(crate) fn holds_document(dir: &Path) -> bool {
    const DOCUMENT_EXTS: &[&str] = &[
        "md", "rst", "org", "tex", "ipynb", "docx", "pdf", "patch", "diff",
    ];
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            Path::new(&entry.file_name())
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    DOCUMENT_EXTS
                        .iter()
                        .any(|document| extension.eq_ignore_ascii_case(document))
                })
                && entry.file_type().is_ok_and(|kind| kind.is_file())
        })
    })
}

pub(crate) fn is_emergency_receipt_name(name: &std::ffi::OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    if bytes.ends_with(EMERGENCY_RECEIPT_SUFFIX.as_bytes()) {
        return true;
    }
    // The original writer emitted <UTC with nine fractional digits>-<pid>-<seq>.jsonl.
    // Check only plausible JSONL names on this per-directory-entry hot path.
    let Some(stem) = bytes.strip_suffix(b".jsonl") else {
        return false;
    };
    let mut parts = stem.split(|&byte| byte == b'-');
    let (Some(time), Some(pid), Some(seq), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let digits = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    time.len() == 26
        && time[8] == b'T'
        && time[15] == b'.'
        && time[25] == b'Z'
        && digits(&time[..8])
        && digits(&time[9..15])
        && digits(&time[16..25])
        && digits(pid)
        && digits(seq)
        && pid.first() != Some(&b'0')
        && (seq.len() == 1 || seq.first() != Some(&b'0'))
        && std::str::from_utf8(pid).is_ok_and(|pid| pid.parse::<u32>().is_ok())
        && std::str::from_utf8(seq).is_ok_and(|seq| seq.parse::<u64>().is_ok())
        && std::str::from_utf8(time).is_ok_and(|time| {
            chrono::NaiveDateTime::parse_from_str(time, "%Y%m%dT%H%M%S%.9fZ").is_ok()
        })
}

/// Whether a path is an excluded entry or lies beneath one.
///
/// The filesystem root is an exact-only exclusion: the default `/` entry
/// prevents a whole-filesystem scan without excluding every configured root.
/// Check both the supplied spelling and its current resolved location. Unlike
/// cached discovery hints, these comparisons renew aliases on every call.
#[must_use]
pub fn path_is_excluded(path: &Path, excluded_paths: &[PathBuf]) -> bool {
    exclusion_matches(path, excluded_paths, false)
}

/// Whether removing `path` would remove an excluded entry.
///
/// This includes entries nested inside an opaque artifact. A fresh comparison
/// also protects queued or public deletion plans that did not pass through the walker.
#[must_use]
pub fn path_overlaps_exclusion(path: &Path, excluded_paths: &[PathBuf]) -> bool {
    exclusion_matches(path, excluded_paths, true)
}

fn exclusion_matches(path: &Path, excluded_paths: &[PathBuf], include_descendants: bool) -> bool {
    if excluded_paths.is_empty() {
        return false;
    }
    let Ok(candidates) = exclusion_path_spellings(path) else {
        return true;
    };
    excluded_paths.iter().any(|excluded| {
        let Ok(spellings) = exclusion_path_spellings(excluded) else {
            // An inaccessible or looping alias is unknown scope, not proof
            // that the current candidate is outside the operator's exclusion.
            return true;
        };
        // A configured alias of `/` is the same exact-only sentinel as `/`,
        // including when the candidate uses the alias's original spelling.
        let subtree = spellings[1].parent().is_some();
        spellings.iter().any(|excluded| {
            candidates.iter().any(|candidate| {
                candidate == excluded
                    || (subtree
                        && (candidate.starts_with(excluded)
                            || (include_descendants && excluded.starts_with(candidate))))
            })
        })
    })
}

/// Absolute spelling and freshly resolved spelling of an exclusion scope.
/// A missing suffix is permitted: an exclusion applies before its child is
/// created. Only existing ancestors resolve aliases; `..` across a missing
/// component and all non-NotFound errors remain failures. No directory tree
/// is enumerated and no result is retained between admissions.
pub(crate) fn exclusion_path_spellings(path: &Path) -> std::io::Result<[PathBuf; 2]> {
    let absolute = std::path::absolute(path)?;
    let mut probe = absolute.as_path();
    let mut missing = Vec::new();
    let resolved = loop {
        match fs::canonicalize(probe) {
            Ok(mut resolved) => {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                break resolved;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                // NotFound also describes a dangling ancestor alias. It is
                // not an absent literal component: its target can overlap
                // another candidate even though canonicalize cannot follow
                // it. Refuse unknown scope rather than discard that alias.
                match fs::symlink_metadata(probe) {
                    Err(inspect) if inspect.kind() == ErrorKind::NotFound => {}
                    Err(inspect) => return Err(inspect),
                    Ok(_) => return Err(error),
                }
                let Some(std::path::Component::Normal(name)) = probe.components().next_back()
                else {
                    return Err(error);
                };
                missing.push(name);
                probe = probe.parent().ok_or(error)?;
            }
            Err(error) => return Err(error),
        }
    };
    Ok([absolute, resolved])
}

/// The paths that have to be resolved before protection by these patterns can
/// be judged: `/nas/keep` for `/nas/keep/*`. A pattern without a fixed start
/// needs none.
pub(crate) fn protected_places(patterns: &[String]) -> impl Iterator<Item = PathBuf> {
    patterns.iter().filter_map(|pattern| {
        let expanded = expand_home_pattern(pattern.trim()).replace('\\', "/");
        let place = if contains_glob_metachar(&expanded) {
            literal_glob_prefix_path(&expanded)?
        } else {
            PathBuf::from(expanded)
        };
        place.is_absolute().then_some(place)
    })
}

/// Test current configured protection without the discovery resolver's cache.
///
/// Covers exact path overlap, glob matches at the candidate or its ancestors,
/// and literal glob prefixes beneath the candidate. It does not inspect a
/// relocated payload for arbitrary deeper glob matches. Missing literal
/// suffixes remain meaningful scope; unreadable or dangling aliases fail.
pub(crate) fn path_overlaps_current_protection(path: &Path, patterns: &[String]) -> Result<bool> {
    let candidates = exclusion_path_spellings(path).map_err(|source| SbhError::io(path, source))?;
    for pattern in patterns {
        let expanded = expand_home_pattern(pattern.trim()).replace('\\', "/");
        if expanded.is_empty() {
            continue;
        }
        if !contains_glob_metachar(&expanded) {
            let protected = Path::new(&expanded);
            let spellings = exclusion_path_spellings(protected)
                .map_err(|source| SbhError::io(protected, source))?;
            if candidates.iter().any(|candidate| {
                spellings
                    .iter()
                    .any(|sacred| path_overlap_kind(candidate, sacred).is_some())
            }) {
                return Ok(true);
            }
            continue;
        }
        let mut spellings = vec![expanded.clone()];
        if let Some(prefix) = literal_glob_prefix_path(&expanded) {
            let prefix_text = normalize_path_for_matching(&prefix);
            let suffix =
                expanded
                    .strip_prefix(&prefix_text)
                    .ok_or_else(|| SbhError::InvalidConfig {
                        details: format!("cannot resolve protected pattern {pattern:?}"),
                    })?;
            let prefixes = exclusion_path_spellings(&prefix)
                .map_err(|source| SbhError::io(&prefix, source))?;
            if candidates
                .iter()
                .any(|candidate| prefixes.iter().any(|sacred| sacred.starts_with(candidate)))
            {
                return Ok(true);
            }
            if Path::new(&expanded).is_absolute() {
                spellings.extend(prefixes.iter().map(|prefix| {
                    normalize_path_for_matching(&prefix.join(suffix.trim_start_matches('/')))
                }));
            }
        }
        for spelling in spellings {
            let regex = glob_to_regex(&spelling)?;
            if candidates.iter().any(|candidate| {
                candidate
                    .ancestors()
                    .any(|ancestor| regex.is_match(&normalize_path_for_matching(ancestor)))
            }) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Upper bound on directory entries *name-checked* during a single stowaway
/// (sacred-marker containment) sub-walk.
///
/// The containment scan exists only to answer an *existence* question — "does
/// this subtree contain a sacred marker (`*.db`, `.beads/`, `*.db-wal`, …)?".
/// Without a cap, a candidate that is itself a giant artifact tree (a cargo
/// `target/`, an `ntm-go-tmp` test fixture with thousands of `*.db` files, …)
/// forces a full enumeration of up to `max_depth` levels on *every* scan pass —
/// the CPU hot-loop observed on trj.
///
/// This budget is deliberately large because name-checking is now nearly free:
/// entries are matched inline from the `read_dir` iterator using the `d_type`
/// already carried by `DirEntry`, so a checked entry costs no syscall. The
/// syscall-bearing unit of work is *opening* a directory, which is bounded
/// separately by [`DEFAULT_STOWAWAY_SCAN_MAX_DIRS`].
///
/// When this cap is reached before a marker is found, the scan is reported as
/// **truncated**. Truncation is treated as *fail-closed*: the candidate is
/// considered protected (see `find_sacred_overlaps_with_config`). A bounded
/// search must never make a protected subtree look reclaimable.
pub const DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES: usize = 2_000_000;

/// Upper bound on directories *opened* (`read_dir` calls) during a single
/// stowaway sub-walk.
///
/// This is the real cost centre: one `read_dir` per directory, versus a free
/// `d_type` name check per entry. Bounding directories rather than entries is
/// what makes the walk cheap enough to actually finish on artifact trees.
///
/// Sizing: a cargo `target/` at `max_depth` 3 holds a few thousand directories
/// (`debug/.fingerprint/<crate>`, `debug/incremental/<unit>`, `debug/build/…`)
/// against millions of *files*. Budgeting directories lets such a tree complete
/// and be correctly reported marker-free, where an entry budget truncated it
/// and pinned it as protected forever.
pub const DEFAULT_STOWAWAY_SCAN_MAX_DIRS: usize = 50_000;

/// Optional metadata stored inside a `.sbh-protect` file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProtectionMetadata {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, rename = "added_by", alias = "protected_by")]
    pub protected_by: Option<String>,
    #[serde(default)]
    pub protected_at: Option<String>,
}

/// A single protection entry for listing purposes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionEntry {
    pub path: PathBuf,
    pub source: ProtectionSource,
    pub metadata: Option<ProtectionMetadata>,
}

/// How a path became protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionSource {
    /// Protected by a `.sbh-protect` marker file.
    MarkerFile,
    /// Protected by a config-level glob pattern.
    ConfigPattern(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StowawayScanConfig {
    pub max_depth: usize,
    pub stop_after_first: bool,
    /// Maximum directory entries to name-check before aborting the sub-walk.
    ///
    /// `0` means "unbounded" (historical behavior, used by some tests). The
    /// daemon/CLI paths always set a positive bound. When the bound is reached
    /// before a marker is found, the scan is reported as truncated and the
    /// candidate is treated as protected (fail-closed).
    ///
    /// Name checks are syscall-free (see [`DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES`]);
    /// this is a runaway guard for a pathological single directory, not the
    /// primary throttle. That role belongs to [`Self::max_dirs`].
    pub max_entries: usize,
    /// Maximum directories to open (`read_dir`) before aborting the sub-walk.
    ///
    /// `0` means "unbounded". This is the primary cost throttle: it bounds
    /// syscalls rather than names, so an artifact tree with millions of files
    /// but few directories completes instead of truncating into fail-closed
    /// protection.
    pub max_dirs: usize,
}

impl Default for StowawayScanConfig {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_STOWAWAY_SCAN_DEPTH,
            stop_after_first: true,
            max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
            max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
        }
    }
}

/// Result of a bounded stowaway sub-walk.
#[derive(Debug, Clone)]
pub struct StowawayScanResult {
    pub matches: Vec<StowawayMatch>,
    /// `true` when the entry budget (`max_entries`) was exhausted before the
    /// subtree was fully examined and no definitive marker had been found.
    /// Callers MUST treat a truncated result as "possibly protected".
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StowawayMatch {
    pub path: PathBuf,
    pub depth: usize,
    pub pattern: String,
    pub kind: SacredPathKind,
    pub source: SacredPathSource,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SacredOverlapKind {
    ExactMatch,
    GlobMatch,
    ChildOfSacred,
    ParentOfSacred,
    ContainsSacred,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SacredOverlap {
    pub candidate_path: PathBuf,
    pub matched_path: PathBuf,
    pub pattern: String,
    pub kind: SacredOverlapKind,
    pub source: SacredPathSource,
    pub reason: String,
}

impl SacredOverlap {
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "{}: pattern {} matched {} ({})",
            sacred_overlap_kind_label(self.kind),
            self.pattern,
            self.matched_path.display(),
            self.reason
        )
    }
}

/// Operator glob rules bound to one full containment pass.
///
/// Builtin catalog and relative stowaway rules keep their existing checks.
/// User-configured path globs must also protect descendants below the
/// shallow stowaway scan, using full path spellings rather than basenames.
pub(crate) struct DescendantGlobMatcher {
    patterns: Vec<(Regex, SacredPath)>,
    root: PathBuf,
    canonical_root: PathBuf,
}

impl DescendantGlobMatcher {
    pub(crate) fn for_root(root: &Path, catalog: &[SacredPath]) -> Result<Self> {
        let configured = catalog
            .iter()
            .filter(|entry| {
                entry.kind == SacredPathKind::GlobMatch
                    && entry.source == SacredPathSource::UserConfig
            })
            .collect::<Vec<_>>();
        if configured.is_empty() {
            return Ok(Self {
                patterns: Vec::new(),
                root: root.to_path_buf(),
                canonical_root: root.to_path_buf(),
            });
        }
        let root = std::path::absolute(root).map_err(|source| SbhError::io(root, source))?;
        let canonical_root =
            fs::canonicalize(&root).map_err(|source| SbhError::io(&root, source))?;
        let mut patterns = Vec::new();
        for entry in configured {
            let mut normalized = expand_home_pattern(&entry.pattern).replace('\\', "/");
            let prefix = if Path::new(&normalized).is_absolute() {
                Some(literal_glob_prefix_path(&normalized).unwrap_or_else(|| {
                    if contains_glob_metachar(&normalized) {
                        PathBuf::from("/")
                    } else {
                        PathBuf::from(&normalized)
                    }
                }))
            } else {
                None
            };
            let prefixes = if let Some(prefix) = prefix {
                // Missing literal suffixes are meaningful future scope;
                // unreadable, looping or dangling aliases are unknown scope.
                // Never prune from the best-effort cached path resolver.
                let spellings = exclusion_path_spellings(&prefix)
                    .map_err(|source| SbhError::io(&prefix, source))?;
                let prefix_text = normalize_path_for_matching(&prefix);
                let suffix = normalized.strip_prefix(&prefix_text).ok_or_else(|| {
                    SbhError::InvalidConfig {
                        details: "protected glob literal prefix changed during normalization"
                            .to_string(),
                    }
                })?;
                normalized = suffix.strip_prefix('/').map_or_else(
                    || format!("{}{suffix}", normalize_path_for_matching(&spellings[1])),
                    |tail| normalize_path_for_matching(&spellings[1].join(tail)),
                );
                Some(spellings)
            } else {
                None
            };
            // Only fixed prefixes disjoint from both root spellings can
            // prove that no descendant matches. Keep prefixless/relative
            // rules and make no deductions from the wildcard portion.
            if prefixes.as_ref().is_some_and(|prefixes| {
                prefixes.iter().all(|prefix| {
                    !root.starts_with(prefix)
                        && !prefix.starts_with(&root)
                        && !canonical_root.starts_with(prefix)
                        && !prefix.starts_with(&canonical_root)
                })
            }) {
                continue;
            }
            patterns.push((glob_to_regex(&normalized)?, entry.clone()));
        }
        Ok(Self {
            patterns,
            root,
            canonical_root,
        })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub(crate) fn matches(&self, path: &Path, is_directory: bool) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        self.matching_rules(path, is_directory).next().is_some()
    }

    fn matching_rules(&self, path: &Path, is_directory: bool) -> impl Iterator<Item = &SacredPath> {
        let relative = path.strip_prefix(&self.root);
        // The walk must stay bound to the root whose aliases were proved.
        let outside_root = relative.is_err();
        let spelling = |path: &Path| {
            let mut text = normalize_path_for_matching(path);
            // A subtree glob such as **/keep/** protects keep even when empty.
            // Only actual directories receive this spelling; no symlink target
            // is followed to decide whether an entry is a directory.
            if is_directory {
                text.push('/');
            }
            text
        };
        let logical = spelling(path);
        let canonical = (self.canonical_root.as_os_str() != self.root.as_os_str())
            .then(|| {
                relative.ok().map(|relative| {
                    if relative.as_os_str().is_empty() {
                        spelling(&self.canonical_root)
                    } else {
                        spelling(&self.canonical_root.join(relative))
                    }
                })
            })
            .flatten();
        self.patterns.iter().filter_map(move |(pattern, rule)| {
            let matches_spelling = |text: &str| {
                let original_len = text.len() - usize::from(is_directory);
                pattern.is_match(&text[..original_len]) || (is_directory && pattern.is_match(text))
            };
            (outside_root
                || matches_spelling(&logical)
                || canonical.as_deref().is_some_and(matches_spelling))
            .then_some(rule)
        })
    }
}

/// Compiled glob pattern for path matching.
#[derive(Debug, Clone)]
struct GlobPattern {
    original: String,
    compiled: Regex,
}

/// B7: how long a *protected* verdict stays memoized before it is re-proved.
///
/// Bounded so a tree that genuinely becomes reclaimable (the sacred marker is
/// deleted) re-enters the candidate pool within one TTL instead of being
/// protected forever by a stale cache entry.
pub const SACRED_VERDICT_CACHE_TTL: Duration = Duration::from_secs(600);

/// Lifetime of a verdict backed by a witness.
///
/// The witness is the sacred path the sub-walk found. Every lookup re-checks
/// that it still exists, so this bounds how long an entry lives, not how
/// stale it can be.
pub const WITNESSED_VERDICT_CACHE_TTL: Duration = Duration::from_hours(6);

/// Pattern of the overlap synthesized when the containment sub-walk ran out
/// of budget. Its `matched_path` is the candidate itself, so it proves
/// nothing and must never serve as a witness.
pub const TRUNCATED_OVERLAP_PATTERN: &str = "<containment-scan-truncated>";

/// B7: cap on memoized protected verdicts, at a few hundred bytes each. A
/// busy build host has thousands of protected candidates: trj had 5,702 in
/// one day (bd-5d7d).
pub const SACRED_VERDICT_CACHE_CAPACITY: usize = 16_384;

/// B7: a memoized "this candidate is protected" verdict.
///
/// Only *protected* verdicts are ever cached — see
/// [`ProtectionRegistry::cache_protected_verdict`] for why the asymmetry is
/// load-bearing for deletion safety.
#[derive(Debug, Clone)]
struct CachedSacredVerdict {
    reason: String,
    cached_at: Instant,
    /// Root mtime observed when the verdict was proved. A change means the
    /// directory was touched, so the verdict is re-proved rather than reused.
    root_mtime: Option<SystemTime>,
    /// The sacred path whose presence made the candidate protected. While it
    /// still exists the verdict holds whatever else changed in the tree, so
    /// a busy protected directory is not re-walked on every pass.
    witness: Option<PathBuf>,
}

impl CachedSacredVerdict {
    fn expired(&self, now: Instant) -> bool {
        let ttl = if self.witness.is_some() {
            WITNESSED_VERDICT_CACHE_TTL
        } else {
            SACRED_VERDICT_CACHE_TTL
        };
        now.saturating_duration_since(self.cached_at) >= ttl
    }
}

/// Protected verdicts carried from one registry to the next
/// ([`ProtectionRegistry::adopt_verdict_cache`]).
#[derive(Debug, Clone, Default)]
pub struct SacredVerdictCache(HashMap<PathBuf, CachedSacredVerdict>);

/// Registry of protected paths from marker files and config-level glob patterns.
///
/// The registry supports two modes:
/// - **Full**: config patterns + marker files (normal operation)
/// - **Marker-only**: just marker files (emergency mode, no config available)
///
/// It also memoizes protected verdicts across scan passes (B7) so the daemon
/// does not re-walk known-protected subtrees on every pass.
#[derive(Debug)]
pub struct ProtectionRegistry {
    marker_paths: HashSet<PathBuf>,
    config_patterns: Vec<GlobPattern>,
    /// B7: path → memoized *protected* verdict. Never holds "clean" verdicts.
    sacred_verdict_cache: HashMap<PathBuf, CachedSacredVerdict>,
    /// Directories whose `.sbh-protect` probe, and every ancestor's, already
    /// ran on this registry (bd-os02). A registry lives for one scan pass, so
    /// a marker created mid-pass is seen on the next pass; deletion re-probes
    /// every ancestor at the mutation boundary regardless.
    ancestors_probed: HashSet<PathBuf>,
}

impl ProtectionRegistry {
    /// Create a new registry from optional config-level protected path patterns.
    ///
    /// When `config_patterns` is `None`, operates in marker-only mode.
    /// Patterns use shell-style globs: `*` matches within a path component,
    /// `**` matches across path components, `?` matches a single character.
    pub fn new(config_patterns: Option<&[String]>) -> Result<Self> {
        let compiled = match config_patterns {
            Some(patterns) => patterns
                .iter()
                .map(|pat| {
                    let normalized = normalize_protected_pattern_for_matching(pat);
                    let re = glob_to_regex(&normalized)?;
                    Ok(GlobPattern {
                        original: pat.clone(),
                        compiled: re,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            None => Vec::new(),
        };

        Ok(Self {
            marker_paths: HashSet::new(),
            config_patterns: compiled,
            sacred_verdict_cache: HashMap::new(),
            ancestors_probed: HashSet::new(),
        })
    }

    /// Create an empty marker-only registry (for emergency mode).
    pub fn marker_only() -> Self {
        Self {
            marker_paths: HashSet::new(),
            config_patterns: Vec::new(),
            sacred_verdict_cache: HashMap::new(),
            ancestors_probed: HashSet::new(),
        }
    }

    /// Install protected verdicts proved by an earlier registry.
    ///
    /// The daemon builds a fresh registry for every scan pass (so config and
    /// marker changes take effect), which used to discard the B7 cache every
    /// pass: the priority pre-scan re-proved the same protected trees each
    /// time, spending its CPU budget on them and logging a skip line per tree
    /// per pass (fleet audit 2026-09-24: ~30k skips of one /tmp cache on
    /// trj, pre-scans stopping after a few hundred entries). Carried entries
    /// keep the same TTL and root-mtime revalidation, and only protected
    /// verdicts are ever cached, so carrying them is fail-safe.
    pub fn adopt_verdict_cache(&mut self, carried: SacredVerdictCache) {
        self.sacred_verdict_cache = carried.0;
    }

    /// A copy of the protected verdicts proved so far, to carry into the
    /// next pass's registry.
    #[must_use]
    pub fn verdict_cache_snapshot(&self) -> SacredVerdictCache {
        SacredVerdictCache(self.sacred_verdict_cache.clone())
    }

    /// B7: look up a memoized *protected* verdict for `path`.
    ///
    /// Returns `Some(reason)` only when the verdict is still fresh (within
    /// [`SACRED_VERDICT_CACHE_TTL`]) **and** the candidate root's mtime is
    /// unchanged since the verdict was proved. Any doubt → `None`, which makes
    /// the caller re-run the full containment scan.
    #[must_use]
    pub fn cached_protected_verdict(&mut self, path: &Path) -> Option<String> {
        let entry = self.sacred_verdict_cache.get(path)?;
        let holds = !entry.expired(Instant::now())
            && entry.witness.as_ref().map_or_else(
                // A touched directory may have a changed subtree. Re-prove.
                || entry.root_mtime == root_mtime(path),
                // Witnessed: valid exactly while the sacred path is still there.
                |witness| fs::symlink_metadata(witness).is_ok(),
            );
        if holds {
            return Some(entry.reason.clone());
        }
        self.sacred_verdict_cache.remove(path);
        None
    }

    /// Why `path` was protected when last proved, even if that verdict no
    /// longer holds. For telling a repeated finding from a new one, never for
    /// a decision.
    #[must_use]
    pub fn last_protected_reason(&self, path: &Path) -> Option<&str> {
        let entry = self.sacred_verdict_cache.get(path)?;
        Some(&entry.reason)
    }

    /// B7: memoize a *protected* verdict for `path`.
    ///
    /// # Why only protected verdicts are cached
    ///
    /// The asymmetry is a deletion-safety invariant, not an optimization
    /// detail. Caching "protected" is fail-safe: the worst case is that a tree
    /// which became reclaimable stays protected until the TTL expires, which
    /// costs disk but never data. Caching "clean" would be fail-open: a tree
    /// that gained a sacred marker after the verdict was cached could be
    /// deleted on a later pass without the marker ever being observed. That is
    /// the same class of regression the fail-closed truncation branch in
    /// [`find_sacred_overlaps_with_config`] exists to prevent, so the clean
    /// verdict is deliberately re-proved on every pass.
    pub fn cache_protected_verdict(&mut self, path: &Path, reason: String) {
        self.insert_verdict(path, reason, None);
    }

    /// Memoize a protected verdict proved by `witness`, a sacred path the
    /// containment check found at or under `path` (or the sacred ancestor
    /// `path` sits in). The verdict is reused while the witness exists,
    /// however often the rest of the tree changes. A truncated sub-walk has
    /// no witness and must use [`Self::cache_protected_verdict`].
    pub fn cache_witnessed_verdict(&mut self, path: &Path, reason: String, witness: PathBuf) {
        self.insert_verdict(path, reason, Some(witness));
    }

    fn insert_verdict(&mut self, path: &Path, reason: String, witness: Option<PathBuf>) {
        if self.sacred_verdict_cache.len() >= SACRED_VERDICT_CACHE_CAPACITY
            && !self.sacred_verdict_cache.contains_key(path)
        {
            self.evict_verdict();
        }
        self.sacred_verdict_cache.insert(
            path.to_path_buf(),
            CachedSacredVerdict {
                reason,
                cached_at: Instant::now(),
                root_mtime: root_mtime(path),
                witness,
            },
        );
    }

    /// B7: drop one verdict to stay within capacity: an expired one, or else
    /// the newest. Scans visit candidates in a loop, so the oldest verdict is
    /// the next one needed. Dropping that one would leave a full cache
    /// without a single hit.
    fn evict_verdict(&mut self) {
        let now = Instant::now();
        let entries = || self.sacred_verdict_cache.iter();
        let evicted = entries()
            .find(|(_, entry)| entry.expired(now))
            .or_else(|| entries().max_by_key(|(_, entry)| entry.cached_at))
            .map(|(path, _)| path.clone());
        if let Some(evicted) = evicted {
            self.sacred_verdict_cache.remove(&evicted);
        }
    }

    /// B7: number of memoized protected verdicts (diagnostics and tests).
    #[must_use]
    pub fn cached_verdict_count(&self) -> usize {
        self.sacred_verdict_cache.len()
    }

    /// Check whether a path is protected by any mechanism (marker or config pattern).
    ///
    /// A path is protected if:
    /// - It is a known marker path, OR
    /// - Any ancestor directory is a known marker path, OR
    /// - It matches a config-level glob pattern.
    pub fn is_protected(&self, path: &Path) -> bool {
        self.matches_marker(path) || self.matches_config_pattern(path)
    }

    /// Return the reason a path is protected, or `None` if not protected.
    pub fn protection_reason(&self, path: &Path) -> Option<String> {
        // Check marker files first (more specific).
        if let Some(marker_dir) = self.find_marker_ancestor(path) {
            let metadata = read_marker_metadata(&marker_dir.join(MARKER_FILENAME));
            return Some(match metadata {
                Some(meta) if meta.reason.is_some() => format!(
                    "protected by {} marker: {}",
                    MARKER_FILENAME,
                    meta.reason.as_deref().unwrap_or_default()
                ),
                _ => format!("protected by {MARKER_FILENAME} in {}", marker_dir.display()),
            });
        }

        // Check config patterns.
        for p_str in path_match_texts(path) {
            for pattern in &self.config_patterns {
                if pattern.compiled.is_match(&p_str) {
                    return Some(format!("protected by config pattern: {}", pattern.original));
                }
            }
        }

        None
    }

    /// Walk `root` (non-recursively for each directory level) to discover
    /// `.sbh-protect` marker files. Returns the number of new markers found.
    ///
    /// This performs a depth-first traversal up to `max_depth` levels.
    /// Protected directories are recorded but NOT descended into further
    /// (we already know the entire subtree is protected).
    ///
    /// Without `cross_devices` it keeps off other disks below `root`, as scans
    /// do: a dead one hangs whoever looks for a marker there (bd-edku).
    pub fn discover_markers(
        &mut self,
        root: &Path,
        max_depth: usize,
        cross_devices: bool,
    ) -> Result<usize> {
        let mut found = 0usize;
        let root = normalize_path_for_protection(root);
        let other_disks = detect_platform().map_or_else(
            |_| HashSet::new(),
            |platform| {
                other_disks_to_skip(
                    platform.as_ref(),
                    std::slice::from_ref(&root),
                    cross_devices,
                )
            },
        );
        let mut queue: Vec<(PathBuf, usize)> = vec![(root, 0)];

        while let Some((dir, depth)) = queue.pop() {
            let marker_path = dir.join(MARKER_FILENAME);
            if fs::symlink_metadata(&marker_path).is_ok() {
                let marker_dir = normalize_path_for_protection(&dir);
                if self.marker_paths.insert(marker_dir) {
                    found += 1;
                }
                // Don't descend into protected subtrees during discovery —
                // we already know the whole subtree is protected.
                continue;
            }

            if depth >= max_depth {
                continue;
            }

            // Read directory entries, skipping permission errors gracefully.
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(err) if err.kind() == ErrorKind::PermissionDenied => continue,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(SbhError::Io {
                        path: dir,
                        source: err,
                    });
                }
            };

            for entry_result in entries {
                let Ok(entry) = entry_result else {
                    continue;
                };
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                let path = entry.path();
                if ft.is_dir() && !other_disks.contains(&path) {
                    queue.push((path, depth + 1));
                }
            }
        }

        Ok(found)
    }

    /// Discover `.sbh-protect` markers in `path` and its ancestors.
    ///
    /// This is a cheap safety check for code paths that evaluate a single
    /// deletion candidate without going through `DirectoryWalker`. It preserves
    /// the same subtree semantics as walker-discovered markers: once an
    /// ancestor has a marker, the candidate and all descendants are protected.
    pub fn discover_ancestor_markers(&mut self, path: &Path) -> Result<usize> {
        let normalized = normalize_path_for_protection(path);
        // A regular file belongs to its parent's protection scope; probing
        // file/.sbh-protect fails with ENOTDIR even when the file is safe.
        // Only a proved file changes the starting point. Missing, unreadable
        // or unresolved paths retain the existing fail-closed marker probes.
        let marker_root = if fs::symlink_metadata(&normalized).is_ok_and(|meta| meta.is_file()) {
            normalized.parent().unwrap_or(normalized.as_path())
        } else {
            normalized.as_path()
        };
        let mut found = 0usize;
        // Every entry under one root shares its ancestors: a prescan over a
        // large $TMPDIR repeated the same five `.sbh-protect` probes per entry
        // (2,737 times each in 10 s). Stop at the first ancestor whose upward
        // walk already completed; only a walk that finished is remembered.
        let mut walked = Vec::new();

        for ancestor in marker_root.ancestors() {
            if self.ancestors_probed.contains(ancestor) {
                break;
            }
            walked.push(ancestor.to_path_buf());
            let marker_path = ancestor.join(MARKER_FILENAME);
            match fs::symlink_metadata(&marker_path) {
                Ok(_) => {
                    if self
                        .marker_paths
                        .insert(normalize_path_for_protection(ancestor))
                    {
                        found += 1;
                    }
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) if err.kind() == ErrorKind::PermissionDenied => {
                    return Err(SbhError::PermissionDenied { path: marker_path });
                }
                Err(source) => {
                    return Err(SbhError::Io {
                        path: marker_path,
                        source,
                    });
                }
            }
        }

        self.ancestors_probed.extend(walked);
        Ok(found)
    }

    /// Register a single marker directory (used when walker encounters a marker
    /// during normal traversal, without full discovery).
    pub fn register_marker(&mut self, dir: &Path) -> bool {
        self.marker_paths.insert(normalize_path_for_protection(dir))
    }

    /// List all currently known protections.
    pub fn list_protections(&self) -> Vec<ProtectionEntry> {
        let mut entries = Vec::new();

        for marker_dir in &self.marker_paths {
            let marker_file = marker_dir.join(MARKER_FILENAME);
            let metadata = read_marker_metadata(&marker_file);
            entries.push(ProtectionEntry {
                path: marker_dir.clone(),
                source: ProtectionSource::MarkerFile,
                metadata,
            });
        }

        for pattern in &self.config_patterns {
            entries.push(ProtectionEntry {
                path: PathBuf::from(&pattern.original),
                source: ProtectionSource::ConfigPattern(pattern.original.clone()),
                metadata: None,
            });
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));
        entries
    }

    /// Number of known marker paths.
    pub fn marker_count(&self) -> usize {
        self.marker_paths.len()
    }

    /// Number of config-level patterns.
    pub fn pattern_count(&self) -> usize {
        self.config_patterns.len()
    }

    fn matches_marker(&self, path: &Path) -> bool {
        self.find_marker_ancestor(path).is_some()
    }

    fn find_marker_ancestor(&self, path: &Path) -> Option<&PathBuf> {
        let normalized = normalize_path_for_protection(path);

        // Check exact path first.
        if let Some(found) = self.marker_paths.get(&normalized) {
            return Some(found);
        }
        // Walk ancestors.
        let mut current = normalized.parent();
        while let Some(ancestor) = current {
            if let Some(found) = self.marker_paths.get(ancestor) {
                return Some(found);
            }
            current = ancestor.parent();
        }
        None
    }

    fn matches_config_pattern(&self, path: &Path) -> bool {
        if self.config_patterns.is_empty() {
            return false;
        }
        // Check the path itself and all its ancestor prefixes so that
        // a pattern protecting "/data/projects/production-app" also
        // protects "/data/projects/production-app/target/debug".
        for p_str in path_match_texts(path) {
            if self
                .config_patterns
                .iter()
                .any(|pat| pat.compiled.is_match(&p_str))
            {
                return true;
            }
        }
        false
    }
}

/// Create a `.sbh-protect` marker file at the given directory path.
///
/// If `metadata` is provided, writes it as TOML. Otherwise creates an empty file.
/// Returns `true` when created and `false` when a marker already exists. Existing
/// entries are never opened or overwritten: their presence already protects the
/// directory, and their metadata may carry policy such as `relocatable = false`.
/// A metadata write failure may leave a newly created marker in place; even an
/// empty or incomplete marker still protects the directory.
pub fn create_marker(dir: &Path, metadata: Option<&ProtectionMetadata>) -> Result<bool> {
    let marker_path = normalize_path_for_protection(dir).join(MARKER_FILENAME);
    let content = match metadata {
        Some(meta) => toml::to_string_pretty(meta).map_err(|source| SbhError::Serialization {
            context: "toml",
            details: source.to_string(),
        })?,
        None => String::new(),
    };
    let mut marker = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker_path)
    {
        Ok(marker) => marker,
        Err(source) if source.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(source) => {
            return Err(SbhError::Io {
                path: marker_path,
                source,
            });
        }
    };
    marker
        .write_all(content.as_bytes())
        .map_err(|source| SbhError::Io {
            path: marker_path,
            source,
        })?;
    Ok(true)
}

/// Remove a `.sbh-protect` marker file from the given directory.
pub fn remove_marker(dir: &Path) -> Result<bool> {
    let marker_path = normalize_path_for_protection(dir).join(MARKER_FILENAME);
    match fs::remove_file(&marker_path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(SbhError::Io {
            path: marker_path,
            source,
        }),
    }
}

pub fn scan_stowaways(root: &Path, catalog: &[SacredPath]) -> Result<Vec<StowawayMatch>> {
    scan_stowaways_with_config(root, catalog, StowawayScanConfig::default())
}

pub fn find_sacred_overlaps(
    candidate: &Path,
    catalog: &[SacredPath],
) -> Result<Vec<SacredOverlap>> {
    find_sacred_overlaps_with_config(candidate, catalog, StowawayScanConfig::default())
}

#[must_use]
pub fn sacred_paths_from_protected_patterns(patterns: &[String]) -> Vec<SacredPath> {
    let mut seen = HashSet::new();
    patterns
        .iter()
        .filter_map(|pattern| {
            let pattern = pattern.trim();
            if pattern.is_empty() || !seen.insert(pattern.to_string()) {
                return None;
            }
            let kind = if contains_glob_metachar(pattern) {
                SacredPathKind::GlobMatch
            } else {
                SacredPathKind::ExactMatch
            };
            Some(SacredPath {
                pattern: pattern.to_string(),
                kind,
                reason: "User-configured protected path must never be reclaimed.".to_string(),
                source: SacredPathSource::UserConfig,
            })
        })
        .collect()
}

/// Whether `pattern` protects everything under `root`.
///
/// It does when it matches the root, one of its ancestors, or any entry
/// directly inside it (`<root>/**`, `<root>/*`). That is what a target-only
/// root lifts (bd-232u); a pattern naming something further inside
/// (`**/target`, one directory, a stowaway suffix) does not cover the root and
/// still applies. A pattern that does not compile is reported as not
/// covering, so it stays in force.
#[must_use]
pub fn pattern_covers_subtree(pattern: &str, root: &Path) -> bool {
    let Ok(regex) = glob_to_regex(&normalize_protected_pattern_for_matching(pattern)) else {
        return false;
    };
    // A name no operator writes into a pattern: matching it means matching
    // any child. Its match texts include the root and every ancestor.
    let probe = root.join(".sbh-target-only-probe");
    path_match_texts(&probe)
        .iter()
        .any(|text| regex.is_match(text))
}

/// B7: mtime of a candidate root, used to invalidate memoized verdicts.
///
/// `None` on any error (missing path, permission denied). Since `None` is also
/// what an unreadable path yields, a verdict cached against `None` only matches
/// another `None`, which keeps the comparison conservative.
fn root_mtime(path: &Path) -> Option<SystemTime> {
    fs::symlink_metadata(path).ok()?.modified().ok()
}

pub fn find_sacred_overlaps_with_config(
    candidate: &Path,
    catalog: &[SacredPath],
    stowaway_config: StowawayScanConfig,
) -> Result<Vec<SacredOverlap>> {
    let candidate_path = normalize_path_for_protection(candidate);
    let mut overlaps = Vec::new();

    for entry in catalog {
        overlaps.extend(direct_sacred_overlaps(&candidate_path, entry)?);
    }

    let stowaway = scan_stowaways_bounded(&candidate_path, catalog, stowaway_config)?;
    for matched in stowaway.matches {
        overlaps.push(SacredOverlap {
            candidate_path: candidate_path.clone(),
            matched_path: matched.path,
            pattern: matched.pattern,
            kind: SacredOverlapKind::ContainsSacred,
            source: matched.source,
            reason: matched.reason,
        });
    }

    // FAIL-CLOSED INVARIANT (B4): if the bounded sub-walk could not finish
    // (entry budget exhausted before proving the subtree marker-free), we do
    // NOT know whether a sacred marker lurks deeper. Treat the candidate as
    // protected by synthesizing a `ContainsSacred` overlap. Reporting "no
    // overlaps" here would let the caller delete a possibly-protected tree —
    // exactly the deletion-safety regression a naive bound would introduce.
    if stowaway.truncated {
        let reason = format!(
            "sacred-marker containment scan truncated after {} entries (depth {}); \
             treating subtree as protected (fail-closed)",
            stowaway_config.max_entries, stowaway_config.max_depth
        );
        overlaps.push(SacredOverlap {
            candidate_path: candidate_path.clone(),
            matched_path: candidate_path,
            pattern: TRUNCATED_OVERLAP_PATTERN.to_string(),
            kind: SacredOverlapKind::ContainsSacred,
            source: SacredPathSource::Builtin,
            reason,
        });
    }

    overlaps.sort_by(|left, right| {
        left.matched_path
            .cmp(&right.matched_path)
            .then_with(|| left.pattern.cmp(&right.pattern))
            .then_with(|| {
                sacred_overlap_kind_label(left.kind).cmp(sacred_overlap_kind_label(right.kind))
            })
    });
    overlaps.dedup_by(|left, right| {
        left.matched_path == right.matched_path
            && left.pattern == right.pattern
            && left.kind == right.kind
            && left.source == right.source
    });

    Ok(overlaps)
}

pub fn scan_stowaways_with_config(
    root: &Path,
    catalog: &[SacredPath],
    config: StowawayScanConfig,
) -> Result<Vec<StowawayMatch>> {
    Ok(scan_stowaways_bounded(root, catalog, config)?.matches)
}

/// Bounded sacred-marker containment sub-walk.
///
/// Walks `root` up to `config.max_depth` levels looking for sacred markers.
/// The walk is bounded three ways over:
///
/// 1. **Depth** — never descends past `config.max_depth` (B4: the old call
///    sites used an effectively-unbounded depth that descended into million-
///    file artifact trees on every pass).
/// 2. **Directory budget** — never opens more than `config.max_dirs`
///    directories (`0` = unbounded). This is the primary throttle.
/// 3. **Entry budget** — never name-checks more than `config.max_entries`
///    entries (`0` = unbounded); a runaway guard for a single pathological
///    directory. When either budget is exhausted before the subtree is fully
///    walked, `truncated` is set.
///
/// COST MODEL: entries are matched *inline* from the `read_dir` iterator using
/// the file type `DirEntry` already carries (`d_type` on Linux/macOS), so a
/// name check costs no syscall and only directories are ever queued. The old
/// implementation pushed every entry onto a stack and re-`lstat`ed it on pop —
/// one syscall per file — which is why a 20k *entry* cap was needed and why
/// every large artifact tree truncated into permanent fail-closed protection.
/// Budgeting directories instead lets those trees finish and be correctly
/// reported marker-free.
///
/// TRAVERSAL ORDER: breadth-first. Sacred markers live shallow (`.git`,
/// `.beads`, `.sbh-protect` at a project root), so BFS both finds them sooner
/// and makes the bound meaningful — a LIFO stack could burn the entire budget
/// descending one `debug/incremental/**` branch without ever examining a
/// sibling at depth 1.
///
/// EARLY-EXIT: with `stop_after_first` (the default), the walk returns as soon
/// as the first marker is found — an existence check needs no full enumeration.
///
/// FAIL-CLOSED INVARIANT: a `truncated` result means "we could not prove the
/// absence of a marker". Callers MUST treat that as *protected*, never as
/// reclaimable. Bounding the search must not weaken deletion safety.
// Six lines over the threshold. This is the sacred-path walk that decides what
// is protected from deletion; its budget checks are deliberately interleaved
// with the traversal so no path can be examined without also being counted.
// Splitting it to satisfy a line count would spread that invariant across
// functions for no behavioural gain. Same call as `scanner/deletion.rs`.
#[allow(clippy::too_many_lines)]
pub fn scan_stowaways_bounded(
    root: &Path,
    catalog: &[SacredPath],
    config: StowawayScanConfig,
) -> Result<StowawayScanResult> {
    let rules = build_stowaway_rules(catalog)?;
    let mut matches = Vec::new();
    let root = normalize_path_for_protection(root);

    let entry_budget = config.max_entries; // 0 == unbounded
    let dir_budget = config.max_dirs; // 0 == unbounded
    let mut entries_examined: usize = 0;
    let mut dirs_opened: usize = 0;

    let managed_git_deadline = crate::scanner::deletion::managed_checkout_deadline();

    // The root is the one entry we have no `DirEntry` for, so it costs the
    // walk's single unavoidable `lstat`.
    let root_type = match fs::symlink_metadata(&root) {
        Ok(metadata) => metadata.file_type(),
        Err(err)
            if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::PermissionDenied =>
        {
            return Ok(StowawayScanResult {
                matches,
                truncated: false,
            });
        }
        Err(source) => return Err(SbhError::Io { path: root, source }),
    };
    // Resolve operator glob aliases once for this bounded pass. Each inspected
    // entry uses these same full-path spellings without another filesystem probe.
    let descendant_globs = DescendantGlobMatcher::for_root(&root, catalog)?;

    // Test one entry against every rule, recording a match. Returns `true` when
    // the caller should stop the whole walk (definitive positive under
    // `stop_after_first`).
    let record_match =
        |path: &Path, depth: usize, is_dir: bool, matches: &mut Vec<StowawayMatch>| -> bool {
            if !descendant_globs.is_empty() {
                for rule in descendant_globs.matching_rules(path, is_dir) {
                    matches.push(StowawayMatch {
                        path: path.to_path_buf(),
                        depth,
                        pattern: rule.pattern.clone(),
                        kind: rule.kind,
                        source: rule.source,
                        reason: rule.reason.clone(),
                    });
                    if config.stop_after_first {
                        return true;
                    }
                }
            }
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            let relative_path = normalized_relative_path(&root, path);
            let mut managed_git = None;
            for rule in &rules {
                if rule.matches(&file_name, &relative_path, is_dir) {
                    if rule.is_builtin_git_marker()
                        && *managed_git.get_or_insert_with(|| {
                            crate::scanner::deletion::managed_checkout_marker(
                                &root,
                                path,
                                managed_git_deadline,
                            )
                        })
                    {
                        continue;
                    }
                    matches.push(StowawayMatch {
                        path: path.to_path_buf(),
                        depth,
                        pattern: rule.pattern.clone(),
                        kind: rule.kind,
                        source: rule.source,
                        reason: rule.reason.clone(),
                    });
                    if config.stop_after_first {
                        return true;
                    }
                }
            }
            false
        };

    entries_examined = entries_examined.saturating_add(1);
    if record_match(&root, 0, root_type.is_dir(), &mut matches) {
        return Ok(StowawayScanResult {
            matches,
            truncated: false,
        });
    }

    // Only directories are queued; files are matched inline below.
    let mut queue = std::collections::VecDeque::new();
    if root_type.is_dir() && !root_type.is_symlink() && config.max_depth > 0 {
        queue.push_back((root.clone(), 0usize));
    }

    while let Some((dir, depth)) = queue.pop_front() {
        // Budget guards. Unexplored work is still queued, so we cannot prove the
        // subtree is marker-free → report truncation and let the caller fail
        // closed.
        if (dir_budget != 0 && dirs_opened >= dir_budget)
            || (entry_budget != 0 && entries_examined >= entry_budget)
        {
            return Ok(StowawayScanResult {
                matches,
                truncated: true,
            });
        }

        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) if err.kind() == ErrorKind::PermissionDenied => continue,
            Err(source) => return Err(SbhError::Io { path: dir, source }),
        };
        dirs_opened = dirs_opened.saturating_add(1);
        let child_depth = depth + 1;

        for entry_result in entries {
            let Ok(entry) = entry_result else {
                continue;
            };

            // Guard inside the loop too: a single directory can hold millions of
            // entries, and abandoning it mid-iteration is still a truncation.
            if entry_budget != 0 && entries_examined >= entry_budget {
                return Ok(StowawayScanResult {
                    matches,
                    truncated: true,
                });
            }
            entries_examined = entries_examined.saturating_add(1);

            // `DirEntry::file_type` is `d_type` off the already-read directory
            // block on Linux/macOS — no syscall. It only falls back to an
            // `lstat` on filesystems that report DT_UNKNOWN. Like
            // `symlink_metadata`, it does not follow symlinks.
            let (is_dir, is_symlink) = match entry.file_type() {
                Ok(file_type) => (file_type.is_dir(), file_type.is_symlink()),
                Err(_) => match fs::symlink_metadata(entry.path()) {
                    Ok(metadata) => (
                        metadata.file_type().is_dir(),
                        metadata.file_type().is_symlink(),
                    ),
                    Err(_) => continue,
                },
            };

            let path = entry.path();
            if record_match(&path, child_depth, is_dir, &mut matches) {
                return Ok(StowawayScanResult {
                    matches,
                    truncated: false,
                });
            }

            if is_dir && !is_symlink && child_depth < config.max_depth {
                queue.push_back((path, child_depth));
            }
        }
    }

    Ok(StowawayScanResult {
        matches,
        truncated: false,
    })
}

/// Read optional metadata from a `.sbh-protect` marker file.
///
/// Returns `None` if the file is empty, doesn't exist, or isn't valid TOML/JSON.
fn read_marker_metadata(marker_path: &Path) -> Option<ProtectionMetadata> {
    let content = fs::read_to_string(marker_path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    parse_marker_metadata(trimmed)
}

fn parse_marker_metadata(raw: &str) -> Option<ProtectionMetadata> {
    toml::from_str(raw)
        .or_else(|_| serde_json::from_str(raw))
        .ok()
}

/// Validate that a glob pattern can be compiled.
///
/// Returns `Ok(())` if the pattern is valid, or an error describing why it is not.
pub fn validate_glob_pattern(pattern: &str) -> Result<()> {
    glob_to_regex(pattern).map(|_| ())
}

/// Most distinct glob patterns memoized; the set comes from the sacred
/// catalog and operator config, so this is only a guard against growth.
const GLOB_REGEX_CACHE_MAX: usize = 4096;

/// [`compile_glob_regex`], memoized by pattern. Every sacred-overlap check
/// compiled the whole catalog's globs (27+ regexes) again, once per
/// candidate and per replayed index record: on fmd (2026-09-28) the scanner
/// thread spent minutes of CPU in regex compilation without finishing a
/// pass. A compiled `Regex` clones cheaply (it is reference-counted).
fn glob_to_regex(pattern: &str) -> Result<Regex> {
    static CACHE: std::sync::OnceLock<parking_lot::Mutex<HashMap<String, Regex>>> =
        std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()));
    if let Some(regex) = cache.lock().get(pattern) {
        return Ok(regex.clone());
    }
    let regex = compile_glob_regex(pattern)?;
    {
        let mut cache = cache.lock();
        if cache.len() >= GLOB_REGEX_CACHE_MAX {
            cache.clear();
        }
        cache.insert(pattern.to_string(), regex.clone());
    }
    Ok(regex)
}

/// Convert a shell-style glob pattern to a regex.
///
/// Supports:
/// - `**` → matches any path (including separators)
/// - `*`  → matches anything except `/`
/// - `?`  → matches a single character except `/`
fn compile_glob_regex(pattern: &str) -> Result<Regex> {
    let normalized_pattern = pattern.replace('\\', "/");
    let mut regex_str = String::with_capacity(pattern.len() * 2);
    regex_str.push('^');

    let chars: Vec<char> = normalized_pattern.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                if i + 2 < chars.len() && chars[i + 2] == '/' {
                    regex_str.push_str("(?:.*/)?");
                    i += 3;
                } else {
                    regex_str.push_str(".*");
                    i += 2;
                }
            }
            '*' => {
                regex_str.push_str("[^/]*");
                i += 1;
            }
            '?' => {
                regex_str.push_str("[^/]");
                i += 1;
            }
            '.' | '+' | '(' | ')' | '{' | '}' | '[' | ']' | '^' | '$' | '|' | '\\' => {
                regex_str.push('\\');
                regex_str.push(chars[i]);
                i += 1;
            }
            c => {
                regex_str.push(c);
                i += 1;
            }
        }
    }

    regex_str.push('$');

    Regex::new(&regex_str).map_err(|err| SbhError::InvalidConfig {
        details: format!("invalid glob pattern {pattern:?}: {err}"),
    })
}

fn normalize_path_for_matching(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn path_match_texts(path: &Path) -> Vec<String> {
    let mut texts = Vec::new();
    push_text_and_ancestors(&mut texts, normalize_path_for_matching(path));
    push_text_and_ancestors(
        &mut texts,
        normalize_path_for_matching(&normalize_path_for_protection(path)),
    );
    texts
}

fn push_text_and_ancestors(texts: &mut Vec<String>, mut text: String) {
    loop {
        if !text.is_empty() && !texts.contains(&text) {
            texts.push(text.clone());
        }

        let Some(index) = text.rfind('/') else {
            break;
        };
        if index == 0 {
            if !texts.iter().any(|existing| existing == "/") {
                texts.push("/".to_string());
            }
            break;
        }
        text.truncate(index);
    }
}

fn normalize_protected_pattern_for_matching(pattern: &str) -> String {
    let expanded = expand_home_pattern(pattern);
    let normalized = expanded.replace('\\', "/");
    let path = Path::new(&normalized);
    if !path.is_absolute() {
        return normalized;
    }

    if !contains_glob_metachar(&normalized) {
        return normalize_path_for_matching(&normalize_path_for_protection(path));
    }

    let Some(prefix) = literal_glob_prefix_path(&normalized) else {
        return normalized;
    };
    let prefix_text = normalize_path_for_matching(&prefix);
    let Some(suffix) = normalized.strip_prefix(&prefix_text) else {
        return normalized;
    };
    let resolved_prefix = normalize_path_for_matching(&normalize_path_for_protection(&prefix));
    format!("{resolved_prefix}{suffix}")
}

fn normalize_path_for_protection(path: &Path) -> PathBuf {
    crate::core::paths::resolve_absolute_path(path)
}

fn direct_sacred_overlaps(candidate: &Path, entry: &SacredPath) -> Result<Vec<SacredOverlap>> {
    match entry.kind {
        SacredPathKind::ExactMatch => Ok(exact_sacred_overlaps(candidate, entry)),
        SacredPathKind::GlobMatch => glob_sacred_overlaps(candidate, entry),
        SacredPathKind::ContainsAny | SacredPathKind::StowawayMarker => Ok(Vec::new()),
    }
}

fn exact_sacred_overlaps(candidate: &Path, entry: &SacredPath) -> Vec<SacredOverlap> {
    let sacred_path =
        normalize_path_for_protection(&PathBuf::from(expand_home_pattern(&entry.pattern)));
    path_overlap_kind(candidate, &sacred_path).map_or_else(Vec::new, |kind| {
        vec![SacredOverlap {
            candidate_path: candidate.to_path_buf(),
            matched_path: sacred_path,
            pattern: entry.pattern.clone(),
            kind,
            source: entry.source,
            reason: entry.reason.clone(),
        }]
    })
}

fn glob_sacred_overlaps(candidate: &Path, entry: &SacredPath) -> Result<Vec<SacredOverlap>> {
    let normalized = normalize_protected_pattern_for_matching(&entry.pattern);
    let regex = glob_to_regex(&normalized)?;
    let candidate_text = normalize_path_for_matching(candidate);
    let mut overlaps = Vec::new();

    if regex.is_match(&candidate_text) {
        overlaps.push(SacredOverlap {
            candidate_path: candidate.to_path_buf(),
            matched_path: candidate.to_path_buf(),
            pattern: entry.pattern.clone(),
            kind: SacredOverlapKind::GlobMatch,
            source: entry.source,
            reason: entry.reason.clone(),
        });
    }

    let mut ancestor = candidate.parent();
    while let Some(path) = ancestor {
        if regex.is_match(&normalize_path_for_matching(path)) {
            overlaps.push(SacredOverlap {
                candidate_path: candidate.to_path_buf(),
                matched_path: path.to_path_buf(),
                pattern: entry.pattern.clone(),
                kind: SacredOverlapKind::ChildOfSacred,
                source: entry.source,
                reason: entry.reason.clone(),
            });
            break;
        }
        ancestor = path.parent();
    }

    if let Some(prefix) = literal_glob_prefix_path(&normalized) {
        let sacred_parent = normalize_path_for_protection(&prefix);
        if sacred_parent.starts_with(candidate) {
            overlaps.push(SacredOverlap {
                candidate_path: candidate.to_path_buf(),
                matched_path: sacred_parent,
                pattern: entry.pattern.clone(),
                kind: SacredOverlapKind::ParentOfSacred,
                source: entry.source,
                reason: entry.reason.clone(),
            });
        }
    }

    Ok(overlaps)
}

fn path_overlap_kind(candidate: &Path, sacred_path: &Path) -> Option<SacredOverlapKind> {
    if candidate == sacred_path {
        Some(SacredOverlapKind::ExactMatch)
    } else if candidate.starts_with(sacred_path) {
        Some(SacredOverlapKind::ChildOfSacred)
    } else if sacred_path.starts_with(candidate) {
        Some(SacredOverlapKind::ParentOfSacred)
    } else {
        None
    }
}

fn expand_home_pattern(pattern: &str) -> String {
    let Some(home) = std::env::var_os("HOME") else {
        return pattern.to_string();
    };
    let home = PathBuf::from(home).to_string_lossy().replace('\\', "/");
    if pattern == "~" {
        home
    } else if let Some(rest) = pattern.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else {
        pattern.to_string()
    }
}

fn literal_glob_prefix_path(pattern: &str) -> Option<PathBuf> {
    let glob_index = pattern.find(['*', '?'])?;
    let prefix = &pattern[..glob_index];
    let parent = prefix.rsplit_once('/').map_or("", |(parent, _)| parent);
    if parent.is_empty() {
        None
    } else {
        Some(PathBuf::from(parent))
    }
}

fn sacred_overlap_kind_label(kind: SacredOverlapKind) -> &'static str {
    match kind {
        SacredOverlapKind::ExactMatch => "exact sacred path",
        SacredOverlapKind::GlobMatch => "sacred glob match",
        SacredOverlapKind::ChildOfSacred => "inside sacred path",
        SacredOverlapKind::ParentOfSacred => "contains sacred path",
        SacredOverlapKind::ContainsSacred => "contains sacred marker",
    }
}

#[derive(Debug)]
struct StowawayRule {
    pattern: String,
    kind: SacredPathKind,
    source: SacredPathSource,
    reason: String,
    matcher: StowawayMatcher,
}

#[derive(Debug)]
enum StowawayMatcher {
    ContainsDirName(String),
    ContainsRelativePath(String),
    ExactName(String),
    GlobPath(Regex),
}

impl StowawayRule {
    fn is_builtin_git_marker(&self) -> bool {
        self.source == SacredPathSource::Builtin
            && matches!(
                &self.matcher,
                StowawayMatcher::ContainsDirName(name) | StowawayMatcher::ExactName(name)
                    if name == ".git"
            )
    }

    fn matches(&self, file_name: &str, relative_path: &str, is_dir: bool) -> bool {
        match &self.matcher {
            StowawayMatcher::ContainsDirName(name) => is_dir && file_name == name,
            StowawayMatcher::ContainsRelativePath(path) => {
                is_dir && path_suffix_matches(relative_path, path)
            }
            StowawayMatcher::ExactName(name) => {
                file_name == name || path_suffix_matches(relative_path, name)
            }
            StowawayMatcher::GlobPath(regex) => {
                regex.is_match(file_name) || regex.is_match(relative_path)
            }
        }
    }
}

fn build_stowaway_rules(catalog: &[SacredPath]) -> Result<Vec<StowawayRule>> {
    let mut rules = catalog
        .iter()
        .filter_map(stowaway_rule_from_sacred_path)
        .collect::<Result<Vec<_>>>()?;
    rules.push(StowawayRule {
        pattern: MARKER_FILENAME.to_string(),
        kind: SacredPathKind::StowawayMarker,
        source: SacredPathSource::Marker,
        reason: "Protection marker present inside cleanup candidate.".to_string(),
        matcher: StowawayMatcher::ExactName(MARKER_FILENAME.to_string()),
    });
    Ok(rules)
}

fn stowaway_rule_from_sacred_path(entry: &SacredPath) -> Option<Result<StowawayRule>> {
    let pattern = normalized_sacred_pattern(&entry.pattern);
    let matcher = match entry.kind {
        SacredPathKind::ContainsAny if pattern.contains('/') => {
            StowawayMatcher::ContainsRelativePath(pattern)
        }
        SacredPathKind::ContainsAny => StowawayMatcher::ContainsDirName(pattern),
        SacredPathKind::StowawayMarker if contains_glob_metachar(&pattern) => {
            match glob_to_regex(&pattern) {
                Ok(regex) => StowawayMatcher::GlobPath(regex),
                Err(error) => return Some(Err(error)),
            }
        }
        SacredPathKind::StowawayMarker => StowawayMatcher::ExactName(pattern),
        SacredPathKind::ExactMatch | SacredPathKind::GlobMatch => return None,
    };

    Some(Ok(StowawayRule {
        pattern: entry.pattern.clone(),
        kind: entry.kind,
        source: entry.source,
        reason: entry.reason.clone(),
        matcher,
    }))
}

fn normalized_sacred_pattern(pattern: &str) -> String {
    pattern.replace('\\', "/").trim_end_matches('/').to_string()
}

fn contains_glob_metachar(pattern: &str) -> bool {
    pattern.contains('*') || pattern.contains('?')
}

fn normalized_relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .ok()
        .map(normalize_path_for_matching)
        .filter(|path| !path.is_empty())
        .unwrap_or_default()
}

fn path_suffix_matches(path: &str, suffix: &str) -> bool {
    path == suffix || path.ends_with(&format!("/{suffix}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::sacred_catalog::cross_platform_sacred_paths;
    use crate::platform::types::{SacredPath, SacredPathKind, SacredPathSource};
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn original_emergency_receipt_names_require_the_complete_writer_format() {
        use std::ffi::OsStr;

        for name in [
            "20240229T235959.000000001Z-1-0.jsonl",
            "20261129T012345.123456789Z-4294967295-18446744073709551615.jsonl",
        ] {
            assert!(is_emergency_receipt_name(OsStr::new(name)), "{name}");
        }
        for name in [
            "activity.jsonl",
            "20260229T235959.000000001Z-1-0.jsonl",
            "20261129T012345.123Z-1-0.jsonl",
            "20261129T012345.123456789Z-0-0.jsonl",
            "20261129T012345.123456789Z-1-00.jsonl",
            "20261129T012345.123456789Z-1-2-3.jsonl",
            "20261129T012345.123456789Z-4294967296-0.jsonl",
            "20261129T012345.123456789Z-1-18446744073709551616.jsonl",
        ] {
            assert!(!is_emergency_receipt_name(OsStr::new(name)), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn current_protection_covers_missing_descendants_and_root_globs() {
        let dir = TempDir::new().unwrap();
        let candidate = dir.path().join("target");
        for pattern in [
            candidate.display().to_string(),
            candidate.join("future/keep").display().to_string(),
            format!("{}/future/keep/**", candidate.display()),
            "**/target".to_string(),
            "/*".to_string(),
            "/**".to_string(),
        ] {
            assert!(
                path_overlaps_current_protection(&candidate, std::slice::from_ref(&pattern))
                    .unwrap(),
                "{pattern}"
            );
        }
        assert!(
            !path_overlaps_current_protection(
                &candidate,
                &[dir.path().join("target-other/keep").display().to_string()],
            )
            .unwrap()
        );
    }

    #[cfg(unix)]
    #[test]
    fn current_protection_ignores_cached_aliases_replaced_by_real_directories() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let alias = dir.path().join("alias");
        symlink(&outside, &alias).unwrap();
        let candidate = alias.join("target");
        let _ = crate::core::paths::resolve_absolute_path(&candidate);
        let _ = crate::core::paths::resolve_absolute_path(&alias);
        fs::rename(&alias, dir.path().join("retired-alias")).unwrap();
        fs::create_dir(&alias).unwrap();
        for pattern in [
            alias.join("target/keep").display().to_string(),
            format!("{}/target/keep/**", alias.display()),
        ] {
            assert!(
                path_overlaps_current_protection(&candidate, std::slice::from_ref(&pattern))
                    .unwrap()
            );
            assert!(
                !path_overlaps_current_protection(
                    &outside.join("target"),
                    std::slice::from_ref(&pattern),
                )
                .unwrap()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn current_protection_cannot_clear_an_unresolved_protected_alias() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let alias = dir.path().join("dangling");
        symlink(dir.path().join("missing"), &alias).unwrap();
        for pattern in [
            alias.display().to_string(),
            format!("{}/keep/**", alias.display()),
        ] {
            assert!(
                path_overlaps_current_protection(&dir.path().join("target"), &[pattern]).is_err()
            );
        }
    }

    #[test]
    fn exclusion_scopes_cover_ancestors_and_descendants_with_component_boundaries() {
        let dir = TempDir::new().unwrap();
        let excluded = dir.path().join("cache/keep");
        fs::create_dir_all(&excluded).unwrap();
        let exclusions = vec![excluded.clone()];
        assert!(path_is_excluded(&excluded, &exclusions));
        assert!(path_is_excluded(
            &excluded.join("future/child"),
            &exclusions
        ));
        assert!(!path_is_excluded(&dir.path().join("cache"), &exclusions));
        assert!(path_overlaps_exclusion(
            &dir.path().join("cache"),
            &exclusions
        ));
        for sibling in ["cache/keep-other", "cache-other"] {
            let sibling = dir.path().join(sibling);
            assert!(!path_is_excluded(&sibling, &exclusions));
            assert!(!path_overlaps_exclusion(&sibling, &exclusions));
        }
        // A configured descendant applies even before that child exists.
        assert!(path_overlaps_exclusion(
            &excluded,
            &[excluded.join("future/child")]
        ));
    }

    #[test]
    fn exclusion_scopes_resolve_relative_and_absolute_spellings() {
        let current = std::env::current_dir().unwrap();
        let dir = TempDir::new_in(&current).unwrap();
        let excluded = dir.path().join("keep");
        fs::create_dir(&excluded).unwrap();
        let relative = excluded.strip_prefix(&current).unwrap().to_path_buf();
        assert!(path_is_excluded(&excluded, std::slice::from_ref(&relative)));
        assert!(path_is_excluded(&relative, std::slice::from_ref(&excluded)));
        assert!(path_overlaps_exclusion(dir.path(), &[relative]));
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_aliases_are_resolved_again_after_retargeting() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let candidate = dir.path().join("candidate");
        let outside = dir.path().join("outside");
        fs::create_dir_all(candidate.join("keep")).unwrap();
        fs::create_dir(&outside).unwrap();
        let alias = dir.path().join("excluded-alias");
        symlink(&outside, &alias).unwrap();
        let exclusions = vec![alias.clone()];
        assert!(!path_overlaps_exclusion(&candidate, &exclusions));
        fs::remove_file(&alias).unwrap();
        symlink(candidate.join("keep"), &alias).unwrap();
        assert!(path_overlaps_exclusion(&candidate, &exclusions));
        assert!(path_is_excluded(&candidate.join("keep"), &exclusions));
        assert!(!path_overlaps_exclusion(&outside, &exclusions));
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_root_and_root_alias_are_exact_only_sentinels() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let alias = dir.path().join("root-alias");
        symlink("/", &alias).unwrap();
        let through_alias = alias.join(dir.path().strip_prefix("/").unwrap());
        for excluded in [PathBuf::from("/"), alias] {
            let exclusions = vec![excluded];
            assert!(path_is_excluded(Path::new("/"), &exclusions));
            assert!(path_overlaps_exclusion(Path::new("/"), &exclusions));
            assert!(!path_is_excluded(dir.path(), &exclusions));
            assert!(!path_overlaps_exclusion(dir.path(), &exclusions));
            assert!(!path_is_excluded(&through_alias, &exclusions));
            assert!(!path_overlaps_exclusion(&through_alias, &exclusions));
        }
    }

    #[cfg(unix)]
    #[test]
    fn exclusion_dangling_and_looping_aliases_fail_closed() {
        use std::os::unix::fs::symlink;

        let dir = TempDir::new().unwrap();
        let alias = dir.path().join("dangling");
        symlink(dir.path().join("missing/keep"), &alias).unwrap();
        for excluded in [alias.clone(), alias.join("child")] {
            assert!(exclusion_path_spellings(&excluded).is_err());
            assert!(path_overlaps_exclusion(dir.path(), &[excluded]));
        }
        let loop_alias = dir.path().join("loop");
        symlink(&loop_alias, &loop_alias).unwrap();
        assert!(exclusion_path_spellings(&loop_alias).is_err());
        assert!(path_is_excluded(dir.path(), &[loop_alias]));
    }

    #[test]
    fn marker_only_registry_starts_empty() {
        let reg = ProtectionRegistry::marker_only();
        assert_eq!(reg.marker_count(), 0);
        assert_eq!(reg.pattern_count(), 0);
        assert!(!reg.is_protected(Path::new("/data/projects/foo")));
    }

    #[test]
    fn registry_with_config_patterns() {
        let patterns = vec![
            "/data/projects/production-*".to_string(),
            "/home/*/critical-builds".to_string(),
        ];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();
        assert_eq!(reg.pattern_count(), 2);

        assert!(reg.is_protected(Path::new("/data/projects/production-app")));
        assert!(reg.is_protected(Path::new("/data/projects/production-v2")));
        assert!(!reg.is_protected(Path::new("/data/projects/staging-app")));

        assert!(reg.is_protected(Path::new("/home/jeff/critical-builds")));
        assert!(reg.is_protected(Path::new("/home/alice/critical-builds")));
        assert!(!reg.is_protected(Path::new("/home/jeff/other-builds")));
    }

    #[test]
    fn none_config_creates_marker_only_mode() {
        let reg = ProtectionRegistry::new(None).unwrap();
        assert_eq!(reg.pattern_count(), 0);
        assert!(!reg.is_protected(Path::new("/data/projects/anything")));
    }

    #[test]
    fn register_marker_makes_path_protected() {
        let mut reg = ProtectionRegistry::marker_only();
        reg.register_marker(Path::new("/data/projects/critical-app"));

        assert!(reg.is_protected(Path::new("/data/projects/critical-app")));
        assert!(reg.is_protected(Path::new("/data/projects/critical-app/target")));
        assert!(reg.is_protected(Path::new("/data/projects/critical-app/target/debug/build")));
        assert!(!reg.is_protected(Path::new("/data/projects/other-app")));
    }

    #[test]
    fn protection_reason_for_marker() {
        let mut reg = ProtectionRegistry::marker_only();
        reg.register_marker(Path::new("/data/projects/critical"));

        let reason = reg
            .protection_reason(Path::new("/data/projects/critical/target"))
            .unwrap();
        assert!(reason.contains(MARKER_FILENAME));
        assert!(reason.contains("/data/projects/critical"));
    }

    #[test]
    fn protection_reason_for_config_pattern() {
        let patterns = vec!["/data/projects/production-*".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        let reason = reg
            .protection_reason(Path::new("/data/projects/production-app"))
            .unwrap();
        assert!(reason.contains("config pattern"));
        assert!(reason.contains("production-*"));
    }

    #[test]
    fn unprotected_path_returns_none() {
        let reg = ProtectionRegistry::marker_only();
        assert!(
            reg.protection_reason(Path::new("/data/projects/foo"))
                .is_none()
        );
    }

    #[test]
    fn create_empty_marker_file() {
        let tmp = TempDir::new().unwrap();
        assert!(create_marker(tmp.path(), None).unwrap());

        let marker = tmp.path().join(MARKER_FILENAME);
        assert!(marker.exists());
        let content = fs::read_to_string(&marker).unwrap();
        assert!(
            content.is_empty(),
            "expected an empty marker file, got {content:?}"
        );
        assert!(!create_marker(tmp.path(), None).unwrap());
    }

    #[test]
    fn create_marker_with_metadata() {
        let tmp = TempDir::new().unwrap();
        let meta = ProtectionMetadata {
            reason: Some("Production build - 6 hour compile".to_string()),
            protected_by: Some("jeff".to_string()),
            protected_at: Some("2026-02-14T10:00:00Z".to_string()),
        };
        assert!(create_marker(tmp.path(), Some(&meta)).unwrap());

        let marker = tmp.path().join(MARKER_FILENAME);
        let content = fs::read_to_string(&marker).unwrap();
        assert!(content.contains("reason = \"Production build - 6 hour compile\""));
        assert!(content.contains("added_by = \"jeff\""));
        let parsed: ProtectionMetadata = toml::from_str(&content).unwrap();
        assert_eq!(parsed, meta);
    }

    #[test]
    fn repeated_protection_preserves_existing_marker_policy() {
        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join(MARKER_FILENAME);
        let original =
            "reason = \"keep this build\"\nadded_by = \"operator\"\nrelocatable = false\n";
        fs::write(&marker, original).unwrap();
        let replacement = ProtectionMetadata {
            reason: Some("another request".to_string()),
            protected_by: Some("automation".to_string()),
            protected_at: Some("2026-11-01T20:37:47Z".to_string()),
        };

        for metadata in [None, Some(&replacement), Some(&replacement)] {
            assert!(!create_marker(tmp.path(), metadata).unwrap());
            assert_eq!(fs::read_to_string(&marker).unwrap(), original);
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_marker_does_not_need_read_or_write_access() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o444, 0o000] {
            let tmp = TempDir::new().unwrap();
            let marker = tmp.path().join(MARKER_FILENAME);
            fs::write(&marker, "relocatable = false\n").unwrap();
            fs::set_permissions(&marker, fs::Permissions::from_mode(mode)).unwrap();

            assert!(!create_marker(tmp.path(), None).unwrap());
            assert_eq!(
                fs::metadata(&marker).unwrap().permissions().mode() & 0o777,
                mode
            );
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                fs::read_to_string(&marker).unwrap(),
                "relocatable = false\n"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn existing_symlink_marker_never_opens_its_target() {
        use std::os::unix::fs::symlink;

        for target_exists in [true, false] {
            let tmp = TempDir::new().unwrap();
            let protected = tmp.path().join("protected");
            fs::create_dir(&protected).unwrap();
            let target = tmp.path().join("marker-target");
            if target_exists {
                fs::write(&target, "unrelated contents\n").unwrap();
            }
            let marker = protected.join(MARKER_FILENAME);
            symlink(&target, &marker).unwrap();

            assert!(!create_marker(&protected, None).unwrap());
            assert_eq!(fs::read_link(marker).unwrap(), target);
            if target_exists {
                assert_eq!(fs::read_to_string(&target).unwrap(), "unrelated contents\n");
            } else {
                assert!(
                    !target.exists(),
                    "a dangling marker must not create its target"
                );
            }
        }
    }

    #[test]
    fn remove_existing_marker() {
        let tmp = TempDir::new().unwrap();
        create_marker(tmp.path(), None).unwrap();
        assert!(tmp.path().join(MARKER_FILENAME).exists());

        let removed = remove_marker(tmp.path()).unwrap();
        assert!(removed);
        assert!(!tmp.path().join(MARKER_FILENAME).exists());
    }

    #[test]
    fn remove_nonexistent_marker_returns_false() {
        let tmp = TempDir::new().unwrap();
        let removed = remove_marker(tmp.path()).unwrap();
        assert!(!removed);
    }

    #[test]
    fn discover_markers_in_tree() {
        let tmp = TempDir::new().unwrap();

        // Create directory structure:
        // root/
        //   a/
        //     .sbh-protect
        //     child/
        //   b/
        //     deep/
        //       .sbh-protect
        //   c/
        let a = tmp.path().join("a");
        let a_child = a.join("child");
        let b_deep = tmp.path().join("b").join("deep");
        let c = tmp.path().join("c");

        fs::create_dir_all(&a_child).unwrap();
        fs::create_dir_all(&b_deep).unwrap();
        fs::create_dir_all(&c).unwrap();

        create_marker(&a, None).unwrap();
        create_marker(&b_deep, None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        let count = reg.discover_markers(tmp.path(), 10, false).unwrap();

        assert_eq!(count, 2);
        assert_eq!(reg.marker_count(), 2);
        assert!(reg.is_protected(&a));
        assert!(reg.is_protected(&a_child)); // child of protected dir
        assert!(reg.is_protected(&b_deep));
        assert!(!reg.is_protected(&c));
    }

    #[test]
    fn discover_does_not_descend_into_protected() {
        let tmp = TempDir::new().unwrap();

        // root/
        //   protected/
        //     .sbh-protect
        //     nested/
        //       .sbh-protect   <-- should NOT be separately discovered
        let protected = tmp.path().join("protected");
        let nested = protected.join("nested");
        fs::create_dir_all(&nested).unwrap();
        create_marker(&protected, None).unwrap();
        create_marker(&nested, None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        let count = reg.discover_markers(tmp.path(), 10, false).unwrap();

        // Only the top-level marker should be found since we don't descend.
        assert_eq!(count, 1);
        assert!(reg.is_protected(&protected));
        // Nested is still protected because it's a child of a protected dir.
        assert!(reg.is_protected(&nested));
    }

    #[test]
    fn ancestor_probes_are_remembered_for_one_registry_only() {
        let tmp = TempDir::new().unwrap();
        let protected = tmp.path().join("repo");
        let first = protected.join("a").join("target");
        let sibling = protected.join("b").join("target");
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        create_marker(&protected, None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        assert_eq!(reg.discover_ancestor_markers(&first).unwrap(), 1);
        // The sibling's walk stops at the shared, already-probed ancestors but
        // the marker found there still protects it.
        assert_eq!(reg.discover_ancestor_markers(&sibling).unwrap(), 0);
        assert!(reg.is_protected(&sibling));

        // A marker created after its directory was probed is not re-read by
        // the same registry (one scan pass); the next pass's registry sees it.
        let late = tmp.path().join("late");
        let candidate = late.join("target");
        fs::create_dir_all(&candidate).unwrap();
        assert_eq!(reg.discover_ancestor_markers(&candidate).unwrap(), 0);
        create_marker(&late, None).unwrap();
        assert_eq!(reg.discover_ancestor_markers(&candidate).unwrap(), 0);
        let mut next_pass = ProtectionRegistry::marker_only();
        assert_eq!(next_pass.discover_ancestor_markers(&candidate).unwrap(), 1);
        assert!(next_pass.is_protected(&candidate));
    }

    #[test]
    fn ancestor_marker_discovery_protects_direct_candidate_checks() {
        let tmp = TempDir::new().unwrap();
        let protected = tmp.path().join("repo").join("tools");
        let candidate = protected.join("rust_fuzz_target");
        fs::create_dir_all(&candidate).unwrap();
        create_marker(&protected, None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        assert_eq!(reg.marker_count(), 0);
        assert!(!reg.is_protected(&candidate));

        let discovered = reg.discover_ancestor_markers(&candidate).unwrap();

        assert_eq!(discovered, 1);
        assert!(reg.is_protected(&candidate));
        assert!(
            reg.protection_reason(&candidate)
                .unwrap()
                .contains(MARKER_FILENAME)
        );
    }

    #[test]
    fn ancestor_marker_discovery_handles_files_and_directory_root_markers() {
        let tmp = TempDir::new().unwrap();
        for directory in [false, true] {
            let parent = tmp
                .path()
                .join(if directory { "directory" } else { "file" });
            let candidate = parent.join("artifact");
            fs::create_dir_all(&parent).unwrap();
            if directory {
                fs::create_dir(&candidate).unwrap();
            } else {
                fs::write(&candidate, b"build output").unwrap();
            }
            let mut clean = ProtectionRegistry::marker_only();
            assert_eq!(clean.discover_ancestor_markers(&candidate).unwrap(), 0);
            assert!(!clean.is_protected(&candidate));

            // Directories own their marker; a regular file inherits its
            // parent's marker. A new registry represents the next scan pass.
            create_marker(if directory { &candidate } else { &parent }, None).unwrap();
            let mut protected = ProtectionRegistry::marker_only();
            assert_eq!(protected.discover_ancestor_markers(&candidate).unwrap(), 1);
            assert!(protected.is_protected(&candidate));
            if !directory {
                assert_eq!(fs::read(&candidate).unwrap(), b"build output");
            }
        }
    }

    #[test]
    fn ancestor_marker_discovery_preserves_missing_and_invalid_path_semantics() {
        let tmp = TempDir::new().unwrap();
        let protected = tmp.path().join("protected");
        fs::create_dir(&protected).unwrap();
        create_marker(&protected, None).unwrap();
        let missing = protected.join("not-created/child");
        let mut reg = ProtectionRegistry::marker_only();
        assert_eq!(reg.discover_ancestor_markers(&missing).unwrap(), 1);
        assert!(reg.is_protected(&missing));

        // ENOTDIR is still an error when an ancestor, rather than the
        // candidate itself, is a file. Unknown scope must not be approved.
        let file = tmp.path().join("file");
        fs::write(&file, b"ordinary file").unwrap();
        let mut unknown = ProtectionRegistry::marker_only();
        assert!(
            unknown
                .discover_ancestor_markers(&file.join("child"))
                .is_err()
        );
        assert!(unknown.ancestors_probed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), b"ordinary file");
    }

    #[test]
    fn discover_respects_max_depth() {
        let tmp = TempDir::new().unwrap();

        // root/a/b/c/.sbh-protect — at depth 3 from root
        let deep = tmp.path().join("a").join("b").join("c");
        fs::create_dir_all(&deep).unwrap();
        create_marker(&deep, None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        let count = reg.discover_markers(tmp.path(), 2, false).unwrap();
        assert_eq!(count, 0); // Too deep to find

        let mut reg2 = ProtectionRegistry::marker_only();
        let count2 = reg2.discover_markers(tmp.path(), 4, false).unwrap();
        assert_eq!(count2, 1);
    }

    #[test]
    fn list_protections_includes_both_sources() {
        let patterns = vec!["/data/projects/production-*".to_string()];
        let mut reg = ProtectionRegistry::new(Some(&patterns)).unwrap();
        reg.register_marker(Path::new("/data/projects/critical"));

        let list = reg.list_protections();
        assert_eq!(list.len(), 2);

        let sources: Vec<_> = list.iter().map(|e| &e.source).collect();
        assert!(
            sources
                .iter()
                .any(|s| matches!(s, ProtectionSource::MarkerFile))
        );
        assert!(
            sources
                .iter()
                .any(|s| matches!(s, ProtectionSource::ConfigPattern(_)))
        );
    }

    #[test]
    fn glob_star_matches_within_component() {
        let patterns = vec!["/tmp/cargo-target-*".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        assert!(reg.is_protected(Path::new("/tmp/cargo-target-abc")));
        assert!(reg.is_protected(Path::new("/tmp/cargo-target-xyz123")));
        // Subtree protection: children of a matched pattern are also protected.
        assert!(reg.is_protected(Path::new("/tmp/cargo-target-abc/sub")));
        assert!(!reg.is_protected(Path::new("/tmp/other")));
    }

    #[test]
    fn glob_double_star_matches_across_components() {
        let patterns = vec!["/data/**/target".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        assert!(reg.is_protected(Path::new("/data/projects/foo/target")));
        assert!(reg.is_protected(Path::new("/data/target")));
        assert!(!reg.is_protected(Path::new("/data/projects/foo/targets")));
    }

    #[test]
    fn glob_question_mark_matches_single_char() {
        let patterns = vec!["/tmp/build-?".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        assert!(reg.is_protected(Path::new("/tmp/build-A")));
        assert!(reg.is_protected(Path::new("/tmp/build-1")));
        assert!(!reg.is_protected(Path::new("/tmp/build-AB")));
        assert!(!reg.is_protected(Path::new("/tmp/build-")));
    }

    #[test]
    fn glob_matches_windows_style_paths_after_normalization() {
        let patterns = vec![r"C:\Users\*\critical-builds".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        assert!(reg.is_protected(Path::new(r"C:\Users\alice\critical-builds")));
        assert!(!reg.is_protected(Path::new(r"C:\Users\alice\other-builds")));
    }

    #[test]
    fn only_patterns_protecting_the_whole_root_cover_its_subtree() {
        let root = Path::new("/srv/sbh-cover-test/claude-501");
        for covering in [
            "/srv/sbh-cover-test/claude-*",
            "/srv/sbh-cover-test/claude-501",
            "/srv/sbh-cover-test/**",
            "/srv/sbh-cover-test/claude-*/**",
            "/srv/sbh-cover-test/claude-501/*",
            "/srv",
        ] {
            assert!(pattern_covers_subtree(covering, root), "{covering}");
        }
        for inside in [
            "**/target",
            "/srv/sbh-cover-test/claude-501/proj/target",
            "/srv/sbh-cover-test/claude-*/*/target",
            "**/*.sqlite3",
            "/srv/sbh-cover-test/claude-502",
            "/srv/sbh-cover-test/claude-5011/**",
        ] {
            assert!(!pattern_covers_subtree(inside, root), "{inside}");
        }
    }

    #[test]
    fn marker_file_with_json_metadata_is_read() {
        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join(MARKER_FILENAME);
        fs::write(
            &marker,
            r#"{
  "reason": "Critical production build",
  "protected_by": "admin"
}"#,
        )
        .unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.discover_markers(tmp.path(), 1, false).unwrap();

        let entries = reg.list_protections();
        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert!(entry.metadata.is_some());
        assert_eq!(
            entry.metadata.as_ref().unwrap().reason,
            Some("Critical production build".to_string())
        );
        assert_eq!(
            entry.metadata.as_ref().unwrap().protected_by,
            Some("admin".to_string())
        );
    }

    #[test]
    fn marker_file_with_toml_metadata_is_read() {
        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join(MARKER_FILENAME);
        fs::write(
            &marker,
            r#"
reason = "year-end backup"
added_by = "jemanuel"
protected_at = "2026-05-07T03:50:00Z"
"#,
        )
        .unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.discover_markers(tmp.path(), 1, false).unwrap();

        let entries = reg.list_protections();
        assert_eq!(entries.len(), 1);
        let metadata = entries[0].metadata.as_ref().unwrap();
        assert_eq!(metadata.reason.as_deref(), Some("year-end backup"));
        assert_eq!(metadata.protected_by.as_deref(), Some("jemanuel"));
        assert_eq!(
            metadata.protected_at.as_deref(),
            Some("2026-05-07T03:50:00Z")
        );
    }

    #[test]
    fn empty_marker_file_works() {
        let tmp = TempDir::new().unwrap();
        create_marker(tmp.path(), None).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.discover_markers(tmp.path(), 1, false).unwrap();

        assert_eq!(reg.marker_count(), 1);
        let entries = reg.list_protections();
        assert!(entries[0].metadata.is_none());
    }

    #[test]
    fn brackets_in_glob_are_literal() {
        // The glob converter escapes all regex metacharacters, so brackets
        // are treated as literal characters (not regex character classes).
        let patterns = vec!["/tmp/[build]".to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();
        assert!(reg.is_protected(Path::new("/tmp/[build]")));
        assert!(!reg.is_protected(Path::new("/tmp/b")));
    }

    #[test]
    fn protected_patterns_become_user_config_sacred_paths() {
        let tmp = TempDir::new().unwrap();
        let protected = tmp.path().join("critical");
        let glob_parent = tmp.path().join("Pictures");
        let glob = glob_parent
            .join("*.photoslibrary")
            .to_string_lossy()
            .to_string();
        let patterns = vec![
            protected.to_string_lossy().to_string(),
            glob,
            protected.to_string_lossy().to_string(),
        ];

        let catalog = sacred_paths_from_protected_patterns(&patterns);

        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog[0].kind, SacredPathKind::ExactMatch);
        assert_eq!(catalog[0].source, SacredPathSource::UserConfig);
        assert_eq!(catalog[1].kind, SacredPathKind::GlobMatch);

        let parent_overlap = find_sacred_overlaps(tmp.path(), &catalog).unwrap();
        assert!(parent_overlap.iter().any(|overlap| {
            overlap.kind == SacredOverlapKind::ParentOfSacred
                && overlap.source == SacredPathSource::UserConfig
        }));

        let child_overlap =
            find_sacred_overlaps(&glob_parent.join("Family.photoslibrary/database"), &catalog)
                .unwrap();
        assert!(
            child_overlap
                .iter()
                .any(|overlap| overlap.kind == SacredOverlapKind::ChildOfSacred)
        );
    }

    #[cfg(unix)]
    #[test]
    fn protected_patterns_match_through_existing_parent_aliases() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let alias = tmp.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let patterns = vec![alias.join("critical").to_string_lossy().to_string()];
        let reg = ProtectionRegistry::new(Some(&patterns)).unwrap();

        assert!(reg.is_protected(&real.join("critical")));
        assert!(reg.is_protected(&real.join("critical").join("target")));
    }

    #[test]
    fn read_marker_metadata_handles_garbage() {
        let tmp = TempDir::new().unwrap();
        let marker = tmp.path().join(MARKER_FILENAME);
        fs::write(&marker, "not json at all").unwrap();

        let meta = read_marker_metadata(&marker);
        assert!(meta.is_none());
    }

    #[test]
    fn read_marker_metadata_handles_missing() {
        let meta = read_marker_metadata(Path::new("/nonexistent/.sbh-protect"));
        assert!(meta.is_none());
    }

    #[test]
    fn duplicate_register_returns_false() {
        let mut reg = ProtectionRegistry::marker_only();
        assert!(reg.register_marker(Path::new("/data/projects/foo")));
        assert!(!reg.register_marker(Path::new("/data/projects/foo")));
        assert_eq!(reg.marker_count(), 1);
    }

    #[test]
    fn protection_metadata_optional_fields() {
        let meta: ProtectionMetadata = serde_json::from_str("{}").unwrap();
        assert!(meta.reason.is_none());
        assert!(meta.protected_by.is_none());
        assert!(meta.protected_at.is_none());

        let meta: ProtectionMetadata = toml::from_str("").unwrap();
        assert!(meta.reason.is_none());
        assert!(meta.protected_by.is_none());
        assert!(meta.protected_at.is_none());
    }

    #[test]
    fn marker_prefers_over_config_pattern_in_reason() {
        let patterns = vec!["/data/projects/*".to_string()];
        let mut reg = ProtectionRegistry::new(Some(&patterns)).unwrap();
        reg.register_marker(Path::new("/data/projects/critical"));

        // Marker should take precedence in reason string.
        let reason = reg
            .protection_reason(Path::new("/data/projects/critical"))
            .unwrap();
        assert!(reason.contains(MARKER_FILENAME));
    }

    #[cfg(unix)]
    #[test]
    fn register_marker_canonicalizes_symlink_aliases() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        fs::create_dir_all(real.join("nested")).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.register_marker(&alias);

        assert!(reg.is_protected(&real));
        assert!(reg.is_protected(&real.join("nested")));
        assert!(reg.is_protected(&alias.join("nested")));
    }

    #[cfg(unix)]
    #[test]
    fn remove_marker_resolves_symlink_aliases() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        let alias = tmp.path().join("alias");
        fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        create_marker(&real, None).unwrap();
        assert!(real.join(MARKER_FILENAME).exists());

        let removed = remove_marker(&alias).unwrap();
        assert!(removed);
        assert!(!real.join(MARKER_FILENAME).exists());
    }

    #[test]
    fn scan_stowaways_finds_cross_platform_markers() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("old-trash");
        fs::create_dir_all(candidate.join("nested").join(".beads")).unwrap();
        fs::write(
            candidate.join("nested").join(".beads").join("beads.db"),
            b"db",
        )
        .unwrap();
        fs::write(candidate.join("state.sqlite3"), b"sqlite").unwrap();

        let matches = scan_stowaways_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: false,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();
        let patterns = matches
            .iter()
            .map(|matched| matched.pattern.as_str())
            .collect::<HashSet<_>>();

        assert!(patterns.contains(".beads/"));
        assert!(patterns.contains("beads.db"));
        assert!(patterns.contains("*.sqlite3"));
    }

    #[test]
    fn scan_stowaways_short_circuits_by_default() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cache");
        fs::create_dir_all(candidate.join(".git")).unwrap();
        fs::write(candidate.join("state.sqlite3"), b"sqlite").unwrap();

        let matches = scan_stowaways(&candidate, cross_platform_sacred_paths()).unwrap();

        assert_eq!(matches.len(), 1);
    }

    #[test]
    fn bounded_scan_truncates_when_entry_budget_exhausted() {
        // Build a flat dir with many marker-free entries. With a tiny entry
        // budget the walk must report truncation rather than walking it all.
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("huge");
        fs::create_dir_all(&candidate).unwrap();
        for i in 0..50 {
            fs::write(candidate.join(format!("file_{i}.txt")), b"x").unwrap();
        }

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: true,
                max_entries: 5,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();

        assert!(
            result.truncated,
            "small entry budget over a large dir must truncate"
        );
        assert!(
            result.matches.is_empty(),
            "no markers present, so no definitive matches"
        );
    }

    /// REGRESSION (2026-07-24, hz2): a wide artifact tree — millions of files
    /// but few directories — must complete and be reported *reclaimable*.
    ///
    /// The legacy 20_000-*entry* budget truncated exactly the trees most worth
    /// reclaiming: a 223G cargo `target/` on hz2 blew the cap, failed closed,
    /// and became permanently un-reclaimable while the host filled to 100%.
    /// Budgeting directories instead of entries is what fixes it.
    #[test]
    fn wide_artifact_tree_past_legacy_entry_cap_stays_reclaimable() {
        const LEGACY_ENTRY_CAP: usize = 20_000;

        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cargo-target");
        // Shape mirrors a real cargo target: a handful of directories holding a
        // very large number of marker-free files.
        let deps = candidate.join("debug").join("deps");
        fs::create_dir_all(&deps).unwrap();
        for i in 0..(LEGACY_ENTRY_CAP + 500) {
            fs::write(deps.join(format!("dep_{i}.o")), b"").unwrap();
        }

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig::default(),
        )
        .unwrap();

        assert!(
            !result.truncated,
            "a wide, marker-free artifact tree must not truncate under the default \
             budget — truncation pins it as protected forever"
        );
        assert!(result.matches.is_empty(), "no sacred markers were planted");

        // The whole point: it must read as reclaimable, not fail-closed.
        let overlaps = find_sacred_overlaps_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig::default(),
        )
        .unwrap();
        assert!(
            overlaps.is_empty(),
            "marker-free artifact tree must report no sacred overlap, got: {overlaps:?}"
        );
    }

    /// Entries are matched inline from the `read_dir` iterator, so a marker
    /// sitting directly in the candidate is found without opening a single
    /// subdirectory — even when the directory budget allows only the root.
    #[test]
    fn shallow_marker_is_found_without_descending() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("project");
        // A bulky sibling subtree that a depth-first walk could dive into first.
        let bulk = candidate.join("bulk");
        fs::create_dir_all(&bulk).unwrap();
        for i in 0..200 {
            fs::write(bulk.join(format!("obj_{i}.o")), b"").unwrap();
        }
        fs::write(candidate.join("beads.db"), b"db").unwrap();

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: true,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                // Only the candidate itself may be opened.
                max_dirs: 1,
            },
        )
        .unwrap();

        assert!(
            !result.truncated,
            "finding a marker is a definitive answer, never a truncation"
        );
        assert_eq!(result.matches.len(), 1, "expected the shallow marker");
    }

    /// The directory budget is the throttle that can still truncate: a tree
    /// that is *deep and branchy* (rather than merely wide) exhausts it and
    /// must fail closed, preserving the safety invariant.
    #[test]
    fn directory_budget_still_truncates_branchy_trees() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("branchy");
        for i in 0..40 {
            fs::create_dir_all(candidate.join(format!("d_{i}")).join("nested")).unwrap();
        }

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: true,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: 5,
            },
        )
        .unwrap();

        assert!(
            result.truncated,
            "exhausting the directory budget must still fail closed"
        );
    }

    #[test]
    fn truncated_containment_scan_fails_closed_to_protected() {
        // FAIL-CLOSED INVARIANT (B4): a deep marker that the bound never reaches
        // must NOT make the candidate look reclaimable. find_sacred_overlaps
        // must report an overlap (protected) when the sub-walk is truncated.
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("artifact");
        fs::create_dir_all(&candidate).unwrap();
        // Many marker-free entries so a small budget is exhausted first.
        for i in 0..50 {
            fs::write(candidate.join(format!("obj_{i}.o")), b"x").unwrap();
        }
        // A real sacred marker exists, but the tiny budget will truncate before
        // necessarily reaching it. Either way the result must be "protected".
        fs::write(candidate.join("beads.db"), b"db").unwrap();

        let overlaps = find_sacred_overlaps_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: true,
                max_entries: 3,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();

        assert!(
            !overlaps.is_empty(),
            "truncated containment scan must fail closed (treat as protected)"
        );
    }

    #[test]
    fn bounded_scan_does_not_truncate_when_marker_found_within_budget() {
        // Finding a marker within budget is a *definitive* answer, never a
        // truncation. The candidate dir holds only the marker file, so a small
        // budget (root + marker = 2 entries) still reaches it.
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cache");
        fs::create_dir_all(&candidate).unwrap();
        fs::write(candidate.join("state.sqlite3"), b"sqlite").unwrap();

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: true,
                max_entries: 8,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();

        assert!(!result.truncated);
        assert_eq!(result.matches.len(), 1);
    }

    #[test]
    fn bounded_scan_clean_small_tree_is_not_truncated() {
        // A small, fully-walkable, marker-free tree is a definitive negative.
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("clean");
        fs::create_dir_all(candidate.join("sub")).unwrap();
        fs::write(candidate.join("a.txt"), b"x").unwrap();
        fs::write(candidate.join("sub").join("b.txt"), b"x").unwrap();

        let result = scan_stowaways_bounded(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig::default(),
        )
        .unwrap();

        assert!(!result.truncated);
        assert!(
            result.matches.is_empty(),
            "expected no stowaway matches in a clean tree, got {:?}",
            result.matches
        );
    }

    #[test]
    fn scan_stowaways_respects_max_depth() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cache");
        let deep = candidate.join("a").join("b").join("c").join("d");
        fs::create_dir_all(&deep).unwrap();
        let database = deep.join("beads.db");
        fs::write(&database, b"db").unwrap();

        let shallow = scan_stowaways_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: false,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();
        assert!(
            shallow.is_empty(),
            "expected no stowaway matches within max_depth 3, got {shallow:?}"
        );

        let deep = scan_stowaways_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 5,
                stop_after_first: false,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();
        // Every rule matching a path is reported (9f742a08): beads.db also
        // matches the generic *.db rule. All name the one file below the limit.
        assert!(!deep.is_empty());
        assert!(deep.iter().all(|found| found.path == database));
        assert!(deep.iter().any(|found| found.pattern == "beads.db"));
    }

    #[test]
    fn scan_stowaways_detects_protection_marker_without_catalog_entry() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cache");
        fs::create_dir_all(&candidate).unwrap();
        create_marker(&candidate, None).unwrap();

        let matches = scan_stowaways_with_config(
            &candidate,
            &[],
            StowawayScanConfig {
                max_depth: 1,
                stop_after_first: false,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern, MARKER_FILENAME);
        assert_eq!(matches[0].source, SacredPathSource::Marker);
    }

    #[cfg(unix)]
    #[test]
    fn scan_stowaways_does_not_follow_symlinks() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("cache");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(outside.join(".git")).unwrap();
        fs::create_dir_all(&candidate).unwrap();
        std::os::unix::fs::symlink(&outside, candidate.join("linked-outside")).unwrap();

        let matches = scan_stowaways_with_config(
            &candidate,
            cross_platform_sacred_paths(),
            StowawayScanConfig {
                max_depth: 3,
                stop_after_first: false,
                max_entries: DEFAULT_STOWAWAY_SCAN_MAX_ENTRIES,
                max_dirs: DEFAULT_STOWAWAY_SCAN_MAX_DIRS,
            },
        )
        .unwrap();

        assert!(
            matches.is_empty(),
            "expected no stowaway matches through a symlink, got {matches:?}"
        );
    }

    #[test]
    fn sacred_overlaps_cover_exact_parent_and_child_relationships() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("Users").join("operator");
        let sacred = home.join("Library").join("Messages");
        fs::create_dir_all(sacred.join("Archive")).unwrap();
        let catalog = vec![SacredPath {
            pattern: sacred.to_string_lossy().to_string(),
            kind: SacredPathKind::ExactMatch,
            reason: "Messages history is user data".to_string(),
            source: SacredPathSource::Builtin,
        }];

        let exact = find_sacred_overlaps(&sacred, &catalog).unwrap();
        assert_eq!(exact[0].kind, SacredOverlapKind::ExactMatch);

        let child = find_sacred_overlaps(&sacred.join("Archive"), &catalog).unwrap();
        assert_eq!(child[0].kind, SacredOverlapKind::ChildOfSacred);

        let parent = find_sacred_overlaps(&home, &catalog).unwrap();
        assert_eq!(parent[0].kind, SacredOverlapKind::ParentOfSacred);
    }

    #[test]
    fn sacred_overlaps_cover_glob_match_child_and_parent_relationships() {
        let tmp = TempDir::new().unwrap();
        let pictures = tmp.path().join("Pictures");
        let library = pictures.join("Family.photoslibrary");
        let database = library.join("database").join("Photos.sqlite");
        fs::create_dir_all(database.parent().unwrap()).unwrap();
        fs::write(&database, b"sqlite").unwrap();
        let catalog = vec![SacredPath {
            pattern: pictures
                .join("*.photoslibrary")
                .to_string_lossy()
                .to_string(),
            kind: SacredPathKind::GlobMatch,
            reason: "Photos libraries are user data".to_string(),
            source: SacredPathSource::Builtin,
        }];

        let exact = find_sacred_overlaps(&library, &catalog).unwrap();
        assert_eq!(exact[0].kind, SacredOverlapKind::GlobMatch);

        let child = find_sacred_overlaps(&database, &catalog).unwrap();
        assert_eq!(child[0].kind, SacredOverlapKind::ChildOfSacred);

        let parent = find_sacred_overlaps(&pictures, &catalog).unwrap();
        assert_eq!(parent[0].kind, SacredOverlapKind::ParentOfSacred);
    }

    #[cfg(unix)]
    #[test]
    fn sacred_glob_overlaps_match_through_existing_parent_aliases() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let alias = tmp.path().join("alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();

        let pictures = real.join("Pictures");
        let library = pictures.join("Family.photoslibrary");
        let database = library.join("database").join("Photos.sqlite");
        fs::create_dir_all(database.parent().unwrap()).unwrap();
        fs::write(&database, b"sqlite").unwrap();
        let catalog = vec![SacredPath {
            pattern: alias
                .join("Pictures")
                .join("*.photoslibrary")
                .to_string_lossy()
                .to_string(),
            kind: SacredPathKind::GlobMatch,
            reason: "Photos libraries are user data".to_string(),
            source: SacredPathSource::Builtin,
        }];

        let exact = find_sacred_overlaps(&library, &catalog).unwrap();
        assert_eq!(exact[0].kind, SacredOverlapKind::GlobMatch);

        let child = find_sacred_overlaps(&database, &catalog).unwrap();
        assert_eq!(child[0].kind, SacredOverlapKind::ChildOfSacred);

        let parent = find_sacred_overlaps(&pictures, &catalog).unwrap();
        assert_eq!(parent[0].kind, SacredOverlapKind::ParentOfSacred);
    }

    #[test]
    fn sacred_overlaps_include_stowaway_matches() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("old-cache");
        fs::create_dir_all(candidate.join("nested").join(".beads")).unwrap();

        let overlaps = find_sacred_overlaps(&candidate, cross_platform_sacred_paths()).unwrap();

        assert_eq!(overlaps.len(), 1);
        assert_eq!(overlaps[0].kind, SacredOverlapKind::ContainsSacred);
        assert_eq!(overlaps[0].pattern, ".beads/");
    }

    /// Agent session histories and cass data are sacred wherever the agents'
    /// home is (the fleet daemon runs as root, the agents as other users),
    /// down to their deepest descendants; ordinary caches beside them are not.
    #[test]
    fn agent_session_and_cass_data_are_sacred_under_any_home() {
        let catalog = cross_platform_sacred_paths();
        for path in [
            "/home/ubuntu/.claude/projects/-data-projects-x/abc.jsonl",
            "/home/ubuntu/.codex/sessions/2026/09/24",
            "/home/ubuntu/.gemini/tmp",
            "/home/ubuntu/.cass-memory",
            "/home/ubuntu/.local/share/coding-agent-search/index",
            "/home/ubuntu/.local/share/coding-agent-search-recovered-20260325T2115",
            "/Users/op/.claude",
            "/Users/op/Library/Application Support/com.coding-agent-search.coding-agent-search/agent_search.db",
            "/Users/op/Library/Caches/cass-fold3/segments",
        ] {
            assert!(
                !find_sacred_overlaps(Path::new(path), catalog)
                    .unwrap()
                    .is_empty(),
                "{path} must be sacred"
            );
        }
        // Nonexistent homes: a real directory would be sub-walked for sacred
        // markers, which makes the verdict depend on the test host.
        for path in [
            "/home/sbh-no-such-user/.cache/mtdt-amt-build",
            "/Users/sbh-no-such-user/Library/Caches/dsr",
            "/home/sbh-no-such-user/.local/share/sbh",
        ] {
            assert!(
                find_sacred_overlaps(Path::new(path), catalog)
                    .unwrap()
                    .is_empty(),
                "{path} must stay reclaimable"
            );
        }
    }

    #[test]
    fn absolute_root_guards_fire_independent_of_home() {
        let catalog = cross_platform_sacred_paths();

        // Sensitive root dirs (and their descendants) are sacred-vetoed by the
        // absolute /root guards, so even the loosened /root is_system_path can
        // never expose them.
        for path in [
            "/root/.ssh",
            "/root/.ssh/id_ed25519",
            "/root/.gnupg",
            "/root/.rustup",
            "/root/.rustup/toolchains/nightly/bin/rustc",
            "/root/.config",
            "/root/.local",
            "/root/.local/bin/rch",
            "/root/.cargo/config.toml",
            "/root/.cargo/credentials.toml",
        ] {
            let overlaps = find_sacred_overlaps(Path::new(path), catalog).unwrap();
            assert!(
                !overlaps.is_empty(),
                "{path} must be protected by an absolute sacred guard"
            );
            assert_eq!(overlaps[0].source, SacredPathSource::Builtin);
        }

        // The backstop's target: a stranded target dir under /root is NOT
        // sacred-protected, so the loosened is_system_path can reclaim it.
        assert!(
            find_sacred_overlaps(Path::new("/root/cass-ft-target"), catalog)
                .unwrap()
                .is_empty(),
            "the reclaimable /root target must not be sacred-protected"
        );

        // Surgical .cargo: the regenerable registry/git caches (classified
        // opaque-cargo-cache) stay reclaimable — only config/credentials are
        // guarded.
        for path in ["/root/.cargo/registry", "/root/.cargo/git"] {
            assert!(
                find_sacred_overlaps(Path::new(path), catalog)
                    .unwrap()
                    .is_empty(),
                "{path} (opaque-cargo-cache) must stay reclaimable"
            );
        }

        // HOME-independence is structural: the guards are ABSOLUTE patterns, so
        // `expand_home_pattern` returns them verbatim for ANY $HOME (it only
        // rewrites `~` / `~/`-prefixed patterns). This is why they hold for a
        // systemd *system* service where $HOME may not be /root.
        for pat in ["/root/.ssh", "/root/.rustup", "/root/.cargo/config.toml"] {
            assert!(pat.starts_with('/'));
            assert_eq!(expand_home_pattern(pat), pat);
        }
    }

    // ---- B7: memoized protected verdicts (hot-loop fix) ----

    #[test]
    fn protected_verdict_is_memoized_and_returned_on_second_lookup() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("tmp-tree");
        fs::create_dir_all(&candidate).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        assert_eq!(reg.cached_verdict_count(), 0);
        assert!(reg.cached_protected_verdict(&candidate).is_none());

        reg.cache_protected_verdict(&candidate, "contains sacred marker".to_string());

        assert_eq!(reg.cached_verdict_count(), 1);
        assert_eq!(
            reg.cached_protected_verdict(&candidate).as_deref(),
            Some("contains sacred marker")
        );
    }

    /// A busy protected tree (an agent temp dir whose mtime changes every
    /// pass) keeps its verdict while the sacred path that proved it exists,
    /// and loses it the moment that path is gone.
    #[test]
    fn witnessed_verdict_survives_tree_churn_until_the_witness_disappears() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("claude-1000");
        let witness = candidate.join("session").join("actions.db");
        fs::create_dir_all(witness.parent().unwrap()).unwrap();
        fs::write(&witness, b"db").unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.cache_witnessed_verdict(&candidate, "contains *.db".to_string(), witness.clone());

        // Churn: a new entry bumps the root mtime. An unwitnessed verdict
        // would be dropped here; this one still holds.
        std::thread::sleep(Duration::from_millis(20));
        fs::create_dir(candidate.join("new-session")).unwrap();
        filetime_bump(&candidate);
        assert_eq!(
            reg.cached_protected_verdict(&candidate).as_deref(),
            Some("contains *.db")
        );

        fs::remove_file(&witness).unwrap();
        assert!(
            reg.cached_protected_verdict(&candidate).is_none(),
            "a verdict whose witness is gone must be re-proved"
        );
        assert_eq!(reg.cached_verdict_count(), 0);
    }

    /// The unwitnessed rule is unchanged: churn forces a re-proof.
    #[test]
    fn unwitnessed_verdict_is_still_dropped_on_tree_churn() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("truncated-tree");
        fs::create_dir_all(&candidate).unwrap();
        let mut reg = ProtectionRegistry::marker_only();
        reg.cache_protected_verdict(&candidate, TRUNCATED_OVERLAP_PATTERN.to_string());

        std::thread::sleep(Duration::from_millis(20));
        fs::create_dir(candidate.join("child")).unwrap();
        filetime_bump(&candidate);
        assert!(reg.cached_protected_verdict(&candidate).is_none());
    }

    /// Move a directory's mtime a second forward so the churn is visible
    /// even on filesystems with coarse timestamps.
    fn filetime_bump(dir: &Path) {
        let later = fs::metadata(dir).unwrap().modified().unwrap() + Duration::from_secs(1);
        let file = fs::File::open(dir).unwrap();
        file.set_modified(later).unwrap();
    }

    /// The daemon builds a new registry every pass; a verdict proved by one
    /// pass must be honored by the next, with the same revalidation.
    #[test]
    fn protected_verdicts_carry_into_the_next_registry_and_still_revalidate() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("protected-tree");
        fs::create_dir_all(&candidate).unwrap();

        let mut first_pass = ProtectionRegistry::marker_only();
        first_pass.cache_protected_verdict(&candidate, "sacred overlap".to_string());

        let mut next_pass = ProtectionRegistry::marker_only();
        assert!(next_pass.cached_protected_verdict(&candidate).is_none());
        next_pass.adopt_verdict_cache(first_pass.verdict_cache_snapshot());
        assert_eq!(
            next_pass.cached_protected_verdict(&candidate).as_deref(),
            Some("sacred overlap")
        );

        let bumped = SystemTime::now() + Duration::from_secs(5);
        filetime::set_file_mtime(&candidate, filetime::FileTime::from_system_time(bumped)).unwrap();
        let mut third_pass = ProtectionRegistry::marker_only();
        third_pass.adopt_verdict_cache(next_pass.verdict_cache_snapshot());
        assert!(
            third_pass.cached_protected_verdict(&candidate).is_none(),
            "a carried verdict is re-proved once the tree changes"
        );
    }

    #[test]
    fn clean_verdicts_are_never_cached() {
        // The fail-closed invariant: only protected verdicts are memoized, so a
        // subtree that later gains a sacred marker is always re-proved. Nothing
        // in the public API can insert a "clean" verdict.
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("clean-tree");
        fs::create_dir_all(&candidate).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        // Simulate many passes over a clean tree.
        for _ in 0..5 {
            assert!(reg.cached_protected_verdict(&candidate).is_none());
        }
        assert_eq!(
            reg.cached_verdict_count(),
            0,
            "clean verdicts must never populate the cache"
        );
    }

    #[test]
    fn memoized_verdict_is_invalidated_when_root_mtime_changes() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("mutating-tree");
        fs::create_dir_all(&candidate).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.cache_protected_verdict(&candidate, "contains sacred marker".to_string());
        assert!(reg.cached_protected_verdict(&candidate).is_some());

        // Touch the root so its mtime moves, then confirm the verdict is dropped.
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(candidate.join("new-file"), b"x").unwrap();
        let bumped = SystemTime::now() + Duration::from_secs(5);
        filetime::set_file_mtime(&candidate, filetime::FileTime::from_system_time(bumped)).unwrap();

        assert!(
            reg.cached_protected_verdict(&candidate).is_none(),
            "a touched root must force the containment scan to re-run"
        );
        assert_eq!(reg.cached_verdict_count(), 0);
    }

    #[test]
    fn memoized_verdict_is_invalidated_when_candidate_disappears() {
        let tmp = TempDir::new().unwrap();
        let candidate = tmp.path().join("vanishing-tree");
        fs::create_dir_all(&candidate).unwrap();

        let mut reg = ProtectionRegistry::marker_only();
        reg.cache_protected_verdict(&candidate, "contains sacred marker".to_string());
        assert!(reg.cached_protected_verdict(&candidate).is_some());

        fs::remove_dir_all(&candidate).unwrap();
        assert!(reg.cached_protected_verdict(&candidate).is_none());
    }

    #[test]
    fn verdict_cache_is_bounded_by_capacity() {
        let tmp = TempDir::new().unwrap();
        let mut reg = ProtectionRegistry::marker_only();

        for idx in 0..(SACRED_VERDICT_CACHE_CAPACITY + 64) {
            let candidate = tmp.path().join(format!("tree-{idx}"));
            fs::create_dir_all(&candidate).unwrap();
            reg.cache_protected_verdict(&candidate, "contains sacred marker".to_string());
        }

        assert!(
            reg.cached_verdict_count() <= SACRED_VERDICT_CACHE_CAPACITY,
            "cache grew past capacity: {}",
            reg.cached_verdict_count()
        );
    }

    /// bd-5d7d: trj had more protected candidates than the cache held. Each
    /// sweep evicted every verdict just before the next sweep asked for it,
    /// so all of them were walked again.
    #[test]
    fn a_sweep_of_more_candidates_than_fit_keeps_its_hits() {
        let tmp = TempDir::new().unwrap();
        let witness = tmp.path().join("state.db");
        fs::write(&witness, b"db").unwrap();
        let mut reg = ProtectionRegistry::marker_only();
        let mut sweep = || {
            let mut proofs = 0;
            for idx in 0..(SACRED_VERDICT_CACHE_CAPACITY + 64) {
                let candidate = tmp.path().join(format!("tree-{idx}"));
                if reg.cached_protected_verdict(&candidate).is_none() {
                    proofs += 1;
                    reg.cache_witnessed_verdict(&candidate, "*.db".to_string(), witness.clone());
                }
            }
            assert_eq!(reg.cached_verdict_count(), SACRED_VERDICT_CACHE_CAPACITY);
            proofs
        };
        assert_eq!(sweep(), SACRED_VERDICT_CACHE_CAPACITY + 64);
        for _ in 0..3 {
            let proofs = sweep();
            assert!(proofs <= 65, "{proofs} verdicts were proved again");
        }
    }

    #[test]
    fn a_full_cache_drops_an_expired_verdict_before_a_live_one() {
        let tmp = TempDir::new().unwrap();
        let witness = tmp.path().join("state.db");
        fs::write(&witness, b"db").unwrap();
        let tree = |idx: usize| tmp.path().join(format!("tree-{idx}"));
        let mut reg = ProtectionRegistry::marker_only();
        for idx in 0..SACRED_VERDICT_CACHE_CAPACITY {
            reg.cache_witnessed_verdict(&tree(idx), "*.db".to_string(), witness.clone());
        }
        // Without its witness this one is held to the ten-minute limit.
        let Some(stale) = Instant::now().checked_sub(SACRED_VERDICT_CACHE_TTL) else {
            eprintln!("SKIP: the host booted less than ten minutes ago");
            return;
        };
        let entry = reg.sacred_verdict_cache.get_mut(&tree(7)).unwrap();
        entry.witness = None;
        entry.cached_at = stale;

        let newcomer = tmp.path().join("newcomer");
        reg.cache_witnessed_verdict(&newcomer, "*.db".to_string(), witness);
        assert_eq!(reg.cached_verdict_count(), SACRED_VERDICT_CACHE_CAPACITY);
        assert_eq!(reg.last_protected_reason(&tree(7)), None);
        assert_eq!(reg.last_protected_reason(&newcomer), Some("*.db"));
        let newest = tree(SACRED_VERDICT_CACHE_CAPACITY - 1);
        assert_eq!(reg.last_protected_reason(&newest), Some("*.db"));
    }
}
