//! Per-walk exclusion scopes, including configured root aliases.
//!
//! Resolve policy and root spellings once, before workers start. Ordinary
//! no-follow traversal then needs only component-aware hash lookups, not a
//! canonicalize syscall for every directory in a large artifact tree.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use super::WalkerConfig;
use crate::core::errors::{Result, SbhError};
use crate::core::paths::resolve_absolute_path;
use crate::platform::pal::{MountPoint, Platform};
use crate::scanner::protection::exclusion_path_spellings;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExclusionRelation {
    Clear,
    Excluded,
    ContainsExcluded,
    /// Another filesystem is mounted here and this walk stays on its own.
    OtherDisk,
}

/// The folders beneath `roots` where another filesystem is mounted, spelled as
/// a walk of `roots` meets them.
///
/// The mount table alone says so. A dead network disk hangs whoever touches
/// it, even for its metadata, and one such folder below a healthy root ended
/// all scans (bd-ntbv). A mount of the same device, such as a bind mount or a
/// second btrfs subvolume, is not listed: its metadata tells more.
pub fn other_disks_below(roots: &[PathBuf], mounts: &[MountPoint]) -> HashSet<PathBuf> {
    let leads_elsewhere = |mount: &MountPoint| {
        mounts
            .iter()
            .filter(|around| around.path != mount.path && mount.path.starts_with(&around.path))
            .max_by_key(|around| around.path.as_os_str().len())
            .is_some_and(|around| around.device != mount.device || around.fs_type != mount.fs_type)
    };
    let mut found = HashSet::new();
    for root in roots {
        let resolved = resolve_absolute_path(root);
        for mount in mounts {
            if mount.path != resolved
                && let Ok(below) = mount.path.strip_prefix(&resolved)
                && leads_elsewhere(mount)
            {
                found.insert(root.join(below));
            }
        }
    }
    found
}

/// The [`other_disks_below`] the roots of one walk; none when it enters them.
/// Without a mount table the walk still compares devices, folder by folder.
pub fn other_disks_to_skip(
    platform: &dyn Platform,
    roots: &[PathBuf],
    cross_devices: bool,
) -> HashSet<PathBuf> {
    if cross_devices {
        return HashSet::new();
    }
    platform.mount_points().map_or_else(
        |_| HashSet::new(),
        |mut mounts| {
            mounts.extend(platform.network_mounts());
            other_disks_below(roots, &mounts)
        },
    )
}

#[derive(Default)]
pub(super) struct WalkExclusions {
    recursive: HashSet<PathBuf>,
    exact: HashSet<PathBuf>,
    ancestors: HashSet<PathBuf>,
    other_disks: HashSet<PathBuf>,
    unresolved_roots: HashSet<PathBuf>,
}

impl WalkExclusions {
    pub(super) fn new(config: &WalkerConfig) -> Result<Self> {
        let mut result = Self::default();
        if config.excluded_paths.is_empty() {
            return Ok(result);
        }
        let resolve = |path: &Path| {
            exclusion_path_spellings(path).map_err(|source| SbhError::Io {
                path: path.to_path_buf(),
                source,
            })
        };
        let mut roots = Vec::new();
        for root in &config.root_paths {
            match resolve(root) {
                Ok(spellings) => roots.push((root, spellings)),
                Err(_) => {
                    // Unknown scope prevents admitting this root, including
                    // if its alias becomes readable after preparation. Other
                    // configured roots still have independent, valid scopes.
                    result.unresolved_roots.insert(root.clone());
                }
            }
        }
        for excluded in &config.excluded_paths {
            // Unlike an unavailable root, an unknown exclusion can overlap
            // any healthy root. Its scope must be known before any traversal.
            let spellings = resolve(excluded)?;
            // `/` prevents a whole-filesystem scan, not every scan. An alias
            // resolving to `/` has the same exact-only meaning.
            let recursive = spellings[1].parent().is_some();
            result.insert(excluded.clone(), recursive);
            for spelling in &spellings {
                result.insert(spelling.clone(), recursive);
                for (root, root_spellings) in &roots {
                    for root_spelling in root_spellings {
                        if spelling == root_spelling
                            || (recursive && root_spelling.starts_with(spelling))
                        {
                            result.insert((*root).clone(), recursive);
                        } else if let Ok(suffix) = spelling.strip_prefix(root_spelling) {
                            // Workers retain the root's original spelling,
                            // including relative paths and configured aliases.
                            result.insert(root.join(suffix), recursive);
                        }
                    }
                }
            }
        }
        Ok(result)
    }

    /// End the walk before each of these, and pass through the folders around
    /// them: measuring or deleting such a folder would reach the other disk.
    pub(super) fn end_at_other_disks(&mut self, disks: &HashSet<PathBuf>) {
        for disk in disks {
            for around in disk.ancestors().skip(1) {
                self.ancestors.insert(around.to_path_buf());
            }
            self.other_disks.insert(disk.clone());
        }
    }

    pub(super) fn root_is_unresolved(&self, root: &Path) -> bool {
        self.unresolved_roots.contains(root)
    }

    fn insert(&mut self, path: PathBuf, recursive: bool) {
        if recursive {
            for ancestor in path.ancestors().skip(1) {
                self.ancestors.insert(ancestor.to_path_buf());
            }
            self.recursive.insert(path);
        } else {
            self.exact.insert(path);
        }
    }

    fn spelling_relation(&self, path: &Path) -> ExclusionRelation {
        if self.exact.contains(path)
            || path
                .ancestors()
                .any(|parent| self.recursive.contains(parent))
        {
            ExclusionRelation::Excluded
        } else if self.other_disks.contains(path) {
            ExclusionRelation::OtherDisk
        } else if self.ancestors.contains(path) {
            ExclusionRelation::ContainsExcluded
        } else {
            ExclusionRelation::Clear
        }
    }

    pub(super) fn relation(&self, path: &Path, follow_symlinks: bool) -> ExclusionRelation {
        let direct = self.spelling_relation(path);
        if !follow_symlinks
            || matches!(
                direct,
                ExclusionRelation::Excluded | ExclusionRelation::OtherDisk
            )
            || (self.recursive.is_empty() && self.exact.is_empty())
        {
            return direct;
        }
        // Following child aliases is opt-in and needs their actual location.
        // A failed resolution is unknown scope and cannot authorize traversal.
        let Ok(resolved) = fs::canonicalize(path) else {
            return ExclusionRelation::Excluded;
        };
        match self.spelling_relation(&resolved) {
            ExclusionRelation::Clear => direct,
            relation => relation,
        }
    }
}
