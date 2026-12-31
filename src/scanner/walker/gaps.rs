//! What a walk did not see, and what that leaves open about the folders
//! around it (bd-brq6).
//!
//! A folder may go only when the walk saw everything inside it, so unseen
//! ground always holds each folder that contains it. Whether it also holds
//! what lies *below* depends on why the walk stopped there. An unread listing
//! may still show a `.sbh-protect` marker, and a verdict that never arrived
//! may have been a veto. A folder whose names were all read and whose verdict
//! arrived has neither left to give: a subfolder the walk went through in full
//! stands on its own evidence.
//!
//! Treating both alike held every candidate of a pass that ran out of time,
//! because the scan root itself was still being worked on, and every candidate
//! below a folder listed in windows, in every pass.
//!
//! Scan roots can nest, and each is walked in its own right. A folder between
//! two of them may never be read: it can lie on another disk or too deep for
//! the outer walk. It holds nothing; the executor looks for a marker in every
//! folder above a candidate before it deletes one.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Deliberately skipped places kept one by one. Above this the deepest are
/// replaced by the folder that contains them, which holds at least as much.
/// Hosts whose trees run past `scanner.max_depth` skip 34,000 to 131,000
/// places a pass (hz3, hz4, trj, 2026-12-23).
const MAX_SKIPPED: usize = 65_536;

/// What a gap says about the folders below it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Below {
    /// Each folder below stands on its own evidence, if it has any.
    Separate,
    /// No folder below may be judged.
    Unknown,
}

/// Ground one walk left unseen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalkGaps {
    /// Ground a later pass still has to visit.
    unfinished: HashMap<PathBuf, Below>,
    /// Ground policy, depth or a mount boundary keeps the walk out of. The
    /// walk is complete without it; deleting a folder around it is not safe.
    skipped: HashMap<PathBuf, Below>,
    /// Folders whose listing was longer than the walk's window. Each is among
    /// `unfinished` too, where nothing says why.
    long_listings: HashSet<PathBuf>,
    /// Whether `skipped` already holds folders standing for places below them.
    folded: bool,
    roots: HashSet<PathBuf>,
}

fn note(gaps: &mut HashMap<PathBuf, Below>, path: &Path, below: Below) {
    if let Some(known) = gaps.get_mut(path) {
        *known = below.max(*known);
    } else {
        gaps.insert(path.to_path_buf(), below);
    }
}

impl WalkGaps {
    pub fn of_walk(roots: &[PathBuf]) -> Self {
        Self {
            roots: roots.iter().cloned().collect(),
            ..Self::default()
        }
    }

    pub fn leave_unfinished(&mut self, path: &Path, below: Below) {
        note(&mut self.unfinished, path, below);
    }

    /// The walk processed one window of this folder's listing, and the listing
    /// goes on.
    pub fn cut_short(&mut self, path: &Path) {
        self.long_listings.insert(path.to_path_buf());
    }

    /// The first folder, in path order, whose listing was cut short.
    pub fn long_listing(&self) -> Option<&Path> {
        self.long_listings.iter().min().map(PathBuf::as_path)
    }

    pub fn skip(&mut self, path: &Path, below: Below) {
        self.skip_within(path, below, MAX_SKIPPED);
    }

    /// The folder that can stand for `path`. Above a scan root lies the ground
    /// of another one, or none at all, and it may be another disk's.
    fn stand_in<'a>(&self, path: &'a Path) -> Option<&'a Path> {
        path.parent().filter(|_| !self.roots.contains(path))
    }

    fn skip_within(&mut self, path: &Path, below: Below, limit: usize) {
        if self.folded
            && std::iter::successors(self.stand_in(path), |folder| self.stand_in(folder))
                .any(|folder| self.skipped.get(folder) == Some(&Below::Unknown))
        {
            return;
        }
        note(&mut self.skipped, path, below);
        if self.skipped.len() > limit {
            self.fold(limit / 2);
        }
    }

    /// Replace the deepest skipped places by the folders containing them until
    /// at most `room` are left, or only scan roots are. Such a folder is
    /// [`Below::Unknown`], so it holds itself, everything around it and
    /// everything in it: no folder the single places held is let go.
    fn fold(&mut self, room: usize) {
        let depth = |path: &Path| path.components().count();
        while self.skipped.len() > room.max(1) {
            let Some(deepest) = self
                .skipped
                .keys()
                .filter(|path| self.stand_in(path).is_some())
                .map(|path| depth(path))
                .max()
            else {
                return;
            };
            let (deep, mut kept): (HashMap<_, _>, HashMap<_, _>) =
                std::mem::take(&mut self.skipped)
                    .into_iter()
                    .partition(|(path, _)| depth(path) == deepest && self.stand_in(path).is_some());
            for folder in deep.keys().filter_map(|path| self.stand_in(path)) {
                note(&mut kept, folder, Below::Unknown);
            }
            self.skipped = kept;
            self.folded = true;
        }
    }

    /// Whether the walk went everywhere it was meant to go.
    pub fn is_finished(&self) -> bool {
        self.unfinished.is_empty()
    }

    /// The places a later pass still has to visit, in path order.
    pub fn unfinished_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<_> = self.unfinished.keys().cloned().collect();
        paths.sort_unstable();
        paths
    }

    /// Every gap, whatever its reason. A path can come twice.
    pub fn iter(&self) -> impl Iterator<Item = (&Path, Below)> {
        self.unfinished
            .iter()
            .chain(&self.skipped)
            .map(|(path, below)| (path.as_path(), *below))
    }

    #[cfg(test)]
    pub fn skipped(&self, path: &Path) -> Option<Below> {
        self.skipped.get(path).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule the coverage check applies to one candidate.
    fn holds(gaps: &WalkGaps, candidate: &Path) -> bool {
        gaps.iter().any(|(gap, below)| {
            gap.starts_with(candidate) || (below == Below::Unknown && candidate.starts_with(gap))
        })
    }

    #[test]
    fn the_stricter_reason_for_one_place_wins_in_either_order() {
        for order in [
            [Below::Separate, Below::Unknown],
            [Below::Unknown, Below::Separate],
        ] {
            let mut gaps = WalkGaps::default();
            for below in order {
                gaps.leave_unfinished(Path::new("/r/a"), below);
                gaps.skip(Path::new("/r/b"), below);
            }
            let mut kinds: Vec<_> = gaps.iter().collect();
            kinds.sort_unstable();
            assert_eq!(
                kinds,
                [
                    (Path::new("/r/a"), Below::Unknown),
                    (Path::new("/r/b"), Below::Unknown)
                ]
            );
            assert_eq!(gaps.unfinished_paths(), [PathBuf::from("/r/a")]);
        }
    }

    /// bd-brq6: past its limit the list used to be dropped, and with it every
    /// candidate of the pass.
    #[test]
    fn a_full_list_of_skipped_places_falls_back_to_their_folders() {
        const LIMIT: usize = 64;
        let mut exact = WalkGaps::default();
        let mut bounded = WalkGaps::default();
        // 40 folders with 10 skipped places each, and one shallow place.
        exact.skip(Path::new("/r/kept"), Below::Separate);
        bounded.skip_within(Path::new("/r/kept"), Below::Separate, LIMIT);
        for folder in 0..40 {
            for place in 0..10 {
                let path = PathBuf::from(format!("/r/deep/f{folder:02}/p{place}"));
                exact.skip(&path, Below::Separate);
                bounded.skip_within(&path, Below::Separate, LIMIT);
                assert!(bounded.skipped.len() <= LIMIT);
            }
        }
        assert_eq!(exact.skipped.len(), 401);
        assert!(!bounded.skipped.is_empty());

        for (gap, _) in exact.iter() {
            for held in gap.ancestors() {
                assert!(holds(&bounded, held), "{} was let go", held.display());
            }
        }
        // Folders apart from the skipped ones, and those below a shallow
        // place, keep their own evidence.
        for free in ["/r/other", "/r/other/target", "/r/kept/target"] {
            assert!(!holds(&exact, Path::new(free)), "{free}");
            assert!(!holds(&bounded, Path::new(free)), "{free}");
        }
    }

    #[test]
    fn folding_ends_at_the_top_of_the_tree() {
        let mut gaps = WalkGaps::default();
        for place in 0..9 {
            gaps.skip_within(Path::new(&format!("/p{place}")), Below::Separate, 4);
        }
        assert_eq!(gaps.skipped(Path::new("/")), Some(Below::Unknown));
        assert_eq!(gaps.skipped.len(), 1);
    }

    /// `/r/disk` may be another disk. Written down as `/r`, its gaps would
    /// speak for the wrong one, and a folder that only an alias on that disk
    /// can protect would no longer be held.
    #[test]
    fn folding_ends_at_a_scan_root() {
        let roots = ["/r", "/r/disk"].map(PathBuf::from);
        let mut gaps = WalkGaps::of_walk(&roots);
        gaps.skip_within(&roots[1], Below::Separate, 4);
        for round in 0..3 {
            for place in 0..9 {
                for folder in ["/r/disk", "/r/a/b", "/r/c/d"] {
                    let path = PathBuf::from(format!("{folder}/p{round}{place}"));
                    gaps.skip_within(&path, Below::Separate, 4);
                }
            }
        }
        let mut left: Vec<_> = gaps.iter().collect();
        left.sort_unstable();
        assert_eq!(
            left,
            [
                (Path::new("/r"), Below::Unknown),
                (Path::new("/r/disk"), Below::Unknown)
            ]
        );
    }
}
