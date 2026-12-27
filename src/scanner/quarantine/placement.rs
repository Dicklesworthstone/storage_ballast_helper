//! Same-filesystem placement for recoverable cleanup.
//!
//! A configured ancestor is a useful location only when it is outside the
//! candidate and on the candidate's filesystem. Resolve aliases for comparison,
//! but retain the configured spelling in records so reopening the configured
//! store still finds them. Placement is not mutation authority: the transaction
//! layer must still lock the store and recheck identity and device before rename.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use super::{QUARANTINE_DIR_NAME, device_of, mount_point_of};

/// Keep the deepest eligible configured root, or use the candidate's mount.
/// For a missing source this remains a lexical location hint; `validate`
/// refuses the subsequent mutation before creating any store directories.
pub(super) fn root_for(path: &Path, roots: &[PathBuf]) -> PathBuf {
    let base = select_base(path, roots, probe)
        .cloned()
        .unwrap_or_else(|| mount_point_of(path));
    base.join(".sbh").join(QUARANTINE_DIR_NAME)
}

fn probe(path: &Path) -> Option<(PathBuf, u64)> {
    // Resolve fresh here, not through a long-lived scanner path cache. An alias
    // may have been redirected since the scan that produced this candidate.
    let resolved = fs::canonicalize(path).ok()?;
    let device = device_of(&resolved).ok()?.0;
    Some((resolved, device))
}

fn select_base<'a>(
    path: &Path,
    roots: &'a [PathBuf],
    mut observe: impl FnMut(&Path) -> Option<(PathBuf, u64)>,
) -> Option<&'a PathBuf> {
    let source = observe(path);
    let mut best: Option<(&PathBuf, usize)> = None;
    for root in roots {
        let depth = if let Some((source_path, source_device)) = &source {
            let Some((root_path, root_device)) = observe(root) else {
                // An inaccessible root is not evidence of the right device.
                continue;
            };
            if root_device != *source_device
                || source_path == &root_path
                || !source_path.starts_with(&root_path)
            {
                continue;
            }
            root_path.components().count()
        } else {
            // Preserve the existing non-mutating hint for absent candidates.
            if root.as_path() == path || !path.starts_with(root) {
                continue;
            }
            root.components().count()
        };
        if best.is_none_or(|(previous, previous_depth)| {
            depth > previous_depth || (depth == previous_depth && root < previous)
        }) {
            best = Some((root, depth));
        }
    }
    best.map(|(root, _)| root)
}

/// Check the layout BEFORE `ensure_root` can create a protection marker inside
/// the candidate. That marker would both alter the source and make future scans
/// refuse it, even though the move into its own descendant can never succeed.
pub(super) fn validate(source: &Path, destination: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(source)?;
    if !metadata.is_file() && !metadata.is_dir() {
        return Err(invalid(
            "quarantine source is not a regular file or directory",
        ));
    }
    let source = fs::canonicalize(source)?;
    let destination = resolve_destination(destination)?;
    if destination.starts_with(&source) || source.starts_with(&destination) {
        return Err(invalid("quarantine store and source overlap"));
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Resolve an existing ancestor and append only an unambiguous missing tail.
/// A dangling symlink is an existing entry, not a missing directory that the
/// quarantine operation may repair by creating its target.
fn resolve_destination(path: &Path) -> io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    for ancestor in absolute.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let tail = absolute.strip_prefix(ancestor).map_err(io::Error::other)?;
                if tail
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
                {
                    return Err(invalid("unresolved parent traversal in quarantine store"));
                }
                return Ok(fs::canonicalize(ancestor)?.join(tail));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(invalid("quarantine store has no resolvable ancestor"))
}

#[cfg(any(test, feature = "daemon"))]
pub use scope::QuarantineScope;

/// Native scope observations belong to the retained quarantine worker, never
/// the pressure monitor. Discovering a shared mount store is only inventory
/// permission; each record must independently renew its original namespace.
#[cfg(any(test, feature = "daemon"))]
mod scope {
    use super::{Component, Path, PathBuf, fs, io};
    use crate::scanner::deletion::SkipReason;
    use crate::scanner::quarantine::{
        QuarantineInventoryIssue, QuarantineRecord, QuarantineStore, RegisteredStore,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RootBinding {
        configured: PathBuf,
        absolute: PathBuf,
        resolved: PathBuf,
        ancestor: PathBuf,
        ancestor_resolved: PathBuf,
        identity: (u64, u64),
        present: bool,
    }

    fn directory_identity(path: &Path) -> io::Result<(u64, u64)> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                "scope is not a directory",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Ok((metadata.dev(), metadata.ino()))
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "quarantine scope requires native directory identities",
            ))
        }
    }

    impl RootBinding {
        fn capture(path: &Path) -> io::Result<Self> {
            let absolute = std::path::absolute(path)?;
            for ancestor in absolute.ancestors() {
                match fs::symlink_metadata(ancestor) {
                    Ok(_) => {
                        let tail = absolute.strip_prefix(ancestor).map_err(io::Error::other)?;
                        if tail
                            .components()
                            .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
                        {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "unresolved parent traversal in quarantine scope",
                            ));
                        }
                        // An existing dangling symlink fails canonicalize; it
                        // must not become an apparently absent literal root.
                        let resolved = fs::canonicalize(ancestor)?;
                        let identity = directory_identity(&resolved)?;
                        if directory_identity(ancestor)? != identity {
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                "quarantine scope changed during observation",
                            ));
                        }
                        return Ok(Self {
                            configured: path.to_path_buf(),
                            absolute: absolute.clone(),
                            resolved: resolved.join(tail),
                            ancestor: ancestor.to_path_buf(),
                            ancestor_resolved: resolved,
                            identity,
                            present: tail.as_os_str().is_empty(),
                        });
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                "quarantine scope has no observable ancestor",
            ))
        }

        fn current(&self) -> bool {
            Self::capture(&self.configured).is_ok_and(|current| current == *self)
        }

        fn placement_bases(&self) -> io::Result<Vec<PathBuf>> {
            let mut bases = Vec::new();
            for ancestor in [&self.ancestor, &self.ancestor_resolved] {
                if directory_identity(ancestor)? != self.identity {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "quarantine placement ancestor changed",
                    ));
                }
                let mut base = ancestor.clone();
                while let Some(parent) = base.parent() {
                    if directory_identity(parent)?.0 != self.identity.0 {
                        break;
                    }
                    base = parent.to_path_buf();
                }
                // Placement follows the source's supplied ancestors. A
                // terminal alias must be followed here too: its own symlink
                // inode can live on a different filesystem from the payload.
                // Also retain the resolved spelling for older manifests.
                let resolved = fs::canonicalize(&base)?;
                for spelling in [base, resolved] {
                    if !bases.contains(&spelling) {
                        bases.push(spelling);
                    }
                }
            }
            if !self.current() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "quarantine root changed while locating its fallback",
                ));
            }
            Ok(bases)
        }
    }

    #[derive(Debug, Clone)]
    pub struct QuarantineScope {
        roots: Vec<RootBinding>,
        registered: Vec<RegisteredStore>,
        issues: Vec<QuarantineInventoryIssue>,
        cross_devices: bool,
    }

    #[derive(Debug, Default)]
    pub struct QuarantineDiscovery {
        pub(crate) stores: Vec<QuarantineStore>,
        pub(crate) issues: Vec<QuarantineInventoryIssue>,
    }

    fn issue(path: &Path, error: &(impl ToString + ?Sized)) -> QuarantineInventoryIssue {
        QuarantineInventoryIssue {
            path: path.to_path_buf(),
            error: error.to_string(),
        }
    }

    fn append_store(discovery: &mut QuarantineDiscovery, base: &Path, device: u64) {
        let store = QuarantineStore::under(base);
        if discovery
            .stores
            .iter()
            .any(|known| known.root() == store.root())
        {
            return;
        }
        match fs::symlink_metadata(store.root()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => discovery.issues.push(issue(store.root(), &error)),
            Ok(metadata) if !metadata.file_type().is_dir() => discovery.issues.push(issue(
                store.root(),
                "quarantine store is not an ordinary directory",
            )),
            Ok(_) => match directory_identity(store.root()) {
                Ok((actual, _)) if actual == device => discovery.stores.push(store),
                // A known peer filesystem is outside this inventory, not an
                // unreadable portion of the target filesystem.
                Ok(_) => {}
                Err(error) => discovery.issues.push(issue(store.root(), &error)),
            },
        }
    }

    impl QuarantineScope {
        /// Capture current root spellings and directory identities off monitor.
        /// A missing literal suffix is anchored to its existing ancestor.
        pub(crate) fn capture(roots: &[PathBuf], cross_devices: bool) -> Self {
            let mut scope = Self {
                roots: Vec::new(),
                registered: Vec::new(),
                issues: Vec::new(),
                cross_devices,
            };
            for root in roots {
                match RootBinding::capture(root) {
                    Ok(binding) => scope.roots.push(binding),
                    Err(error) => scope.issues.push(issue(root, &error)),
                }
            }
            scope
        }

        /// Add the stores `sbh clean` registered. They are looked at wherever
        /// they lie, for the entries `sbh clean` made there and no others.
        pub(crate) fn with_registered(mut self, stores: Vec<RegisteredStore>) -> Self {
            self.registered = stores;
            self
        }

        /// Whether `store` is one of the registered ones and still the
        /// directory it was.
        fn is_registered(&self, store: &QuarantineStore) -> bool {
            self.registered
                .iter()
                .any(|known| known.root == store.root() && known.is_current())
        }

        /// Whether nothing but a note led to `store`: it lies neither under a
        /// watched folder nor above one.
        pub(crate) fn only_registered(&self, store: &QuarantineStore) -> bool {
            self.registered.iter().any(|known| {
                known.root == store.root()
                    && known.base().is_some_and(|base| {
                        !self.roots.iter().any(|root| {
                            base.starts_with(&root.resolved) || root.resolved.starts_with(base)
                        })
                    })
            })
        }

        /// Find existing under-root stores on this device, and a mount fallback
        /// only when a current configured root belongs to or leads into it.
        /// Keep alias spellings until inventory can validate their manifests;
        /// aggregate accounting deduplicates the resulting native identities.
        pub(crate) fn stores_for_mount(
            &self,
            mount: &Path,
            expected_device: Option<u64>,
        ) -> QuarantineDiscovery {
            let mut discovered = QuarantineDiscovery::default();
            let binding = match RootBinding::capture(mount) {
                Ok(binding) if binding.present => binding,
                Ok(_) => {
                    discovered
                        .issues
                        .push(issue(mount, "quarantine mount is absent"));
                    return discovered;
                }
                Err(error) => {
                    discovered.issues.push(issue(mount, &error));
                    return discovered;
                }
            };
            let device = binding.identity.0;
            if expected_device.is_some_and(|expected| expected != device) {
                discovered
                    .issues
                    .push(issue(mount, "quarantine mount changed filesystem"));
                return discovered;
            }
            // A failed alias observation supplies no device affinity. Its
            // spelling may lie outside this mount while its target belongs
            // here, so only positively observed foreign roots can be omitted.
            discovered.issues.extend(self.issues.iter().cloned());
            let mut fallback = false;
            for root in &self.roots {
                let on_device = root.identity.0 == device;
                let leads_into = self.cross_devices
                    && root.present
                    && binding.resolved.starts_with(&root.resolved);
                if !on_device && !leads_into {
                    continue;
                }
                if !root.current() {
                    discovered.issues.push(issue(
                        &root.configured,
                        "configured quarantine root changed during discovery",
                    ));
                    continue;
                }
                if on_device {
                    append_store(&mut discovered, &root.configured, device);
                    append_store(&mut discovered, &root.resolved, device);
                    // The placement fallback is the highest same-device
                    // ancestor in the source spelling, which can differ from
                    // the PAL mount label (aliases and macOS firmlinks).
                    // Probe only existing stores; each record still needs
                    // strict original scope and the worker's native owner.
                    match root.placement_bases() {
                        Ok(bases) => {
                            for base in bases {
                                append_store(&mut discovered, &base, device);
                            }
                        }
                        Err(error) => discovered.issues.push(issue(&root.configured, &error)),
                    }
                    fallback |= root.resolved.starts_with(&binding.resolved);
                }
                fallback |= leads_into;
            }
            if fallback {
                append_store(&mut discovered, mount, device);
                append_store(&mut discovered, &binding.resolved, device);
            }
            for known in &self.registered {
                // One that is gone or was replaced is not this mount's
                // business: it must not make the mount's totals unknown.
                if known.device_id == device
                    && known.is_current()
                    && let Some(base) = known.base()
                {
                    append_store(&mut discovered, base, device);
                }
            }
            if !binding.current() {
                discovered.stores.clear();
                discovered
                    .issues
                    .push(issue(mount, "quarantine mount changed during discovery"));
            }
            discovered
        }

        /// Renew original-path membership before admission and at native purge
        /// gates. A shared fallback store never authorizes its unrelated peers.
        /// Existing under-root stores retain their absent-parent semantics;
        /// fallback origins need a still-bound historical parent, or a legacy
        /// parent with no alias ambiguity. Protection/exclusion/resource gates
        /// remain the caller's additional, independent restrictions.
        pub(crate) fn authorize_record(
            &self,
            store: &QuarantineStore,
            record: &QuarantineRecord,
            current_roots: &[PathBuf],
            current_cross_devices: bool,
        ) -> Result<PathBuf, SkipReason> {
            if current_cross_devices != self.cross_devices {
                return Err(SkipReason::PolicyChanged);
            }
            let original = std::path::absolute(&record.original_path)
                .map_err(|_| SkipReason::PolicyChanged)?;
            let parent = original.parent().ok_or(SkipReason::PolicyChanged)?;
            let name = original.file_name().ok_or(SkipReason::PolicyChanged)?;
            let parent = RootBinding::capture(parent).map_err(|_| SkipReason::PolicyChanged)?;
            let resolved = parent.resolved.join(name);
            let store_metadata =
                fs::symlink_metadata(store.root()).map_err(|_| SkipReason::PolicyChanged)?;
            if !store_metadata.file_type().is_dir() {
                return Err(SkipReason::PolicyChanged);
            }
            let store_identity =
                directory_identity(store.root()).map_err(|_| SkipReason::PolicyChanged)?;
            if store_identity.0 != record.device_id
                || record
                    .identity_anchor
                    .is_some_and(|anchor| anchor.store_inode != store_identity.1)
                || (parent.present && parent.identity.0 != record.device_id)
            {
                return Err(SkipReason::PolicyChanged);
            }
            let store_resolved =
                fs::canonicalize(store.root()).map_err(|_| SkipReason::PolicyChanged)?;
            for root in &self.roots {
                if !current_roots.contains(&root.configured)
                    || !resolved.starts_with(&root.resolved)
                    || (!self.cross_devices && root.identity.0 != record.device_id)
                    || !root.current()
                {
                    continue;
                }
                // The complete configured root can itself have been moved.
                // A newly recreated root is a different namespace binding.
                if root.present && resolved == root.resolved && root.identity.1 != record.inode {
                    continue;
                }
                let under_root = root.present
                    && root.identity.0 == store_identity.0
                    && store_resolved == root.resolved.join(".sbh/quarantine");
                let parent_bound = parent.present
                    && record
                        .identity_anchor
                        .and_then(|anchor| anchor.original_parent_inode)
                        .map_or_else(
                            || parent.absolute == parent.resolved,
                            |inode| inode == parent.identity.1,
                        );
                if (under_root || parent_bound) && parent.current() {
                    return Ok(resolved);
                }
            }
            // Outside the watched folders the authority is the caller of `sbh
            // clean`, who named this folder: the record says so, the store is
            // the one that run registered, and the record is anchored to it
            // (compared above). Where the original stood may be gone or
            // rebuilt by now; the payload is identified by its own inode.
            if record.made_by_clean()
                && record.identity_anchor.is_some()
                && store_resolved == store.root()
                && self.is_registered(store)
            {
                return Ok(resolved);
            }
            Err(SkipReason::PolicyChanged)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::quarantine::{QuarantineStore, QuarantineUnavailable};
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn observed(paths: &[(&str, &str, u64)]) -> impl FnMut(&Path) -> Option<(PathBuf, u64)> {
        let paths: BTreeMap<PathBuf, (PathBuf, u64)> = paths
            .iter()
            .map(|(name, resolved, device)| {
                (PathBuf::from(name), (PathBuf::from(resolved), *device))
            })
            .collect();
        move |path| paths.get(path).cloned()
    }

    fn artifact(base: &Path) -> PathBuf {
        let path = base.join("target");
        fs::create_dir_all(path.join("nested")).unwrap();
        fs::write(path.join("nested/data"), b"recoverable artifact bytes").unwrap();
        path
    }

    #[cfg(unix)]
    fn scoped_purge(
        store: &QuarantineStore,
        scope: &QuarantineScope,
        roots: &[PathBuf],
        cross_devices: bool,
    ) -> crate::scanner::quarantine::DrainOutcome {
        store
            .sweep_with_pressure_filter(
                0,
                crate::scanner::quarantine::SweepMode::Pressure,
                |record| {
                    scope
                        .authorize_record(store, record, roots, cross_devices)
                        .is_ok()
                },
                |record| {
                    scope
                        .authorize_record(store, record, roots, cross_devices)
                        .is_ok()
                },
            )
            .unwrap()
            .drained
    }

    #[cfg(unix)]
    #[test]
    fn shared_fallback_discovers_only_current_roots_records_for_native_purge() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let allowed = base.join("allowed");
        let unrelated = base.join("unrelated");
        let store = QuarantineStore::under(&base);
        let held = store
            .quarantine(&artifact(&allowed), "allowed", 25, Duration::ZERO, None)
            .unwrap();
        let retained = store
            .quarantine(&artifact(&unrelated), "unrelated", 25, Duration::ZERO, None)
            .unwrap();
        let roots = [allowed];
        let scope = QuarantineScope::capture(&roots, false);
        let discovery = scope.stores_for_mount(&base, Some(held.device_id));
        assert!(discovery.issues.is_empty());
        assert!(
            discovery
                .stores
                .iter()
                .any(|found| found.root() == store.root())
        );
        assert!(
            scope.authorize_record(&store, &held, &[], false).is_err(),
            "removing the configured root revokes admission"
        );

        let drained = scoped_purge(&store, &scope, &roots, false);
        assert_eq!(drained.counts(), (1, 25));
        assert_eq!(drained.completed[0].record.decision_id, "allowed");
        assert!(drained.failures.is_empty());
        assert!(!held.quarantine_path.exists());
        assert_eq!(
            fs::read(retained.quarantine_path.join("nested/data")).unwrap(),
            b"recoverable artifact bytes",
        );
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn missing_whole_configured_root_uses_its_anchored_parent_but_replacement_does_not() {
        for rebuilt in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let source = artifact(&base);
            let store = QuarantineStore::under(&base);
            let held = store
                .quarantine(&source, "whole-root", 25, Duration::ZERO, None)
                .unwrap();
            assert!(!source.exists());
            if rebuilt {
                fs::create_dir(&source).unwrap();
                fs::write(source.join("fresh"), b"new root").unwrap();
            }
            let roots = [source.clone()];
            let scope = QuarantineScope::capture(&roots, false);
            let discovery = scope.stores_for_mount(&base, Some(held.device_id));
            assert!(discovery.issues.is_empty());
            assert!(
                discovery
                    .stores
                    .iter()
                    .any(|found| found.root() == store.root())
            );
            let drained = scoped_purge(&store, &scope, &roots, false);
            assert_eq!(drained.entries, usize::from(!rebuilt));
            assert_eq!(held.quarantine_path.exists(), rebuilt);
            if rebuilt {
                assert_eq!(fs::read(source.join("fresh")).unwrap(), b"new root");
            }
            assert!(drained.failures.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn fallback_parent_evidence_rejects_alias_retarget_even_after_a_new_capture() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let physical = base.join("physical");
        let replacement = base.join("replacement");
        let alias = base.join("configured");
        artifact(&physical);
        artifact(&replacement);
        symlink(&physical, &alias).unwrap();
        let roots = [alias.clone()];
        let store = QuarantineStore::under(&base);
        let held = store
            .quarantine(&alias.join("target"), "aliased", 25, Duration::ZERO, None)
            .unwrap();
        let scope = QuarantineScope::capture(&roots, false);
        assert!(scope.authorize_record(&store, &held, &roots, false).is_ok());

        let mut legacy = held.clone();
        legacy
            .identity_anchor
            .as_mut()
            .unwrap()
            .original_parent_inode = None;
        assert!(
            scope
                .authorize_record(&store, &legacy, &roots, false)
                .is_err(),
            "an aliased legacy fallback has no historical parent binding",
        );
        fs::rename(&alias, base.join("old-alias")).unwrap();
        symlink(&replacement, &alias).unwrap();
        for scope in [scope, QuarantineScope::capture(&roots, false)] {
            assert!(
                scope
                    .authorize_record(&store, &held, &roots, false)
                    .is_err()
            );
            let drained = scoped_purge(&store, &scope, &roots, false);
            assert_eq!(drained.counts(), (0, 0));
            assert!(drained.failures.is_empty());
        }
        assert!(held.quarantine_path.join("nested/data").exists());
        assert!(replacement.join("target/nested/data").exists());
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn fallback_legacy_physical_parent_is_usable_but_missing_parent_stays_unknown() {
        for under_root in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let base = temp.path().canonicalize().unwrap();
            let root = base.join("root");
            let parent = root.join("project");
            let source = artifact(&parent);
            let store = QuarantineStore::under(if under_root { &root } else { &base });
            let held = store
                .quarantine(&source, "held", 25, Duration::ZERO, None)
                .unwrap();
            let roots = [root];
            let scope = QuarantineScope::capture(&roots, false);
            let mut legacy = held.clone();
            legacy
                .identity_anchor
                .as_mut()
                .unwrap()
                .original_parent_inode = None;
            assert!(
                scope
                    .authorize_record(&store, &legacy, &roots, false)
                    .is_ok(),
                "an unambiguous existing physical parent supports older manifests",
            );
            fs::rename(&parent, base.join("saved-parent")).unwrap();
            assert_eq!(
                scope.authorize_record(&store, &held, &roots, false).is_ok(),
                under_root,
                "under-root stores retain their previous absent-parent behavior",
            );
            let drained = scoped_purge(&store, &scope, &roots, false);
            assert_eq!(drained.entries, usize::from(under_root));
            assert_eq!(held.quarantine_path.exists(), !under_root);
            assert!(drained.failures.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn unchanged_parent_inode_cannot_escape_scope_through_a_child_alias() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("root");
        let parent = root.join("project");
        let source = artifact(&parent);
        let store = QuarantineStore::under(&base);
        let held = store
            .quarantine(&source, "held", 25, Duration::ZERO, None)
            .unwrap();
        let roots = [root];
        let scope = QuarantineScope::capture(&roots, false);
        assert!(scope.authorize_record(&store, &held, &roots, false).is_ok());
        let escaped = base.join("escaped");
        fs::rename(&parent, &escaped).unwrap();
        symlink(&escaped, &parent).unwrap();
        assert!(
            scope
                .authorize_record(&store, &held, &roots, false)
                .is_err()
        );
        assert_eq!(scoped_purge(&store, &scope, &roots, false).counts(), (0, 0));
        assert!(held.quarantine_path.join("nested/data").exists());
    }

    #[cfg(unix)]
    #[test]
    fn native_purge_renews_root_binding_after_recovery_witness_io() {
        use crate::scanner::quarantine::{RecoveryState, SweepMode};
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("root");
        let store = QuarantineStore::under(&base);
        let held = store
            .quarantine(&artifact(&root), "held", 25, Duration::ZERO, None)
            .unwrap();
        let roots = [root.clone()];
        let scope = QuarantineScope::capture(&roots, false);
        let replacement = base.join("replacement");
        fs::create_dir(&replacement).unwrap();
        let mut replaced = false;
        let swept = store
            .sweep_with_pressure_filter(
                0,
                SweepMode::Pressure,
                |record| {
                    scope
                        .authorize_record(&store, record, &roots, false)
                        .is_ok()
                },
                |record| {
                    if record.recovery_state == RecoveryState::PurgeStarted && !replaced {
                        fs::rename(&root, base.join("previous-root")).unwrap();
                        symlink(&replacement, &root).unwrap();
                        replaced = true;
                    }
                    scope
                        .authorize_record(&store, record, &roots, false)
                        .is_ok()
                },
            )
            .unwrap();
        assert!(
            replaced,
            "fixture must revoke after initial native admission"
        );
        assert_eq!(swept.drained.counts(), (0, 0));
        assert_eq!(swept.drained.deferred_entries, 1);
        assert!(swept.drained.failures.is_empty());
        assert!(held.quarantine_path.join("nested/data").exists());
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn fallback_discovery_keeps_unknown_aliases_incomplete_without_creating_stores() {
        use std::os::unix::fs::symlink;
        let temp = crate::tempdir_outside_git();
        let base = temp.path().canonicalize().unwrap();
        let mount = base.join("mount");
        let ordinary = mount.join("root");
        fs::create_dir_all(&ordinary).unwrap();
        let alias = base.join("outside-mount-spelling");
        symlink(mount.join("missing"), &alias).unwrap();
        let scope = QuarantineScope::capture(&[ordinary.clone(), alias.clone()], false);
        let discovery = scope.stores_for_mount(&mount, Some(device_of(&mount).unwrap().0));
        assert!(discovery.stores.is_empty());
        assert!(discovery.issues.iter().any(|problem| problem.path == alias));
        assert!(!ordinary.join(".sbh").exists());
        assert!(!mount.join(".sbh").exists());
        assert_eq!(fs::read_link(&alias).unwrap(), mount.join("missing"));
    }

    #[cfg(unix)]
    #[test]
    fn fallback_discovery_and_authority_require_cross_device_scope_for_real_peer_fs() {
        let other = match tempfile::tempdir_in("/dev/shm") {
            Ok(other) => other,
            Err(error) => {
                eprintln!("native cross-device fallback not exercised: {error}");
                return;
            }
        };
        let base = other.path().canonicalize().unwrap();
        let device = device_of(&base).unwrap().0;
        let Some(ancestor) = base.ancestors().find(|ancestor| {
            device_of(ancestor).is_ok_and(|(parent_device, _)| parent_device != device)
        }) else {
            eprintln!("native cross-device fallback not exercised: no foreign ancestor");
            return;
        };
        let roots = [ancestor.to_path_buf()];
        let store = QuarantineStore::under(&base);
        let held = store
            .quarantine(&artifact(&base), "crossed", 25, Duration::ZERO, None)
            .unwrap();
        let blocked = QuarantineScope::capture(&roots, false);
        let absent = blocked.stores_for_mount(&base, Some(device));
        assert!(absent.stores.is_empty());
        assert!(
            absent.issues.is_empty(),
            "a known foreign root is not an inventory hole"
        );
        assert!(
            blocked
                .authorize_record(&store, &held, &roots, false)
                .is_err()
        );

        let allowed = QuarantineScope::capture(&roots, true);
        let found = allowed.stores_for_mount(&base, Some(device));
        assert!(found.issues.is_empty());
        assert!(
            found
                .stores
                .iter()
                .any(|candidate| candidate.root() == store.root())
        );
        assert!(
            allowed
                .authorize_record(&store, &held, &roots, true)
                .is_ok()
        );
        assert!(
            allowed
                .authorize_record(&store, &held, &roots, false)
                .is_err()
        );
        let changed = allowed.stores_for_mount(&base, Some(device.wrapping_add(1)));
        assert!(changed.stores.is_empty());
        assert!(!changed.issues.is_empty());
        assert_eq!(
            scoped_purge(&store, &allowed, &roots, true).counts(),
            (1, 25)
        );
        assert!(!held.quarantine_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn source_spelling_fallback_survives_a_whole_root_move_through_a_foreign_alias() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let other = match tempfile::tempdir_in("/dev/shm") {
            Ok(other) => other,
            Err(error) => {
                eprintln!("native aliased fallback not exercised: {error}");
                return;
            }
        };
        let physical = other.path().canonicalize().unwrap();
        let device = device_of(&physical).unwrap().0;
        if device_of(&base).unwrap().0 == device {
            eprintln!("native aliased fallback not exercised: fixtures share a device");
            return;
        }
        let alias = base.join("alias");
        symlink(&physical, &alias).unwrap();
        let source = artifact(&alias);
        let roots = [source.clone()];
        let placement = root_for(&source, &roots);
        assert_eq!(placement, alias.join(".sbh/quarantine"));
        let store = QuarantineStore::at(placement);
        let held = store
            .quarantine(&source, "aliased-whole-root", 25, Duration::ZERO, None)
            .unwrap();
        assert!(!source.exists());

        // The PAL's native owner has a different spelling from the fallback
        // selected above. Discovery must recover placement's supplied path,
        // whose spelling is also retained in the manifest.
        let mount = mount_point_of(&physical);
        assert_ne!(mount, alias);
        let scope = QuarantineScope::capture(&roots, false);
        let discovered = scope.stores_for_mount(&mount, Some(device));
        assert!(
            discovered
                .stores
                .iter()
                .any(|found| found.root() == store.root())
        );
        assert!(scope.authorize_record(&store, &held, &roots, false).is_ok());
        assert_eq!(
            scoped_purge(&store, &scope, &roots, false).counts(),
            (1, 25)
        );
        assert!(!held.quarantine_path.exists());
        assert!(!source.exists());
        assert!(store.stuck_entries().unwrap().is_empty());
    }

    #[test]
    fn foreign_filesystem_roots_are_not_placement_candidates() {
        let source = Path::new("/cache/mounted/target");
        let roots = vec![PathBuf::from("/cache"), PathBuf::from("/cache/mounted")];
        let selected = select_base(
            source,
            &roots,
            observed(&[
                ("/cache/mounted/target", "/cache/mounted/target", 2),
                ("/cache", "/cache", 1),
                ("/cache/mounted", "/cache/mounted", 2),
            ]),
        );
        assert_eq!(selected, Some(&roots[1]));
        assert!(
            select_base(
                source,
                &roots[..1],
                observed(&[
                    ("/cache/mounted/target", "/cache/mounted/target", 2),
                    ("/cache", "/cache", 1),
                ]),
            )
            .is_none()
        );
    }

    #[test]
    fn the_candidate_itself_is_never_selected_as_a_store_base() {
        let source = Path::new("/cache/target");
        let roots = vec![PathBuf::from("/cache"), source.to_path_buf()];
        assert_eq!(
            select_base(
                source,
                &roots,
                observed(&[
                    ("/cache/target", "/cache/target", 7),
                    ("/cache", "/cache", 7),
                ]),
            ),
            Some(&roots[0])
        );
    }

    #[test]
    fn unknown_roots_cannot_claim_a_known_sources_device() {
        let source = Path::new("/cache/target");
        let roots = vec![PathBuf::from("/cache")];
        assert!(
            select_base(
                source,
                &roots,
                observed(&[("/cache/target", "/cache/target", 7)]),
            )
            .is_none()
        );
    }

    #[test]
    fn aliases_are_compared_by_location_but_keep_the_configured_spelling() {
        let source = Path::new("/physical/work/target");
        let roots = vec![PathBuf::from("/alias"), PathBuf::from("/physical")];
        assert_eq!(
            select_base(
                source,
                &roots,
                observed(&[
                    ("/physical/work/target", "/physical/work/target", 7),
                    ("/alias", "/physical/work", 7),
                    ("/physical", "/physical", 7),
                ]),
            ),
            Some(&roots[0])
        );
    }

    #[test]
    fn aliases_to_the_source_are_also_excluded() {
        let source = Path::new("/physical/target");
        let roots = vec![PathBuf::from("/alias")];
        assert!(
            select_base(
                source,
                &roots,
                observed(&[
                    ("/physical/target", "/physical/target", 7),
                    ("/alias", "/physical/target", 7),
                ]),
            )
            .is_none()
        );
    }

    #[test]
    fn missing_sources_keep_lexical_hints_without_authorizing_mutation() {
        let roots = vec![PathBuf::from("/cache"), PathBuf::from("/cache/work")];
        assert_eq!(
            select_base(Path::new("/cache/work/target"), &roots, |_| None),
            Some(&roots[1])
        );
        let temp = tempfile::tempdir().unwrap();
        let store = QuarantineStore::at(temp.path().join("new-store"));
        assert!(
            store
                .quarantine(
                    &temp.path().join("missing"),
                    "missing",
                    1,
                    Duration::ZERO,
                    None,
                )
                .is_err()
        );
        assert!(!store.root().exists());
    }

    #[test]
    fn equal_physical_roots_have_a_stable_tie_break() {
        let source = Path::new("/physical/target");
        for roots in [
            vec![PathBuf::from("/alias-b"), PathBuf::from("/alias-a")],
            vec![PathBuf::from("/alias-a"), PathBuf::from("/alias-b")],
        ] {
            let selected = select_base(
                source,
                &roots,
                observed(&[
                    ("/physical/target", "/physical/target", 7),
                    ("/alias-a", "/physical", 7),
                    ("/alias-b", "/physical", 7),
                ]),
            );
            assert_eq!(selected.map(PathBuf::as_path), Some(Path::new("/alias-a")));
        }
    }

    #[test]
    fn a_scan_root_candidate_can_be_quarantined_and_restored_from_its_parent() {
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let roots = vec![temp.path().to_path_buf(), source.clone()];
        let root = root_for(&source, &roots);
        assert_eq!(root, temp.path().join(".sbh/quarantine"));
        let store = QuarantineStore::at(root.clone());
        let record = store
            .quarantine(&source, "root-candidate", 25, Duration::from_hours(1), None)
            .unwrap();
        assert!(!source.exists());
        assert!(record.quarantine_path.join("nested/data").is_file());
        assert!(!record.quarantine_path.join(".sbh").exists());
        // Reopen rather than relying on the instance that performed the move.
        let reopened = QuarantineStore::at(root);
        assert_eq!(reopened.records().unwrap().len(), 1);
        reopened.restore("root-candidate", false).unwrap();
        assert_eq!(
            fs::read(source.join("nested/data")).unwrap(),
            b"recoverable artifact bytes"
        );
    }

    #[test]
    fn overlapping_store_is_refused_before_creating_a_protection_marker() {
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let store = QuarantineStore::under(&source);
        let error = store
            .quarantine(&source, "overlap", 25, Duration::ZERO, None)
            .unwrap_err();
        assert!(matches!(error, QuarantineUnavailable::RootUnavailable(_)));
        assert!(!source.join(".sbh").exists());
        assert_eq!(
            fs::read(source.join("nested/data")).unwrap(),
            b"recoverable artifact bytes"
        );
    }

    #[test]
    fn a_source_already_inside_the_store_is_refused_without_new_bookkeeping() {
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let store = QuarantineStore::at(temp.path().to_path_buf());
        assert!(
            store
                .quarantine(&source, "inside", 25, Duration::ZERO, None)
                .is_err()
        );
        assert!(!store.root().join(".sbh-protect").exists());
        assert!(!store.root().join("inside.pending").exists());
        assert!(source.join("nested/data").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_store_alias_into_the_source_is_refused_before_creating_its_missing_tail() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let alias = temp.path().join("alias");
        symlink(&source, &alias).unwrap();
        let store = QuarantineStore::under(&alias);
        assert!(
            store
                .quarantine(&source, "aliased-overlap", 25, Duration::ZERO, None)
                .is_err()
        );
        assert!(!source.join(".sbh").exists());
        assert!(source.join("nested/data").is_file());
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_store_alias_is_not_repaired_inside_the_source() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let alias = temp.path().join("dangling");
        symlink(source.join("not-created"), &alias).unwrap();
        let store = QuarantineStore::under(&alias);
        assert!(
            store
                .quarantine(&source, "dangling", 25, Duration::ZERO, None)
                .is_err()
        );
        assert!(!source.join("not-created").exists());
        assert!(
            fs::symlink_metadata(alias)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[cfg(unix)]
    #[test]
    fn configured_alias_store_can_be_reopened_for_undo() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let physical = temp.path().join("physical");
        fs::create_dir(&physical).unwrap();
        let source = artifact(&physical);
        let alias = temp.path().join("configured");
        symlink(&physical, &alias).unwrap();
        let root = root_for(&source, std::slice::from_ref(&alias));
        assert_eq!(root, alias.join(".sbh/quarantine"));
        QuarantineStore::at(root)
            .quarantine(&source, "alias-undo", 25, Duration::ZERO, None)
            .unwrap();
        let reopened = QuarantineStore::under(&alias);
        assert_eq!(reopened.records().unwrap().len(), 1);
        reopened.restore("alias-undo", false).unwrap();
        assert_eq!(
            fs::read(source.join("nested/data")).unwrap(),
            b"recoverable artifact bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn foreign_filesystem_beneath_a_watched_alias_gets_a_local_recoverable_store() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let other = match tempfile::tempdir_in("/dev/shm") {
            Ok(other) => other,
            Err(error) => {
                eprintln!("cross-filesystem placement not exercised: {error}");
                return;
            }
        };
        if device_of(temp.path()).unwrap().0 == device_of(other.path()).unwrap().0 {
            eprintln!("cross-filesystem placement not exercised: scratch devices are identical");
            return;
        }
        artifact(other.path());
        let alias = temp.path().join("mounted");
        symlink(other.path(), &alias).unwrap();
        let source = alias.join("target");
        let root = root_for(&source, &[temp.path().to_path_buf()]);
        assert_eq!(root, alias.join(".sbh/quarantine"));
        let store = QuarantineStore::at(root.clone());
        store
            .quarantine(&source, "other-device", 25, Duration::ZERO, None)
            .unwrap();
        assert!(!source.exists());
        assert!(!temp.path().join(".sbh").exists());
        assert_eq!(
            device_of(store.root()).unwrap().0,
            device_of(other.path()).unwrap().0
        );
        QuarantineStore::at(root)
            .restore("other-device", false)
            .unwrap();
        assert_eq!(
            fs::read(source.join("nested/data")).unwrap(),
            b"recoverable artifact bytes"
        );
    }

    #[test]
    fn ambiguous_missing_parent_traversal_does_not_create_directories() {
        let temp = tempfile::tempdir().unwrap();
        let source = artifact(temp.path());
        let destination = temp.path().join("missing/../target/.sbh/quarantine");
        assert!(validate(&source, &destination).is_err());
        assert!(!temp.path().join("missing").exists());
        assert!(!source.join(".sbh").exists());
    }
}
