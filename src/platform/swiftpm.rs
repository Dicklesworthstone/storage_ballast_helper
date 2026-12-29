//! Deny-only output scopes for live Swift Package Manager invocations.
//!
//! SwiftPM defaults to .build beside the nearest ancestor Package.swift. CLI
//! paths and SWIFTPM_BUILD_DIR use the original cwd, before --package-path
//! changes it. Preserve positive output scopes and revoke coverage when that
//! original base cannot be recovered from a later process observation.
//!
//! Like Cargo default-output discovery, manifest probes are cached only for
//! one sweep and bounded across processes. Read metadata only, never execute
//! or read Swift source. Upstream contracts: CoreCommands/Options.swift and
//! CoreCommands/SwiftCommandState.swift in swiftlang/swift-package-manager.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use super::build_environment::Tool;
use super::{build_environment, build_invocation};
use crate::daemon::coverage::ask;

const MAX_ANCESTORS: usize = 32;
const MAX_MANIFESTS: usize = 512;
const MAX_PATH_BYTES: usize = 8192;
const MAX_CACHED_PATH_BYTES: usize = 1024 * 1024;

pub struct Evidence {
    pub directories: Vec<PathBuf>,
    pub complete: bool,
    pub incomplete: Option<String>,
}

impl Evidence {
    fn new() -> Self {
        Self {
            directories: Vec::new(),
            complete: true,
            incomplete: None,
        }
    }

    fn missing(&mut self, reason: impl Into<String>) {
        self.complete = false;
        if self.incomplete.is_none() {
            self.incomplete = Some(reason.into());
        }
    }

    fn add(&mut self, value: &[u8], base: Option<&Path>) {
        if value.is_empty() || value.len() > MAX_PATH_BYTES {
            self.missing("a SwiftPM output directory is empty or too long");
            return;
        }
        let value = PathBuf::from(OsString::from_vec(value.to_vec()));
        let path = if value.is_absolute() {
            value
        } else if let Some(base) = base.filter(|path| path.is_absolute()) {
            // Preserve symlink-sensitive '..'; scope insertion resolves it.
            base.join(value)
        } else {
            self.missing("a relative SwiftPM output has no known original working directory");
            return;
        };
        self.push(path);
    }

    fn push(&mut self, path: PathBuf) {
        if path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES {
            self.missing("a SwiftPM output directory is too long");
        } else if !self.directories.contains(&path) {
            self.directories.push(path);
        }
    }
}

#[derive(Clone)]
enum Manifest {
    Present,
    Missing,
    Unavailable(String),
}

#[derive(Default)]
pub struct Resolver {
    manifests: BTreeMap<PathBuf, Manifest>,
    path_bytes: usize,
}

impl Resolver {
    /// The callback must check the native sweep deadline before every probe.
    /// Completeness covers this lookup, not process visibility or atomicity.
    pub fn observe(
        &mut self,
        tool: Tool,
        argv: &[u8],
        environment: &[u8],
        cwd: Option<&Path>,
        mut probe: impl FnMut(&Path) -> io::Result<bool>,
    ) -> Evidence {
        let mut evidence = Evidence::new();
        let Some(request) = build_invocation::swiftpm_request(argv) else {
            if tool == Tool::SwiftPm {
                evidence.missing("the SwiftPM executable's invocation was not understood");
            }
            return evidence;
        };
        if !request.complete {
            evidence.missing("SwiftPM arguments contain an unresolved option or missing operand");
        }
        if !environment.is_empty() && !environment.ends_with(b"\0") {
            evidence.missing("the SwiftPM process environment was truncated");
        }
        let cwd = cwd.filter(|path| path.is_absolute());
        let original_cwd = if request.package_path.is_none() {
            cwd
        } else {
            None
        };
        // SwiftPM's own test harness intentionally disables this override.
        let env_output =
            if build_environment::value(environment, b"SWIFTPM_TESTS_MODULECACHE").is_none() {
                build_environment::value(environment, b"SWIFTPM_BUILD_DIR")
            } else {
                None
            };
        let overrides = [env_output, request.scratch_path, request.build_path];
        for output in overrides.into_iter().flatten() {
            evidence.add(output, original_cwd);
        }
        if overrides.iter().any(Option::is_some) {
            return evidence;
        }

        let package = request
            .package_path
            .map(|value| PathBuf::from(OsString::from_vec(value.to_vec())));
        let start = match package.as_deref() {
            Some(path) if path.is_absolute() && Some(path) == cwd => Some(path),
            Some(path) if path.is_absolute() => {
                // Before chdir, or through a symlink spelling, lexical parents
                // may belong to a different package. The observed cwd is the
                // only physical ancestry we can retain without guessing.
                evidence.missing("--package-path does not match the observed working directory");
                cwd
            }
            Some(_) => {
                // cwd may be the selected package already, or may still be
                // the original cwd before chdir. Keep its positive scope.
                evidence.missing("a relative --package-path has an unknown original base");
                cwd
            }
            None => cwd,
        };
        if let Some(start) = start {
            self.default_output(start, &mut evidence, &mut probe);
        } else {
            evidence.missing("the SwiftPM package working directory is unknown");
        }
        evidence
    }

    fn default_output(
        &mut self,
        start: &Path,
        evidence: &mut Evidence,
        probe: &mut impl FnMut(&Path) -> io::Result<bool>,
    ) {
        for (index, directory) in start.ancestors().enumerate() {
            if index >= MAX_ANCESTORS {
                evidence.missing("SwiftPM package discovery exceeded its ancestor limit");
                return;
            }
            let path = directory.join("Package.swift");
            match self.manifest(&path, probe) {
                Manifest::Present => {
                    evidence.push(directory.join(".build"));
                    return;
                }
                Manifest::Missing => {}
                Manifest::Unavailable(reason) => {
                    evidence.missing(reason);
                    return;
                }
            }
        }
        // A live build may have loaded a manifest that has since moved.
        evidence.missing("no SwiftPM package manifest was found for the live invocation");
    }

    fn manifest(
        &mut self,
        path: &Path,
        probe: &mut impl FnMut(&Path) -> io::Result<bool>,
    ) -> Manifest {
        if let Some(cached) = self.manifests.get(path) {
            return cached.clone();
        }
        let bytes = path.as_os_str().as_encoded_bytes().len();
        if bytes > MAX_PATH_BYTES
            || self.manifests.len() >= MAX_MANIFESTS
            || bytes > MAX_CACHED_PATH_BYTES.saturating_sub(self.path_bytes)
        {
            return Manifest::Unavailable(
                "SwiftPM manifest discovery exhausted its work budget".into(),
            );
        }
        let observed = match probe(path) {
            Ok(true) => Manifest::Present,
            Ok(false) => Manifest::Missing,
            Err(_) => Manifest::Unavailable(format!(
                "SwiftPM manifest metadata could not be observed: {}",
                path.display()
            )),
        };
        self.path_bytes += bytes;
        self.manifests.insert(path.to_path_buf(), observed.clone());
        observed
    }
}

/// A dangling or changing manifest symlink is unknown, not proved absence.
/// A build can work on a server that is gone, so this waits only so long.
pub fn manifest_exists(path: &Path) -> io::Result<bool> {
    ask(path, look_for_manifest)
}

fn look_for_manifest(path: &Path) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if metadata.is_symlink() {
        return fs::metadata(path).map(|target| target.is_file());
    }
    Ok(metadata.is_file())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn explicit(argv: &[u8], environment: &[u8], cwd: Option<&Path>) -> Evidence {
        Resolver::default().observe(Tool::Swift, argv, environment, cwd, |_| {
            panic!("an explicit output must not trigger default-manifest discovery")
        })
    }

    #[test]
    fn swiftpm_default_output_uses_nearest_manifest_and_a_per_sweep_cache() {
        let mut resolver = Resolver::default();
        let mut probes = Vec::new();
        for _ in 0..2 {
            let evidence = resolver.observe(
                Tool::SwiftPm,
                b"/opt/swift/swift-build\0-c\0release\0",
                b"",
                Some(Path::new("/project/Sources/Example")),
                |path| {
                    probes.push(path.to_path_buf());
                    Ok(path == Path::new("/project/Package.swift"))
                },
            );
            assert!(evidence.complete, "{:?}", evidence.incomplete);
            assert_eq!(evidence.directories, vec![PathBuf::from("/project/.build")]);
        }
        assert_eq!(probes.len(), 3, "one metadata probe per path per sweep");
    }

    #[test]
    fn swiftpm_absolute_package_path_waits_for_observed_chdir() {
        for cwd in ["/original", "/selected"] {
            let evidence = Resolver::default().observe(
                Tool::Swift,
                b"swift\0test\0--package-path=/selected\0",
                b"",
                Some(Path::new(cwd)),
                |path| Ok(path == Path::new("/selected/Package.swift")),
            );
            assert_eq!(evidence.complete, cwd == "/selected");
            if cwd == "/selected" {
                assert_eq!(
                    evidence.directories,
                    vec![PathBuf::from("/selected/.build")]
                );
            } else {
                assert!(evidence.directories.is_empty());
            }
        }
    }

    #[test]
    fn swiftpm_symlink_package_spelling_cannot_select_unrelated_lexical_parents() {
        let evidence = Resolver::default().observe(
            Tool::SwiftPm,
            b"swift-build\0--package-path=/unrelated/link\0",
            b"",
            Some(Path::new("/actual/Sources")),
            |path| {
                assert!(!path.starts_with("/unrelated"));
                Ok(path == Path::new("/actual/Package.swift"))
            },
        );
        assert!(!evidence.complete);
        assert_eq!(evidence.directories, vec![PathBuf::from("/actual/.build")]);
    }

    #[test]
    fn swiftpm_outputs_retain_independent_absolute_overrides() {
        let evidence = explicit(
            b"swift-build\0--package-path\0relative-package\0--scratch-path=/scratch\0--build-path\0/legacy\0",
            b"SWIFTPM_BUILD_DIR=/environment\0",
            None,
        );
        assert!(evidence.complete);
        assert_eq!(
            evidence.directories,
            ["/environment", "/scratch", "/legacy"].map(PathBuf::from)
        );
        let evidence = explicit(
            b"swift-test\0--scratch-path=../scratch\0",
            b"SWIFTPM_BUILD_DIR=relative-cache\0",
            Some(Path::new("/original")),
        );
        assert!(evidence.complete);
        assert_eq!(
            evidence.directories,
            ["/original/relative-cache", "/original/../scratch"].map(PathBuf::from)
        );
    }

    #[test]
    fn swiftpm_changed_cwd_never_rebases_relative_outputs() {
        for option in ["--scratch-path=relative", "--build-path=relative"] {
            let argv = format!("swift-build\0--package-path=/selected\0{option}\0");
            let evidence = explicit(
                argv.as_bytes(),
                b"SWIFTPM_BUILD_DIR=/kept\0",
                Some(Path::new("/selected")),
            );
            assert!(!evidence.complete);
            assert_eq!(evidence.directories, vec![PathBuf::from("/kept")]);
        }
        let evidence = explicit(
            b"swift-build\0--package-path=/selected\0--scratch-path=/kept\0",
            b"SWIFTPM_BUILD_DIR=relative\0",
            Some(Path::new("/selected")),
        );
        assert!(!evidence.complete);
        assert_eq!(evidence.directories, vec![PathBuf::from("/kept")]);

        let evidence = Resolver::default().observe(
            Tool::SwiftPm,
            b"swift-build\0--package-path=relative\0",
            b"",
            Some(Path::new("/selected")),
            |path| Ok(path == Path::new("/selected/Package.swift")),
        );
        assert!(!evidence.complete);
        assert_eq!(
            evidence.directories,
            vec![PathBuf::from("/selected/.build")]
        );
    }

    #[test]
    fn swiftpm_scripts_and_forwarded_arguments_do_not_declare_outputs() {
        for argv in [
            b"swift\0script.swift\0build\0--scratch-path=/decoy\0".as_slice(),
            b"swift\0-e\0print(1)\0--scratch-path=/decoy\0",
            b"swiftc\0build\0--scratch-path=/decoy\0",
            b"swift-build-other\0--scratch-path=/decoy\0",
        ] {
            let evidence = explicit(argv, b"SWIFTPM_BUILD_DIR=/not-a-build\0", None);
            assert!(evidence.complete);
            assert!(evidence.directories.is_empty());
        }
        for argv in [
            b"swift\0run\0Example\0--scratch-path=/decoy\0".as_slice(),
            b"swift-run\0--\0Example\0--scratch-path=/decoy\0",
            b"swift-package\0plugin\0example\0--scratch-path=/decoy\0",
            b"swift-build\0-Xswiftc\0--scratch-path=/decoy\0",
        ] {
            let evidence = Resolver::default().observe(
                Tool::Swift,
                argv,
                b"",
                Some(Path::new("/project")),
                |path| Ok(path == Path::new("/project/Package.swift")),
            );
            assert!(evidence.complete, "{:?}", evidence.incomplete);
            assert_eq!(evidence.directories, vec![PathBuf::from("/project/.build")]);
        }
    }

    #[test]
    fn swiftpm_unresolved_options_and_truncation_keep_known_outputs() {
        for argv in [
            b"swift-build\0--scratch-path=/kept\0--future-option\0--build-path=/decoy\0".as_slice(),
            b"swift-build\0--scratch-path=/kept\0--package-path\0",
        ] {
            let evidence = explicit(argv, b"", None);
            assert!(!evidence.complete);
            assert_eq!(evidence.directories, vec![PathBuf::from("/kept")]);
        }
        let evidence = explicit(
            b"swift-build\0--scratch-path=/cli\0",
            b"SWIFTPM_BUILD_DIR=/environment\0TRUNCATED",
            None,
        );
        assert!(!evidence.complete);
        assert_eq!(
            evidence.directories,
            ["/environment", "/cli"].map(PathBuf::from)
        );
    }

    #[test]
    fn swiftpm_missing_unreadable_and_over_budget_manifests_revoke_coverage() {
        for denied in [false, true] {
            let evidence = Resolver::default().observe(
                Tool::SwiftPm,
                b"swift-build\0",
                b"",
                Some(Path::new("/project")),
                |_| {
                    if denied {
                        Err(io::ErrorKind::PermissionDenied.into())
                    } else {
                        Ok(false)
                    }
                },
            );
            assert!(!evidence.complete);
            assert!(evidence.directories.is_empty());
        }
        let mut resolver = Resolver::default();
        let mut probes = 0;
        for index in 0..=MAX_MANIFESTS {
            let cwd = PathBuf::from(format!("/package-{index}"));
            let evidence =
                resolver.observe(Tool::SwiftPm, b"swift-build\0", b"", Some(&cwd), |_| {
                    probes += 1;
                    Ok(true)
                });
            assert_eq!(evidence.complete, index < MAX_MANIFESTS);
        }
        assert_eq!(probes, MAX_MANIFESTS);
        let deep = Path::new("/").join("nested/".repeat(MAX_ANCESTORS + 1));
        let mut probes = 0;
        let evidence =
            Resolver::default().observe(Tool::SwiftPm, b"swift-build\0", b"", Some(&deep), |_| {
                probes += 1;
                Ok(false)
            });
        assert!(!evidence.complete);
        assert_eq!(probes, MAX_ANCESTORS);
    }

    #[test]
    fn swiftpm_manifest_probe_uses_metadata_and_rejects_dangling_links() {
        let temp = tempfile::tempdir().unwrap();
        let manifest = temp.path().join("Package.swift");
        assert!(!manifest_exists(&manifest).unwrap());
        fs::write(
            &manifest,
            "fatalError(\"must never evaluate this manifest\")",
        )
        .unwrap();
        assert!(manifest_exists(&manifest).unwrap());
        fs::rename(&manifest, temp.path().join("Saved.swift")).unwrap();
        std::os::unix::fs::symlink("missing.swift", &manifest).unwrap();
        assert!(manifest_exists(&manifest).is_err());

        // Nobody waits for a dead server to say whether it has one.
        let far = temp.path().canonicalize().unwrap();
        let saved = far.join("Saved.swift");
        let [there, gone] =
            crate::daemon::coverage::with_a_network_disk(&far, || manifest_exists(&saved));
        assert!(there.unwrap());
        assert_eq!(gone.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn swiftpm_named_manager_with_unrecognized_argv_cannot_certify_idle_outputs() {
        for argv in [
            b"swift-package-manager\0unknown-command\0".as_slice(),
            b"unexpected-entrypoint\0build\0",
            b"swift-build\0--scratch-path=/truncated",
        ] {
            let evidence = Resolver::default().observe(Tool::SwiftPm, argv, b"", None, |_| {
                panic!("unrecognized argv must not trigger filesystem discovery")
            });
            assert!(!evidence.complete);
            assert!(evidence.directories.is_empty());
        }
    }
}
