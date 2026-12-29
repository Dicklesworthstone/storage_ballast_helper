//! Read-only, bounded evidence for configured and default Cargo outputs.
//!
//! This is a deny-only observer, not Cargo's configuration evaluator. Retain
//! destinations from all observed layers rather than guessing which override
//! wins. Never run Cargo, evaluate aliases, or read this process's HOME. Only
//! an identified Cargo invocation enters this module.
//! The cache lives for one process sweep: neither absence nor a destination is
//! remembered across sweeps. Observations are not atomic filesystem snapshots.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::build_environment::{self, CargoBuildDirEnv, CargoBuildDirTemplate};
use crate::daemon::coverage::ask;

mod default_outputs;

const FILE_BYTES: usize = 64 * 1024;
const TOTAL_BYTES: usize = 1024 * 1024;
const MAX_FILES: usize = 512;
const MAX_PATH_BYTES: usize = 8192;
const MAX_ANCESTORS: usize = 32;
const MAX_VISITS: usize = 128;
const MAX_INCLUDE_DEPTH: usize = 8;
const MAX_DESTINATIONS: usize = 128;
const MAX_CLI_CONFIGS: usize = 32;

/// Positive directories and whether the attempted configuration observation
/// finished. This does not certify complete process or configuration coverage.
pub struct Evidence {
    pub directories: Vec<PathBuf>,
    pub complete: bool,
    /// The first reason the observation is incomplete, for the operator: it
    /// may name a configuration path but never configuration bytes.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub incomplete: Option<String>,
}

#[derive(Clone)]
struct Include {
    path: PathBuf,
    optional: bool,
}

#[derive(Clone, Default)]
struct Parsed {
    destinations: Vec<String>,
    workspace_build_dirs: Vec<String>,
    cache_home_build_dirs: Vec<String>,
    includes: Vec<Include>,
    incomplete: bool,
    target_override: bool,
    manifest: default_outputs::Manifest,
}

#[derive(Clone)]
enum Cached {
    Missing,
    /// Why the file is unknown rather than absent.
    Unavailable(String),
    Present(Parsed),
}

/// Per-sweep cache with aggregate input, pathname and probe bounds. Only the
/// selected directory fields are retained, never unrelated configuration data.
#[derive(Default)]
pub struct Resolver {
    files: BTreeMap<PathBuf, Cached>,
    bytes: usize,
    path_bytes: usize,
    /// `/etc/passwd`, read at most once per sweep; empty when unreadable.
    passwd: Option<Vec<u8>>,
}

enum CachedCargoHome {
    Unchecked,
    Known(PathBuf),
    Unknown,
}

struct Observation {
    paths: BTreeSet<PathBuf>,
    complete: bool,
    reason: Option<String>,
    visits: usize,
    target_override: bool,
    workspace_roots: Option<Vec<PathBuf>>,
    cargo_home: CachedCargoHome,
}

#[derive(Clone, Copy)]
struct ObserveContext<'a> {
    argv: &'a [u8],
    environment: &'a [u8],
    cwd: Option<&'a Path>,
    uid: Option<u32>,
}

impl Observation {
    /// Mark the observation incomplete, keeping its first cause: later
    /// causes are often consequences of the first (a spent budget).
    fn incomplete(&mut self, reason: impl std::fmt::Display) {
        self.complete = false;
        if self.reason.is_none() {
            self.reason = Some(reason.to_string());
        }
    }

    fn insert_path(&mut self, path: PathBuf) {
        if path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES {
            self.incomplete("a configured output directory is too long");
        } else if !self.paths.contains(&path) && self.paths.len() >= MAX_DESTINATIONS {
            self.incomplete(format_args!(
                "more than {MAX_DESTINATIONS} configured output directories"
            ));
        } else {
            self.paths.insert(path);
        }
    }

    fn add(&mut self, base: Option<&Path>, value: &str) {
        let path = Path::new(value);
        if value.is_empty() || value.len() > MAX_PATH_BYTES {
            self.incomplete("a configured output directory is empty or too long");
            return;
        }
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else if let Some(base) = base.filter(|base| base.is_absolute()) {
            // Do not lexically erase '..': an intervening symlink matters.
            base.join(path)
        } else {
            self.incomplete("a relative configured output directory has no absolute base");
            return;
        };
        self.insert_path(path);
    }

    fn add_template_suffix(&mut self, base: &Path, suffix: &[u8]) {
        if !base.is_absolute() {
            self.incomplete("a resolved template base is not an absolute path");
            return;
        }
        if suffix.is_empty() {
            self.insert_path(base.to_path_buf());
            return;
        }
        if suffix.len() > MAX_PATH_BYTES || suffix.starts_with(b"/") {
            self.incomplete("a configured template suffix is invalid or too long");
            return;
        }
        let suffix_path = PathBuf::from(std::ffi::OsString::from_vec(suffix.to_vec()));
        if suffix_path.is_absolute() {
            self.incomplete("a configured template suffix is not relative");
            return;
        }
        self.insert_path(base.join(suffix_path));
    }
}

/// Only complete argv for a known Cargo executable authorizes config reads.
/// rustc/build-script/rch processes retain their independent env/argv evidence.
pub fn is_cargo(argv: &[u8]) -> bool {
    let Some(raw) = argv.strip_suffix(b"\0") else {
        return false;
    };
    let program = raw.split(|byte| *byte == 0).next().unwrap_or_default();
    matches!(
        program.rsplit(|byte| *byte == b'/').next(),
        Some(b"cargo" | b"cargo-clippy" | b"cargo-rch-real" | b"cargo-nextest")
    )
}

impl Resolver {
    /// Observe conventional hierarchy/home files, explicit --config files and
    /// inline build directory values. `read` must enforce the caller's shared
    /// deadline before I/O; this layer enforces byte, path, depth and work caps.
    /// A missing HOME is not replaced with the observer's account information:
    /// like Cargo, it falls back to the passwd home of the process's real
    /// `uid`, and without one the observation is incomplete.
    pub fn observe(
        &mut self,
        argv: &[u8],
        environment: &[u8],
        cwd: Option<&Path>,
        uid: Option<u32>,
        mut read: impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) -> Evidence {
        let mut observation = Observation {
            paths: BTreeSet::new(),
            complete: true,
            reason: None,
            visits: 0,
            target_override: [b"CARGO_TARGET_DIR".as_slice(), b"CARGO_BUILD_TARGET_DIR"]
                .iter()
                .any(|key| env_value(environment, key).is_some_and(|value| !value.is_empty())),
            workspace_roots: None,
            cargo_home: CachedCargoHome::Unchecked,
        };
        if !is_cargo(argv) {
            return Evidence {
                directories: Vec::new(),
                complete: false,
                incomplete: Some("argv is not a complete Cargo command line".to_owned()),
            };
        }
        let cwd = cwd.filter(|path| path.is_absolute());
        let ctx = ObserveContext {
            argv,
            environment,
            cwd,
            uid,
        };
        if let Some(cwd) = cwd {
            for (index, directory) in cwd.ancestors().enumerate() {
                if index >= MAX_ANCESTORS {
                    observation.incomplete(format_args!(
                        "the working directory is more than {MAX_ANCESTORS} levels deep"
                    ));
                    break;
                }
                self.directory(&directory.join(".cargo"), ctx, &mut observation, &mut read);
            }
        } else {
            observation.incomplete("the working directory is unknown");
        }
        // Complete explicit environment entries remain useful even if a later
        // entry was truncated. Defaults require the complete environment.
        let home = self.resolve_cargo_home(ctx, &mut observation, &mut read, true);
        if let Some(home) = home {
            self.directory(&home, ctx, &mut observation, &mut read);
        }
        self.command_line(ctx, &mut observation, &mut read);
        match build_environment::cargo_build_dir_env(environment) {
            CargoBuildDirEnv::Unset
            | CargoBuildDirEnv::Valid(CargoBuildDirTemplate::Literal(_)) => {}
            CargoBuildDirEnv::Valid(CargoBuildDirTemplate::WorkspaceRoot(suffix)) => {
                self.expand_workspace_template(
                    suffix,
                    "CARGO_BUILD_BUILD_DIR template is unresolved",
                    ctx,
                    &mut observation,
                    &mut read,
                );
            }
            CargoBuildDirEnv::Valid(CargoBuildDirTemplate::CargoCacheHome(suffix)) => {
                self.expand_cache_home_template(
                    suffix,
                    "CARGO_BUILD_BUILD_DIR template is unresolved",
                    ctx,
                    &mut observation,
                    &mut read,
                );
            }
            CargoBuildDirEnv::Invalid => {
                observation.incomplete("CARGO_BUILD_BUILD_DIR template is unresolved");
            }
        }
        // Resolve the manifest's default output scope before the first
        // compiler child or artifact exists. An observed target override
        // suppresses that default; an independent build-dir override does not.
        if !observation.target_override {
            if !environment.is_empty() && !environment.ends_with(b"\0") {
                observation.incomplete("the process environment was truncated");
            } else if let Some(request) = default_outputs::request(argv) {
                self.default_target(request, cwd, &mut observation, &mut read);
            }
        }
        Evidence {
            directories: observation.paths.into_iter().collect(),
            complete: observation.complete,
            incomplete: observation.reason,
        }
    }

    fn resolve_cargo_home(
        &mut self,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
        record_missing: bool,
    ) -> Option<PathBuf> {
        match &observation.cargo_home {
            CachedCargoHome::Known(path) => return Some(path.clone()),
            CachedCargoHome::Unknown => return None,
            CachedCargoHome::Unchecked => {}
        }
        let resolved = if let Some(home) =
            env_value(ctx.environment, b"CARGO_HOME").filter(|v| !v.is_empty())
        {
            byte_path(home, ctx.cwd).map_or_else(
                || {
                    if record_missing {
                        observation.incomplete("CARGO_HOME is not a usable path");
                    }
                    None
                },
                Some,
            )
        } else if ctx.environment.is_empty() || ctx.environment.ends_with(b"\0") {
            // Cargo's home without CARGO_HOME: HOME as given (relative to the
            // working directory), or the account's passwd home when HOME is
            // unset or empty, as for a systemd unit or `env -i`.
            let home = env_value(ctx.environment, b"HOME")
                .filter(|home| !home.is_empty())
                .map_or_else(
                    || ctx.uid.and_then(|uid| self.account_home(uid, read)),
                    |home| byte_path(home, ctx.cwd),
                );
            home.map_or_else(
                || {
                    if record_missing {
                        observation.incomplete(
                                "Cargo's home is unknown: no usable HOME and no passwd home for the real uid",
                            );
                    }
                    None
                },
                |home| Some(home.join(".cargo")),
            )
        } else {
            None
        };
        if let Some(path) = &resolved {
            observation.cargo_home = CachedCargoHome::Known(path.clone());
        } else if record_missing {
            observation.cargo_home = CachedCargoHome::Unknown;
        }
        resolved
    }

    fn resolve_workspace_roots(
        &mut self,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) -> Vec<PathBuf> {
        if let Some(cached) = &observation.workspace_roots {
            return cached.clone();
        }
        let request = default_outputs::workspace_request(ctx.argv);
        let roots = self.workspace_roots(request, ctx.cwd, observation, read);
        observation.workspace_roots = Some(roots.clone());
        roots
    }

    fn expand_workspace_template(
        &mut self,
        suffix: &[u8],
        unresolved_reason: impl std::fmt::Display,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) {
        let roots = self.resolve_workspace_roots(ctx, observation, read);
        if roots.is_empty() {
            observation.incomplete(unresolved_reason);
            return;
        }
        for root in roots {
            observation.add_template_suffix(&root, suffix);
        }
    }

    fn expand_cache_home_template(
        &mut self,
        suffix: &[u8],
        unresolved_reason: impl std::fmt::Display,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) {
        let Some(home) = self.resolve_cargo_home(ctx, observation, read, false) else {
            observation.incomplete(unresolved_reason);
            return;
        };
        observation.add_template_suffix(&home, suffix);
    }

    /// The home directory `/etc/passwd` gives `uid`. Accounts known only to
    /// NSS (LDAP, systemd dynamic users) are not found: unknown, not absent.
    /// The read counts against the sweep's byte budget like any config file.
    fn account_home(
        &mut self,
        uid: u32,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) -> Option<PathBuf> {
        if self.passwd.is_none() {
            let limit = FILE_BYTES.min(TOTAL_BYTES.saturating_sub(self.bytes));
            let raw = if limit == 0 {
                Vec::new()
            } else {
                read(Path::new("/etc/passwd"), limit).unwrap_or_default()
            };
            self.bytes += raw.len();
            self.passwd = Some(raw);
        }
        let uid = uid.to_string();
        self.passwd
            .as_deref()?
            .split(|byte| *byte == b'\n')
            .find_map(|line| {
                let mut fields = line.split(|byte| *byte == b':');
                let uid_field = fields.nth(2)?;
                let home = fields.nth(2)?;
                (uid_field == uid.as_bytes())
                    .then(|| byte_path(home, None))
                    .flatten()
            })
    }

    fn cached(
        &mut self,
        path: &Path,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) -> Cached {
        if let Some(cached) = self.files.get(path) {
            return cached.clone();
        }
        let path_bytes = path.as_os_str().as_encoded_bytes().len();
        let refused = if !path.is_absolute() || path_bytes > MAX_PATH_BYTES {
            Some("is not an absolute path within bounds".to_owned())
        } else if self.files.len() >= MAX_FILES {
            Some(format!(
                "was not read: this sweep already observed {MAX_FILES} configuration files"
            ))
        } else if path_bytes > TOTAL_BYTES.saturating_sub(self.path_bytes) {
            Some("was not read: this sweep's configuration path budget is spent".to_owned())
        } else if self.bytes >= TOTAL_BYTES {
            Some(format!(
                "was not read: this sweep's {TOTAL_BYTES}-byte configuration budget is spent"
            ))
        } else {
            None
        };
        if let Some(refused) = refused {
            return Cached::Unavailable(format!("{} {refused}", path.display()));
        }
        let limit = FILE_BYTES.min(TOTAL_BYTES - self.bytes);
        let cached = match read(path, limit) {
            Ok(raw) if raw.len() <= limit => {
                self.bytes += raw.len();
                parse(&raw).map_or_else(
                    || Cached::Unavailable(format!("{} is not UTF-8 TOML", path.display())),
                    Cached::Present,
                )
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Cached::Missing,
            // A reader may have consumed the full allowance before refusing.
            // Charge failed attempts too; errors cannot evade the byte budget.
            Ok(_) => {
                self.bytes += limit;
                Cached::Unavailable(format!("{} exceeds {limit} bytes", path.display()))
            }
            Err(error) => {
                self.bytes += limit;
                Cached::Unavailable(format!("{}: {error}", path.display()))
            }
        };
        self.path_bytes += path_bytes;
        self.files.insert(path.to_path_buf(), cached.clone());
        cached
    }

    fn directory(
        &mut self,
        directory: &Path,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) {
        let legacy = directory.join("config");
        // Cargo prefers the extensionless file when both spellings exist.
        // An unreadable legacy file is not proof of its absence.
        match self.cached(&legacy, read) {
            Cached::Missing => {
                self.file(
                    &directory.join("config.toml"),
                    true,
                    0,
                    ctx,
                    observation,
                    read,
                );
            }
            Cached::Unavailable(reason) => observation.incomplete(reason),
            Cached::Present(_) => self.file(&legacy, false, 0, ctx, observation, read),
        }
    }

    fn file(
        &mut self,
        path: &Path,
        optional: bool,
        depth: usize,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) {
        if observation.visits >= MAX_VISITS || depth > MAX_INCLUDE_DEPTH {
            observation.incomplete(format_args!(
                "configuration includes exceed {MAX_VISITS} files or depth {MAX_INCLUDE_DEPTH}"
            ));
            return;
        }
        observation.visits += 1;
        match self.cached(path, read) {
            Cached::Missing if optional => {}
            Cached::Missing => {
                observation.incomplete(format_args!("{} is missing", path.display()));
            }
            Cached::Unavailable(reason) => observation.incomplete(reason),
            Cached::Present(parsed) => {
                // File-defined values are relative to TWO levels above the
                // config file, including files supplied with --config.
                let base = path.parent().and_then(Path::parent);
                let unresolved_reason = format!(
                    "{} has a build directory or include sbh cannot resolve",
                    path.display()
                );
                if parsed.incomplete {
                    observation.incomplete(&unresolved_reason);
                }
                observation.target_override |= parsed.target_override;
                for value in parsed.destinations {
                    observation.add(base, &value);
                }
                for suffix in parsed.workspace_build_dirs {
                    self.expand_workspace_template(
                        suffix.as_bytes(),
                        &unresolved_reason,
                        ctx,
                        observation,
                        read,
                    );
                }
                for suffix in parsed.cache_home_build_dirs {
                    self.expand_cache_home_template(
                        suffix.as_bytes(),
                        &unresolved_reason,
                        ctx,
                        observation,
                        read,
                    );
                }
                for include in parsed.includes {
                    // Include paths, unlike build paths, are relative to the
                    // including file's immediate directory. Cycles and repeated
                    // DAG visits are bounded even through pathname aliases.
                    let included = if include.path.is_absolute() {
                        include.path
                    } else if let Some(parent) = path.parent() {
                        parent.join(include.path)
                    } else {
                        observation.incomplete("a relative include has no base directory");
                        continue;
                    };
                    self.file(
                        &included,
                        include.optional,
                        depth + 1,
                        ctx,
                        observation,
                        read,
                    );
                }
            }
        }
    }

    fn command_line(
        &mut self,
        ctx: ObserveContext<'_>,
        observation: &mut Observation,
        read: &mut impl FnMut(&Path, usize) -> io::Result<Vec<u8>>,
    ) {
        let mut operands = ctx.argv[..ctx.argv.len() - 1]
            .split(|byte| *byte == 0)
            .skip(1);
        let mut count = 0;
        while let Some(arg) = operands.next() {
            if arg == b"--" {
                break;
            }
            let value = if arg == b"--config" {
                let Some(value) = operands.next() else {
                    observation.incomplete("--config has no value");
                    break;
                };
                value
            } else if let Some(value) = arg.strip_prefix(b"--config=") {
                value
            } else {
                // Operands must not impersonate a new Cargo option. The
                // observed cwd already reflects Cargo's -C, if applied.
                if cargo_value_option(arg) && operands.next().is_none() {
                    observation.incomplete("a Cargo option has no operand");
                }
                continue;
            };
            count += 1;
            if count > MAX_CLI_CONFIGS || value.is_empty() || value.starts_with(b"-") {
                observation.incomplete(format_args!(
                    "more than {MAX_CLI_CONFIGS} --config values, or an empty or option-like one"
                ));
                break;
            }
            if value.contains(&b'=') {
                // Inline values are argv bytes: describe, never quote them.
                match parse(value) {
                    Some(parsed) => {
                        const INLINE_UNRESOLVED: &str = "an inline --config value has an include or a build directory \
                             sbh cannot resolve";
                        if parsed.incomplete || !parsed.includes.is_empty() {
                            observation.incomplete(INLINE_UNRESOLVED);
                        }
                        observation.target_override |= parsed.target_override;
                        for value in parsed.destinations {
                            observation.add(ctx.cwd, &value);
                        }
                        for suffix in parsed.workspace_build_dirs {
                            self.expand_workspace_template(
                                suffix.as_bytes(),
                                INLINE_UNRESOLVED,
                                ctx,
                                observation,
                                read,
                            );
                        }
                        for suffix in parsed.cache_home_build_dirs {
                            self.expand_cache_home_template(
                                suffix.as_bytes(),
                                INLINE_UNRESOLVED,
                                ctx,
                                observation,
                                read,
                            );
                        }
                    }
                    None => observation.incomplete("an inline --config value is not TOML"),
                }
            } else if let Some(path) = byte_path(value, ctx.cwd) {
                self.file(&path, false, 0, ctx, observation, read);
            } else {
                observation.incomplete("a --config file path is not usable");
            }
        }
    }
}

fn cargo_value_option(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"--manifest-path"
            | b"--target-dir"
            | b"--build-dir"
            | b"--target"
            | b"--package"
            | b"-p"
            | b"--exclude"
            | b"--features"
            | b"-F"
            | b"--jobs"
            | b"-j"
            | b"--profile"
            | b"--message-format"
            | b"--color"
            | b"--lockfile-path"
            | b"--bin"
            | b"--example"
            | b"--test"
            | b"--bench"
            | b"-C"
            | b"-Z"
    )
}

fn env_value<'a>(raw: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    raw.split_inclusive(|byte| *byte == 0).find_map(|entry| {
        let entry = entry.strip_suffix(b"\0")?;
        let suffix = entry.strip_prefix(key)?.strip_prefix(b"=")?;
        Some(suffix)
    })
}

fn byte_path(raw: &[u8], cwd: Option<&Path>) -> Option<PathBuf> {
    if raw.is_empty() || raw.len() > MAX_PATH_BYTES {
        return None;
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(raw.to_vec()));
    let path = if path.is_absolute() {
        path
    } else {
        cwd?.join(path)
    };
    (path.is_absolute() && path.as_os_str().as_encoded_bytes().len() <= MAX_PATH_BYTES)
        .then_some(path)
}

fn parse(raw: &[u8]) -> Option<Parsed> {
    if raw.len() > FILE_BYTES {
        return None;
    }
    let document: toml::Value = toml::from_str(std::str::from_utf8(raw).ok()?).ok()?;
    let mut parsed = Parsed::default();
    if let Some(build) = document.get("build") {
        if build.is_table() {
            parsed.target_override = build.get("target-dir").is_some();
            for key in ["target-dir", "build-dir"] {
                if let Some(value) = build.get(key) {
                    if let Some(value) = value
                        .as_str()
                        .filter(|value| !value.is_empty() && value.len() <= MAX_PATH_BYTES)
                    {
                        if key == "build-dir" {
                            // A template resolves to the directory every
                            // expansion lies in (or via observed workspace/cache
                            // home roots), or fails closed.
                            match build_environment::parse_cargo_build_dir_template(
                                value.as_bytes(),
                            ) {
                                Some(CargoBuildDirTemplate::Literal(bound)) => {
                                    parsed.destinations.push(value[..bound.len()].to_owned());
                                }
                                Some(CargoBuildDirTemplate::WorkspaceRoot(suffix)) => {
                                    if let Ok(suffix) = std::str::from_utf8(suffix) {
                                        parsed.workspace_build_dirs.push(suffix.to_owned());
                                    } else {
                                        parsed.incomplete = true;
                                    }
                                }
                                Some(CargoBuildDirTemplate::CargoCacheHome(suffix)) => {
                                    if let Ok(suffix) = std::str::from_utf8(suffix) {
                                        parsed.cache_home_build_dirs.push(suffix.to_owned());
                                    } else {
                                        parsed.incomplete = true;
                                    }
                                }
                                None => parsed.incomplete = true,
                            }
                        } else {
                            parsed.destinations.push(value.to_owned());
                        }
                    } else {
                        parsed.incomplete = true;
                    }
                }
            }
        } else {
            parsed.incomplete = true;
        }
    }
    if let Some(includes) = document.get("include") {
        if let Some(includes) = includes.as_array() {
            for include in includes.iter().take(MAX_CLI_CONFIGS) {
                let (path, optional) = include.as_str().map_or_else(
                    || {
                        (
                            include.get("path").and_then(toml::Value::as_str),
                            include
                                .get("optional")
                                .map_or(Some(false), toml::Value::as_bool),
                        )
                    },
                    |path| (Some(path), Some(false)),
                );
                if let (Some(path), Some(optional)) = (path, optional)
                    && !path.is_empty()
                    && path.len() <= MAX_PATH_BYTES
                    && Path::new(path)
                        .extension()
                        .is_some_and(|extension| extension == "toml")
                {
                    parsed.includes.push(Include {
                        path: path.into(),
                        optional,
                    });
                } else {
                    parsed.incomplete = true;
                }
            }
            parsed.incomplete |= includes.len() > MAX_CLI_CONFIGS;
        } else {
            parsed.incomplete = true;
        }
    }
    parsed.manifest = default_outputs::parse_manifest(&document);
    Some(parsed)
}

/// Bounded regular-file reader used for configuration only. Resolve legitimate
/// dotfile symlinks, reject special files, then verify the opened observation.
/// No write handles, subprocesses or configuration error text are exposed.
/// A build can work on a server that is gone, so this waits only so long.
pub fn read_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    ask(path, move |path| read_file_with(path, limit, || {}))
}

fn read_file_with(path: &Path, limit: usize, before_verify: impl FnOnce()) -> io::Result<Vec<u8>> {
    // Only absence on the first observation can mean an optional layer is
    // missing. Once it existed, ENOENT from opening, reading or revalidation
    // means a changed observation, not Cached::Missing. Otherwise a live
    // Cargo config renamed mid-read silently removes its output protection.
    fs::symlink_metadata(path)?;
    read_observed_file(path, limit, before_verify).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            io::Error::other("Cargo configuration disappeared during observation")
        } else {
            error
        }
    })
}

fn read_observed_file(
    path: &Path,
    limit: usize,
    before_verify: impl FnOnce(),
) -> io::Result<Vec<u8>> {
    let resolved = fs::canonicalize(path)
        .map_err(|_| io::Error::other("Cargo configuration path cannot be resolved"))?;
    let before = fs::symlink_metadata(&resolved)?;
    if !before.is_file() || before.len() > u64::try_from(limit).unwrap_or(u64::MAX) {
        return Err(io::Error::other(
            "Cargo configuration is not a bounded regular file",
        ));
    }
    let file = open_config(&resolved)?;
    let opened = file.metadata()?;
    if !same_file(&before, &opened) {
        return Err(io::Error::other(
            "Cargo configuration changed before observation",
        ));
    }
    let mut raw = Vec::new();
    (&file)
        .take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > limit || !same_file(&opened, &file.metadata()?) {
        return Err(io::Error::other(
            "Cargo configuration changed during observation",
        ));
    }
    // Production passes a no-op. The seam is between descriptor and pathname
    // verification: a rename here cannot already have been caught by fstat.
    before_verify();
    if !same_file(&opened, &fs::metadata(path)?) {
        return Err(io::Error::other(
            "Cargo configuration changed during observation",
        ));
    }
    Ok(raw)
}

/// Open a configuration file for reading. Any local user can name the path
/// (`cargo --config <path>`, `--manifest-path`, an include) and the daemon
/// reads it as root. On Linux no symlink is followed anywhere in the already
/// canonical path, so a directory swapped for a link into /dev between the
/// checks above and this open cannot make root open a device, and a file on
/// a kernel pseudo-filesystem is refused before a byte is read: reading
/// /proc/kmsg as root drains the kernel log.
///
/// Where a seccomp filter makes openat2 unavailable (systemd's
/// `RestrictSUIDSGID=`, which a hardened unit may set), the same no-symlink
/// contract is enforced one component at a time. Before that fallback every
/// existing Cargo configuration there was unreadable, so every live build
/// with one held its whole deletion batch as incompletely observed.
#[cfg(target_os = "linux")]
fn open_config(resolved: &Path) -> io::Result<fs::File> {
    use rustix::fs::{OFlags, fstatfs};

    let file = fs::File::from(crate::platform::linux::no_symlinks::open_without_symlinks(
        resolved,
        OFlags::RDONLY | OFlags::NONBLOCK,
    )?);
    if is_pseudo_filesystem(fstatfs(&file)?.f_type) {
        return Err(io::Error::other(
            "Cargo configuration is on a kernel pseudo-filesystem",
        ));
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn open_config(resolved: &Path) -> io::Result<fs::File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(resolved)
}

/// procfs, sysfs, debugfs, tracefs, securityfs, configfs, efivarfs, pstore,
/// bpffs and cgroup v1/v2 (`statfs(2)` magic numbers): never where a Cargo
/// configuration lives, and reading some of their files has side effects.
#[cfg(target_os = "linux")]
fn is_pseudo_filesystem<T>(f_type: T) -> bool
where
    u32: TryFrom<T>,
{
    const PSEUDO: [u32; 11] = [
        0x0000_9fa0, // proc
        0x6265_6572, // sysfs
        0x6462_6720, // debugfs
        0x7472_6163, // tracefs
        0x7363_6673, // securityfs
        0x6265_6570, // configfs
        0xde5e_81e4, // efivarfs
        0x6165_676c, // pstore
        0xcafe_4a11, // bpf
        0x0027_e0eb, // cgroup
        0x6367_7270, // cgroup2
    ];
    u32::try_from(f_type).is_ok_and(|magic| PSEUDO.contains(&magic))
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    b.is_file()
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARGV: &[u8] = b"cargo\0build\0";
    const PASSWD: &[u8] =
        b"root:x:0:0:root:/root:/bin/bash\nbuilder:x:1000:1000::/builder:/bin/sh\n";

    #[derive(Default)]
    struct Files {
        data: BTreeMap<PathBuf, Vec<u8>>,
        reads: Vec<PathBuf>,
        denied: Option<PathBuf>,
    }

    impl Files {
        fn put(&mut self, path: &str, text: &str) {
            self.data.insert(path.into(), text.as_bytes().to_vec());
        }

        fn read(&mut self, path: &Path, limit: usize) -> io::Result<Vec<u8>> {
            self.reads.push(path.to_path_buf());
            if self.denied.as_deref() == Some(path) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            let raw = self.data.get(path).ok_or(io::ErrorKind::NotFound)?;
            if raw.len() > limit {
                return Err(io::Error::other("too large"));
            }
            Ok(raw.clone())
        }

        fn observe(&mut self, resolver: &mut Resolver, argv: &[u8], env: &[u8]) -> Evidence {
            self.data
                .entry("/etc/passwd".into())
                .or_insert_with(|| PASSWD.to_vec());
            resolver.observe(
                argv,
                env,
                Some(Path::new("/work/project")),
                Some(1000),
                |path, limit| self.read(path, limit),
            )
        }
    }

    #[test]
    fn nextest_targets_and_remapped_outputs_combine_with_cargo_configuration() {
        use crate::platform::build_environment::{CacheLayout, Tool};
        use crate::platform::build_invocation;

        for (argv, targets, explicit) in [
            (
                b"cargo-nextest\0nextest\0run\0--target-dir\0/shared/targets\0".as_slice(),
                vec!["/shared/targets"],
                true,
            ),
            (
                b"/tools/cargo-nextest\0nextest\0list\0--target-dir=objects\0",
                vec!["/work/project/objects"],
                true,
            ),
            (
                b"cargo-nextest\0nextest\0run\0--target-dir=/actual\0--\0--target-dir=/decoy\0",
                vec!["/actual"],
                true,
            ),
            (
                b"cargo-nextest\0nextest\0run\0--\0--target-dir=/decoy\0",
                vec!["/work/project/target"],
                false,
            ),
            (
                b"cargo-nextest\0nextest\0run\0--binaries-metadata=/metadata.json\0--target-dir-remap\0/remapped-final\0--build-dir-remap=/remapped-build\0--\0--build-dir-remap=/decoy\0",
                vec!["/work/project/target", "/remapped-final", "/remapped-build"],
                false,
            ),
            (
                b"/tools/cargo-nextest\0nextest\0run\0--binaries-metadata=/metadata.json\0--target-dir-remap=remapped\0--build-dir-remap\0../objects\0",
                vec![
                    "/work/project/target",
                    "/work/project/remapped",
                    "/work/project/../objects",
                ],
                false,
            ),
        ] {
            let mut files = Files::default();
            files.put("/work/project/Cargo.toml", "[workspace]");
            files.put(
                "/work/project/.cargo/config.toml",
                "[build]\nbuild-dir='/intermediate'",
            );
            let configured = files.observe(&mut Resolver::default(), argv, b"");
            assert!(configured.complete, "{:?}", configured.incomplete);
            assert_eq!(
                files
                    .reads
                    .contains(&PathBuf::from("/work/project/Cargo.toml")),
                !explicit,
                "an explicit target suppresses manifest-based defaults"
            );
            for layout in [CacheLayout::Linux, CacheLayout::MacOs] {
                // The collectors merge these two independent observations.
                // Nextest keeps using its target after its Cargo child exits;
                // no environment override or open artifact is needed here.
                let mut paths = build_invocation::references(
                    layout,
                    Tool::Rust,
                    argv,
                    b"",
                    Some(Path::new("/work/project")),
                );
                paths.extend(configured.directories.iter().cloned());
                assert_eq!(
                    paths.into_iter().collect::<BTreeSet<_>>(),
                    targets
                        .iter()
                        .copied()
                        .chain(["/intermediate"])
                        .map(PathBuf::from)
                        .collect::<BTreeSet<_>>(),
                    "{layout:?}: {}",
                    String::from_utf8_lossy(argv)
                );
            }
        }
    }

    #[test]
    fn darwin_records_preserve_cargo_cwd_manifest_and_config_scopes() {
        use crate::platform::process_arguments::darwin_arguments;

        for (args, environment, expected) in [
            (
                vec!["cargo", "build", "--manifest-path=/selected/Cargo.toml"],
                b"HOME=/builder\0".as_slice(),
                vec![
                    "/home-objects",
                    "/selected/target",
                    "/workspace/cwd-objects",
                ],
            ),
            (
                vec![
                    "cargo",
                    "build",
                    "--manifest-path=/selected/Cargo.toml",
                    "--config",
                    ".cargo/extra.toml",
                    "--config=build.target-dir='cli-output'",
                ],
                b"HOME=/builder\0",
                vec![
                    "/home-objects",
                    "/workspace/cwd-objects",
                    "/workspace/file-objects",
                    "/workspace/cli-output",
                ],
            ),
            (
                vec!["cargo", "build", "--manifest-path=/selected/Cargo.toml"],
                b"HOME=/builder\0CARGO_HOME=private-cargo\0CARGO_TARGET_DIR=/external\0",
                vec!["/workspace/cwd-objects", "/workspace/account-objects"],
            ),
            (
                vec![
                    "cargo",
                    "run",
                    "--manifest-path=/selected/Cargo.toml",
                    "--",
                    "--config=build.build-dir='/forwarded'",
                ],
                b"HOME=/builder\0",
                vec![
                    "/home-objects",
                    "/selected/target",
                    "/workspace/cwd-objects",
                ],
            ),
        ] {
            let mut files = Files::default();
            files.put(
                "/workspace/.cargo/config.toml",
                "[build]\nbuild-dir='cwd-objects'",
            );
            files.put(
                "/workspace/.cargo/extra.toml",
                "[build]\nbuild-dir='file-objects'",
            );
            files.put(
                "/builder/.cargo/config.toml",
                "[build]\nbuild-dir='/home-objects'",
            );
            files.put(
                "/workspace/private-cargo/config.toml",
                "[build]\nbuild-dir='account-objects'",
            );
            files.put(
                "/selected/Cargo.toml",
                "[package]\nname='selected'\nversion='0.1.0'",
            );
            // --manifest-path selects the workspace's default target, not
            // Cargo's configuration hierarchy, which remains rooted at cwd.
            files.put(
                "/selected/.cargo/config.toml",
                "[build]\nbuild-dir='/wrong-config-base'",
            );
            let mut raw = i32::try_from(args.len()).unwrap().to_ne_bytes().to_vec();
            raw.extend_from_slice(b"/usr/bin/cargo\0\0");
            for arg in args {
                raw.extend_from_slice(arg.as_bytes());
                raw.push(0);
            }
            raw.extend_from_slice(environment);
            let observed = darwin_arguments(&raw).unwrap();
            let evidence = Resolver::default().observe(
                observed.argv,
                observed.environment,
                Some(Path::new("/workspace")),
                Some(501),
                |path, limit| files.read(path, limit),
            );
            assert!(evidence.complete, "{:?}", evidence.incomplete);
            assert_eq!(
                evidence.directories.into_iter().collect::<BTreeSet<_>>(),
                expected.into_iter().map(PathBuf::from).collect()
            );
            assert!(
                !files
                    .reads
                    .contains(&PathBuf::from("/selected/.cargo/config.toml"))
            );
        }
    }

    /// Without CARGO_HOME, Cargo's home is HOME (relative to the working
    /// directory), or the account's passwd home when HOME is unset or empty
    /// (bd-ny5j #2). No resolvable home is unknown, not absent.
    #[test]
    fn a_cargo_without_home_reads_its_accounts_home_config() {
        let mut files = Files::default();
        files.put(
            "/builder/.cargo/config.toml",
            "[build]\ntarget-dir = '/account'",
        );
        files.put(
            "/work/project/rel/.cargo/config.toml",
            "[build]\ntarget-dir = '/relative'",
        );
        let mut resolver = Resolver::default();
        for env in [&b""[..], b"CARGO_TARGET_DIR=/known\0", b"HOME=\0"] {
            let found = files.observe(&mut resolver, ARGV, env);
            assert!(found.complete, "{env:?}");
            assert!(
                found.directories.contains(&PathBuf::from("/account")),
                "{env:?}: {:?}",
                found.directories
            );
        }
        // One passwd read serves the whole sweep.
        let passwd_reads = files
            .reads
            .iter()
            .filter(|path| *path == Path::new("/etc/passwd"))
            .count();
        assert_eq!(passwd_reads, 1);
        let found = files.observe(&mut Resolver::default(), ARGV, b"HOME=rel\0");
        assert!(found.complete);
        assert!(found.directories.contains(&PathBuf::from("/relative")));

        // An account /etc/passwd does not know, or no account at all.
        for uid in [Some(4242), None] {
            let found = Resolver::default().observe(
                ARGV,
                b"",
                Some(Path::new("/work/project")),
                uid,
                |path, limit| files.read(path, limit),
            );
            assert!(!found.complete, "{uid:?}");
        }
    }

    #[test]
    fn hierarchy_and_home_outputs_are_positive_even_when_a_nearer_layer_overrides() {
        let mut files = Files::default();
        files.put("/work/.cargo/config.toml", "[build]\ntarget-dir = 'outer'");
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\ntarget-dir = '/final'\nbuild-dir = '../intermediate'",
        );
        files.put(
            "/builder/.cargo/config.toml",
            "[build]\ntarget-dir = 'shared'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"HOME=/builder\0");
        assert!(found.complete);
        assert_eq!(
            found.directories,
            vec![
                PathBuf::from("/builder/shared"),
                PathBuf::from("/final"),
                PathBuf::from("/work/outer"),
                PathBuf::from("/work/project/../intermediate"),
            ]
        );
    }

    #[test]
    fn extensionless_config_wins_and_an_unreadable_one_is_not_absent() {
        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config",
            "[build]\ntarget-dir = '/legacy'",
        );
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\ntarget-dir = '/ignored'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(found.complete);
        assert_eq!(found.directories, vec![PathBuf::from("/legacy")]);
        assert!(
            !files
                .reads
                .contains(&PathBuf::from("/work/project/.cargo/config.toml"))
        );
        files.denied = Some("/work/project/.cargo/config".into());
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(!found.complete);
        assert!(found.directories.is_empty());
        // The operator learns which file and why, not just "incomplete".
        let reason = found.incomplete.unwrap();
        assert!(
            reason.starts_with("/work/project/.cargo/config: ")
                && reason.to_lowercase().contains("permission denied"),
            "{reason}"
        );
    }

    #[test]
    fn inline_and_explicit_file_paths_use_their_different_cargo_bases() {
        let mut files = Files::default();
        files.put(
            "/work/project/config/extra.toml",
            "[build]\nbuild-dir = 'objects'",
        );
        let args =
            b"cargo\0build\0--config\0config/extra.toml\0--config=build.target-dir='final'\0";
        let found = files.observe(&mut Resolver::default(), args, b"");
        assert!(found.complete);
        assert_eq!(
            found.directories,
            vec![
                PathBuf::from("/work/project/final"),
                PathBuf::from("/work/project/objects")
            ]
        );
    }

    #[test]
    fn forwarded_arguments_and_other_option_operands_cannot_request_file_reads() {
        let mut files = Files::default();
        for args in [
            b"cargo\0run\0--\0--config=/secret.toml\0".as_slice(),
            b"cargo\0build\0--manifest-path\0--config=/secret.toml\0",
        ] {
            let found = files.observe(&mut Resolver::default(), args, b"");
            assert!(found.complete);
            assert!(found.directories.is_empty());
            assert!(!files.reads.contains(&PathBuf::from("/secret.toml")));
        }
        for args in [
            b"rustc\0--config=/secret.toml\0".as_slice(),
            b"cargo-notes\0",
            b"cargo\0build",
        ] {
            files.reads.clear();
            assert!(!files.observe(&mut Resolver::default(), args, b"").complete);
            assert!(files.reads.is_empty());
        }
    }

    #[test]
    fn required_optional_and_recursive_includes_have_bounded_observation() {
        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config.toml",
            "include = ['shared.toml', {path='absent.toml', optional=true}]\n[build]\ntarget-dir='/final'",
        );
        files.put(
            "/work/project/.cargo/shared.toml",
            "[build]\nbuild-dir='intermediate'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(found.complete);
        assert_eq!(
            found.directories,
            vec![
                PathBuf::from("/final"),
                PathBuf::from("/work/project/intermediate")
            ]
        );
        files.put(
            "/work/project/.cargo/shared.toml",
            "include=['missing.toml']\n[build]\nbuild-dir='/known'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(!found.complete);
        assert!(found.directories.contains(&PathBuf::from("/known")));
        files.put(
            "/work/project/.cargo/shared.toml",
            "include=['shared.toml']\n[build]\nbuild-dir='/cycle-positive'",
        );
        let before = files.reads.len();
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(!found.complete);
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/cycle-positive"))
        );
        assert!(
            files.reads.len() - before < 16,
            "a cycle must not repeat I/O"
        );
    }

    /// ts1's `~/.cargo/config.toml` sets this template. Read as unresolved, it
    /// left every running Cargo build's observation incomplete, so sbh held
    /// every candidate while the disk filled (2026-12-14). Every expansion lies
    /// in the literal prefix, which is now the observed destination.
    #[test]
    fn workspace_path_hash_build_dir_observes_its_literal_directory() {
        let mut files = Files::default();
        files.put("/work/project/Cargo.toml", "[workspace]");
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\nbuild-dir = '/data/build/cargo/{workspace-path-hash}'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/data/build/cargo")),
            "{:?}",
            found.directories
        );
        assert!(
            found
                .directories
                .iter()
                .all(|path| !path.to_string_lossy().contains('{')),
            "{:?}",
            found.directories
        );

        let found = Resolver::default().observe(
            b"cargo\0--config=build.build-dir='/inline/{workspace-path-hash}'\0",
            b"HOME=/home/builder\0",
            Some(Path::new("/work")),
            Some(1000),
            |_, _| Err(io::ErrorKind::NotFound.into()),
        );
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found.directories.contains(&PathBuf::from("/inline")),
            "{:?}",
            found.directories
        );

        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\nbuild-dir = '/data/{workspace-path-hash}/{workspace-root}'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(
            !found.complete,
            "a workspace-root placeholder stays unresolved"
        );
    }

    #[test]
    fn malformed_layers_templates_and_deadlines_keep_independent_positives() {
        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\ntarget-dir='/known'\nbuild-dir='{workspace-root}/objects'",
        );
        files.put("/work/.cargo/config.toml", "not valid TOML");
        let found = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(!found.complete);
        assert_eq!(found.directories, vec![PathBuf::from("/known")]);
        // The first cause wins; later ones are often its consequences.
        assert_eq!(
            found.incomplete.as_deref(),
            Some(
                "/work/project/.cargo/config.toml has a build directory or include sbh \
                 cannot resolve"
            )
        );
        let mut resolver = Resolver::default();
        let found = resolver.observe(
            b"cargo\0--config=build.target-dir='/inline'\0",
            b"",
            Some(Path::new("/work")),
            Some(1000),
            |_, _| Err(io::ErrorKind::TimedOut.into()),
        );
        assert!(!found.complete);
        assert_eq!(found.directories, vec![PathBuf::from("/inline")]);
        let reason = found.incomplete.unwrap();
        assert!(
            reason.starts_with("/work/.cargo/config: ") && reason.contains("timed out"),
            "{reason}"
        );
        // Inline values are argv bytes: a reason describes them, never quotes.
        let found = Resolver::default().observe(
            b"cargo\0--config=build.target-dir=['/secret']\0",
            b"HOME=/home/builder\0",
            Some(Path::new("/work")),
            Some(1000),
            |_, _| Err(io::ErrorKind::NotFound.into()),
        );
        let reason = found.incomplete.unwrap();
        assert!(
            reason.starts_with("an inline --config value") && !reason.contains("secret"),
            "{reason}"
        );
    }

    #[test]
    fn cache_is_shared_within_a_sweep_not_across_sweeps() {
        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\ntarget-dir='/first'",
        );
        let mut resolver = Resolver::default();
        let first = files.observe(&mut resolver, ARGV, b"HOME=/builder\0");
        let reads = files.reads.len();
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\ntarget-dir='/next'",
        );
        let second = files.observe(&mut resolver, ARGV, b"HOME=/builder\0");
        assert_eq!(first.directories, second.directories);
        assert_eq!(reads, files.reads.len());
        let fresh = files.observe(&mut Resolver::default(), ARGV, b"HOME=/builder\0");
        assert_eq!(fresh.directories, vec![PathBuf::from("/next")]);
    }

    #[test]
    fn missing_cwd_does_not_erase_absolute_inline_or_home_evidence() {
        let mut files = Files::default();
        files.put(
            "/selected/config.toml",
            "[build]\ntarget-dir='/home-output'",
        );
        let found = Resolver::default().observe(
            b"cargo\0--config=build.build-dir='/inline'\0",
            b"CARGO_HOME=/selected\0HOME=/wrong\0",
            None,
            None,
            |path, limit| files.read(path, limit),
        );
        assert!(!found.complete);
        assert_eq!(
            found.directories,
            vec![PathBuf::from("/home-output"), PathBuf::from("/inline")]
        );
        assert!(!files.reads.iter().any(|path| path.starts_with("/wrong")));
    }

    #[test]
    fn input_and_aggregate_limits_cannot_certify_missing_evidence() {
        let mut files = Files::default();
        files.data.insert(
            "/work/project/.cargo/config.toml".into(),
            vec![b' '; FILE_BYTES + 1],
        );
        assert!(!files.observe(&mut Resolver::default(), ARGV, b"").complete);
        let mut resolver = Resolver {
            bytes: TOTAL_BYTES,
            ..Resolver::default()
        };
        files.reads.clear();
        assert!(!files.observe(&mut resolver, ARGV, b"").complete);
        assert!(files.reads.is_empty());
        let mut args = b"cargo\0".to_vec();
        for _ in 0..=MAX_CLI_CONFIGS {
            args.extend_from_slice(b"--config=build.target-dir='/one'\0");
        }
        let found = files.observe(&mut Resolver::default(), &args, b"");
        assert!(!found.complete);
        assert_eq!(found.directories, vec![PathBuf::from("/one")]);
    }

    #[test]
    fn byte_named_config_paths_and_relative_symlink_spelling_are_preserved() {
        let mut files = Files::default();
        let path = PathBuf::from(std::ffi::OsString::from_vec(
            b"/work/project/cfg-\xff/extra.toml".to_vec(),
        ));
        files
            .data
            .insert(path.clone(), b"[build]\ntarget-dir='../out'".to_vec());
        let found = files.observe(
            &mut Resolver::default(),
            b"cargo\0--config\0cfg-\xff/extra.toml\0",
            b"",
        );
        assert!(found.complete);
        assert!(files.reads.contains(&path));
        assert_eq!(
            found.directories,
            vec![PathBuf::from("/work/project/../out")]
        );
    }

    #[test]
    fn real_reader_accepts_dotfile_aliases_but_refuses_special_and_oversized_files() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        fs::write(&path, b"[build]\ntarget-dir='out'").unwrap();
        let alias = temp.path().join("alias.toml");
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert_eq!(
            read_file(&alias, FILE_BYTES).unwrap(),
            fs::read(&path).unwrap()
        );
        assert!(read_file(&path, 2).is_err());
        let fifo = temp.path().join("fifo");
        nix::unistd::mkfifo(
            &fifo,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        assert!(read_file(&fifo, FILE_BYTES).is_err());
        assert!(read_file(temp.path(), FILE_BYTES).is_err());
        let broken = temp.path().join("broken.toml");
        std::os::unix::fs::symlink(temp.path().join("missing"), &broken).unwrap();
        assert_ne!(
            read_file(&broken, FILE_BYTES).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn only_initial_absence_is_an_optional_missing_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let absent = temp.path().join("absent.toml");
        assert_eq!(
            read_file(&absent, FILE_BYTES).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let mut resolver = Resolver::default();
        assert!(matches!(
            resolver.cached(&absent, &mut read_file),
            Cached::Missing
        ));
    }

    #[test]
    fn disappearing_optional_layer_is_unavailable_and_preserves_other_positives() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        let saved = temp.path().join("saved.toml");
        fs::write(&path, b"[build]\ntarget-dir='/active'").unwrap();
        let mut observation = Observation {
            paths: BTreeSet::from([PathBuf::from("/independent")]),
            complete: true,
            reason: None,
            visits: 0,
            target_override: false,
            workspace_roots: None,
            cargo_home: CachedCargoHome::Unchecked,
        };
        let mut resolver = Resolver::default();
        let ctx = ObserveContext {
            argv: ARGV,
            environment: b"",
            cwd: Some(temp.path()),
            uid: None,
        };
        resolver.file(&path, true, 0, ctx, &mut observation, &mut |path, limit| {
            read_file_with(path, limit, || fs::rename(path, &saved).unwrap())
        });
        assert!(
            !observation.complete,
            "an optional layer existed but was lost mid-read"
        );
        let reason = observation.reason.as_deref().unwrap();
        assert!(
            reason.starts_with(&path.display().to_string())
                && reason.contains("disappeared during observation"),
            "{reason}"
        );
        assert_eq!(
            observation.paths,
            BTreeSet::from([PathBuf::from("/independent")])
        );
        assert!(matches!(
            resolver.cached(&path, &mut |_, _| panic!("cached failure must not retry")),
            Cached::Unavailable(_)
        ));
        assert_eq!(fs::read(saved).unwrap(), b"[build]\ntarget-dir='/active'");
    }

    #[test]
    fn replacement_inode_cannot_validate_bytes_from_the_old_configuration() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        let saved = temp.path().join("saved.toml");
        let bytes = b"[build]\ntarget-dir='/active'";
        fs::write(&path, bytes).unwrap();
        let result = read_file_with(&path, FILE_BYTES, || {
            fs::rename(&path, &saved).unwrap();
            fs::write(&path, bytes).unwrap();
        });
        assert!(
            result.is_err(),
            "same bytes and length do not preserve inode identity"
        );
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read(saved).unwrap(), bytes);
    }

    #[test]
    fn same_inode_change_after_read_is_not_a_valid_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("config.toml");
        fs::write(&path, b"[build]\ntarget-dir='/a'").unwrap();
        let result = read_file_with(&path, FILE_BYTES, || {
            fs::write(&path, b"[build]\ntarget-dir='/different-output'").unwrap();
        });
        assert!(result.is_err());
    }

    #[test]
    fn retargeted_alias_invalidates_the_observation_without_reading_the_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let original = temp.path().join("original.toml");
        let replacement = temp.path().join("replacement.toml");
        let alias = temp.path().join("config.toml");
        let saved_alias = temp.path().join("saved-alias.toml");
        fs::write(&original, b"[build]\ntarget-dir='/original'").unwrap();
        fs::write(&replacement, b"[build]\ntarget-dir='/replacement'").unwrap();
        std::os::unix::fs::symlink(&original, &alias).unwrap();
        let result = read_file_with(&alias, FILE_BYTES, || {
            fs::rename(&alias, &saved_alias).unwrap();
            std::os::unix::fs::symlink(&replacement, &alias).unwrap();
        });
        assert!(result.is_err());
        assert_eq!(
            fs::read(&original).unwrap(),
            b"[build]\ntarget-dir='/original'"
        );
        assert_eq!(
            fs::read(&replacement).unwrap(),
            b"[build]\ntarget-dir='/replacement'"
        );
    }

    /// A local user names the path and the daemon reads it as root: a regular
    /// file on procfs (as /proc/kmsg is, whose read drains the kernel log)
    /// is refused before any byte is read.
    #[cfg(target_os = "linux")]
    #[test]
    fn configuration_on_a_kernel_pseudo_filesystem_is_never_read() {
        let error = read_file(Path::new("/proc/self/status"), FILE_BYTES).unwrap_err();
        assert!(error.to_string().contains("pseudo-filesystem"), "{error}");
        assert!(is_pseudo_filesystem(0x9fa0_i64));
        assert!(is_pseudo_filesystem(0xde5e_81e4_u32));
        assert!(!is_pseudo_filesystem(0xef53_i64), "ext4");
        assert!(!is_pseudo_filesystem(-1_i64));
    }

    #[test]
    fn workspace_root_build_dir_templates_resolve_from_manifest() {
        // 1. Config-file `{workspace-root}` with an explicit `[workspace]` manifest.
        let mut files = Files::default();
        files.put("/work/project/Cargo.toml", "[workspace]");
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\nbuild-dir = '{workspace-root}/target/e2e-build/main'",
        );
        let found = files.observe(&mut Resolver::default(), ARGV, b"HOME=/builder\0");
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/work/project/target/e2e-build/main")),
            "{:?}",
            found.directories
        );
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/work/project/target")),
            "{:?}",
            found.directories
        );

        // 2. Implicit workspace (package under ancestor `[workspace]`) preserves both
        //    candidate roots as deny-only scopes, including combined `{workspace-path-hash}`.
        let mut files = Files::default();
        files.put("/work/Cargo.toml", "[workspace]");
        files.put("/work/project/Cargo.toml", "[package]\nname='member'");
        let found = files.observe(
            &mut Resolver::default(),
            b"cargo-rch-real\0test\0--target-dir=/final\0",
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/build/{workspace-path-hash}\0",
        );
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found.directories.contains(&PathBuf::from("/work/build")),
            "{:?}",
            found.directories
        );
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/work/project/build")),
            "{:?}",
            found.directories
        );

        // 3. Explicit `--manifest-path` and `package.workspace` move `{workspace-root}`.
        //    Note: relative `package.workspace` preserves `..` without lexical
        //    erasure (for symlink safety), so register the exact joined path in
        //    the in-memory fixture map.
        let mut files = Files::default();
        files.put("/elsewhere/crates/sub/../../Cargo.toml", "[workspace]");
        files.put(
            "/elsewhere/crates/sub/Cargo.toml",
            "[package]\nname='sub'\nworkspace='../..'",
        );
        let found = files.observe(
            &mut Resolver::default(),
            b"cargo\0build\0--manifest-path=/elsewhere/crates/sub/Cargo.toml\0",
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/target/e2e-build/main\0",
        );
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found.directories.contains(&PathBuf::from(
                "/elsewhere/crates/sub/../../target/e2e-build/main"
            )),
            "{:?}",
            found.directories
        );
    }

    #[test]
    fn a_configuration_on_a_dead_server_is_unknown_and_holds_nobody_up() {
        let dir = tempfile::tempdir().unwrap();
        let far = dir.path().canonicalize().unwrap();
        let file = far.join("config.toml");
        fs::write(&file, b"[build]\n").unwrap();
        let [there, gone] =
            crate::daemon::coverage::with_a_network_disk(&far, || read_file(&file, 100));
        assert_eq!(there.unwrap(), b"[build]\n");
        assert_eq!(gone.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn cargo_cache_home_and_edge_build_dir_templates_fail_closed() {
        // 1. Relative `cargo -C` fails closed rather than guessing whether chdir ran.
        let mut files = Files::default();
        files.put("/work/project/Cargo.toml", "[workspace]");
        let found = files.observe(
            &mut Resolver::default(),
            b"cargo\0-C\0subdir\0build\0",
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/objects\0",
        );
        assert!(!found.complete);

        // 2. Absolute `cargo -C /other` resolves the moved workspace cleanly.
        let mut files = Files::default();
        files.put("/other/Cargo.toml", "[workspace]");
        let found = files.observe(
            &mut Resolver::default(),
            b"cargo\0-C\0/other\0build\0",
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/objects\0",
        );
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found.directories.contains(&PathBuf::from("/other/objects")),
            "{:?}",
            found.directories
        );

        // 3. Without any manifest, `{workspace-root}` never falls back to cwd alone.
        let mut files = Files::default();
        let found = files.observe(
            &mut Resolver::default(),
            ARGV,
            b"HOME=/builder\0CARGO_BUILD_BUILD_DIR={workspace-root}/objects\0",
        );
        assert!(!found.complete);
        assert!(
            !found
                .directories
                .contains(&PathBuf::from("/work/project/objects"))
        );

        // 4. `{cargo-cache-home}` resolves via CARGO_HOME, HOME/.cargo, or passwd home.
        let mut files = Files::default();
        files.put(
            "/work/project/.cargo/config.toml",
            "[build]\nbuild-dir = '{cargo-cache-home}/build/{workspace-path-hash}'",
        );
        let found = files.observe(
            &mut Resolver::default(),
            ARGV,
            b"CARGO_HOME=/custom-cargo\0",
        );
        assert!(found.complete, "{:?}", found.incomplete);
        assert!(
            found
                .directories
                .contains(&PathBuf::from("/custom-cargo/build")),
            "{:?}",
            found.directories
        );
        let found_passwd = files.observe(&mut Resolver::default(), ARGV, b"");
        assert!(found_passwd.complete, "{:?}", found_passwd.incomplete);
        assert!(
            found_passwd
                .directories
                .contains(&PathBuf::from("/builder/.cargo/build")),
            "{:?}",
            found_passwd.directories
        );

        // 5. Malformed or misplaced placeholders still fail closed.
        let mut files = Files::default();
        files.put("/work/project/Cargo.toml", "[workspace]");
        for bad in [
            "{workspace-root}//etc",
            "{workspace-root}/{unknown}",
            "{cargo-cache-home}suffix",
            "/data/{workspace-path-hash}/{workspace-root}",
        ] {
            let env = format!("HOME=/builder\0CARGO_BUILD_BUILD_DIR={bad}\0");
            let found = files.observe(&mut Resolver::default(), ARGV, env.as_bytes());
            assert!(!found.complete, "must fail closed for {bad}");
        }
    }
}
