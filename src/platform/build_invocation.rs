//! Positive build-cache evidence from an observed process invocation.
//!
//! A Python or Node process may be a package manager without that manager's
//! name appearing in kernel process metadata. Inspect only the interpreter's
//! actual entry point, never arbitrary later arguments or executable code.
//! Inputs are bounded native observations; this module performs no I/O and
//! never reads the daemon's environment or logs the observed argument bytes.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use super::build_environment::{self, CacheLayout, Tool};

type Arguments<'a> = std::slice::Split<'a, u8, fn(&u8) -> bool>;

/// Recognize the existing build-tool names and Python's framework spelling.
/// Case folding is deliberately limited to the initial P of Python; arbitrary
/// near-matching executable names do not authorize reading their environments.
pub fn observed_tool(name: &[u8]) -> Option<Tool> {
    build_environment::tool(name).or_else(|| {
        name.strip_prefix(b"Python")?;
        let mut normalized = name.to_vec();
        normalized[0] = b'p';
        build_environment::tool(&normalized)
    })
}

/// Resolve cache evidence for a complete NUL-delimited argv and environment.
/// Invalid or unrecognized argv cannot erase existing environment evidence.
/// The layout is explicit so kernel-independent tests can exercise both OSes.
pub fn references(
    layout: CacheLayout,
    observed: Tool,
    argv: &[u8],
    environment: &[u8],
    cwd: Option<&Path>,
) -> Vec<PathBuf> {
    let Some(invocation) = invocation(observed, argv) else {
        return build_environment::references_with_layout(layout, observed, environment, cwd);
    };
    let mut paths =
        build_environment::references_with_layout(layout, invocation.tool, environment, cwd);
    // Outputs and incremental state need not share a directory. Each option
    // contributes at most one path; a CLI override never erases environment
    // evidence. This remains positive evidence, not a configuration resolver.
    for path in [
        command_directory(&invocation, cwd),
        incremental_directory(&invocation, cwd),
    ]
    .into_iter()
    .chain(nextest_directories(&invocation, cwd))
    .flatten()
    {
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

/// Whether a non-Cargo Rust child process (`rustc`, `rustdoc`, `clippy-driver`,
/// or a Cargo build script) carries concrete output evidence (`--out-dir`,
/// `-C incremental=`, or `OUT_DIR=`) that supersedes an inherited Cargo
/// `{workspace-root}` / `{cargo-cache-home}` `CARGO_BUILD_BUILD_DIR` template.
///
/// Only Cargo expands `CARGO_BUILD_BUILD_DIR`; compiler and build-script
/// children receive concrete paths from Cargo. Returning `false` when no
/// concrete output is observed keeps unknown or bare invocations fail-closed.
#[must_use]
pub fn rust_child_has_concrete_output(argv: &[u8], environment: &[u8], cwd: Option<&Path>) -> bool {
    if build_environment::has_resolved_out_dir(environment, cwd) {
        return true;
    }
    let Some(invocation) = invocation(Tool::Rust, argv) else {
        return false;
    };
    // Rustup and Cargo start the compiler by its full path.
    matches!(
        basename(invocation.program),
        b"rustc" | b"rustdoc" | b"clippy-driver"
    ) && (command_directory(&invocation, cwd).is_some()
        || incremental_directory(&invocation, cwd).is_some())
}

/// Whether a compiler was only asked about itself and therefore writes no
/// file: `rustc -vV`, `rustc --print sysroot`, Cargo's `rustc - --print=cfg`.
///
/// The `--print` kinds are those seen to leave nothing behind. Others do
/// compile (`native-static-libs`, `link-args`), `KIND=PATH` writes the answer
/// to a file, and an `@file` may add any option: none of them counts.
fn is_compiler_query(argv: &[u8]) -> bool {
    let Some(invocation) = invocation(Tool::Rust, argv) else {
        return false;
    };
    if !matches!(
        basename(invocation.program),
        b"rustc" | b"rustdoc" | b"clippy-driver"
    ) {
        return false;
    }
    let mut options = invocation.args;
    let mut query = false;
    while let Some(option) = options.next() {
        let kind = if option == b"--print" {
            options.next()
        } else {
            option.strip_prefix(b"--print=")
        };
        let writes_nothing = match kind {
            Some(kind) => {
                query = true;
                matches!(
                    kind,
                    b"cfg"
                        | b"crate-name"
                        | b"file-names"
                        | b"host-tuple"
                        | b"split-debuginfo"
                        | b"sysroot"
                        | b"target-libdir"
                        | b"target-list"
                )
            }
            None if matches!(option, b"-V" | b"-vV" | b"--version") => {
                query = true;
                true
            }
            None => {
                let may_write = matches!(option, b"--print" | b"--")
                    || [b"@".as_slice(), b"-o", b"--emit", b"--out-dir"]
                        .iter()
                        .any(|start| option.starts_with(start));
                !may_write && (!rustc_value_option(option) || options.next().is_some())
            }
        };
        if !writes_nothing {
            return false;
        }
    }
    query
}

/// Whether a non-Cargo Rust process's `CARGO_BUILD_BUILD_DIR` value remains
/// unresolved after checking `{cargo-cache-home}` expansion and concrete child
/// compiler/build-script outputs (`--out-dir`, `-C incremental=`, `OUT_DIR=`).
/// A compiler that only answers a question has no output to resolve.
///
/// Unknown or malformed templates always return `true` (fail closed).
#[must_use]
pub fn has_unresolved_rust_child_build_dir(
    argv: &[u8],
    environment: &[u8],
    cwd: Option<&Path>,
) -> bool {
    let output_unknown =
        || !rust_child_has_concrete_output(argv, environment, cwd) && !is_compiler_query(argv);
    match build_environment::cargo_build_dir_env(environment) {
        build_environment::CargoBuildDirEnv::Unset
        | build_environment::CargoBuildDirEnv::Valid(
            build_environment::CargoBuildDirTemplate::Literal(_),
        ) => false,
        build_environment::CargoBuildDirEnv::Valid(
            build_environment::CargoBuildDirTemplate::CargoCacheHome(_),
        ) => {
            build_environment::unresolved_cargo_build_directory_with_cwd(environment, cwd)
                && output_unknown()
        }
        build_environment::CargoBuildDirEnv::Valid(
            build_environment::CargoBuildDirTemplate::WorkspaceRoot(_),
        ) => output_unknown(),
        build_environment::CargoBuildDirEnv::Invalid => true,
    }
}

// By reference: `slice::split` hands its predicate a `&u8`.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn nul(byte: &u8) -> bool {
    *byte == 0
}

fn arguments(argv: &[u8]) -> Option<(&[u8], Arguments<'_>)> {
    // Drop exactly the terminating NUL, not empty arguments preceding it.
    // Without the terminator an incomplete final argument could look like a
    // package name and incorrectly authorize an implicit default cache.
    let bytes = argv.strip_suffix(b"\0")?;
    let mut rest = bytes.split(nul as fn(&u8) -> bool);
    let program = rest.next().filter(|program| !program.is_empty())?;
    Some((program, rest))
}

fn basename(path: &[u8]) -> &[u8] {
    path.rsplit(|byte| *byte == b'/').next().unwrap_or(path)
}

/// SwiftPM parses paths before --package-path changes cwd. The filesystem
/// observer resolves defaults and reports ambiguity separately from positives.
pub(super) struct SwiftPmRequest<'a> {
    pub package_path: Option<&'a [u8]>,
    pub scratch_path: Option<&'a [u8]>,
    pub build_path: Option<&'a [u8]>,
    pub complete: bool,
}

pub(super) fn swiftpm_request(command_line: &[u8]) -> Option<SwiftPmRequest<'_>> {
    let (program, mut args) = arguments(command_line)?;
    let command = match basename(program) {
        b"swift-build" => b"build".as_slice(),
        b"swift-test" => b"test",
        b"swift-run" => b"run",
        b"swift-package" => b"package",
        b"swift" | b"swift-package-manager" => args.next()?,
        _ => return None,
    };
    if !matches!(command, b"build" | b"test" | b"run" | b"package") {
        return None;
    }
    let mut request = SwiftPmRequest {
        package_path: None,
        scratch_path: None,
        build_path: None,
        complete: true,
    };
    let mut package_command = command == b"package";
    while let Some(arg) = args.next() {
        if arg == b"--" {
            break;
        }
        let (flag, inline) = arg
            .iter()
            .position(|byte| *byte == b'=')
            .map_or((arg, None), |index| {
                (&arg[..index], Some(&arg[index + 1..]))
            });
        let destination = match flag {
            b"--package-path" => Some(&mut request.package_path),
            b"--scratch-path" => Some(&mut request.scratch_path),
            b"--build-path" => Some(&mut request.build_path),
            _ => None,
        };
        if let Some(destination) = destination {
            let value = inline.or_else(|| args.next());
            if value.is_none_or(|value| {
                value.is_empty() || (inline.is_none() && value.starts_with(b"-"))
            }) {
                *destination = Some(&[]);
                request.complete = false;
                break;
            }
            *destination = value;
        } else if swiftpm_value_option(flag) {
            // Compiler arguments are data even when they resemble a path flag.
            if inline.is_none() && args.next().is_none() {
                request.complete = false;
                break;
            }
        } else if swiftpm_switch(arg) {
        } else if !arg.starts_with(b"-") {
            if package_command {
                package_command = false;
            } else {
                // swift run's executable and package plugin's command start
                // forwarding without requiring a literal '--'.
                break;
            }
        } else {
            // Unknown options may consume operands. Keep earlier positives,
            // but never reinterpret an unknown operand as an output option.
            request.complete = false;
            break;
        }
    }
    Some(request)
}

fn swiftpm_value_option(flag: &[u8]) -> bool {
    matches!(
        flag,
        b"--cache-path"
            | b"--config-path"
            | b"--security-path"
            | b"--swift-sdks-path"
            | b"--experimental-swift-sdks-path"
            | b"--toolset"
            | b"--pkg-config-path"
            | b"--manifest-cache"
            | b"--netrc-file"
            | b"--resolver-fingerprint-checking"
            | b"--resolver-signing-entity-checking"
            | b"--configuration"
            | b"-c"
            | b"--build-system"
            | b"--triple"
            | b"--sdk"
            | b"--toolchain"
            | b"--arch"
            | b"--destination"
            | b"--swift-sdk"
            | b"--jobs"
            | b"-j"
            | b"--product"
            | b"--target"
            | b"--sanitize"
            | b"--traits"
            | b"--filter"
            | b"--skip"
            | b"--num-workers"
            | b"--xunit-output"
            | b"--package"
            | b"--allow-writing-to-directory"
            | b"--allow-network-connections"
            | b"-Xcc"
            | b"-Xcxx"
            | b"-Xswiftc"
            | b"-Xlinker"
            | b"-Xmanifest"
    )
}

fn swiftpm_switch(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"-v"
            | b"--verbose"
            | b"-vv"
            | b"--very-verbose"
            | b"-q"
            | b"--quiet"
            | b"-h"
            | b"--help"
            | b"--version"
            | b"--disable-sandbox"
            | b"--enable-dependency-cache"
            | b"--disable-dependency-cache"
            | b"--enable-build-manifest-caching"
            | b"--disable-build-manifest-caching"
            | b"--enable-prefetching"
            | b"--disable-prefetching"
            | b"--enable-xctest"
            | b"--disable-xctest"
            | b"--enable-swift-testing"
            | b"--disable-swift-testing"
            | b"--enable-test-discovery"
            | b"--enable-code-coverage"
            | b"--disable-code-coverage"
            | b"--parallel"
            | b"--skip-build"
            | b"--build-tests"
            | b"--show-bin-path"
            | b"--enable-all-traits"
            | b"--disable-default-traits"
            | b"--color-diagnostics"
            | b"--no-color-diagnostics"
            | b"--enable-keychain"
            | b"--disable-keychain"
            | b"--netrc"
            | b"--enable-netrc"
            | b"--disable-netrc"
            | b"--force-resolved-versions"
            | b"--disable-automatic-resolution"
            | b"--enable-index-store"
            | b"--disable-index-store"
            | b"--enable-dead-strip"
            | b"--disable-dead-strip"
            | b"--disable-local-rpath"
            | b"--allow-writing-to-package-directory"
            | b"--ignore-lock"
            | b"--experimental-skip-acquiring-lock"
    )
}

struct Invocation<'a> {
    tool: Tool,
    program: &'a [u8],
    args: Arguments<'a>,
}

fn invocation(observed: Tool, raw: &[u8]) -> Option<Invocation<'_>> {
    let (program, rest) = arguments(raw)?;
    let manager = match observed {
        Tool::Python => python_manager(rest.clone()),
        Tool::Node if matches!(basename(program), b"node" | b"nodejs") => {
            node_manager(rest.clone())
        }
        _ => None,
    };
    let (tool, args) = manager.unwrap_or((observed, rest));
    Some(Invocation {
        tool,
        program,
        args,
    })
}

fn python_manager(mut args: Arguments<'_>) -> Option<(Tool, Arguments<'_>)> {
    while let Some(arg) = args.next() {
        match arg {
            b"-m" => return Some((python_module(args.next()?)?, args)),
            b"--" => return Some((python_script(args.next()?)?, args)),
            b"-W" | b"-X" => {
                // Consume their values even when shaped like another option.
                args.next()?;
            }
            _ if arg.starts_with(b"-W") || arg.starts_with(b"-X") => {}
            _ if arg.starts_with(b"-m") => return Some((python_module(&arg[2..])?, args)),
            _ if python_switches(arg) => {}
            // -c, stdin, unknown options and scripts end interpretation here.
            _ if arg.starts_with(b"-") => return None,
            _ => return Some((python_script(arg)?, args)),
        }
    }
    None
}

fn python_switches(arg: &[u8]) -> bool {
    arg.strip_prefix(b"-").is_some_and(|switches| {
        !switches.is_empty() && switches.iter().all(|byte| b"bBdEiIOPqsSuv".contains(byte))
    })
}

fn python_module(module: &[u8]) -> Option<Tool> {
    match module {
        b"pip" | b"pip.__main__" => Some(Tool::Pip),
        b"uv" => Some(Tool::Uv),
        _ => None,
    }
}

fn python_script(script: &[u8]) -> Option<Tool> {
    let name = basename(script);
    // An entry script is run by path (/venv/bin/pip3.13). A bare "pip" is a
    // file in the cwd, or the value an option like -W left behind.
    if script.contains(&b'/') && build_environment::tool(name) == Some(Tool::Pip) {
        return Some(Tool::Pip);
    }
    // python /venv/.../pip/__main__.py, not an unrelated __main__.py.
    let parent = script.strip_suffix(b"/__main__.py")?;
    python_module(basename(parent))
}

fn node_manager(mut args: Arguments<'_>) -> Option<(Tool, Arguments<'_>)> {
    while let Some(arg) = args.next() {
        match arg {
            b"--" => return Some((node_script(args.next()?)?, args)),
            b"-r" | b"--require" | b"--import" | b"--loader" | b"--conditions" => {
                args.next()?;
            }
            b"--no-warnings" | b"--enable-source-maps" | b"--trace-warnings" => {}
            _ if [
                b"--require=".as_slice(),
                b"--import=",
                b"--loader=",
                b"--conditions=",
            ]
            .iter()
            .any(|prefix| arg.starts_with(prefix)) => {}
            // In particular, do not inspect source supplied to -e or -p.
            _ if arg.starts_with(b"-") => return None,
            _ => return Some((node_script(arg)?, args)),
        }
    }
    None
}

fn node_script(script: &[u8]) -> Option<Tool> {
    matches!(
        basename(script),
        b"npm-cli.js" | b"npx-cli.js" | b"npm" | b"npx"
    )
    .then_some(Tool::Npm)
}

/// Read one supported destination without allocating per argument. Keep the
/// last occurrence observed and stop at forwarded arguments. Some tools reject
/// duplicate options before running; this parser only adds positive evidence.
/// A repeated option cannot grow the result or hide its final value behind a
/// result cap. All other cache evidence remains in the environment resolver.
fn command_directory(invocation: &Invocation<'_>, cwd: Option<&Path>) -> Option<PathBuf> {
    let program = basename(invocation.program);
    let flag = match invocation.tool {
        Tool::Rust if matches!(program, b"cargo" | b"cargo-clippy" | b"cargo-rch-real") => {
            b"--target-dir".as_slice()
        }
        Tool::Rust if matches!(program, b"rustc" | b"rustdoc" | b"clippy-driver") => b"--out-dir",
        Tool::Pip | Tool::Uv => b"--cache-dir",
        Tool::Npm => b"--cache",
        _ => return None,
    };
    let mut args = invocation.args.clone();
    let mut destination = None;
    let uv = invocation.tool == Tool::Uv;
    let rustdoc = invocation.tool == Tool::Rust && program == b"rustdoc";
    let compiler = invocation.tool == Tool::Rust
        && matches!(program, b"rustc" | b"rustdoc" | b"clippy-driver");
    let mut forwarding = uv && program == b"uvx";
    while let Some(arg) = args.next() {
        if arg == b"--" {
            break;
        }
        if arg == flag || (rustdoc && arg == b"-o") {
            let Some(value) = args.next() else {
                break;
            };
            // A missing operand must not turn another option into a path.
            // Values starting with '-' are still supported in the = form.
            if value.starts_with(b"-") {
                break;
            }
            destination = Some(value);
            continue;
        }
        if rustdoc && let Some(value) = arg.strip_prefix(b"-o") {
            destination = Some(value);
            continue;
        }
        if let Some(value) = arg
            .strip_prefix(flag)
            .and_then(|rest| rest.strip_prefix(b"="))
        {
            destination = Some(value);
            continue;
        }
        if compiler && rustc_value_option(arg) {
            args.next()?;
        }
        if uv {
            // uv run/tool run and uvx forward the first positional command
            // and everything after it, even without an explicit '--'. Never
            // treat that program's --cache-dir as uv's own configuration.
            if !arg.starts_with(b"-") {
                if forwarding {
                    break;
                }
                forwarding = arg == b"run";
            } else if uv_value_option(arg) {
                args.next()?;
            } else if !uv_switch(arg) && forwarding {
                // Unknown run options may consume an operand. Do not guess
                // where the forwarded command begins on ambiguous input.
                break;
            }
        }
    }
    resolve_directory(destination, cwd)
}

/// Nextest keeps using outputs after its Cargo child has exited. Reused
/// builds can independently remap final and intermediate artifacts; neither
/// scope can replace the other, or depend on a currently open test binary.
fn nextest_directories(invocation: &Invocation<'_>, cwd: Option<&Path>) -> [Option<PathBuf>; 3] {
    if invocation.tool != Tool::Rust || basename(invocation.program) != b"cargo-nextest" {
        return [None, None, None];
    }
    let flags = [
        b"--target-dir".as_slice(),
        b"--target-dir-remap",
        b"--build-dir-remap",
    ];
    let mut destinations = [None; 3];
    let mut args = invocation.args.clone();
    while let Some(arg) = args.next() {
        if arg == b"--" {
            break;
        }
        let Some(index) = flags.iter().position(|flag| {
            arg == *flag
                || arg
                    .strip_prefix(*flag)
                    .is_some_and(|suffix| suffix.starts_with(b"="))
        }) else {
            continue;
        };
        let flag = flags[index];
        let value = if arg == flag {
            let Some(value) = args.next() else {
                break;
            };
            if value.starts_with(b"-") {
                break;
            }
            value
        } else {
            &arg[flag.len() + 1..]
        };
        destinations[index] = Some(value);
    }
    destinations.map(|value| resolve_directory(value, cwd))
}

/// rustc's incremental cache can be outside both Cargo's target-dir and the
/// compiler's --out-dir. Do not confuse an arbitrary codegen value, forwarded
/// program argument, or source-file string with the incremental option.
fn incremental_directory(invocation: &Invocation<'_>, cwd: Option<&Path>) -> Option<PathBuf> {
    if invocation.tool != Tool::Rust
        || !matches!(basename(invocation.program), b"rustc" | b"clippy-driver")
    {
        return None;
    }
    let mut args = invocation.args.clone();
    let mut destination = None;
    while let Some(arg) = args.next() {
        if arg == b"--" {
            break;
        }
        let option = if matches!(arg, b"-C" | b"--codegen") {
            let Some(value) = args.next() else {
                break;
            };
            value
        } else if let Some(value) = arg
            .strip_prefix(b"-C")
            .or_else(|| arg.strip_prefix(b"--codegen="))
        {
            value
        } else {
            if rustc_value_option(arg) {
                args.next()?;
            }
            continue;
        };
        if let Some(value) = option.strip_prefix(b"incremental=") {
            destination = Some(value);
        }
    }
    resolve_directory(destination, cwd)
}

/// Operands are data, even when their bytes resemble another compiler flag.
fn rustc_value_option(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"--cfg"
            | b"--check-cfg"
            | b"--crate-name"
            | b"--crate-type"
            | b"--edition"
            | b"--emit"
            | b"--explain"
            | b"--out-dir"
            | b"--print"
            | b"--target"
            | b"--extern"
            | b"--sysroot"
            | b"--error-format"
            | b"--json"
            | b"--diagnostic-width"
            | b"--cap-lints"
            | b"--remap-path-prefix"
            | b"--remap-path-scope"
            | b"--codegen"
            | b"-C"
            | b"-L"
            | b"-l"
            | b"-o"
            | b"-A"
            | b"-W"
            | b"-D"
            | b"-F"
            | b"-Z"
    )
}

fn resolve_directory(value: Option<&[u8]>, cwd: Option<&Path>) -> Option<PathBuf> {
    let value = value.filter(|value| !value.is_empty())?;
    let path = PathBuf::from(OsString::from_vec(value.to_vec()));
    if path.is_absolute() {
        Some(path)
    } else {
        cwd.filter(|cwd| cwd.is_absolute())
            .map(|cwd| cwd.join(path))
    }
}

fn uv_value_option(arg: &[u8]) -> bool {
    matches!(
        arg,
        b"--directory"
            | b"-C"
            | b"--project"
            | b"--config-file"
            | b"--python"
            | b"-p"
            | b"--from"
            | b"--extra"
            | b"--config-setting"
            | b"--config-settings"
            | b"--with"
            | b"--with-editable"
            | b"--with-requirements"
            | b"--env-file"
            | b"--package"
            | b"--group"
            | b"--no-group"
            | b"--index"
            | b"--default-index"
            | b"--index-url"
            | b"--extra-index-url"
            | b"--find-links"
            | b"-f"
            | b"--color"
            | b"--link-mode"
    )
}

fn uv_switch(arg: &[u8]) -> bool {
    // An attached value is self-delimiting, including ones unknown here.
    arg.contains(&b'=')
        || matches!(
            arg,
            b"--offline"
                | b"--no-cache"
                | b"-n"
                | b"--frozen"
                | b"--locked"
                | b"--no-sync"
                | b"--no-project"
                | b"--isolated"
                | b"--active"
                | b"--all-extras"
                | b"--no-dev"
                | b"--quiet"
                | b"-q"
                | b"--verbose"
                | b"-v"
                | b"--module"
                | b"-m"
                | b"--script"
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invocation_tool(observed: Tool, argv: &[u8]) -> Tool {
        invocation(observed, argv).map_or(observed, |invocation| invocation.tool)
    }

    fn argv(args: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for arg in args {
            bytes.extend_from_slice(arg);
            bytes.push(0);
        }
        bytes
    }

    fn cli_paths(tool: Tool, args: &[&[u8]], cwd: Option<&Path>) -> Vec<PathBuf> {
        references(CacheLayout::Linux, tool, &argv(args), b"", cwd)
    }

    #[test]
    fn compiler_and_package_manager_cli_directories_need_no_environment_override() {
        for (tool, args) in [
            (
                Tool::Rust,
                vec![b"cargo".as_slice(), b"build", b"--target-dir", b"/actual"],
            ),
            (
                Tool::Rust,
                vec![
                    b"cargo-nextest".as_slice(),
                    b"nextest",
                    b"run",
                    b"--target-dir",
                    b"/actual",
                ],
            ),
            (
                Tool::Rust,
                vec![
                    b"/tools/cargo-nextest".as_slice(),
                    b"nextest",
                    b"list",
                    b"--target-dir=/actual",
                ],
            ),
            (
                Tool::Rust,
                vec![b"rustc".as_slice(), b"lib.rs", b"--out-dir=/actual"],
            ),
            (
                Tool::Rust,
                vec![b"rustdoc".as_slice(), b"lib.rs", b"-o", b"/actual"],
            ),
            (
                Tool::Rust,
                vec![b"rustdoc".as_slice(), b"lib.rs", b"-o/actual"],
            ),
            (
                Tool::Pip,
                vec![b"pip".as_slice(), b"install", b"--cache-dir=/actual"],
            ),
            (
                Tool::Uv,
                vec![b"uv".as_slice(), b"sync", b"--cache-dir", b"/actual"],
            ),
            (
                Tool::Npm,
                vec![b"npm".as_slice(), b"install", b"--cache=/actual"],
            ),
        ] {
            assert_eq!(cli_paths(tool, &args, None), vec![PathBuf::from("/actual")]);
        }
        // rustc -o names a file, unlike rustdoc -o. Do not infer a directory.
        assert!(cli_paths(Tool::Rust, &[b"rustc", b"-o", b"/file"], None).is_empty());
    }

    #[test]
    fn interpreter_entry_points_expose_only_the_managers_own_arguments() {
        for (tool, args) in [
            (
                Tool::Python,
                vec![b"python3".as_slice(), b"-m", b"pip", b"--cache-dir=/actual"],
            ),
            (
                Tool::Python,
                vec![
                    b"python3".as_slice(),
                    b"/venv/bin/pip3",
                    b"--cache-dir=/actual",
                ],
            ),
            (
                Tool::Node,
                vec![b"node".as_slice(), b"--", b"npm-cli.js", b"--cache=/actual"],
            ),
        ] {
            assert_eq!(cli_paths(tool, &args, None), vec![PathBuf::from("/actual")]);
        }
        assert!(
            cli_paths(
                Tool::Python,
                &[b"python3", b"-c", b"pass", b"--cache-dir=/decoy"],
                None,
            )
            .is_empty()
        );
        assert!(
            cli_paths(
                Tool::Node,
                &[b"node", b"server.js", b"--cache=/decoy"],
                None,
            )
            .is_empty()
        );
    }

    #[test]
    fn forwarded_program_arguments_never_become_build_cache_directories() {
        for (tool, args) in [
            (
                Tool::Rust,
                vec![b"cargo".as_slice(), b"run", b"--", b"--target-dir=/decoy"],
            ),
            (
                Tool::Rust,
                vec![
                    b"cargo-nextest".as_slice(),
                    b"nextest",
                    b"run",
                    b"--",
                    b"--target-dir=/decoy",
                ],
            ),
            (
                Tool::Npm,
                vec![
                    b"npm".as_slice(),
                    b"run",
                    b"build",
                    b"--",
                    b"--cache=/decoy",
                ],
            ),
            (
                Tool::Uv,
                vec![b"uv".as_slice(), b"run", b"python", b"--cache-dir=/decoy"],
            ),
            (
                Tool::Uv,
                vec![b"uvx".as_slice(), b"tool", b"--cache-dir=/decoy"],
            ),
        ] {
            assert!(cli_paths(tool, &args, None).is_empty());
        }
        for args in [
            vec![
                b"uv".as_slice(),
                b"run",
                b"--python",
                b"3.13",
                b"--cache-dir=/actual",
                b"python",
                b"--cache-dir=/decoy",
            ],
            vec![
                b"uv".as_slice(),
                b"tool",
                b"run",
                b"--from",
                b"package",
                b"--cache-dir=/actual",
                b"tool",
                b"--cache-dir=/decoy",
            ],
            vec![
                b"uvx".as_slice(),
                b"--cache-dir=/actual",
                b"tool",
                b"--cache-dir=/decoy",
            ],
        ] {
            assert_eq!(
                cli_paths(Tool::Uv, &args, None),
                vec![PathBuf::from("/actual")]
            );
        }
    }

    #[test]
    fn command_directory_bytes_are_preserved_and_relative_paths_need_process_cwd() {
        let args = [
            b"rustc".as_slice(),
            b"--out-dir",
            b"../objects-\xff = files",
        ];
        assert!(cli_paths(Tool::Rust, &args, None).is_empty());
        assert!(cli_paths(Tool::Rust, &args, Some(Path::new("relative"))).is_empty());
        assert_eq!(
            cli_paths(Tool::Rust, &args, Some(Path::new("/workspace"))),
            vec![PathBuf::from(OsString::from_vec(
                b"/workspace/../objects-\xff = files".to_vec()
            ))]
        );
    }

    #[test]
    fn cli_evidence_is_additive_and_deduplicated_with_environment_evidence() {
        let args = argv(&[b"cargo", b"build", b"--target-dir=/cli"]);
        let found = references(
            CacheLayout::Linux,
            Tool::Rust,
            &args,
            b"CARGO_TARGET_DIR=/env\0SCCACHE_DIR=/shared\0",
            None,
        );
        assert_eq!(
            found,
            vec![
                PathBuf::from("/env"),
                PathBuf::from("/shared"),
                PathBuf::from("/cli")
            ]
        );
        assert_eq!(
            references(
                CacheLayout::Linux,
                Tool::Rust,
                &args,
                b"CARGO_TARGET_DIR=/cli\0",
                None
            ),
            vec![PathBuf::from("/cli")]
        );
    }

    #[test]
    fn repeated_directory_options_retain_the_final_value_with_constant_result_size() {
        let mut args = b"pip\0".to_vec();
        for _ in 0..10_000 {
            args.extend_from_slice(b"--cache-dir=/earlier\0");
        }
        args.extend_from_slice(b"--cache-dir=/final\0");
        assert_eq!(
            references(CacheLayout::Linux, Tool::Pip, &args, b"", None),
            vec![PathBuf::from("/final")]
        );
    }

    #[test]
    fn missing_operands_and_near_matching_options_cannot_invent_paths() {
        for args in [
            vec![b"pip".as_slice(), b"--cache-dir"],
            vec![b"pip".as_slice(), b"--cache-dir="],
            vec![b"pip".as_slice(), b"--cache-dir", b"--unknown"],
            vec![b"pip".as_slice(), b"--cache-directory=/decoy"],
        ] {
            assert!(cli_paths(Tool::Pip, &args, Some(Path::new("/workspace"))).is_empty());
        }
        assert_eq!(
            cli_paths(
                Tool::Pip,
                &[b"pip", b"--cache-dir=-valid"],
                Some(Path::new("/workspace"))
            ),
            vec![PathBuf::from("/workspace/-valid")]
        );
    }

    #[test]
    fn python_module_installations_protect_defaults_on_both_platforms() {
        for (layout, pip_cache) in [
            (CacheLayout::Linux, "/builder/.cache/pip"),
            (CacheLayout::MacOs, "/builder/Library/Caches/pip"),
        ] {
            for args in [
                vec![b"python3".as_slice(), b"-m", b"pip", b"install", b"package"],
                vec![b"python3".as_slice(), b"-I", b"-m", b"pip"],
                vec![b"python3".as_slice(), b"-W", b"ignore", b"-mpip"],
                vec![b"python3".as_slice(), b"-Xdev", b"-m", b"pip.__main__"],
            ] {
                assert_eq!(
                    references(layout, Tool::Python, &argv(&args), b"HOME=/builder\0", None),
                    vec![PathBuf::from(pip_cache)]
                );
            }
        }
    }

    #[test]
    fn node_hosted_npm_and_npx_protect_the_conventional_cache() {
        for script in [
            b"/opt/npm/bin/npm-cli.js".as_slice(),
            b"/bin/npx",
            b"npm-cli.js",
        ] {
            let args = argv(&[b"/bin/node", b"--no-warnings", script, b"install"]);
            assert_eq!(invocation_tool(Tool::Node, &args), Tool::Npm);
            assert_eq!(
                references(
                    CacheLayout::MacOs,
                    Tool::Node,
                    &args,
                    b"HOME=/builder\0",
                    None
                ),
                vec![PathBuf::from("/builder/.npm")]
            );
        }
    }

    #[test]
    fn native_script_path_bytes_do_not_require_utf8() {
        for script in [
            b"/venv-\xff/bin/pip3.13".as_slice(),
            b"/venv-\xff/pip/__main__.py",
        ] {
            assert_eq!(
                invocation_tool(Tool::Python, &argv(&[b"python3", script])),
                Tool::Pip
            );
        }
        assert_eq!(
            invocation_tool(Tool::Node, &argv(&[b"node", b"/prefix-\xff/npm-cli.js"])),
            Tool::Npm
        );
    }

    #[test]
    fn interpreter_code_and_script_arguments_cannot_impersonate_a_manager() {
        for args in [
            vec![b"python3".as_slice(), b"-c", b"-m pip", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"script.py", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"--", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"-", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"-W", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"", b"-m", b"pip"],
            vec![b"python3".as_slice(), b"-m", b"pip-notes"],
        ] {
            assert_eq!(invocation_tool(Tool::Python, &argv(&args)), Tool::Python);
        }
        for args in [
            vec![b"node".as_slice(), b"-e", b"npm-cli.js", b"npm-cli.js"],
            vec![b"node".as_slice(), b"server.js", b"npm-cli.js"],
            vec![
                b"node".as_slice(),
                b"--require",
                b"npm-cli.js",
                b"server.js",
            ],
            vec![b"node".as_slice(), b"npm-cli.js.backup"],
            vec![b"bun".as_slice(), b"npm-cli.js"],
        ] {
            assert_eq!(invocation_tool(Tool::Node, &argv(&args)), Tool::Node);
        }
    }

    #[test]
    fn unreadable_argv_does_not_discard_explicit_environment_evidence() {
        for args in [b"".as_slice(), b"\0", b"python\0-m\0pip", b"python\0-m\0"] {
            assert_eq!(
                references(
                    CacheLayout::Linux,
                    Tool::Python,
                    args,
                    b"HOME=/builder\0PIP_CACHE_DIR=/explicit\0",
                    None,
                ),
                vec![PathBuf::from("/explicit")]
            );
        }
    }

    #[test]
    fn manager_overrides_and_plain_interpreters_keep_the_environment_contract() {
        let args = argv(&[b"python3", b"-m", b"pip"]);
        assert_eq!(
            references(
                CacheLayout::Linux,
                Tool::Python,
                &args,
                b"HOME=/builder\0PIP_CACHE_DIR=relative\0",
                Some(Path::new("/project")),
            ),
            vec![PathBuf::from("/project/relative")]
        );
        for (tool, args) in [
            (Tool::Python, b"python3\0".as_slice()),
            (Tool::Node, b"node\0"),
        ] {
            assert!(
                references(CacheLayout::MacOs, tool, args, b"HOME=/builder\0", None).is_empty()
            );
        }
        assert_eq!(
            references(CacheLayout::MacOs, Tool::Npm, b"", b"HOME=/builder\0", None),
            vec![PathBuf::from("/builder/.npm")]
        );
    }

    #[test]
    fn framework_python_name_is_recognized_without_general_case_folding() {
        for name in [b"Python".as_slice(), b"Python3.13", b"python3.13"] {
            assert_eq!(observed_tool(name), Some(Tool::Python));
        }
        for name in [
            b"Python-notes".as_slice(),
            b"PYTHON",
            b"Python3..1",
            b"Python\xff",
        ] {
            assert_eq!(observed_tool(name), None);
        }
    }

    #[test]
    fn renamed_cargo_binary_keeps_its_explicit_target_directory() {
        for program in [
            b"cargo-rch-real".as_slice(),
            b"/toolchain/bin/cargo-rch-real",
        ] {
            assert_eq!(
                cli_paths(
                    Tool::Rust,
                    &[program, b"build", b"--target-dir=/pool"],
                    None
                ),
                vec![PathBuf::from("/pool")]
            );
        }
        assert!(cli_paths(Tool::Rust, &[b"cargo-data", b"--target-dir=/decoy"], None).is_empty());
    }

    #[test]
    fn nextest_remaps_require_the_runner_and_an_observed_base_for_relative_paths() {
        let args = [
            b"cargo-nextest".as_slice(),
            b"nextest",
            b"run",
            b"--binaries-metadata=/metadata.json",
            b"--target-dir-remap=relative-\xff",
            b"--build-dir-remap",
            b"../objects",
        ];
        assert!(cli_paths(Tool::Rust, &args, None).is_empty());
        assert!(cli_paths(Tool::Rust, &args, Some(Path::new("relative"))).is_empty());
        assert_eq!(
            cli_paths(Tool::Rust, &args, Some(Path::new("/workspace"))),
            vec![
                PathBuf::from(OsString::from_vec(b"/workspace/relative-\xff".to_vec())),
                PathBuf::from("/workspace/../objects"),
            ]
        );
        for program in [
            b"cargo".as_slice(),
            b"cargo-clippy",
            b"cargo-rch-real",
            b"rustc",
            b"cargo-nextest-helper",
        ] {
            assert!(
                cli_paths(
                    Tool::Rust,
                    &[
                        program,
                        b"--target-dir-remap=/decoy",
                        b"--build-dir-remap=/decoy"
                    ],
                    None,
                )
                .is_empty()
            );
        }
        assert!(
            cli_paths(
                Tool::Rust,
                &[
                    b"cargo-nextest",
                    b"nextest",
                    b"run",
                    b"--",
                    b"--target-dir-remap=/decoy",
                    b"--build-dir-remap=/decoy",
                ],
                None,
            )
            .is_empty()
        );
    }

    #[test]
    fn incremental_codegen_forms_protect_a_second_directory() {
        for option in [
            vec![b"-C".as_slice(), b"incremental=/incremental"],
            vec![b"-Cincremental=/incremental".as_slice()],
            vec![b"--codegen".as_slice(), b"incremental=/incremental"],
            vec![b"--codegen=incremental=/incremental".as_slice()],
        ] {
            for program in [b"rustc".as_slice(), b"/bin/clippy-driver"] {
                let mut args = vec![program, b"lib.rs", b"--out-dir=/objects"];
                args.extend(option.iter().copied());
                assert_eq!(
                    cli_paths(Tool::Rust, &args, None),
                    vec![PathBuf::from("/objects"), PathBuf::from("/incremental")]
                );
            }
        }
    }

    #[test]
    fn incremental_paths_keep_bytes_spaces_and_equals_and_need_the_process_cwd() {
        let args = [b"rustc".as_slice(), b"-Cincremental=../cache-\xff = data"];
        assert!(cli_paths(Tool::Rust, &args, None).is_empty());
        assert!(cli_paths(Tool::Rust, &args, Some(Path::new("relative"))).is_empty());
        assert_eq!(
            cli_paths(Tool::Rust, &args, Some(Path::new("/project"))),
            vec![PathBuf::from(OsString::from_vec(
                b"/project/../cache-\xff = data".to_vec()
            ))]
        );
    }

    #[test]
    fn incremental_evidence_is_family_scoped_and_stops_at_forwarded_arguments() {
        for args in [
            vec![
                b"cargo".as_slice(),
                b"rustc",
                b"--",
                b"-Cincremental=/decoy",
            ],
            vec![b"rustc".as_slice(), b"--", b"-Cincremental=/decoy"],
            vec![b"rustc".as_slice(), b"-C", b"link-arg=incremental=/decoy"],
            vec![b"rustc".as_slice(), b"--cfg", b"-Cincremental=/decoy"],
            vec![b"rustc".as_slice(), b"--extern", b"--out-dir=/decoy"],
            vec![b"rustc".as_slice(), b"-Cincremental-mode=/decoy"],
            vec![b"rustc".as_slice(), b"--codegen"],
            vec![b"rustc".as_slice(), b"-Cincremental="],
        ] {
            assert!(cli_paths(Tool::Rust, &args, Some(Path::new("/project"))).is_empty());
        }
        for tool in [Tool::Python, Tool::Node, Tool::Go, Tool::Compiler] {
            assert!(cli_paths(tool, &[b"rustc", b"-Cincremental=/decoy"], None).is_empty());
        }
    }

    #[test]
    fn repeated_incremental_options_keep_only_the_last_observed_destination() {
        let mut args = b"rustc\0--out-dir=/objects\0".to_vec();
        for _ in 0..10_000 {
            args.extend_from_slice(b"-Cincremental=/earlier\0");
        }
        args.extend_from_slice(b"-C\0incremental=/last\0");
        assert_eq!(
            references(CacheLayout::Linux, Tool::Rust, &args, b"", None),
            vec![PathBuf::from("/objects"), PathBuf::from("/last")]
        );
    }

    #[test]
    fn a_templated_build_dir_is_settled_by_a_named_output_or_a_question() {
        let full = b"/home/builder/.rustup/toolchains/nightly/bin/rustc".as_slice();
        let cargo_asks: &[&[u8]] = &[
            full,
            b"-",
            b"--crate-name",
            b"___",
            b"--print=file-names",
            b"--crate-type",
            b"bin",
            b"--print=sysroot",
            b"--print=split-debuginfo",
            b"--print=crate-name",
            b"--print=cfg",
            b"-Wwarnings",
        ];
        let settled: &[&[&[u8]]] = &[
            // Compiles that name their output, by bare name and by full path.
            &[b"rustc", b"lib.rs", b"--out-dir=/objects"],
            &[full, b"lib.rs", b"--out-dir", b"/objects"],
            &[full, b"lib.rs", b"-C", b"incremental=/incremental"],
            &[b"/bin/clippy-driver", full, b"lib.rs", b"--out-dir=/o"],
            // Questions.
            cargo_asks,
            &[full, b"-vV"],
            &[b"rustc", b"--version"],
            &[full, b"--print", b"sysroot"],
            &[b"/bin/clippy-driver", full, b"-vV"],
        ];
        let open: &[&[&[u8]]] = &[
            &[full],
            &[full, b"lib.rs"],
            &[full, b"lib.rs", b"--crate-name", b"-vV"],
            &[full, b"lib.rs", b"--cfg", b"--print=cfg"],
            // These compile, or write their answer to a file.
            &[full, b"lib.rs", b"--print", b"native-static-libs"],
            &[full, b"lib.rs", b"--print=cfg", b"--print=link-args"],
            &[full, b"--print=cfg=/answer"],
            &[full, b"lib.rs", b"--print=cfg", b"--emit=metadata"],
            &[full, b"lib.rs", b"--print=cfg", b"-o", b"program"],
            // Unread options, missing operands, other programs.
            &[full, b"--print=cfg", b"@more-options"],
            &[full, b"--print=cfg", b"--", b"lib.rs"],
            &[full, b"-vV", b"--crate-name"],
            &[full, b"--print"],
            &[b"/work/build-script-build", b"--version"],
        ];
        for template in ["{workspace-root}/target", "{cargo-cache-home}/build"] {
            let env = format!("CARGO_BUILD_BUILD_DIR={template}\0").into_bytes();
            for (expected, table) in [(false, settled), (true, open)] {
                for args in table {
                    assert_eq!(
                        has_unresolved_rust_child_build_dir(&argv(args), &env, None),
                        expected,
                        "{template}: {:?}",
                        args.iter()
                            .map(|arg| String::from_utf8_lossy(arg))
                            .collect::<Vec<_>>()
                    );
                }
            }
        }
        // A setting Cargo itself could not read holds the batch regardless.
        assert!(has_unresolved_rust_child_build_dir(
            &argv(&[full, b"-vV"]),
            b"CARGO_BUILD_BUILD_DIR={unknown}/target\0",
            None,
        ));
    }

    #[test]
    fn split_environment_and_compiler_outputs_are_preserved_together() {
        let args = argv(&[
            b"rustc",
            b"--out-dir=/objects",
            b"-Cincremental=/incremental",
        ]);
        let env = b"CARGO_TARGET_DIR=/final\0CARGO_BUILD_BUILD_DIR=/build\0OUT_DIR=/generated\0";
        for layout in [CacheLayout::Linux, CacheLayout::MacOs] {
            assert_eq!(
                references(layout, Tool::Rust, &args, env, None),
                vec![
                    PathBuf::from("/final"),
                    PathBuf::from("/build"),
                    PathBuf::from("/generated"),
                    PathBuf::from("/objects"),
                    PathBuf::from("/incremental"),
                ]
            );
            assert_eq!(
                references(
                    layout,
                    Tool::Rust,
                    &argv(&[b"rustc", b"--out-dir=/shared", b"-Cincremental=/shared"]),
                    b"OUT_DIR=/shared\0",
                    None,
                ),
                vec![PathBuf::from("/shared")]
            );
        }
    }
}
