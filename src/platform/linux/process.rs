//! Linux process readers for future PAL process methods.

#![allow(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use parking_lot::RwLock;

use crate::core::errors::{Result, SbhError};
use crate::core::paths::resolve_absolute_path;
use crate::platform::pal::{check_process_sampling_deadline, sample_process_io_with_identity};
use crate::platform::types::{
    DeletedOpenFilesLimits, DeletedOpenFilesReport, ExecutablesResult, MappedRegion,
    OPEN_FILES_MAX_PIDS, OPEN_FILES_SCAN_BUDGET, OpenFileKind, OpenFileMode, OpenFilesResult,
    PalError, ProcessInfo, ProcessIo, ProcessIoSnapshot, SelfStats,
};

const PROC_SELF_STATUS: &str = "/proc/self/status";
const PROC_SELF_STAT: &str = "/proc/self/stat";
const PROC_SELF_IO: &str = "/proc/self/io";
const PROC_ROOT: &str = "/proc";
const PROC_STAT: &str = "/proc/stat";

mod deleted_open;
mod mmap_scan;
mod mount_views;
mod reference_scan;
mod thread_group;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StatusMemory {
    rss_bytes: u64,
    virtual_memory_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpuTimes {
    user_micros: u64,
    system_micros: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IoCounters {
    bytes_read: u64,
    bytes_written: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProcessClock {
    boot_time_unix_ms: i64,
    ticks_per_second: u64,
}

/// Every selected PID in a pass shares its exact deadline. Retain successful
/// boot conversion only for that pass: wall-clock adjustments can change btime,
/// and full process inventories independently read the current value.
#[derive(Debug, Default)]
pub(super) struct ProcessClockCache {
    current: RwLock<Option<(Instant, ProcessClock)>>,
}

pub(super) fn read_process_list() -> Result<Vec<ProcessInfo>> {
    read_processes(true)
}

pub(super) fn read_deleted_open_files(
    deadline: Instant,
    limits: DeletedOpenFilesLimits,
) -> Result<DeletedOpenFilesReport> {
    deleted_open::collect(Path::new(PROC_ROOT), deadline, limits)
}

/// Enumerate PID names without reading stat, cwd, executable or argv data.
/// Returning a partial inventory would restart the rotating sampler against
/// an arbitrary directory prefix, so deadline exhaustion fails the pass.
pub(super) fn read_process_ids(deadline: Instant) -> Result<Vec<i32>> {
    check_process_sampling_deadline("linux", "process_ids", deadline)?;
    let mut entries = fs::read_dir(PROC_ROOT).map_err(|source| SbhError::Io {
        path: PathBuf::from(PROC_ROOT),
        source,
    })?;
    let current_pid = i32::try_from(std::process::id()).unwrap_or(i32::MAX);
    let mut pids = Vec::new();
    loop {
        check_process_sampling_deadline("linux", "process_ids", deadline)?;
        let Some(entry) = entries.next() else {
            break;
        };
        let entry = entry.map_err(|source| SbhError::Io {
            path: PathBuf::from(PROC_ROOT),
            source,
        })?;
        if let Some(pid) = pid_from_proc_entry_name(&entry.file_name().to_string_lossy())
            && pid > 0
            && pid != current_pid
        {
            pids.push(pid);
        }
    }
    check_process_sampling_deadline("linux", "process_ids", deadline)?;
    Ok(pids)
}

pub(super) fn read_process_io_snapshot(
    pid: i32,
    deadline: Instant,
    clock_cache: &ProcessClockCache,
) -> Result<ProcessIoSnapshot> {
    check_process_sampling_deadline("linux", "process_io_snapshot", deadline)?;
    let clock = cached_process_clock(clock_cache, deadline, |cached_ticks| {
        check_process_sampling_deadline("linux", "process_io_snapshot", deadline)?;
        let boot_time_unix_ms = parse_proc_boot_time_unix_ms(&read_proc_file(PROC_STAT)?)?;
        check_process_sampling_deadline("linux", "process_io_snapshot", deadline)?;
        let ticks_per_second = match cached_ticks {
            Some(ticks) => ticks,
            None => nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
                .ok()
                .flatten()
                .and_then(|ticks| u64::try_from(ticks).ok())
                .filter(|ticks| *ticks > 0)
                .ok_or_else(|| {
                    process_parse_error("process_io_snapshot", "clock tick rate unavailable")
                })?,
        };
        if boot_time_unix_ms < 0 || boot_time_unix_ms == i64::MAX {
            return Err(process_parse_error(
                "process_io_snapshot",
                "invalid boot time",
            ));
        }
        Ok(ProcessClock {
            boot_time_unix_ms,
            ticks_per_second,
        })
    })?;
    sample_process_io_with_identity(
        "linux",
        pid,
        deadline,
        || {
            let path = pid_proc_path(pid).join("stat");
            let raw = fs::read_to_string(&path).map_err(|source| SbhError::Io { path, source })?;
            process_identity_from_stat(pid, &raw, clock)
        },
        || read_process_io(pid),
    )
}

fn cached_process_clock(
    cache: &ProcessClockCache,
    deadline: Instant,
    read: impl FnOnce(Option<u64>) -> Result<ProcessClock>,
) -> Result<ProcessClock> {
    let previous = *cache.current.read();
    if let Some((cached_deadline, clock)) = previous
        && cached_deadline == deadline
    {
        return Ok(clock);
    }
    // Never hold the cache lock during /proc or sysconf I/O, and never serve
    // the previous pass's btime if a fresh read fails. CLK_TCK is stable and
    // may be reused from the last successful conversion.
    let clock = read(previous.map(|(_, clock)| clock.ticks_per_second))?;
    let mut current = cache.current.write();
    if current
        .as_ref()
        .is_none_or(|(cached_deadline, _)| *cached_deadline <= deadline)
    {
        *current = Some((deadline, clock));
    }
    drop(current);
    Ok(clock)
}

fn process_identity_from_stat(pid: i32, raw: &str, clock: ProcessClock) -> Result<(u64, i64)> {
    let observed_pid = raw
        .split_once('(')
        .and_then(|(prefix, _)| prefix.trim().parse::<i32>().ok());
    if observed_pid != Some(pid) {
        return Err(process_parse_error(
            "process_io_snapshot",
            "stat PID did not match the selected process",
        ));
    }
    let fields = proc_stat_fields_after_comm(raw)?;
    let start_ticks = parse_stat_tick_field(&fields, 19, "starttime")?;
    let start_ms = u128::from(start_ticks)
        .checked_mul(1_000)
        .and_then(|millis| millis.checked_div(u128::from(clock.ticks_per_second)))
        .and_then(|millis| i64::try_from(millis).ok())
        .and_then(|millis| clock.boot_time_unix_ms.checked_add(millis))
        .filter(|millis| *millis >= 0)
        .ok_or_else(|| process_parse_error("process_io_snapshot", "invalid process start time"))?;
    Ok((start_ticks, start_ms))
}

/// The process list without reading any process's `cmdline`, which takes
/// that process's memory-map lock and can block behind it indefinitely.
pub(super) fn read_process_list_without_command_lines() -> Result<Vec<ProcessInfo>> {
    read_processes(false)
}

/// Pid, parent, name, start time and CPU times of every visible process,
/// each from one `/proc/<pid>/stat` read: no executable, cwd, memory
/// counters or command line (see `Platform::process_list_brief`).
pub(super) fn read_process_list_brief() -> Result<Vec<ProcessInfo>> {
    let current_pid = i32::try_from(std::process::id()).unwrap_or(i32::MAX);
    let boot_time_unix_ms = read_proc_file(PROC_STAT)
        .ok()
        .and_then(|raw| parse_proc_boot_time_unix_ms(&raw).ok());
    let ticks_per_second = clock_ticks_per_second();
    let mut processes: Vec<ProcessInfo> = proc_pids()?
        .into_iter()
        .filter(|pid| *pid > 0 && *pid != current_pid)
        .filter_map(|pid| {
            let stat = fs::read_to_string(pid_proc_path(pid).join("stat")).ok()?;
            brief_process_info(pid, &stat, boot_time_unix_ms, ticks_per_second)
        })
        .collect();
    processes.sort_by_key(|process| process.pid);
    Ok(processes)
}

/// A [`read_process_list_brief`] entry from one `/proc/<pid>/stat` line.
/// The name sits between the first `(` and the last `)`, since a command
/// name may contain either.
fn brief_process_info(
    pid: i32,
    stat: &str,
    boot_time_unix_ms: Option<i64>,
    ticks_per_second: u64,
) -> Option<ProcessInfo> {
    let name = stat
        .split_once('(')
        .and_then(|(_, rest)| rest.rsplit_once(')'))
        .map(|(name, _)| name.to_string())
        .filter(|name| !name.is_empty())?;
    let fields = proc_stat_fields_after_comm(stat).ok()?;
    let cpu = parse_proc_self_stat(stat, ticks_per_second).ok();
    Some(ProcessInfo {
        pid,
        parent_pid: fields.get(1).and_then(|raw| raw.parse::<i32>().ok()),
        name,
        command_line: Vec::new(),
        executable: None,
        cwd: None,
        start_time_unix_ms: boot_time_unix_ms.and_then(|boot_time| {
            parse_proc_start_time_unix_ms(stat, boot_time, ticks_per_second).ok()
        }),
        virtual_memory_bytes: None,
        resident_memory_bytes: None,
        cpu_user_micros: cpu.map(|times| times.user_micros),
        cpu_system_micros: cpu.map(|times| times.system_micros),
    })
}

fn read_processes(with_command_lines: bool) -> Result<Vec<ProcessInfo>> {
    let current_pid = i32::try_from(std::process::id()).unwrap_or(i32::MAX);
    let boot_time_unix_ms = read_proc_file(PROC_STAT)
        .ok()
        .and_then(|raw| parse_proc_boot_time_unix_ms(&raw).ok());
    let mut processes = Vec::new();
    let mut views = mount_views::MountViews::default();

    for pid in proc_pids()? {
        if pid <= 0 || pid == current_pid {
            continue;
        }
        if let Some(process) =
            process_info_for_pid(pid, boot_time_unix_ms, with_command_lines, &mut views)
        {
            processes.push(process);
        }
    }

    processes.sort_by(|left, right| {
        left.pid
            .cmp(&right.pid)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(processes)
}

pub(super) fn read_open_files_under(root: &Path) -> Result<OpenFilesResult> {
    reference_scan::open_files(root)
}

pub(super) fn read_open_files_under_roots(roots: &[PathBuf]) -> Result<OpenFilesResult> {
    reference_scan::open_files_roots(roots)
}

/// The native executor needs paths and coverage, not per-descriptor display
/// metadata. Share the bounded proc traversal without paying for annotations.
pub(crate) fn read_open_file_targets() -> Result<(Vec<PathBuf>, bool)> {
    reference_scan::open_targets()
}

pub(super) fn read_executables_under(root: &Path) -> Result<ExecutablesResult> {
    reference_scan::executables(root)
}

pub(super) fn read_executables_under_roots(roots: &[PathBuf]) -> Result<ExecutablesResult> {
    reference_scan::executables_roots(roots)
}

pub(super) fn read_build_directories_in_use() -> Vec<(i32, PathBuf)> {
    reference_scan::build_directories()
}

pub(crate) fn read_build_directory_snapshot() -> (Vec<(i32, PathBuf)>, bool) {
    reference_scan::build_directory_snapshot()
}

/// Return mappings only when the visible process scope was fully inspected.
/// The Vec-returning PAL interface cannot carry partial coverage, so access
/// failures, malformed data and budget exhaustion must remain explicit errors.
pub(super) fn read_mmap_regions_under(root: &Path) -> Result<Vec<MappedRegion>> {
    mmap_scan::read_under(root)
}

/// Mutation admission cannot reuse a successful scanner snapshot.
pub(super) fn read_mmap_regions_under_fresh(root: &Path) -> Result<Vec<MappedRegion>> {
    mmap_scan::read_under_fresh(root)
}

pub(super) fn read_mmap_regions_under_roots_fresh(roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
    mmap_scan::read_under_roots_fresh(roots)
}

/// Inspect the mapped regions once for the complete candidate-root set.
pub(super) fn read_mmap_regions_under_roots(roots: &[PathBuf]) -> Result<Vec<MappedRegion>> {
    mmap_scan::read_under_roots(roots)
}

pub(super) fn read_process_io(pid: i32) -> Result<ProcessIo> {
    let path = pid_proc_path(pid).join("io");
    let raw = fs::read_to_string(&path).map_err(|source| SbhError::Io {
        path: path.clone(),
        source,
    })?;
    let counters = parse_proc_io(&raw, "process_io")?;
    Ok(ProcessIo {
        pid,
        bytes_read_total: counters.bytes_read,
        bytes_written_total: counters.bytes_written,
        bytes_read_recent_15m: None,
        bytes_written_recent_15m: None,
    })
}

pub(super) fn read_self_stats() -> Result<SelfStats> {
    let status = read_proc_file(PROC_SELF_STATUS)?;
    let stat = read_proc_file(PROC_SELF_STAT)?;
    let memory = parse_proc_self_status(&status)?;
    let cpu = parse_proc_self_stat(&stat, clock_ticks_per_second())?;
    let io = read_proc_file(PROC_SELF_IO)
        .and_then(|raw| parse_proc_io(&raw, "self_stats"))
        .ok();

    Ok(SelfStats {
        rss_bytes: memory.rss_bytes,
        virtual_memory_bytes: memory.virtual_memory_bytes,
        cpu_user_micros: cpu.user_micros,
        cpu_system_micros: cpu.system_micros,
        idle_wakeups: None,
        bytes_read: io.map(|counters| counters.bytes_read),
        bytes_written: io.map(|counters| counters.bytes_written),
    })
}

/// The calling thread's number, for [`thread_cpu_micros`].
pub(crate) fn current_thread_id() -> i32 {
    nix::unistd::gettid().as_raw()
}

/// CPU time of one thread of this process, user and system. The kernel counts
/// it in the process's own time too, also after the thread has ended.
pub(crate) fn thread_cpu_micros(thread: i32) -> Result<u64> {
    let stat = read_proc_file(&format!("/proc/self/task/{thread}/stat"))?;
    let cpu = parse_proc_self_stat(&stat, clock_ticks_per_second())?;
    Ok(cpu.user_micros.saturating_add(cpu.system_micros))
}

fn read_proc_file(path: &str) -> Result<String> {
    fs::read_to_string(path).map_err(|source| SbhError::Io {
        path: PathBuf::from(path),
        source,
    })
}

fn proc_pids() -> Result<Vec<i32>> {
    let proc_dir = fs::read_dir(PROC_ROOT).map_err(|source| SbhError::Io {
        path: PathBuf::from(PROC_ROOT),
        source,
    })?;
    Ok(proc_dir
        .filter_map(|entry| {
            let entry = entry.ok()?;
            pid_from_proc_entry_name(&entry.file_name().to_string_lossy())
        })
        .collect())
}

fn pid_from_proc_entry_name(name: &str) -> Option<i32> {
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    name.parse::<i32>().ok()
}

fn pid_proc_path(pid: i32) -> PathBuf {
    PathBuf::from(PROC_ROOT).join(pid.to_string())
}

fn process_info_for_pid(
    pid: i32,
    boot_time_unix_ms: Option<i64>,
    with_command_line: bool,
    views: &mut mount_views::MountViews,
) -> Option<ProcessInfo> {
    let proc_path = pid_proc_path(pid);
    let name = fs::read_to_string(proc_path.join("comm"))
        .ok()?
        .trim()
        .to_string();
    if name.is_empty() {
        return None;
    }

    let status = fs::read_to_string(proc_path.join("status")).ok();
    let stat = fs::read_to_string(proc_path.join("stat")).ok();
    let ticks_per_second = clock_ticks_per_second();
    let cpu = stat
        .as_deref()
        .and_then(|raw| parse_proc_self_stat(raw, ticks_per_second).ok());

    Some(ProcessInfo {
        pid,
        parent_pid: status
            .as_deref()
            .and_then(|raw| parse_status_i32_field(raw, "PPid")),
        name,
        command_line: if with_command_line {
            read_command_line(&proc_path)
        } else {
            Vec::new()
        },
        executable: fs::read_link(proc_path.join("exe")).ok(),
        cwd: working_directory(&proc_path, views),
        start_time_unix_ms: stat
            .as_deref()
            .zip(boot_time_unix_ms)
            .and_then(|(raw, boot_time)| {
                parse_proc_start_time_unix_ms(raw, boot_time, ticks_per_second).ok()
            }),
        virtual_memory_bytes: status
            .as_deref()
            .and_then(|raw| parse_status_kib_field_from_raw(raw, "VmSize")),
        resident_memory_bytes: status
            .as_deref()
            .and_then(|raw| parse_status_kib_field_from_raw(raw, "VmRSS")),
        cpu_user_micros: cpu.map(|times| times.user_micros),
        cpu_system_micros: cpu.map(|times| times.system_micros),
    })
}

/// Where a process works, as sbh has it. The path that `/proc` shows stays when
/// it leads there too, and when there is no other.
fn working_directory(proc_path: &Path, views: &mut mount_views::MountViews) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;

    let link = proc_path.join("cwd");
    let shown = fs::read_link(&link).ok()?;
    let view = views.of(proc_path).unwrap_or_default();
    let Some(here) = view.here(&shown).next() else {
        return Some(shown);
    };
    let id = |path: &Path| fs::metadata(path).map(|meta| (meta.dev(), meta.ino())).ok();
    let leads_there = id(&shown).is_some_and(|shown| Some(shown) == id(&link));
    Some(if leads_there { shown } else { here })
}

fn read_command_line(proc_path: &std::path::Path) -> Vec<String> {
    let Ok(raw) = fs::read(proc_path.join("cmdline")) else {
        return Vec::new();
    };
    raw.split(|byte| *byte == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

fn open_file_kind_for_fd(fd_path: &Path) -> OpenFileKind {
    use std::os::unix::fs::FileTypeExt;

    let Ok(metadata) = fs::metadata(fd_path) else {
        return OpenFileKind::Unknown;
    };
    let file_type = metadata.file_type();
    if file_type.is_file() {
        OpenFileKind::Regular
    } else if file_type.is_dir() {
        OpenFileKind::Directory
    } else if file_type.is_socket() {
        OpenFileKind::Socket
    } else if file_type.is_fifo() {
        OpenFileKind::Pipe
    } else if file_type.is_char_device() || file_type.is_block_device() {
        OpenFileKind::Device
    } else {
        OpenFileKind::Unknown
    }
}

fn open_file_mode_for_fd(proc_path: &Path, fd: i32) -> OpenFileMode {
    use std::io::Read as _;

    let fdinfo = proc_path.join("fdinfo").join(fd.to_string());
    // Only the fixed prefix is needed. Event descriptors can have arbitrarily
    // large fdinfo bodies; optional mode annotations must not defeat the scan's
    // resource bound or discard an already observed reference.
    let mut raw = String::new();
    let Some(flags) = fs::File::open(fdinfo)
        .and_then(|file| file.take(4096).read_to_string(&mut raw))
        .ok()
        .and_then(|_| parse_fdinfo_flags(&raw))
    else {
        return OpenFileMode::Unknown;
    };

    if flags & u64::try_from(libc::O_PATH).unwrap_or(0) != 0 {
        return OpenFileMode::Unknown;
    }

    match flags & u64::try_from(libc::O_ACCMODE).unwrap_or(0) {
        value if value == u64::try_from(libc::O_WRONLY).unwrap_or(u64::MAX) => OpenFileMode::Write,
        value if value == u64::try_from(libc::O_RDWR).unwrap_or(u64::MAX) => {
            OpenFileMode::ReadWrite
        }
        _ => OpenFileMode::Read,
    }
}

fn parse_fdinfo_flags(raw: &str) -> Option<u64> {
    raw.lines().find_map(|line| {
        let value = line.strip_prefix("flags:")?.trim();
        u64::from_str_radix(value, 8)
            .ok()
            .or_else(|| value.parse::<u64>().ok())
    })
}

#[cfg(test)]
fn mapped_region_from_maps_line(pid: i32, line: &str, root: &Path) -> Option<MappedRegion> {
    mmap_scan::parse_row(pid, line.as_bytes())
        .ok()
        .flatten()
        .map(|mut region| {
            region.path = resolve_absolute_path(&region.path);
            region
        })
        .filter(|region| region.path.starts_with(root))
}

fn parse_status_i32_field(raw: &str, key: &'static str) -> Option<i32> {
    raw.lines().find_map(|line| {
        let rest = line
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(':'))?;
        rest.split_whitespace().next()?.parse::<i32>().ok()
    })
}

fn parse_status_kib_field_from_raw(raw: &str, key: &'static str) -> Option<u64> {
    raw.lines()
        .find_map(|line| parse_status_kib_field(line, key).ok().flatten())
}

fn parse_proc_boot_time_unix_ms(raw: &str) -> Result<i64> {
    let boot_seconds = raw
        .lines()
        .find_map(|line| line.strip_prefix("btime "))
        .ok_or_else(|| process_parse_error("process_list", "missing btime in /proc/stat"))?
        .trim()
        .parse::<i64>()
        .map_err(|error| {
            process_parse_error("process_list", format!("invalid btime value: {error}"))
        })?;
    Ok(boot_seconds.saturating_mul(1_000))
}

fn parse_proc_self_status(raw: &str) -> Result<StatusMemory> {
    let mut rss_bytes = None;
    let mut virtual_memory_bytes = None;

    for line in raw.lines() {
        if let Some(value) = parse_status_kib_field(line, "VmRSS")? {
            rss_bytes = Some(value);
        } else if let Some(value) = parse_status_kib_field(line, "VmSize")? {
            virtual_memory_bytes = Some(value);
        }
    }

    Ok(StatusMemory {
        rss_bytes: required_counter(rss_bytes, "VmRSS")?,
        virtual_memory_bytes: required_counter(virtual_memory_bytes, "VmSize")?,
    })
}

fn parse_status_kib_field(line: &str, key: &'static str) -> Result<Option<u64>> {
    let Some(rest) = line
        .strip_prefix(key)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return Ok(None);
    };
    let mut parts = rest.split_whitespace();
    let raw_value = parts
        .next()
        .ok_or_else(|| self_stats_parse_error(format!("missing value for {key}")))?;
    let value = raw_value.parse::<u64>().map_err(|error| {
        self_stats_parse_error(format!("invalid numeric value for {key}: {error}"))
    })?;
    let bytes = match parts.next() {
        Some("kB") => value.saturating_mul(1024),
        None => value,
        Some(unit) => {
            return Err(self_stats_parse_error(format!(
                "unsupported unit for {key}: {unit}"
            )));
        }
    };
    Ok(Some(bytes))
}

fn parse_proc_self_stat(raw: &str, ticks_per_second: u64) -> Result<CpuTimes> {
    let fields = proc_stat_fields_after_comm(raw)?;
    let user_ticks = parse_stat_tick_field(&fields, 11, "utime")?;
    let system_ticks = parse_stat_tick_field(&fields, 12, "stime")?;

    Ok(CpuTimes {
        user_micros: ticks_to_micros(user_ticks, ticks_per_second),
        system_micros: ticks_to_micros(system_ticks, ticks_per_second),
    })
}

fn parse_proc_start_time_unix_ms(
    raw: &str,
    boot_time_unix_ms: i64,
    ticks_per_second: u64,
) -> Result<i64> {
    let fields = proc_stat_fields_after_comm(raw)?;
    let start_ticks = parse_stat_tick_field(&fields, 19, "starttime")?;
    Ok(boot_time_unix_ms.saturating_add(ticks_to_millis(start_ticks, ticks_per_second)))
}

fn proc_stat_fields_after_comm(raw: &str) -> Result<Vec<&str>> {
    let Some((_, rest)) = raw.rsplit_once(") ") else {
        return Err(self_stats_parse_error(
            "invalid /proc/self/stat format: missing command terminator",
        ));
    };
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() <= 12 {
        return Err(self_stats_parse_error(format!(
            "invalid /proc/self/stat format: expected at least 13 fields after command, got {}",
            fields.len()
        )));
    }
    Ok(fields)
}

fn parse_stat_tick_field(fields: &[&str], index: usize, name: &'static str) -> Result<u64> {
    fields
        .get(index)
        .ok_or_else(|| self_stats_parse_error(format!("missing {name} field")))?
        .parse::<u64>()
        .map_err(|error| self_stats_parse_error(format!("invalid {name} value: {error}")))
}

fn parse_proc_io(raw: &str, method: &'static str) -> Result<IoCounters> {
    let mut bytes_read = None;
    let mut bytes_written = None;

    for line in raw.lines() {
        if let Some(value) = parse_io_field(line, "read_bytes", method)? {
            bytes_read = Some(value);
        } else if let Some(value) = parse_io_field(line, "write_bytes", method)? {
            bytes_written = Some(value);
        }
    }

    Ok(IoCounters {
        bytes_read: required_method_counter(bytes_read, "read_bytes", method)?,
        bytes_written: required_method_counter(bytes_written, "write_bytes", method)?,
    })
}

fn parse_io_field(line: &str, key: &'static str, method: &'static str) -> Result<Option<u64>> {
    let Some(rest) = line
        .strip_prefix(key)
        .and_then(|rest| rest.strip_prefix(':'))
    else {
        return Ok(None);
    };
    rest.trim()
        .parse::<u64>()
        .map(Some)
        .map_err(|error| process_parse_error(method, format!("invalid {key} value: {error}")))
}

fn required_counter(value: Option<u64>, field: &'static str) -> Result<u64> {
    value.ok_or_else(|| self_stats_parse_error(format!("missing required field: {field}")))
}

fn required_method_counter(
    value: Option<u64>,
    field: &'static str,
    method: &'static str,
) -> Result<u64> {
    value.ok_or_else(|| process_parse_error(method, format!("missing required field: {field}")))
}

fn clock_ticks_per_second() -> u64 {
    nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)
        .ok()
        .flatten()
        .and_then(|ticks| u64::try_from(ticks).ok())
        .filter(|ticks| *ticks > 0)
        .unwrap_or(100)
}

fn ticks_to_micros(ticks: u64, ticks_per_second: u64) -> u64 {
    ticks
        .saturating_mul(1_000_000)
        .checked_div(ticks_per_second)
        .unwrap_or(0)
}

fn ticks_to_millis(ticks: u64, ticks_per_second: u64) -> i64 {
    let millis = ticks
        .saturating_mul(1_000)
        .checked_div(ticks_per_second)
        .unwrap_or(0);
    i64::try_from(millis).unwrap_or(i64::MAX)
}

fn self_stats_parse_error(details: impl Into<String>) -> SbhError {
    process_parse_error("self_stats", details)
}

fn process_parse_error(method: &'static str, details: impl Into<String>) -> SbhError {
    PalError::method_failed("linux", method, details.into()).into()
}

#[cfg(test)]
mod tests {
    use super::{
        ProcessClock, ProcessClockCache, brief_process_info, cached_process_clock,
        mapped_region_from_maps_line, parse_fdinfo_flags, parse_proc_boot_time_unix_ms,
        parse_proc_io, parse_proc_self_stat, parse_proc_self_status, parse_proc_start_time_unix_ms,
        process_identity_from_stat, read_executables_under, read_mmap_regions_under,
        read_open_files_under, read_process_ids, read_process_io, read_process_io_snapshot,
        read_process_list, read_process_list_brief, read_process_list_without_command_lines,
        read_self_stats, ticks_to_micros,
    };
    use crate::core::paths::resolve_absolute_path;
    use crate::platform::types::{OpenFileKind, OpenFileMode};

    #[test]
    fn sampled_identity_retains_raw_start_ticks_and_rejects_wrong_pid() {
        let raw = "12345 (sbh worker thread) S 1 2 3 4 5 6 7 8 9 10 345 67 0 0 20 0 1 0 12345";
        let clock = ProcessClock {
            boot_time_unix_ms: 1_700_000_000_000,
            ticks_per_second: 100,
        };
        assert_eq!(
            process_identity_from_stat(12345, raw, clock).unwrap(),
            (12345, 1_700_000_123_450)
        );
        assert!(process_identity_from_stat(999, raw, clock).is_err());
        assert!(
            process_identity_from_stat(
                12345,
                raw,
                ProcessClock {
                    ticks_per_second: 0,
                    ..clock
                },
            )
            .is_err()
        );
        assert!(process_identity_from_stat(12345, "12345 (short) S", clock).is_err());
    }

    #[test]
    fn process_clock_cache_retries_errors_and_reuses_only_successes() {
        let cache = ProcessClockCache::default();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let error = cached_process_clock(&cache, deadline, |ticks| {
            assert_eq!(ticks, None);
            Err(super::process_parse_error(
                "test",
                "transient boot read failure",
            ))
        });
        assert!(error.is_err());
        assert!(cache.current.read().is_none());

        let expected = ProcessClock {
            boot_time_unix_ms: 1_700_000_000_000,
            ticks_per_second: 100,
        };
        assert_eq!(
            cached_process_clock(&cache, deadline, |ticks| {
                assert_eq!(ticks, None);
                Ok(expected)
            })
            .unwrap(),
            expected
        );
        assert_eq!(
            cached_process_clock(&cache, deadline, |_| {
                panic!("successful boot context must be reused throughout the pass")
            })
            .unwrap(),
            expected
        );
    }

    #[test]
    fn each_sampling_pass_refreshes_btime_without_losing_validated_tick_rate() {
        use std::time::{Duration, Instant};

        let cache = ProcessClockCache::default();
        let first_pass = Instant::now() + Duration::from_secs(60);
        let original = ProcessClock {
            boot_time_unix_ms: 1_700_000_000_000,
            ticks_per_second: 100,
        };
        cached_process_clock(&cache, first_pass, |_| Ok(original)).unwrap();
        let next_pass = first_pass + Duration::from_secs(30);
        assert!(
            cached_process_clock(&cache, next_pass, |ticks| {
                assert_eq!(ticks, Some(100));
                Err(super::process_parse_error(
                    "test",
                    "temporary btime failure",
                ))
            })
            .is_err(),
            "a failed refresh must not serve the previous pass's boot time"
        );

        let adjusted = ProcessClock {
            boot_time_unix_ms: original.boot_time_unix_ms + 5_000,
            ..original
        };
        let refreshed = cached_process_clock(&cache, next_pass, |ticks| {
            assert_eq!(ticks, Some(100));
            Ok(adjusted)
        })
        .unwrap();
        assert_eq!(refreshed, adjusted);
        assert_eq!(
            cached_process_clock(&cache, next_pass, |_| panic!("same pass must share btime"))
                .unwrap(),
            adjusted
        );

        let raw = "12345 (sbh worker thread) S 1 2 3 4 5 6 7 8 9 10 345 67 0 0 20 0 1 0 12345";
        let (_, sampled_start) = process_identity_from_stat(12345, raw, refreshed).unwrap();
        assert_eq!(
            sampled_start,
            parse_proc_start_time_unix_ms(raw, adjusted.boot_time_unix_ms, 100).unwrap(),
            "the refreshed key must match independently collected ProcessInfo"
        );
        assert_eq!(
            sampled_start - process_identity_from_stat(12345, raw, original).unwrap().1,
            5_000
        );
    }

    #[test]
    fn native_selected_io_sample_has_identity_and_respects_expired_deadline() {
        use std::time::{Duration, Instant};

        let cache = ProcessClockCache::default();
        let pid = i32::try_from(std::process::id()).unwrap();
        assert!(read_process_ids(Instant::now()).is_err());
        assert!(read_process_io_snapshot(pid, Instant::now(), &cache).is_err());
        assert!(
            cache.current.read().is_none(),
            "expired work must not initialize the clock"
        );

        let sample =
            read_process_io_snapshot(pid, Instant::now() + Duration::from_secs(60), &cache)
                .expect("current process should have readable identity and counters");
        assert_eq!(sample.io.pid, pid);
        assert!(sample.start_time_unix_ms > 0);
        assert!(cache.current.read().is_some());
        let pids = read_process_ids(Instant::now() + Duration::from_secs(60)).unwrap();
        assert!(pids.iter().all(|&visible| visible > 0 && visible != pid));
    }

    #[test]
    fn parses_proc_status_memory_fields() {
        let memory = parse_proc_self_status(
            "Name:\tsbh\n\
             VmPeak:\t  999999 kB\n\
             VmSize:\t  123456 kB\n\
             VmRSS:\t    7890 kB\n",
        )
        .expect("status should parse");

        assert_eq!(memory.virtual_memory_bytes, 123_456 * 1024);
        assert_eq!(memory.rss_bytes, 7_890 * 1024);
    }

    #[test]
    fn parses_proc_stat_cpu_times_with_spaces_in_command() {
        let cpu = parse_proc_self_stat(
            "12345 (sbh worker thread) S 1 2 3 4 5 6 7 8 9 10 345 67 0 0 20 0 1 0 0",
            100,
        )
        .expect("stat should parse");

        assert_eq!(cpu.user_micros, 3_450_000);
        assert_eq!(cpu.system_micros, 670_000);
    }

    #[test]
    fn parses_proc_stat_process_start_time() {
        let start_time = parse_proc_start_time_unix_ms(
            "12345 (sbh worker thread) S 1 2 3 4 5 6 7 8 9 10 345 67 0 0 20 0 1 0 12345",
            1_700_000_000_000,
            100,
        )
        .expect("stat should parse");

        assert_eq!(start_time, 1_700_000_123_450);
    }

    #[test]
    fn parses_proc_boot_time() {
        let boot_time =
            parse_proc_boot_time_unix_ms("cpu  1 2 3\nbtime 1700000000\n").expect("btime parses");

        assert_eq!(boot_time, 1_700_000_000_000);
    }

    #[test]
    fn parses_proc_io_lifetime_byte_counters() {
        let counters = parse_proc_io(
            "rchar: 1\n\
             wchar: 2\n\
             syscr: 3\n\
             syscw: 4\n\
             read_bytes: 4096\n\
             write_bytes: 8192\n",
            "test",
        )
        .expect("io counters should parse");

        assert_eq!(counters.bytes_read, 4096);
        assert_eq!(counters.bytes_written, 8192);
    }

    #[test]
    fn converts_ticks_to_microseconds_without_overflowing() {
        assert_eq!(ticks_to_micros(345, 100), 3_450_000);
        assert_eq!(ticks_to_micros(u64::MAX, 100), u64::MAX / 100);
    }

    #[test]
    fn linux_self_stats_reports_current_process() {
        let stats = read_self_stats().expect("self stats should be readable from /proc");

        assert!(stats.rss_bytes > 0);
        assert!(stats.virtual_memory_bytes >= stats.rss_bytes);
        assert_eq!(stats.idle_wakeups, None);
        assert!(stats.bytes_read.is_some());
        assert!(stats.bytes_written.is_some());
    }

    #[test]
    fn linux_process_list_reports_visible_processes() {
        let current_pid = i32::try_from(std::process::id()).expect("pid should fit i32");
        let processes = read_process_list().expect("process list should be readable from /proc");

        assert!(!processes.iter().any(|process| process.pid == current_pid));
        assert!(processes.iter().all(|process| process.pid > 0));
        assert!(processes.iter().all(|process| !process.name.is_empty()));
        assert!(
            processes
                .iter()
                .any(|process| process.start_time_unix_ms.is_some())
        );
    }

    /// The monitor thread's list reads no argv, which can block behind another
    /// process's memory-map lock; everything else is still there.
    #[test]
    fn linux_process_list_without_command_lines_keeps_everything_but_argv() {
        let processes = read_process_list_without_command_lines()
            .expect("process list should be readable from /proc");
        assert!(!processes.is_empty());
        assert!(
            processes
                .iter()
                .all(|process| process.command_line.is_empty())
        );
        assert!(processes.iter().all(|process| !process.name.is_empty()));
        assert!(processes.iter().any(|process| process.cwd.is_some()));
    }

    /// The brief list reads only `/proc/<pid>/stat`, so a command name with
    /// parentheses and spaces must not shift the fields after it.
    #[test]
    fn brief_entry_parses_a_command_name_with_parentheses() {
        let stat = "4242 (a) b (c) S 77 2 3 4 5 6 7 8 9 10 345 67 0 0 20 0 1 0 12345";
        let entry = brief_process_info(4242, stat, Some(1_700_000_000_000), 100).unwrap();
        assert_eq!(entry.name, "a) b (c");
        assert_eq!(entry.parent_pid, Some(77));
        assert_eq!(entry.start_time_unix_ms, Some(1_700_000_123_450));
        assert_eq!(entry.cpu_user_micros, Some(3_450_000));
        assert_eq!(
            (entry.executable, entry.cwd, entry.resident_memory_bytes),
            (None, None, None)
        );
        assert!(brief_process_info(1, "1 () S 0", None, 100).is_none());
    }

    /// The brief list names the same processes with the same pid, parent,
    /// name and start time as the full list; a child this test spawns is in
    /// both, with this process as its parent.
    #[test]
    fn linux_brief_process_list_matches_the_full_list_where_they_overlap() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let child_pid = i32::try_from(child.id()).unwrap();
        let brief = read_process_list_brief().expect("brief list");
        let full = read_process_list_without_command_lines().expect("full list");
        let _ = child.kill();
        let _ = child.wait();

        let spawned = brief
            .iter()
            .find(|process| process.pid == child_pid)
            .expect("the spawned child is listed");
        assert_eq!(
            spawned.parent_pid,
            Some(i32::try_from(std::process::id()).unwrap())
        );
        assert_eq!(spawned.name, "sleep");
        let full_child = full
            .iter()
            .find(|process| process.pid == child_pid)
            .unwrap();
        assert_eq!(
            (
                &spawned.name,
                spawned.parent_pid,
                spawned.start_time_unix_ms
            ),
            (
                &full_child.name,
                full_child.parent_pid,
                full_child.start_time_unix_ms
            )
        );
        assert!(brief.iter().all(|process| process.cwd.is_none()));
    }

    #[test]
    fn linux_process_io_reports_current_process_counters() {
        let current_pid = i32::try_from(std::process::id()).expect("pid should fit i32");
        let io = read_process_io(current_pid).expect("current process io should be readable");

        assert_eq!(io.pid, current_pid);
        assert_eq!(io.bytes_read_recent_15m, None);
        assert_eq!(io.bytes_written_recent_15m, None);
    }

    #[test]
    fn parses_fdinfo_octal_flags() {
        assert_eq!(
            parse_fdinfo_flags("pos:\t0\nflags:\t0100002\nmnt_id:\t1\n"),
            Some(0o100_002)
        );
    }

    #[test]
    fn parses_linux_maps_line_with_path_containing_spaces() {
        let root = std::path::Path::new("/tmp/sbh maps");
        let region = mapped_region_from_maps_line(
            42,
            "7f0000000000-7f0000001000 r-xp 00000000 00:00 1 /tmp/sbh maps/bin",
            root,
        )
        .expect("mapped region should parse under root");

        assert_eq!(region.pid, 42);
        assert_eq!(region.start_address, Some(0x7f00_0000_0000));
        assert_eq!(region.end_address, Some(0x7f00_0000_1000));
        assert_eq!(region.protection.as_deref(), Some("r-x"));
        assert!(region.path.ends_with("bin"));
    }

    #[test]
    fn linux_open_files_under_reports_current_process_tempfile_fd() {
        let dir = tempfile::TempDir::new().expect("temp dir should be created");
        let path = dir.path().join("open.txt");
        let _file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("temp file should open");
        let resolved_path = resolve_absolute_path(&path);
        let current_pid = i32::try_from(std::process::id()).expect("pid should fit i32");

        let result =
            read_open_files_under(dir.path()).expect("open files should be readable from /proc");
        // Other visible PIDs may deny inspection on an unprivileged or
        // containerized runner. Completeness is asserted for the known-readable
        // current-PID scope in reference_scan; retain the real all-PID positive
        // reference assertion here without assuming host-wide permissions.
        let actual = result
            .files
            .iter()
            .find(|open_file| open_file.pid == current_pid && open_file.path == resolved_path)
            .unwrap_or_else(|| {
                panic!(
                    "current process open file was not reported; open_files={:?}",
                    result.files
                )
            });

        assert_eq!(actual.kind, OpenFileKind::Regular);
        assert_eq!(actual.mode, OpenFileMode::ReadWrite);
        assert!(actual.fd.is_some());
    }

    #[test]
    fn linux_executables_under_reports_current_process_executable() {
        let exe = std::env::current_exe().expect("current executable should be known");
        let root = exe
            .parent()
            .expect("current executable should have a parent");
        let resolved_exe = resolve_absolute_path(&exe);
        let current_pid = i32::try_from(std::process::id()).expect("pid should fit i32");

        let result =
            read_executables_under(root).expect("executables should be readable from /proc");
        // Keep the all-PID positive check without assuming permission to read
        // every unrelated executable. reference_scan separately asserts full
        // coverage for the real current PID and controlled readable scopes,
        // and asserts incomplete coverage for denied executable links.

        assert!(result.processes.iter().any(|process| {
            process.pid == current_pid && process.executable.as_ref() == Some(&resolved_exe)
        }));
    }

    #[test]
    fn linux_mmap_regions_under_reports_current_process_executable_mapping() {
        let exe = std::env::current_exe().expect("current executable should be known");
        let resolved_exe = resolve_absolute_path(&exe);
        let current_pid = i32::try_from(std::process::id()).expect("pid should fit i32");

        match read_mmap_regions_under(&resolved_exe) {
            Ok(regions) => assert!(regions.iter().any(|region| {
                region.pid == current_pid
                    && region.path == resolved_exe
                    && region
                        .protection
                        .as_deref()
                        .is_some_and(|mode| mode.contains('x'))
            })),
            // The public Vec API must reject partial host coverage. It cannot
            // safely return this process's mappings as a complete all-PID set.
            // mmap_scan separately always tests the real current PID's positive
            // mapping and pairs readable-scope success with injected denials.
            Err(crate::core::errors::SbhError::Runtime { details }) => {
                assert!(
                    details.starts_with("memory-map inspection incomplete:"),
                    "{details}"
                );
            }
            Err(error) => panic!("unexpected maps failure: {error}"),
        }
    }
}
