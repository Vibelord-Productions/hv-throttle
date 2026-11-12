//! Read-only cgroup v2 limit reads for Reactor and Fleet (INC-14).
//!
//! A limit change must re-read the ancestry after its write. This module
//! reports the bound it observes and never changes a limit or desired state.
//!
//! The walk sees only the hierarchy below the cgroup2 mount root it is given.
//! Inside a cgroup namespace, or in a container whose `/sys/fs/cgroup` is a
//! bind-mounted subtree, limits above that root are invisible, so `effective`
//! can be looser than the real bound. That is INC-14's own failure: a
//! container at 32,768 tasks under an unseen 8,192-task slice. Run the INC-14
//! check, and any receipted limit change, where the host hierarchy is visible.
//! A caller inside a container must report that levels above its namespace
//! root were not read; [`Ancestry::root`] records where the walk stopped.
//!
//! INC-13 adds read-only memory observations and a pressure decision. Lanes
//! acts on [`PressureLevel::Approaching`] by retiring idle sessions before
//! `memory.high`. Reactor does not retire sessions or change cgroup limits.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Read the calling process's cgroup v2 path from `/proc/self/cgroup`.
///
/// This read-only result is relative to a cgroup v2 mount, despite its leading
/// slash. After a limit write, call [`ancestry`] again to find the binding bound.
pub fn own_cgroup() -> io::Result<PathBuf> {
    parse_proc_cgroup(&fs::read_to_string("/proc/self/cgroup")?)
}

/// Parse the cgroup v2 path from `/proc/self/cgroup` text without reading `/proc`.
///
/// This read-only parser accepts a `0::<path>` line alongside v1 entries.
/// A v1-only input is unsupported; a missing v2 entry is not found. After a
/// limit write, call [`ancestry`] again to find the binding bound.
pub fn parse_proc_cgroup(text: &str) -> io::Result<PathBuf> {
    let mut found = None;
    let mut saw_v1 = false;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid_data("/proc/self/cgroup", "malformed entry"));
        };
        if hierarchy == "0" && controllers.is_empty() {
            if found.is_some() {
                return Err(invalid_data("/proc/self/cgroup", "duplicate v2 entry"));
            }
            let cgroup = PathBuf::from(path);
            if !cgroup.is_absolute() || validate_cgroup_path(&cgroup).is_err() {
                return Err(invalid_data("/proc/self/cgroup", "invalid v2 path"));
            }
            found = Some(cgroup);
        } else {
            saw_v1 = true;
        }
    }
    found.ok_or_else(|| {
        if saw_v1 {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "/proc/self/cgroup has no cgroup v2 entry",
            )
        } else {
            io::Error::new(
                io::ErrorKind::NotFound,
                "/proc/self/cgroup has no cgroup v2 entry",
            )
        }
    })
}

/// A read-only cgroup v2 limit file. Re-read [`ancestry`] after any limit write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKey {
    /// The `pids.max` limit.
    PidsMax,
    /// The `memory.max` limit.
    MemoryMax,
    /// The `memory.high` limit.
    MemoryHigh,
    /// The `cpu.max` quota and period.
    CpuMax,
}

impl LimitKey {
    /// Return this read-only limit's cgroup v2 file name.
    /// Re-read [`ancestry`] after any limit write.
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::PidsMax => "pids.max",
            Self::MemoryMax => "memory.max",
            Self::MemoryHigh => "memory.high",
            Self::CpuMax => "cpu.max",
        }
    }

    /// Parse the contents of this read-only limit file.
    /// Re-read [`ancestry`] after any limit write.
    pub fn parse(self, text: &str) -> io::Result<Limit> {
        let fields: Vec<_> = text.split_whitespace().collect();
        match self {
            Self::CpuMax => match fields.as_slice() {
                ["max", period] => {
                    parse_decimal(period, self.file_name(), true)?;
                    Ok(Limit::Unlimited)
                }
                [quota, period] => {
                    let quota_us = parse_decimal(quota, self.file_name(), true)?;
                    let period_us = parse_decimal(period, self.file_name(), true)?;
                    Ok(Limit::CpuQuota {
                        quota_us,
                        period_us,
                    })
                }
                _ => Err(invalid_data(self.file_name(), "expected quota and period")),
            },
            _ => match fields.as_slice() {
                ["max"] => Ok(Limit::Unlimited),
                [value] => Ok(Limit::Value(parse_decimal(value, self.file_name(), false)?)),
                _ => Err(invalid_data(self.file_name(), "expected one value")),
            },
        }
    }
}

/// A parsed, read-only cgroup v2 limit. Re-read [`ancestry`] after a limit write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// The file says `max`, or no level binds this limit.
    Unlimited,
    /// A `pids.max`, `memory.max`, or `memory.high` integer.
    Value(u64),
    /// A `cpu.max` quota and period in microseconds.
    CpuQuota {
        /// The allowed CPU time in each period.
        quota_us: u64,
        /// The length of each period.
        period_us: u64,
    },
}

/// One read-only cgroup level. Re-read [`ancestry`] after a limit write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Level {
    /// The absolute path to this level under the supplied mount.
    pub path: PathBuf,
    /// The parsed limit, or `None` when this level has no such file.
    pub limit: Option<Limit>,
}

/// A read-only limit walk from leaf to root (INC-14).
/// Re-read the ancestry after any limit write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ancestry {
    /// The limit file read at each level.
    pub key: LimitKey,
    /// Levels in leaf-to-root order, including the root.
    pub levels: Vec<Level>,
    /// The tightest bound, or `Unlimited` when no level binds.
    pub effective: Limit,
    /// The index of the binding level, or `None` when nothing binds.
    /// Equal bounds choose the level nearest the leaf.
    pub binding: Option<usize>,
    /// The top level actually read: the canonical mount root the walk was
    /// given. Limits above it, outside a cgroup namespace or a bind-mounted
    /// subtree, are not visible here; a receipt records this path so a reader
    /// can tell where the walk stopped.
    pub root: PathBuf,
}

/// Read a cgroup v2 limit at `cgroup` and every ancestor through `root`.
///
/// `cgroup` is below the mount and may start with `/`, as proc paths do.
/// This read-only walk refuses traversal and symlinks. It does not read desired
/// state. Re-read it after any limit write to report a bound that still binds.
///
/// It stops at `root`. Under a cgroup namespace or a bind-mounted
/// `/sys/fs/cgroup`, levels above that root are not read and `effective` may
/// be looser than the bound the kernel applies (see the module docs).
pub fn ancestry(root: &Path, cgroup: &Path, key: LimitKey) -> io::Result<Ancestry> {
    let relative = validate_cgroup_path(cgroup)?;
    let root = fs::canonicalize(root)?;
    if !root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup root is not a directory",
        ));
    }

    // Check every component from the mount outwards before the leaf read.
    let mut current = root.clone();
    for component in relative.components() {
        current.push(component.as_os_str());
        let metadata = fs::symlink_metadata(&current)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cgroup path has a symlink or non-directory component",
            ));
        }
    }

    let mut levels = Vec::new();
    let mut effective = Limit::Unlimited;
    let mut binding = None;
    loop {
        let limit = read_limit(&root, &current, key)?;
        // hv-sys is edition 2021, so no let chain here.
        if let Some(value) = limit.filter(|value| tighter(*value, effective)) {
            effective = value;
            binding = Some(levels.len());
        }
        levels.push(Level {
            path: current.clone(),
            limit,
        });
        if current == root {
            break;
        }
        current.pop();
    }
    Ok(Ancestry {
        key,
        levels,
        effective,
        binding,
        root,
    })
}

/// Read-only counters from a cgroup v2 `memory.events` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryEvents {
    /// Times usage was reclaimed below `memory.low`.
    pub low: u64,
    /// Times the cgroup crossed `memory.high`.
    pub high: u64,
    /// Times usage reached `memory.max`.
    pub max: u64,
    /// Times an out-of-memory condition occurred.
    pub oom: u64,
    /// Times an out-of-memory kill occurred.
    pub oom_kill: u64,
}

/// Parse read-only `memory.events` text without reading a cgroup file.
///
/// Unknown keys are ignored. Each required counter must occur once.
pub fn parse_memory_events(text: &str) -> io::Result<MemoryEvents> {
    let mut low = None;
    let mut high = None;
    let mut max = None;
    let mut oom = None;
    let mut oom_kill = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [key, value] = fields.as_slice() else {
            return Err(invalid_data("memory.events", "expected a key and count"));
        };
        let value = parse_decimal(value, "memory.events", false)?;
        match *key {
            "low" => set_once(&mut low, value, "memory.events")?,
            "high" => set_once(&mut high, value, "memory.events")?,
            "max" => set_once(&mut max, value, "memory.events")?,
            "oom" => set_once(&mut oom, value, "memory.events")?,
            "oom_kill" => set_once(&mut oom_kill, value, "memory.events")?,
            _ => {}
        }
    }
    Ok(MemoryEvents {
        low: required(low, "memory.events", "low")?,
        high: required(high, "memory.events", "high")?,
        max: required(max, "memory.events", "max")?,
        oom: required(oom, "memory.events", "oom")?,
        oom_kill: required(oom_kill, "memory.events", "oom_kill")?,
    })
}

/// One read-only cgroup v2 pressure stall information row.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Pressure {
    /// The average stalled percentage over ten seconds.
    pub avg10: f64,
    /// The average stalled percentage over sixty seconds.
    pub avg60: f64,
    /// The average stalled percentage over three hundred seconds.
    pub avg300: f64,
    /// Total stalled time in microseconds.
    pub total_us: u64,
}

/// Read-only `memory.pressure` values for some and optional full stalls.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MemoryPressure {
    /// Stalls that delayed at least one task.
    pub some: Pressure,
    /// Stalls that delayed every non-idle task, when reported.
    pub full: Option<Pressure>,
}

/// Parse read-only `memory.pressure` text without reading a cgroup file.
///
/// A `some` row is required. A `full` row is optional.
pub fn parse_memory_pressure(text: &str) -> io::Result<MemoryPressure> {
    let mut some = None;
    let mut full = None;
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let kind = fields
            .next()
            .ok_or_else(|| invalid_data("memory.pressure", "expected a pressure row"))?;
        let mut avg10 = None;
        let mut avg60 = None;
        let mut avg300 = None;
        let mut total_us = None;
        for field in fields {
            let (key, value) = field
                .split_once('=')
                .ok_or_else(|| invalid_data("memory.pressure", "expected a key=value field"))?;
            match key {
                "avg10" => set_once(&mut avg10, parse_percent(value)?, "memory.pressure")?,
                "avg60" => set_once(&mut avg60, parse_percent(value)?, "memory.pressure")?,
                "avg300" => set_once(&mut avg300, parse_percent(value)?, "memory.pressure")?,
                "total" => set_once(
                    &mut total_us,
                    parse_decimal(value, "memory.pressure", false)?,
                    "memory.pressure",
                )?,
                _ => {}
            }
        }
        let pressure = Pressure {
            avg10: required(avg10, "memory.pressure", "avg10")?,
            avg60: required(avg60, "memory.pressure", "avg60")?,
            avg300: required(avg300, "memory.pressure", "avg300")?,
            total_us: required(total_us, "memory.pressure", "total")?,
        };
        match kind {
            "some" => set_once(&mut some, pressure, "memory.pressure")?,
            "full" => set_once(&mut full, pressure, "memory.pressure")?,
            _ => return Err(invalid_data("memory.pressure", "unknown pressure row")),
        }
    }
    Ok(MemoryPressure {
        some: required(some, "memory.pressure", "some")?,
        full,
    })
}

/// One read-only memory snapshot for a cgroup and its visible ancestry.
#[derive(Clone, Debug, PartialEq)]
pub struct MemoryStatus {
    /// The absolute path to the observed cgroup under the mount.
    pub cgroup: PathBuf,
    /// Current memory usage of this leaf's subtree in bytes.
    pub current: u64,
    /// The visible `memory.high` ancestry, including its binding level and root.
    pub high: Ancestry,
    /// The visible `memory.max` ancestry, including its binding level and root.
    pub max: Ancestry,
    /// Counters from the leaf's `memory.events` file.
    pub events: MemoryEvents,
    /// Pressure stalls, or `None` when `memory.pressure` is absent.
    pub pressure: Option<MemoryPressure>,
    /// `memory.current` at each level of `high.levels` (and so of
    /// `max.levels`, the same walk), leaf first; `None` where the file is
    /// absent, as at the mount root. A binding ancestor's usage includes its
    /// other children, so [`decide`] judges the bound against that level's
    /// usage, not the leaf's.
    pub level_current: Vec<Option<u64>>,
}

/// Read memory state from a cgroup v2 leaf and its visible ancestry.
///
/// This read-only snapshot refuses traversal and symlinks. Each ancestry keeps
/// the canonical mount root where its walk stopped. Inside a container, a
/// bound above a namespace root or bind-mounted subtree is invisible. A
/// [`PressureLevel::Clear`] decision can therefore be wrong there.
/// `current` comes from the leaf. An ancestor's limit also covers siblings,
/// so `level_current` records each level's own `memory.current` for
/// [`decide`] to judge the binding level.
pub fn memory_status(root: &Path, cgroup: &Path) -> io::Result<MemoryStatus> {
    let high = ancestry(root, cgroup, LimitKey::MemoryHigh)?;
    let max = ancestry(root, cgroup, LimitKey::MemoryMax)?;
    let leaf = &high
        .levels
        .first()
        .ok_or_else(|| invalid_data("memory.high", "ancestry has no root"))?
        .path;
    let current = parse_current(&read_required_file(&high.root, leaf, "memory.current")?)?;
    let mut level_current = Vec::with_capacity(high.levels.len());
    for level in &high.levels {
        let usage = read_file(&high.root, &level.path, "memory.current")?;
        level_current.push(usage.map(|text| parse_current(&text)).transpose()?);
    }
    let events = parse_memory_events(&read_required_file(&high.root, leaf, "memory.events")?)?;
    let pressure = read_file(&high.root, leaf, "memory.pressure")?
        .map(|text| parse_memory_pressure(&text))
        .transpose()?;
    Ok(MemoryStatus {
        cgroup: leaf.clone(),
        current,
        high,
        max,
        events,
        pressure,
        level_current,
    })
}

fn parse_current(text: &str) -> io::Result<u64> {
    let fields: Vec<_> = text.split_whitespace().collect();
    let [value] = fields.as_slice() else {
        return Err(invalid_data("memory.current", "expected one byte count"));
    };
    parse_decimal(value, "memory.current", false)
}

/// A read-only memory pressure decision for Lanes (INC-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PressureLevel {
    /// Usage is below the configured watermark, or no visible bound exists.
    Clear,
    /// Usage reached the watermark; Lanes retires idle sessions before `memory.high`.
    Approaching,
    /// Usage reached the selected bound.
    AtHigh,
}

/// A read-only pressure decision with the bound and walk root for a receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PressureDecision {
    /// The pressure level for the current snapshot.
    pub level: PressureLevel,
    /// The usage judged, in bytes: `memory.current` at the binding level
    /// (its whole subtree, siblings included), else the leaf's.
    pub current: u64,
    /// The configured fraction of the selected bound, in bytes.
    pub watermark: Option<u64>,
    /// Effective `memory.high`, or effective `memory.max` if high is unlimited.
    pub bound: Option<u64>,
    /// Bytes remaining before the selected bound, clamped to zero.
    pub headroom: Option<u64>,
    /// The path of the level that supplied the selected bound.
    pub binding: Option<PathBuf>,
    /// The canonical mount root where the selected ancestry walk stopped.
    pub root: PathBuf,
}

/// Decide pressure from a read-only memory snapshot and a caller's ppm setting.
///
/// Lanes acts on [`PressureLevel::Approaching`] by retiring idle sessions before
/// `memory.high` (INC-13). The caller supplies the registered watermark fraction.
/// Inside a container, a bound above a namespace root or bind-mounted subtree
/// is invisible. [`PressureLevel::Clear`] can therefore be wrong there.
/// The bound is judged against the binding level's `memory.current`, which
/// includes siblings under that ancestor; the leaf's usage is the fallback
/// only when that level has no `memory.current`.
pub fn decide(status: &MemoryStatus, watermark_fraction_ppm: u32) -> PressureDecision {
    let selected = match status.high.effective {
        Limit::Value(bound) => Some((&status.high, bound)),
        _ => match status.max.effective {
            Limit::Value(bound) => Some((&status.max, bound)),
            _ => None,
        },
    };
    let Some((ancestry, bound)) = selected else {
        return PressureDecision {
            level: PressureLevel::Clear,
            current: status.current,
            watermark: None,
            bound: None,
            headroom: None,
            binding: None,
            root: status.high.root.clone(),
        };
    };
    let scaled = u128::from(bound) * u128::from(watermark_fraction_ppm) / 1_000_000;
    let watermark = u64::try_from(scaled).unwrap_or(u64::MAX);
    // The bound applies to the binding level's whole subtree, siblings
    // included: judge that level's usage, else the leaf's.
    let used = ancestry
        .binding
        .and_then(|index| status.level_current.get(index).copied().flatten())
        .unwrap_or(status.current);
    let level = if used >= bound {
        PressureLevel::AtHigh
    } else if used >= watermark {
        PressureLevel::Approaching
    } else {
        PressureLevel::Clear
    };
    PressureDecision {
        level,
        current: used,
        watermark: Some(watermark),
        bound: Some(bound),
        headroom: Some(bound.saturating_sub(used)),
        binding: ancestry
            .binding
            .and_then(|index| ancestry.levels.get(index))
            .map(|level| level.path.clone()),
        root: ancestry.root.clone(),
    }
}

fn validate_cgroup_path(cgroup: &Path) -> io::Result<PathBuf> {
    if cgroup.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cgroup path is empty",
        ));
    }
    let mut relative = PathBuf::new();
    for component in cgroup.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => relative.push(name),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cgroup path escapes its mount",
                ));
            }
        }
    }
    Ok(relative)
}

fn read_limit(root: &Path, level: &Path, key: LimitKey) -> io::Result<Option<Limit>> {
    read_file(root, level, key.file_name())?
        .map(|text| key.parse(&text))
        .transpose()
}

fn read_required_file(root: &Path, level: &Path, name: &str) -> io::Result<String> {
    read_file(root, level, name)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{name} is missing")))
}

fn read_file(root: &Path, level: &Path, name: &str) -> io::Result<Option<String>> {
    let path = level.join(name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} is a symlink or not a file"),
        ));
    }
    let canonical = fs::canonicalize(&path)?;
    if !canonical.starts_with(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} escapes the cgroup mount"),
        ));
    }
    let text = fs::read_to_string(canonical).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            invalid_data(name, "invalid UTF-8")
        } else {
            error
        }
    })?;
    Ok(Some(text))
}

fn set_once<T>(slot: &mut Option<T>, value: T, file: &str) -> io::Result<()> {
    if slot.replace(value).is_some() {
        return Err(invalid_data(file, "duplicate field"));
    }
    Ok(())
}

fn required<T>(value: Option<T>, file: &str, field: &str) -> io::Result<T> {
    value.ok_or_else(|| invalid_data(file, &format!("missing {field}")))
}

fn parse_percent(text: &str) -> io::Result<f64> {
    let value = text
        .parse::<f64>()
        .map_err(|_| invalid_data("memory.pressure", "invalid average"))?;
    if !value.is_finite() || !(0.0..=100.0).contains(&value) {
        return Err(invalid_data(
            "memory.pressure",
            "average is outside 0..=100",
        ));
    }
    Ok(value)
}

fn parse_decimal(text: &str, file: &str, nonzero: bool) -> io::Result<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_data(file, "expected a decimal integer"));
    }
    let value = text
        .parse::<u64>()
        .map_err(|_| invalid_data(file, "integer exceeds u64"))?;
    if nonzero && value == 0 {
        return Err(invalid_data(file, "expected a positive integer"));
    }
    Ok(value)
}

fn tighter(candidate: Limit, current: Limit) -> bool {
    match (candidate, current) {
        (Limit::Unlimited, _) => false,
        (_, Limit::Unlimited) => true,
        (Limit::Value(candidate), Limit::Value(current)) => candidate < current,
        (
            Limit::CpuQuota {
                quota_us: candidate_quota,
                period_us: candidate_period,
            },
            Limit::CpuQuota {
                quota_us: current_quota,
                period_us: current_period,
            },
        ) => {
            u128::from(candidate_quota) * u128::from(current_period)
                < u128::from(current_quota) * u128::from(candidate_period)
        }
        _ => false, // One LimitKey always produces one bounded variant.
    }
}

fn invalid_data(file: &str, reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("{file}: {reason}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TREE: AtomicU64 = AtomicU64::new(0);

    struct TempTree(PathBuf);

    impl TempTree {
        fn new() -> Self {
            let unique = NEXT_TREE.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "hv-sys-cgroup-test-{}-{unique}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create test tree");
            Self(path)
        }

        fn dir(&self, relative: &str) {
            fs::create_dir_all(self.0.join(relative)).expect("create test cgroup");
        }

        fn file(&self, relative: &str, value: &str) {
            fs::write(self.0.join(relative), value).expect("write test limit");
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove test tree");
        }
    }

    #[test]
    fn inc14_reports_the_parent_slice_binding() {
        let tree = TempTree::new();
        tree.dir("slice/container/leaf");
        tree.file("slice/pids.max", "8192\n");
        tree.file("slice/container/pids.max", "32768\n");
        tree.file("slice/container/leaf/pids.max", "max\n");

        let result = ancestry(
            &tree.0,
            Path::new("/slice/container/leaf"),
            LimitKey::PidsMax,
        )
        .expect("read ancestry");
        assert_eq!(result.effective, Limit::Value(8192));
        assert_eq!(result.binding, Some(2));
        assert_eq!(result.levels.len(), 4);
        assert_eq!(result.levels[0].limit, Some(Limit::Unlimited));
        assert_eq!(result.levels[1].limit, Some(Limit::Value(32768)));
        assert_eq!(result.levels[2].limit, Some(Limit::Value(8192)));
        assert_eq!(result.levels[3].limit, None);
        assert_eq!(result.levels[2].path, tree.0.join("slice"));
        assert_eq!(
            result.root,
            fs::canonicalize(&tree.0).expect("canonical root")
        );
    }

    #[test]
    fn a_namespace_root_hides_the_binding_slice() {
        // Inside a cgroup namespace, or a bind-mounted /sys/fs/cgroup, the walk's
        // root is the container's own cgroup: the 8,192-task slice above it is not
        // read, so the reported bound is the looser 32,768 (INC-14's failure). The
        // recorded root shows where the walk stopped.
        let tree = TempTree::new();
        tree.dir("slice/container/leaf");
        tree.file("slice/pids.max", "8192\n");
        tree.file("slice/container/pids.max", "32768\n");
        tree.file("slice/container/leaf/pids.max", "max\n");

        let namespaced = tree.0.join("slice/container");
        let result =
            ancestry(&namespaced, Path::new("/leaf"), LimitKey::PidsMax).expect("read ancestry");
        assert_eq!(result.effective, Limit::Value(32768));
        assert_eq!(result.levels.len(), 2);
        assert_eq!(
            result.root,
            fs::canonicalize(&namespaced).expect("canonical root")
        );
    }

    #[test]
    fn all_max_has_no_binding_level() {
        let tree = TempTree::new();
        tree.dir("slice/leaf");
        tree.file("pids.max", "max\n");
        tree.file("slice/pids.max", "max\n");
        tree.file("slice/leaf/pids.max", "max\n");

        let result =
            ancestry(&tree.0, Path::new("slice/leaf"), LimitKey::PidsMax).expect("read ancestry");
        assert_eq!(result.effective, Limit::Unlimited);
        assert_eq!(result.binding, None);
    }

    #[test]
    fn memory_high_and_max_are_separate_limits() {
        let tree = TempTree::new();
        tree.dir("slice");
        tree.file("slice/memory.high", "4096\n");
        tree.file("slice/memory.max", "8192\n");

        let high =
            ancestry(&tree.0, Path::new("slice"), LimitKey::MemoryHigh).expect("read memory.high");
        let max =
            ancestry(&tree.0, Path::new("slice"), LimitKey::MemoryMax).expect("read memory.max");
        assert_eq!(high.effective, Limit::Value(4096));
        assert_eq!(max.effective, Limit::Value(8192));
        assert_eq!(high.binding, Some(0));
        assert_eq!(max.binding, Some(0));
    }

    #[test]
    fn cpu_uses_quota_per_period_rate() {
        let tree = TempTree::new();
        tree.dir("slice/leaf");
        tree.file("cpu.max", "max 100000\n");
        tree.file("slice/cpu.max", "200000 100000\n");
        tree.file("slice/leaf/cpu.max", "100000 10000\n");

        let result =
            ancestry(&tree.0, Path::new("slice/leaf"), LimitKey::CpuMax).expect("read ancestry");
        assert_eq!(
            result.effective,
            Limit::CpuQuota {
                quota_us: 200000,
                period_us: 100000
            }
        );
        assert_eq!(result.binding, Some(1));
    }

    #[test]
    fn malformed_limit_values_name_the_file() {
        for (key, value) in [
            (LimitKey::PidsMax, "-1"),
            (LimitKey::MemoryMax, "1 2"),
            (LimitKey::MemoryHigh, "nope"),
            (LimitKey::CpuMax, "max"),
            (LimitKey::CpuMax, "1 0"),
        ] {
            let error = key.parse(value).expect_err("reject malformed limit");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains(key.file_name()));
        }
    }

    #[test]
    fn traversal_and_symlinks_cannot_escape_the_mount() {
        let tree = TempTree::new();
        let error = ancestry(&tree.0, Path::new("../outside"), LimitKey::PidsMax)
            .expect_err("reject traversal");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        std::os::unix::fs::symlink(std::env::temp_dir(), tree.0.join("link"))
            .expect("create test symlink");
        let error = ancestry(&tree.0, Path::new("link/child"), LimitKey::PidsMax)
            .expect_err("reject symlink");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        tree.dir("slice");
        std::os::unix::fs::symlink("/etc/passwd", tree.0.join("slice/pids.max"))
            .expect("create limit symlink");
        let error = ancestry(&tree.0, Path::new("slice"), LimitKey::PidsMax)
            .expect_err("reject limit symlink");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn proc_parser_accepts_v2_alone_and_with_v1() {
        assert_eq!(
            parse_proc_cgroup("0::/slice/container\n").expect("parse v2"),
            PathBuf::from("/slice/container")
        );
        assert_eq!(
            parse_proc_cgroup("2:cpu,cpuacct:/legacy\n0::/slice/container\n")
                .expect("parse mixed entries"),
            PathBuf::from("/slice/container")
        );
    }

    #[test]
    fn proc_parser_refuses_v1_only_and_missing_entries() {
        let v1 = parse_proc_cgroup("2:cpu,cpuacct:/legacy\n").expect_err("reject v1 only");
        assert_eq!(v1.kind(), io::ErrorKind::Unsupported);
        let missing = parse_proc_cgroup("").expect_err("reject missing v2 entry");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn memory_events_accepts_unknown_keys_and_requires_each_counter() {
        let events =
            parse_memory_events("low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 6\n")
                .expect("parse memory events");
        assert_eq!(
            events,
            MemoryEvents {
                low: 1,
                high: 2,
                max: 3,
                oom: 4,
                oom_kill: 5,
            }
        );
        for malformed in [
            "low 1\nhigh 2\nmax 3\noom 4\n",
            "low 1\nhigh wrong\nmax 3\noom 4\noom_kill 5\n",
            "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\nfuture wrong\n",
            "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\nlow 6\n",
        ] {
            let error = parse_memory_events(malformed).expect_err("reject invalid events");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("memory.events"));
        }
    }

    #[test]
    fn memory_pressure_parses_some_and_optional_full() {
        let some = "some avg10=0.25 avg60=1.50 avg300=2.75 total=123\n";
        let parsed = parse_memory_pressure(some).expect("parse some pressure");
        assert_eq!(parsed.some.avg10, 0.25);
        assert_eq!(parsed.some.avg60, 1.5);
        assert_eq!(parsed.some.avg300, 2.75);
        assert_eq!(parsed.some.total_us, 123);
        assert_eq!(parsed.full, None);

        let parsed = parse_memory_pressure(&format!(
            "{some}full avg10=0.10 avg60=0.20 avg300=0.30 total=45\n"
        ))
        .expect("parse both pressure rows");
        assert_eq!(parsed.full.expect("full row").total_us, 45);
    }

    #[test]
    fn memory_pressure_rejects_malformed_rows() {
        for malformed in [
            "full avg10=0.1 avg60=0.2 avg300=0.3 total=4\n",
            "some avg10=bad avg60=0.2 avg300=0.3 total=4\n",
            "some avg10=NaN avg60=0.2 avg300=0.3 total=4\n",
            "some avg10=0.1 avg60=0.2 total=4\n",
            "some avg10=0.1 avg60=0.2 avg300=0.3 total=nope\n",
            "some avg10=0.1 avg60=0.2 avg300=0.3 total=4\nsome avg10=0.1 avg60=0.2 avg300=0.3 total=5\n",
        ] {
            let error = parse_memory_pressure(malformed).expect_err("reject invalid pressure");
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("memory.pressure"));
        }
    }

    fn memory_tree() -> TempTree {
        let tree = TempTree::new();
        tree.dir("slice/container/leaf");
        tree.file("slice/memory.high", "800\n");
        tree.file("slice/container/memory.high", "1000\n");
        tree.file("slice/container/leaf/memory.high", "max\n");
        tree.file("slice/memory.max", "1200\n");
        tree.file("slice/container/leaf/memory.current", "700\n");
        tree.file(
            "slice/container/leaf/memory.events",
            "low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\n",
        );
        tree
    }

    #[test]
    fn memory_status_reports_parent_binding_and_optional_pressure() {
        let tree = memory_tree();
        let cgroup = Path::new("/slice/container/leaf");
        let status = memory_status(&tree.0, cgroup).expect("read memory status");
        assert_eq!(status.cgroup, tree.0.join("slice/container/leaf"));
        assert_eq!(status.current, 700);
        assert_eq!(status.high.effective, Limit::Value(800));
        assert_eq!(status.high.binding, Some(2));
        assert_eq!(status.high.levels[2].path, tree.0.join("slice"));
        assert_eq!(status.max.effective, Limit::Value(1200));
        assert_eq!(status.max.binding, Some(2));
        assert_eq!(status.high.root, fs::canonicalize(&tree.0).expect("root"));
        assert_eq!(status.max.root, status.high.root);
        assert_eq!(status.events.oom_kill, 5);
        assert_eq!(status.pressure, None);

        tree.file(
            "slice/container/leaf/memory.pressure",
            "some avg10=0.1 avg60=0.2 avg300=0.3 total=4\n",
        );
        let status = memory_status(&tree.0, cgroup).expect("read optional pressure");
        assert_eq!(status.pressure.expect("pressure").some.total_us, 4);
    }

    #[test]
    fn memory_status_confines_leaf_files() {
        let tree = memory_tree();
        fs::remove_file(tree.0.join("slice/container/leaf/memory.events"))
            .expect("remove events file");
        std::os::unix::fs::symlink(
            "/etc/passwd",
            tree.0.join("slice/container/leaf/memory.events"),
        )
        .expect("create events symlink");
        let error =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect_err("reject symlink");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn namespace_root_records_an_invisible_memory_high_bound() {
        let tree = memory_tree();
        let host =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read host ancestry");
        let namespaced_root = tree.0.join("slice/container");
        let namespaced =
            memory_status(&namespaced_root, Path::new("/leaf")).expect("read namespace ancestry");
        assert_eq!(host.high.effective, Limit::Value(800));
        assert_eq!(namespaced.high.effective, Limit::Value(1000));
        assert_eq!(
            namespaced.high.root,
            fs::canonicalize(&namespaced_root).expect("canonical namespace root")
        );
        assert_eq!(decide(&host, 750_000).level, PressureLevel::Approaching);
        let decision = decide(&namespaced, 750_000);
        assert_eq!(decision.level, PressureLevel::Clear);
        assert_eq!(decision.root, namespaced.high.root);
    }

    #[test]
    fn decide_reports_clear_approaching_at_high_and_fallback() {
        let tree = memory_tree();
        let mut status =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read memory status");
        status.current = 599;
        let clear = decide(&status, 750_000);
        assert_eq!(clear.level, PressureLevel::Clear);
        assert_eq!(clear.watermark, Some(600));
        assert_eq!(clear.bound, Some(800));
        assert_eq!(clear.headroom, Some(201));
        assert_eq!(clear.binding, Some(tree.0.join("slice")));
        assert_eq!(clear.root, status.high.root);

        status.current = 600;
        assert_eq!(decide(&status, 750_000).level, PressureLevel::Approaching);
        status.current = 800;
        let at_high = decide(&status, 750_000);
        assert_eq!(at_high.level, PressureLevel::AtHigh);
        assert_eq!(at_high.headroom, Some(0));

        tree.file("slice/memory.high", "max\n");
        tree.file("slice/container/memory.high", "max\n");
        tree.file("slice/container/leaf/memory.current", "900\n");
        let mut status =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read max fallback");
        assert_eq!(status.high.effective, Limit::Unlimited);
        let fallback = decide(&status, 750_000);
        assert_eq!(fallback.level, PressureLevel::Approaching);
        assert_eq!(fallback.bound, Some(1200));
        assert_eq!(fallback.watermark, Some(900));
        assert_eq!(fallback.binding, Some(tree.0.join("slice")));

        status.max.effective = Limit::Unlimited;
        status.max.binding = None;
        let unlimited = decide(&status, 750_000);
        assert_eq!(unlimited.level, PressureLevel::Clear);
        assert_eq!(unlimited.watermark, None);
        assert_eq!(unlimited.bound, None);
        assert_eq!(unlimited.headroom, None);
        assert_eq!(unlimited.binding, None);
        assert_eq!(unlimited.root, status.high.root);
    }

    #[test]
    fn decide_judges_the_binding_level_usage_including_siblings() {
        // The slice's 800-byte memory.high binds; its other children use most
        // of it. A leaf-only comparison (100 against a 600 watermark) would say
        // Clear while the slice is at 790. Fails on a decide that reads only
        // the leaf's memory.current.
        let tree = memory_tree();
        tree.file("slice/container/leaf/memory.current", "100\n");
        tree.file("slice/memory.current", "790\n");
        let status =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read memory status");
        assert_eq!(status.current, 100);
        assert_eq!(status.level_current[2], Some(790));
        let decision = decide(&status, 750_000);
        assert_eq!(decision.level, PressureLevel::Approaching);
        assert_eq!(decision.current, 790);
        assert_eq!(decision.headroom, Some(10));
        assert_eq!(decision.binding, Some(tree.0.join("slice")));

        tree.file("slice/memory.current", "800\n");
        let status =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read memory status");
        assert_eq!(decide(&status, 750_000).level, PressureLevel::AtHigh);
    }

    #[test]
    fn decide_uses_wide_integer_arithmetic_for_large_bounds() {
        let tree = memory_tree();
        let mut status =
            memory_status(&tree.0, Path::new("slice/container/leaf")).expect("read memory status");
        let bound = u64::MAX - 1;
        let expected = bound - ((bound - 1) / 1_000_000 + 1);
        status.high.effective = Limit::Value(bound);
        status.current = expected - 1;
        assert_eq!(decide(&status, 999_999).level, PressureLevel::Clear);
        status.current = expected;
        let decision = decide(&status, 999_999);
        assert_eq!(decision.watermark, Some(expected));
        assert_eq!(decision.level, PressureLevel::Approaching);
        status.current = bound;
        let decision = decide(&status, 999_999);
        assert_eq!(decision.level, PressureLevel::AtHigh);
        assert_eq!(decision.headroom, Some(0));
    }
}
