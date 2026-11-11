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
    let path = level.join(key.file_name());
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a symlink or not a file", key.file_name()),
        ));
    }
    let canonical = fs::canonicalize(&path)?;
    if !canonical.starts_with(root) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} escapes the cgroup mount", key.file_name()),
        ));
    }
    let text = fs::read_to_string(canonical).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            invalid_data(key.file_name(), "invalid UTF-8")
        } else {
            error
        }
    })?;
    key.parse(&text).map(Some)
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
}
