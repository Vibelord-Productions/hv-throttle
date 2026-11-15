//! Linux self-sandbox mechanisms with a caller-supplied syscall allowlist.
//!
//! [`enter_self`] first sets `no_new_privs`, which prevents privilege gains
//! through exec. It then applies an empty Landlock ruleset that denies every
//! filesystem access right defined here for the reported ABI. Finally, it
//! installs a seccomp filter with thread synchronization and the caller's
//! allowlist. Architecture mismatches and x32 syscalls always kill the process.
//! This module chooses no syscall policy.
//!
//! Landlock restricts the calling thread and its future children. The caller
//! must call [`enter_self`] before spawning threads, as the first operation in
//! its host's `main`. Seccomp synchronizes existing threads, but Landlock does
//! not. Existing file descriptors retain their authority; the caller controls
//! inherited descriptors. Filesystem operations outside Landlock's handled
//! rights are not restricted by Landlock.
//!
//! Missing features refuse with `sandbox_unavailable`; there is no silent
//! degradation. Earlier restrictions remain after a later failure. The caller
//! must exit on error and must never start untrusted work after a refusal.
//! Landlock state is not visible in `/proc`, so [`status`] reports only
//! `no_new_privs` and seccomp mode. It does not attest the installed policy.

use std::fmt;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// The action for a syscall outside the caller's allowlist.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OnViolation {
    /// Kill the entire process, including its other threads.
    Kill,
    /// Return the low `SECCOMP_RET_DATA` bits as an errno.
    Errno(i32),
}

/// Named syscall numbers for a [`SelfSandbox`] allowlist, so a caller builds
/// its policy without reaching libc. Each constant is one syscall a sandboxed
/// host names today; add one only when a caller's allowlist needs it.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod syscalls {
    /// One syscall number, as the seccomp filter compares it.
    pub type Syscall = libc::c_long;
    /// `read(2)`.
    pub const READ: Syscall = libc::SYS_read;
    /// `write(2)`.
    pub const WRITE: Syscall = libc::SYS_write;
    /// `close(2)`.
    pub const CLOSE: Syscall = libc::SYS_close;
    /// `recvmsg(2)`.
    pub const RECVMSG: Syscall = libc::SYS_recvmsg;
    /// `fcntl(2)`.
    pub const FCNTL: Syscall = libc::SYS_fcntl;
    /// `fstat(2)`.
    pub const FSTAT: Syscall = libc::SYS_fstat;
    /// `pread64(2)`.
    pub const PREAD64: Syscall = libc::SYS_pread64;
    /// `lseek(2)`.
    pub const LSEEK: Syscall = libc::SYS_lseek;
    /// `eventfd2(2)`.
    pub const EVENTFD2: Syscall = libc::SYS_eventfd2;
    /// `mmap(2)`.
    pub const MMAP: Syscall = libc::SYS_mmap;
    /// `munmap(2)`.
    pub const MUNMAP: Syscall = libc::SYS_munmap;
    /// `mprotect(2)`.
    pub const MPROTECT: Syscall = libc::SYS_mprotect;
    /// `madvise(2)`.
    pub const MADVISE: Syscall = libc::SYS_madvise;
    /// `brk(2)`.
    pub const BRK: Syscall = libc::SYS_brk;
    /// `mremap(2)`.
    pub const MREMAP: Syscall = libc::SYS_mremap;
    /// `futex(2)`.
    pub const FUTEX: Syscall = libc::SYS_futex;
    /// `set_robust_list(2)`.
    pub const SET_ROBUST_LIST: Syscall = libc::SYS_set_robust_list;
    /// `set_tid_address(2)`.
    pub const SET_TID_ADDRESS: Syscall = libc::SYS_set_tid_address;
    /// `rseq(2)`.
    pub const RSEQ: Syscall = libc::SYS_rseq;
    /// `sched_getaffinity(2)`.
    pub const SCHED_GETAFFINITY: Syscall = libc::SYS_sched_getaffinity;
    /// `sched_yield(2)`.
    pub const SCHED_YIELD: Syscall = libc::SYS_sched_yield;
    /// `gettid(2)`.
    pub const GETTID: Syscall = libc::SYS_gettid;
    /// `getpid(2)`.
    pub const GETPID: Syscall = libc::SYS_getpid;
    /// `prctl(2)`.
    pub const PRCTL: Syscall = libc::SYS_prctl;
    /// `clock_gettime(2)`.
    pub const CLOCK_GETTIME: Syscall = libc::SYS_clock_gettime;
    /// `getrandom(2)`.
    pub const GETRANDOM: Syscall = libc::SYS_getrandom;
    /// `rt_sigaction(2)`.
    pub const RT_SIGACTION: Syscall = libc::SYS_rt_sigaction;
    /// `rt_sigprocmask(2)`.
    pub const RT_SIGPROCMASK: Syscall = libc::SYS_rt_sigprocmask;
    /// `rt_sigreturn(2)`.
    pub const RT_SIGRETURN: Syscall = libc::SYS_rt_sigreturn;
    /// `sigaltstack(2)`.
    pub const SIGALTSTACK: Syscall = libc::SYS_sigaltstack;
    /// `exit(2)`, one thread.
    pub const EXIT: Syscall = libc::SYS_exit;
    /// `exit_group(2)`, the whole process.
    pub const EXIT_GROUP: Syscall = libc::SYS_exit_group;
    /// `poll(2)`. aarch64 has no `poll`; its libc and std use `ppoll`.
    #[cfg(target_arch = "x86_64")]
    pub const POLL: Syscall = libc::SYS_poll;
    /// `ppoll(2)`, which std's `poll` uses on aarch64.
    #[cfg(target_arch = "aarch64")]
    pub const POLL: Syscall = libc::SYS_ppoll;
}

/// Syscall numbers on a target the filter does not support: the type only,
/// so callers compile; [`enter_self`] refuses `UnsupportedArch` there.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub mod syscalls {
    /// One syscall number, as the seccomp filter compares it.
    pub type Syscall = libc::c_long;
}

/// The caller's syscall policy. No syscalls are added implicitly.
#[derive(Debug)]
pub struct SelfSandbox<'a> {
    pub allow: &'a [syscalls::Syscall],
    pub on_violation: OnViolation,
    /// Allow `clone` only for threads: `CLONE_THREAD` and `CLONE_VM` both
    /// set in its flags argument (the low word of `seccomp_data.args[0]`,
    /// little-endian on both supported targets). Any other `clone`, so a
    /// fork or a plain process clone, gets `on_violation`. `clone3`, whose
    /// flags live in a struct seccomp cannot read, answers `ENOSYS`, so glibc
    /// and std fall back to `clone`. These two rules come before `allow`;
    /// do not list `clone`, `clone3`, `fork` or `vfork` there.
    pub clone_threads_only: bool,
}

/// Details of a successfully installed sandbox.
#[derive(Debug)]
pub struct SandboxApplied {
    pub landlock_abi: u32,
    pub filter_len: usize,
}

/// A refused sandbox step. Earlier restrictions cannot be rolled back.
#[derive(Debug)]
pub enum SandboxError {
    NoNewPrivs(io::Error),
    LandlockUnavailable(io::Error),
    Landlock(io::Error),
    Seccomp(io::Error),
    UnsupportedArch,
    EmptyAllowlist,
}

impl SandboxError {
    /// Stable refusal code for every sandbox failure.
    pub fn code(&self) -> &'static str {
        "sandbox_unavailable"
    }

    /// The failed setup or validation step.
    pub fn step(&self) -> &'static str {
        match self {
            Self::NoNewPrivs(_) => "no_new_privs",
            Self::LandlockUnavailable(_) => "landlock_abi",
            Self::Landlock(_) => "landlock",
            Self::Seccomp(_) => "seccomp",
            Self::UnsupportedArch => "architecture",
            Self::EmptyAllowlist => "allowlist",
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}: ", self.code(), self.step())?;
        match self {
            Self::NoNewPrivs(error)
            | Self::LandlockUnavailable(error)
            | Self::Landlock(error)
            | Self::Seccomp(error) => fmt::Display::fmt(error, f),
            Self::UnsupportedArch => f.write_str("unsupported native syscall architecture"),
            Self::EmptyAllowlist => f.write_str("empty syscall allowlist"),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoNewPrivs(error)
            | Self::LandlockUnavailable(error)
            | Self::Landlock(error)
            | Self::Seccomp(error) => Some(error),
            Self::UnsupportedArch | Self::EmptyAllowlist => None,
        }
    }
}

// Linux UAPI: include/uapi/linux/landlock.h and include/uapi/linux/audit.h.
// The original ruleset prefix is accepted by every Landlock ABI. No network
// rights or scopes are requested by this filesystem-only mechanism.
#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
const LANDLOCK_FS_ABI_1: u64 = (1 << 13) - 1; // EXECUTE through MAKE_SYM.
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_uint = 1;

/// Apply `no_new_privs`, Landlock, then synchronized seccomp, in that order.
///
/// Call this before spawning threads or running untrusted code. Landlock
/// applies only to the calling thread and its future children. Validation
/// happens before any restriction. A setup failure leaves earlier restrictions
/// in place, and the caller must exit. The allowlist must permit subsequent
/// runtime operations, including process exit and any required descriptor I/O.
pub fn enter_self(spec: &SelfSandbox<'_>) -> Result<SandboxApplied, SandboxError> {
    let mut filter = build_filter(spec)?;
    // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments and accesses no memory.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if result != 0 {
        return Err(SandboxError::NoNewPrivs(io::Error::last_os_error()));
    }
    let landlock_abi = apply_landlock()?;
    let program = libc::sock_fprog {
        // build_filter bounds the instruction count to the kernel's 4096 limit.
        len: filter.len() as libc::c_ushort,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: program and its initialized filter remain live throughout the
    // syscall. The kernel copies the filter and retains no userspace pointer.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &program as *const libc::sock_fprog,
        )
    };
    if result == -1 {
        return Err(SandboxError::Seccomp(io::Error::last_os_error()));
    }
    // TSYNC can return the positive tid of a thread it could not synchronize.
    if result != 0 {
        return Err(SandboxError::Seccomp(io::Error::other(format!(
            "seccomp could not synchronize thread {result}"
        ))));
    }
    Ok(SandboxApplied {
        landlock_abi,
        filter_len: filter.len(),
    })
}

fn filesystem_rights(abi: u32) -> u64 {
    let mut rights = LANDLOCK_FS_ABI_1;
    if abi >= 2 {
        rights |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        rights |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        rights |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }
    rights
}

fn apply_landlock() -> Result<u32, SandboxError> {
    // SAFETY: the VERSION query requires a null pointer and zero size. It
    // returns an ABI number without accessing userspace memory or creating an fd.
    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0_usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi == -1 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP) => SandboxError::LandlockUnavailable(error),
            _ => SandboxError::Landlock(error),
        });
    }
    if abi < 1 {
        return Err(SandboxError::LandlockUnavailable(io::Error::new(
            io::ErrorKind::Unsupported,
            "Landlock ABI is below 1",
        )));
    }
    let abi = abi as u32;
    let attr = LandlockRulesetAttr {
        handled_access_fs: filesystem_rights(abi),
    };
    // SAFETY: attr is an initialized C-layout UAPI prefix with its exact size.
    // The kernel copies it during the call and returns a new descriptor.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0_u32,
        )
    };
    if fd == -1 {
        return Err(SandboxError::Landlock(io::Error::last_os_error()));
    }
    // SAFETY: the successful syscall returned a fresh descriptor with no owner.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    // No rules grant access to any path.
    // SAFETY: ruleset holds a live ruleset fd; restrict_self takes only scalars.
    let result =
        unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32) };
    if result != 0 {
        return Err(SandboxError::Landlock(io::Error::last_os_error()));
    }
    drop(ruleset); // Close before seccomp can deny close.
    Ok(abi)
}

fn build_filter(spec: &SelfSandbox<'_>) -> Result<Vec<libc::sock_filter>, SandboxError> {
    if spec.allow.is_empty() {
        return Err(SandboxError::EmptyAllowlist);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        Err(SandboxError::UnsupportedArch)
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        // Linux classic BPF admits at most 4096 instructions in one program.
        let overhead = if cfg!(target_arch = "x86_64") { 7 } else { 5 }
            + if spec.clone_threads_only { 8 } else { 0 };
        if spec.allow.len() > (4096 - overhead) / 2 {
            return Err(SandboxError::Seccomp(io::Error::new(
                io::ErrorKind::InvalidInput,
                "syscall allowlist exceeds the BPF instruction limit",
            )));
        }
        let instruction = |code: u32, jt, jf, k| libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        };
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let ret = libc::BPF_RET | libc::BPF_K;
        let mut filter = Vec::with_capacity(overhead + 2 * spec.allow.len());
        filter.push(instruction(load, 0, 0, 4)); // seccomp_data.arch.
        filter.push(instruction(equal, 1, 0, AUDIT_ARCH_NATIVE));
        filter.push(instruction(ret, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
        filter.push(instruction(load, 0, 0, 0)); // seccomp_data.nr.
        #[cfg(target_arch = "x86_64")]
        {
            filter.push(instruction(
                libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
                0,
                1,
                0x4000_0000,
            ));
            filter.push(instruction(ret, 0, 0, libc::SECCOMP_RET_KILL_PROCESS));
        }
        if spec.clone_threads_only {
            let threads = (libc::CLONE_THREAD | libc::CLONE_VM) as u32;
            let and = libc::BPF_ALU | libc::BPF_AND | libc::BPF_K;
            // clone3 hides its flags in a struct: refuse it with ENOSYS so the
            // caller's libc falls back to clone, which the next rule can read.
            filter.push(instruction(equal, 0, 1, libc::SYS_clone3 as u32));
            filter.push(instruction(
                ret,
                0,
                0,
                libc::SECCOMP_RET_ERRNO | (libc::ENOSYS as u32 & libc::SECCOMP_RET_DATA),
            ));
            // clone: allow only CLONE_THREAD | CLONE_VM. The block returns in
            // both branches, so a non-clone syscall skips its five instructions
            // with nr still loaded for the allowlist below.
            filter.push(instruction(equal, 0, 5, libc::SYS_clone as u32));
            filter.push(instruction(load, 0, 0, 16)); // seccomp_data.args[0], low word.
            filter.push(instruction(and, 0, 0, threads));
            filter.push(instruction(equal, 0, 1, threads));
            filter.push(instruction(ret, 0, 0, libc::SECCOMP_RET_ALLOW));
            filter.push(instruction(ret, 0, 0, violation(spec.on_violation)));
        }
        for &number in spec.allow {
            let number = u32::try_from(number).map_err(|_| {
                SandboxError::Seccomp(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "syscall number does not fit seccomp_data.nr",
                ))
            })?;
            // Each comparison skips its adjacent ALLOW on mismatch. This
            // avoids the eight-bit jump limit for large caller allowlists.
            filter.push(instruction(equal, 0, 1, number));
            filter.push(instruction(ret, 0, 0, libc::SECCOMP_RET_ALLOW));
        }
        filter.push(instruction(ret, 0, 0, violation(spec.on_violation)));
        Ok(filter)
    }
}

/// The seccomp return value for a syscall outside the policy.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn violation(on_violation: OnViolation) -> u32 {
    match on_violation {
        OnViolation::Kill => libc::SECCOMP_RET_KILL_PROCESS,
        OnViolation::Errno(error) => {
            libc::SECCOMP_RET_ERRNO | (error as u32 & libc::SECCOMP_RET_DATA)
        }
    }
}

/// The two sandbox settings that Linux exposes in a process's status file.
#[derive(Debug, Eq, PartialEq)]
pub struct SandboxStatus {
    pub no_new_privs: bool,
    pub seccomp_mode: u8,
}

/// Read status while checking the pidfd identity before and after the read.
///
/// A reaped process or a process outside the reader's pid namespace returns
/// `NotFound`. Landlock state is not exposed by `/proc` and is not reported.
pub fn status(handle: &crate::process_handle::ProcessHandle) -> io::Result<SandboxStatus> {
    let fdinfo = format!("/proc/self/fdinfo/{}", handle.fd().as_raw_fd());
    let pid = fdinfo_pid(&fs::read_to_string(&fdinfo)?)?;
    let contents = fs::read_to_string(format!("/proc/{pid}/status"));
    let after = fdinfo_pid(&fs::read_to_string(&fdinfo)?)?;
    if after != pid {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pidfd identity changed during the status read",
        ));
    }
    parse_status(&contents?)
}

fn fdinfo_pid(contents: &str) -> io::Result<u32> {
    match crate::peer_process::parse_fdinfo_pid(contents) {
        Some(pid) if pid > 0 && pid <= i64::from(u32::MAX) => Ok(pid as u32),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            "pidfd process is reaped or outside this pid namespace",
        )),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pidfd fdinfo has no valid Pid field",
        )),
    }
}

fn parse_status(contents: &str) -> io::Result<SandboxStatus> {
    let field = |name: &str| {
        contents
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.trim().parse::<u8>().ok())
    };
    let no_new_privs = match field("NoNewPrivs:") {
        Some(0) => false,
        Some(1) => true,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "process status has no valid NoNewPrivs field",
            ));
        }
    };
    let seccomp_mode = field("Seccomp:").ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "process status has no valid Seccomp field",
        )
    })?;
    Ok(SandboxStatus {
        no_new_privs,
        seccomp_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ChildCommandExt;
    use crate::process_handle::ProcessHandle;
    use std::io::{BufRead, Read, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, ExitStatus, Stdio};
    use std::sync::mpsc::{self, Receiver};
    use std::time::{Duration, Instant};

    const CHILD_ROLE: &str = "HV_SYS_SANDBOX_CHILD_ROLE";
    const CHILD_TEST: &str = "sandbox::tests::sandbox_child";
    const SUCCESS: i32 = 42;
    const SKIPPED: i32 = 77;
    const TIMEOUT: Duration = Duration::from_secs(60);

    // A guard also kills and reaps on assertion failure or a protocol timeout.
    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    struct RunningChild {
        child: ChildGuard,
        lines: Receiver<String>,
        reader: Option<std::thread::JoinHandle<()>>,
    }

    impl RunningChild {
        fn spawn(role: &str) -> Self {
            let mut child = ChildGuard(
                crate::command::child_command(
                    std::env::current_exe().expect("current test binary"),
                )
                .args(["--exact", CHILD_TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD_ROLE, role)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .create_new_session()
                .die_with_parent()
                .spawn()
                .expect("spawn sandbox child"),
            );
            let stderr = child.0.stderr.take().expect("child diagnostics pipe");
            let (send, lines) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                for line in io::BufReader::new(stderr).lines() {
                    let line = line.expect("read child diagnostics");
                    if send.send(line).is_err() {
                        break;
                    }
                }
            });
            Self {
                child,
                lines,
                reader: Some(reader),
            }
        }

        fn ready(&self) {
            let deadline = Instant::now() + TIMEOUT;
            loop {
                let line = self
                    .lines
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .expect("sandbox child did not become ready");
                println!("{line}");
                if line == "ready: sandbox applied" {
                    return;
                }
            }
        }

        fn release(&mut self) {
            self.child
                .0
                .stdin
                .take()
                .expect("child input pipe")
                .write_all(b"x")
                .expect("release child");
        }

        fn finish(&mut self) -> (ExitStatus, Vec<String>) {
            let deadline = Instant::now() + TIMEOUT;
            let status = loop {
                if let Some(status) = self.child.0.try_wait().expect("wait for child") {
                    break status;
                }
                assert!(Instant::now() < deadline, "sandbox child did not exit");
                // This sleep only bounds the wait for child termination.
                std::thread::sleep(Duration::from_millis(10));
            };
            self.reader
                .take()
                .expect("diagnostic reader")
                .join()
                .expect("join reader");
            let lines: Vec<_> = self.lines.try_iter().collect();
            for line in &lines {
                println!("{line}");
            }
            (status, lines)
        }
    }

    #[test]
    fn errno_denies_socket_and_openat() {
        let mut child = RunningChild::spawn("errno");
        let (status, _) = child.finish();
        assert_eq!(status.code(), Some(SUCCESS));
    }

    #[test]
    fn landlock_denies_openat() {
        let mut child = RunningChild::spawn("landlock");
        let (status, lines) = child.finish();
        if status.code() == Some(SKIPPED) {
            assert!(lines.iter().any(|line| {
                line.starts_with("skipped: landlock unavailable (") && line.ends_with(')')
            }));
        } else {
            assert_eq!(status.code(), Some(SUCCESS));
            assert!(lines.iter().any(|line| line == "ran: landlock EACCES"));
        }
    }

    #[test]
    fn status_observes_blocked_child() {
        let mut child = RunningChild::spawn("status");
        child.ready();
        let handle = ProcessHandle::open(child.child.0.id()).expect("pin child");
        assert_eq!(
            status(&handle).expect("read sandbox status"),
            SandboxStatus {
                no_new_privs: true,
                seccomp_mode: 2,
            }
        );
        child.release();
        let (exit, _) = child.finish();
        assert_eq!(exit.code(), Some(SUCCESS));
        assert_eq!(
            status(&handle)
                .expect_err("reaped process has no status")
                .kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn clone_threads_only_allows_threads_and_refuses_fork() {
        let mut child = RunningChild::spawn("threads");
        let (status, lines) = child.finish();
        assert_eq!(status.code(), Some(SUCCESS), "{lines:?}");
        assert!(lines
            .iter()
            .any(|line| line == "ran: threads allowed, fork refused, clone3 ENOSYS"));
    }

    #[test]
    fn the_clone_block_comes_before_the_allowlist() {
        let plain = build_filter(&SelfSandbox {
            allow: &[libc::SYS_write],
            on_violation: OnViolation::Kill,
            clone_threads_only: false,
        })
        .unwrap();
        let threads = build_filter(&SelfSandbox {
            allow: &[libc::SYS_write],
            on_violation: OnViolation::Kill,
            clone_threads_only: true,
        })
        .unwrap();
        assert_eq!(threads.len(), plain.len() + 8);
        let start = if cfg!(target_arch = "x86_64") { 6 } else { 4 };
        assert_eq!(threads[start].k, libc::SYS_clone3 as u32);
        assert_eq!(
            threads[start + 1].k,
            libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32
        );
        assert_eq!(threads[start + 2].k, libc::SYS_clone as u32);
        assert_eq!(threads[start + 2].jf, 5);
        assert_eq!(threads[start + 3].k, 16);
        assert_eq!(
            threads[start + 5].k,
            (libc::CLONE_THREAD | libc::CLONE_VM) as u32
        );
        assert_eq!(threads[start + 6].k, libc::SECCOMP_RET_ALLOW);
        assert_eq!(threads[start + 7].k, libc::SECCOMP_RET_KILL_PROCESS);
        assert_eq!(threads[start + 8].k, libc::SYS_write as u32);
    }

    #[test]
    fn kill_violation_signals_sigsys() {
        let mut child = RunningChild::spawn("kill");
        // Verify setup succeeded before interpreting any terminating signal.
        child.ready();
        child.release();
        let (status, _) = child.finish();
        assert_eq!(status.signal(), Some(libc::SIGSYS));
    }

    // libtest starts a test thread before this entry point. Only that thread
    // performs filesystem probes, and it exits the process without returning
    // to libtest. This fixture does not qualify the host's first-main wiring.
    #[test]
    fn sandbox_child() {
        let role = match std::env::var(CHILD_ROLE) {
            Ok(role) => role,
            Err(_) => return,
        };
        assert!(matches!(
            role.as_str(),
            "errno" | "landlock" | "status" | "kill" | "threads"
        ));
        if role == "errno" || role == "landlock" {
            drop(fs::File::open("/etc/hostname").expect("hostname readable before sandbox"));
        }
        let no_core = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: no_core is a live, initialized rlimit. The call reads it and
        // changes only this disposable child's core dump limit.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_CORE, &no_core) }, 0);
        // These cover descriptor I/O, allocation, signal cleanup, and exit.
        // Exit uses std::process::exit, so no libtest teardown needs authority.
        let mut named_allow = vec![
            ("write", libc::SYS_write),
            ("exit_group", libc::SYS_exit_group),
            ("exit", libc::SYS_exit),
            ("rt_sigreturn", libc::SYS_rt_sigreturn),
            ("sigaltstack", libc::SYS_sigaltstack),
            ("munmap", libc::SYS_munmap),
            ("brk", libc::SYS_brk),
            ("mmap", libc::SYS_mmap),
            ("futex", libc::SYS_futex),
            ("close", libc::SYS_close),
            ("read", libc::SYS_read),
            ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
            ("mprotect", libc::SYS_mprotect),
            ("madvise", libc::SYS_madvise),
        ];
        if role == "landlock" {
            named_allow.push(("openat", libc::SYS_openat));
        }
        if role == "threads" {
            // What a std thread needs beyond the base set; clone itself comes
            // from clone_threads_only, never from this list.
            named_allow.extend([
                ("set_robust_list", libc::SYS_set_robust_list),
                ("rseq", libc::SYS_rseq),
                ("sched_getaffinity", libc::SYS_sched_getaffinity),
                ("gettid", libc::SYS_gettid),
                ("getpid", libc::SYS_getpid),
                ("prctl", libc::SYS_prctl),
            ]);
        }
        eprintln!("allowlist: {named_allow:?}");
        let allow: Vec<_> = named_allow.iter().map(|(_, number)| *number).collect();
        let on_violation = if role == "kill" {
            OnViolation::Kill
        } else {
            OnViolation::Errno(libc::EPERM)
        };
        match enter_self(&SelfSandbox {
            allow: &allow,
            on_violation,
            clone_threads_only: role == "threads",
        }) {
            Ok(applied) => {
                eprintln!(
                    "applied: ABI {}, filter {}",
                    applied.landlock_abi, applied.filter_len
                );
            }
            Err(SandboxError::LandlockUnavailable(error)) if role == "landlock" => {
                eprintln!("skipped: landlock unavailable ({error})");
                std::process::exit(SKIPPED);
            }
            Err(error) => {
                eprintln!("failed: {error}");
                std::process::exit(1);
            }
        }
        if role == "status" || role == "kill" {
            eprintln!("ready: sandbox applied");
            let mut byte = [0_u8];
            io::stdin().read_exact(&mut byte).expect("parent release");
            assert_eq!(byte, *b"x");
        }
        match role.as_str() {
            "errno" => {
                // SAFETY: socket receives only scalar arguments and no pointer.
                let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                assert_eq!(fd, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
                assert_open_denied(libc::EPERM);
            }
            "landlock" => {
                assert_open_denied(libc::EACCES);
                eprintln!("ran: landlock EACCES");
            }
            "kill" => {
                // SAFETY: socket receives only scalar arguments. The installed
                // filter must terminate this disposable process at this call.
                unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                std::process::exit(1);
            }
            "threads" => {
                let joined = std::thread::spawn(|| 7_u8).join();
                assert_eq!(
                    joined.ok(),
                    Some(7),
                    "a thread runs under clone_threads_only"
                );
                // SAFETY: fork takes no arguments; the filter refuses it before
                // the kernel creates a process, so no child exists to manage.
                let pid = unsafe { libc::fork() };
                assert_eq!(pid, -1, "fork must be refused");
                let errno = io::Error::last_os_error().raw_os_error();
                assert!(
                    errno == Some(libc::EPERM) || errno == Some(libc::ENOSYS),
                    "fork refused with {errno:?}"
                );
                // SAFETY: clone3 with a null struct and zero size; the filter
                // answers ENOSYS before the kernel reads anything.
                let rc =
                    unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<u8>(), 0_usize) };
                assert_eq!(rc, -1);
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(libc::ENOSYS)
                );
                eprintln!("ran: threads allowed, fork refused, clone3 ENOSYS");
            }
            "status" => {}
            _ => unreachable!("role validated before sandbox entry"),
        }
        std::process::exit(SUCCESS);
    }

    fn assert_open_denied(expected_errno: i32) {
        // SAFETY: the path is a static NUL-terminated string. O_RDONLY needs
        // no mode argument, and openat retains no pointer after the call.
        let fd = unsafe { libc::openat(libc::AT_FDCWD, c"/etc/hostname".as_ptr(), libc::O_RDONLY) };
        assert_eq!(fd, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(expected_errno)
        );
    }

    #[test]
    fn empty_allowlist_refuses_before_restricting_the_runner() {
        assert!(matches!(
            enter_self(&SelfSandbox {
                allow: &[],
                on_violation: OnViolation::Kill,
                clone_threads_only: false,
            }),
            Err(SandboxError::EmptyAllowlist)
        ));
    }

    #[test]
    fn every_error_has_the_refusal_code_and_step() {
        let error = || io::Error::from_raw_os_error(libc::EPERM);
        let cases = [
            (SandboxError::NoNewPrivs(error()), "no_new_privs"),
            (SandboxError::LandlockUnavailable(error()), "landlock_abi"),
            (SandboxError::Landlock(error()), "landlock"),
            (SandboxError::Seccomp(error()), "seccomp"),
            (SandboxError::UnsupportedArch, "architecture"),
            (SandboxError::EmptyAllowlist, "allowlist"),
        ];
        for (error, step) in cases {
            assert_eq!(error.code(), "sandbox_unavailable");
            assert_eq!(error.step(), step);
            assert!(error
                .to_string()
                .starts_with(&format!("sandbox_unavailable: {step}: ")));
            assert_eq!(
                std::error::Error::source(&error).is_some(),
                matches!(
                    error,
                    SandboxError::NoNewPrivs(_)
                        | SandboxError::LandlockUnavailable(_)
                        | SandboxError::Landlock(_)
                        | SandboxError::Seccomp(_)
                )
            );
        }
    }

    #[test]
    fn filesystem_rights_follow_the_reported_abi() {
        assert_eq!(filesystem_rights(1), 0x1fff);
        assert_eq!(filesystem_rights(2), 0x3fff);
        assert_eq!(filesystem_rights(3), 0x7fff);
        assert_eq!(filesystem_rights(4), 0x7fff);
        assert_eq!(filesystem_rights(5), 0xffff);
        assert_eq!(filesystem_rights(u32::MAX), 0xffff);
    }

    #[test]
    fn status_parsing_refuses_missing_or_invalid_fields() {
        assert_eq!(
            parse_status("NoNewPrivs:\t1\nSeccomp:\t2\n").unwrap(),
            SandboxStatus {
                no_new_privs: true,
                seccomp_mode: 2,
            }
        );
        for contents in [
            "",
            "NoNewPrivs: 1",
            "Seccomp: 2",
            "NoNewPrivs: 2\nSeccomp: 2",
            "NoNewPrivs: 1\nSeccomp: bad",
        ] {
            assert_eq!(
                parse_status(contents).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        for contents in ["Pid: -1", "Pid: 0"] {
            assert_eq!(
                fdinfo_pid(contents).unwrap_err().kind(),
                io::ErrorKind::NotFound
            );
        }
        assert_eq!(fdinfo_pid("Pid: 123").unwrap(), 123);
        assert_eq!(
            fdinfo_pid("Pid: bad").unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn three_entry_filter_has_bounded_jumps_and_the_default_action() {
        let filter = build_filter(&SelfSandbox {
            allow: &[libc::SYS_write, libc::SYS_exit, libc::SYS_exit_group],
            on_violation: OnViolation::Errno(libc::EPERM),
            clone_threads_only: false,
        })
        .unwrap();
        assert_eq!(
            filter.len(),
            if cfg!(target_arch = "x86_64") { 13 } else { 11 }
        );
        let default = filter.last().unwrap();
        assert_eq!(u32::from(default.code), libc::BPF_RET | libc::BPF_K);
        assert_eq!(default.k, libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
        assert!(filter
            .iter()
            .all(|instruction| instruction.jt <= 1 && instruction.jf <= 1));
        assert_eq!(
            evaluate(&filter, AUDIT_ARCH_NATIVE, libc::SYS_write as u32),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&filter, AUDIT_ARCH_NATIVE, libc::SYS_exit as u32),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&filter, AUDIT_ARCH_NATIVE, libc::SYS_exit_group as u32),
            libc::SECCOMP_RET_ALLOW
        );
        assert_eq!(
            evaluate(&filter, AUDIT_ARCH_NATIVE, libc::SYS_socket as u32),
            default.k
        );
        assert_eq!(
            evaluate(&filter, AUDIT_ARCH_NATIVE ^ 1, libc::SYS_write as u32),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            evaluate(
                &filter,
                AUDIT_ARCH_NATIVE,
                libc::SYS_write as u32 | 0x4000_0000
            ),
            libc::SECCOMP_RET_KILL_PROCESS
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn evaluate(filter: &[libc::sock_filter], arch: u32, nr: u32) -> u32 {
        let mut accumulator = 0;
        let mut pc = 0;
        loop {
            let instruction = &filter[pc];
            match u32::from(instruction.code) & 0x07 {
                libc::BPF_LD => {
                    accumulator = match instruction.k {
                        0 => nr,
                        4 => arch,
                        _ => panic!("unexpected data offset"),
                    }
                }
                libc::BPF_JMP => {
                    let matches = match u32::from(instruction.code) & 0xf0 {
                        libc::BPF_JEQ => accumulator == instruction.k,
                        libc::BPF_JSET => accumulator & instruction.k != 0,
                        _ => panic!("unexpected jump operation"),
                    };
                    pc += usize::from(if matches {
                        instruction.jt
                    } else {
                        instruction.jf
                    });
                }
                libc::BPF_RET => return instruction.k,
                _ => panic!("unexpected BPF class"),
            }
            pc += 1;
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn filter_refuses_oversize_and_invalid_numbers_and_masks_errno() {
        for allow in [&[-1][..], &vec![libc::SYS_write; 4096][..]] {
            assert!(matches!(
                build_filter(&SelfSandbox {
                    allow,
                    on_violation: OnViolation::Kill,
                    clone_threads_only: false,
                }),
                Err(SandboxError::Seccomp(_))
            ));
        }
        for action in [OnViolation::Kill, OnViolation::Errno(-1)] {
            let filter = build_filter(&SelfSandbox {
                allow: &[libc::SYS_write],
                on_violation: action,
                clone_threads_only: false,
            })
            .unwrap();
            let expected = match action {
                OnViolation::Kill => libc::SECCOMP_RET_KILL_PROCESS,
                OnViolation::Errno(_) => libc::SECCOMP_RET_ERRNO | libc::SECCOMP_RET_DATA,
            };
            assert_eq!(
                evaluate(&filter, AUDIT_ARCH_NATIVE, libc::SYS_socket as u32),
                expected
            );
        }
    }
}
