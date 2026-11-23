//! Kernel-bound process handles for exit observation and signals on Linux.
//! Handles signal one incarnation with SIGKILL, SIGTERM or SIGCONT, wait for exit
//! until caller deadlines, and read its start time and whether a signal stopped
//! it; callers choose grace and escalation.
//! No numeric pid sampled from a file is used as a signal target.

use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Instant;

/// The result of waiting for a process incarnation to exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitWait {
    /// The kernel saw the exit. The process may still be an unreaped zombie.
    Exited,
    /// The deadline passed without an observed exit.
    DeadlinePassed,
}

/// A pidfd. Signals and exit observations refer to this process incarnation,
/// even if its numeric pid is later reused.
#[derive(Debug)]
pub struct ProcessHandle {
    fd: OwnedFd,
}

impl ProcessHandle {
    /// Adopt a kernel-bound handle obtained elsewhere, such as the peer handle
    /// of a local socket (`peer_process::peer_pidfd`). The handle already names
    /// one process incarnation; nothing is read from a numeric pid.
    pub fn from_pidfd(fd: OwnedFd) -> Self {
        Self { fd }
    }

    /// Pin the process currently named by `pid`. ESRCH means it is gone.
    ///
    /// A pidfd opened from a numeric pid is never peer identity (L24 A06): it
    /// is only a handle on a child we own or on a pid we already hold through
    /// another kernel-bound relationship. Peer admission uses `SO_PEERPIDFD`.
    pub fn open(pid: u32) -> io::Result<Self> {
        Ok(Self {
            fd: open_pidfd(pid)?,
        })
    }

    /// Bind a recorded `(pid, starttime)` birth to a handle without a race.
    /// A pid alone is never identity. Gone or different incarnations return `None`.
    pub fn open_birth(pid: u32, start_ticks: u64) -> io::Result<Option<Self>> {
        let handle = match Self::open(pid) {
            Ok(handle) => handle,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(None),
            Err(error) => return Err(error),
        };
        match handle.start_ticks() {
            Ok(ticks) if ticks == start_ticks => Ok(Some(handle)),
            Ok(_) => Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read this incarnation's start time in clock ticks since boot (stat field 22).
    /// Recheck the pidfd after reading stat so a reused pid cannot lend its metadata.
    pub fn start_ticks(&self) -> io::Result<u64> {
        let pid = self.fdinfo_pid()?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let ticks = parse_start_ticks(&stat).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "unreadable /proc/<pid>/stat")
        })?;
        if self.fdinfo_pid()? != pid {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the pidfd's pid changed while reading its start time",
            ));
        }
        Ok(ticks)
    }

    /// Read the numeric pid currently named by this kernel-bound handle.
    pub fn pid(&self) -> io::Result<u32> {
        self.fdinfo_pid()
    }

    /// This incarnation's start as Unix time in milliseconds: the boot time
    /// (`btime` in `/proc/stat`, whole seconds) plus its start ticks at the
    /// kernel's clock rate. A record written by the process itself compares
    /// against it to within about a second; a record older than this start
    /// names an earlier process that had the same pid.
    pub fn start_unix_ms(&self) -> io::Result<u64> {
        let ticks = self.start_ticks()?;
        let hz = clock_ticks_per_second()?;
        let boot = fs::read_to_string("/proc/stat")?;
        let btime = parse_btime(&boot).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "no btime line in /proc/stat")
        })?;
        Ok(btime
            .saturating_mul(1_000)
            .saturating_add(ticks.saturating_mul(1_000) / hz))
    }

    fn fdinfo_pid(&self) -> io::Result<u32> {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", self.fd.as_raw_fd()))?;
        match crate::peer_process::parse_fdinfo_pid(&info) {
            Some(0) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the pidfd's process lives in another pid namespace (Pid: 0)",
            )),
            Some(-1) => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the pidfd's process was reaped (Pid: -1)",
            )),
            Some(pid) if pid > 0 => u32::try_from(pid)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pid out of range")),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the descriptor has no valid pidfd Pid field",
            )),
        }
    }

    /// Transfer the owned pidfd to another hv-sys primitive in this crate.
    pub(crate) fn into_owned_fd(self) -> OwnedFd {
        self.fd
    }

    /// Borrow the pidfd for an identity-checked observation in this crate.
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Whether the kernel has witnessed this incarnation's exit.
    pub fn has_exited(&self) -> io::Result<bool> {
        let mut descriptor = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one initialized descriptor and never waits.
        let result = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(descriptor.revents & (libc::POLLIN | libc::POLLHUP) != 0)
    }

    /// Wait for this incarnation's exit until the caller's deadline.
    /// POLLIN means the kernel saw the exit, including a zombie, not that anyone reaped it.
    /// Even a past deadline checks for exit once. This never signals the process.
    pub fn wait_exit(&self, deadline: Instant) -> io::Result<ExitWait> {
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let millis = remaining.as_nanos().div_ceil(1_000_000);
            let timeout = millis.min(i32::MAX as u128) as i32;
            let mut descriptor = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: poll borrows one initialized, writable descriptor for this
            // call; the owned pidfd stays open and the timeout is nonnegative.
            let result = unsafe { libc::poll(&mut descriptor, 1, timeout) };
            if result == -1 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if descriptor.revents & (libc::POLLIN | libc::POLLHUP) != 0 {
                return Ok(ExitWait::Exited);
            }
            if descriptor.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(io::Error::other("poll reported an invalid or failed pidfd"));
            }
            if result == 0 && Instant::now() >= deadline {
                return Ok(ExitWait::DeadlinePassed);
            }
        }
    }

    /// Send SIGKILL to this incarnation. ESRCH is an already-ended process.
    pub fn kill(&self) -> io::Result<()> {
        self.signal(libc::SIGKILL)
    }

    /// Send SIGTERM to this incarnation. ESRCH is an already-ended process.
    /// The caller decides grace periods and escalation.
    pub fn terminate(&self) -> io::Result<()> {
        self.signal(libc::SIGTERM)
    }

    /// Send SIGCONT to this incarnation: a process a stop signal stopped
    /// runs again and acts on whatever it was sent while it was stopped. A
    /// process that runs is not changed by it. ESRCH is an already-ended
    /// process.
    pub fn resume(&self) -> io::Result<()> {
        self.signal(libc::SIGCONT)
    }

    /// Whether the kernel shows this incarnation stopped by a signal: the
    /// state letter of its `/proc/<pid>/stat` is `T`. A process a debugger
    /// holds at a stop of its own (`t`) is not one. The pidfd is rechecked
    /// after the read, as for the start time, so a reused pid cannot lend
    /// its letter.
    pub fn stopped_by_signal(&self) -> io::Result<bool> {
        let pid = self.fdinfo_pid()?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
        // The command name is in parentheses and may hold spaces and
        // parentheses; the state letter is the first field after the last.
        let stopped = stat
            .rsplit_once(')')
            .and_then(|(_, after)| after.split_whitespace().next())
            == Some("T");
        if self.fdinfo_pid()? != pid {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the pidfd's pid changed while reading its state",
            ));
        }
        Ok(stopped)
    }

    fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        // SAFETY: pidfd_send_signal acts on the held kernel handle and the
        // null siginfo pointer selects the ordinary signal form.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }
}

/// Parse stat field 22 after the command name's last closing parenthesis.
/// The kernel's clock ticks per second, the unit of stat's `starttime`.
fn clock_ticks_per_second() -> io::Result<u64> {
    // SAFETY: sysconf reads a configuration value; it takes no pointers.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(hz)
        .ok()
        .filter(|hz| *hz > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "no clock tick rate"))
}

/// The boot time, in seconds since the Unix epoch, from `/proc/stat`.
fn parse_btime(stat: &str) -> Option<u64> {
    stat.lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()
}

pub(crate) fn parse_start_ticks(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // The remaining fields start at state (3); starttime is field 22.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The one raw `pidfd_open(2)` implementation in hv-sys. A numeric pid is
/// useful for custody of a process we already own; it never establishes peer
/// identity (L24 A06).
fn open_pidfd(pid: u32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes integers and returns a new owned fd.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall returned a new descriptor that nothing
    // else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Pin the live members of a session. The caller owns the session's custody
/// and decides what to do with its members. A pidfd is opened before reading
/// membership, then checked for exit after the read, so a reused numeric pid
/// cannot attach another process's metadata to a live handle.
pub fn session_members(session: u32) -> io::Result<Vec<ProcessHandle>> {
    if session <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid session",
        ));
    }
    let mut members = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let handle = match ProcessHandle::open(pid) {
            Ok(handle) => handle,
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => continue,
            Err(error) => return Err(error),
        };
        let stat = match fs::read_to_string(entry.path().join("stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        let member_session = stat.rsplit_once(')').and_then(|(_, fields)| {
            // Fields start at state (3); session is field 6.
            fields.split_whitespace().nth(3)?.parse::<u32>().ok()
        });
        if member_session == Some(session) && !handle.has_exited()? {
            members.push(handle);
        }
    }
    Ok(members)
}

/// Whether the process that a record names by its pid and its start (Unix
/// ms, written by the process after it started) still runs. Ended answers
/// `false`: no process has the pid (`ESRCH`), the kernel saw it exit (an
/// unreaped zombie included), or the pid now names a process that started
/// more than a second after the record, which is a reused pid. The pidfd
/// pins the process compared, so a pid reused after the comparison cannot
/// be read as this one. Nothing is signalled.
///
/// # Errors
///
/// A pid that can't be opened for another reason, or a process whose exit
/// or start can't be read: the answer is not known, never `false`.
pub fn recorded_process_runs(pid: u32, started_at_ms: u64) -> io::Result<bool> {
    let handle = match ProcessHandle::open(pid) {
        Ok(handle) => handle,
        Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
        Err(error) => return Err(error),
    };
    if handle.has_exited()? {
        return Ok(false);
    }
    let started = match handle.start_unix_ms() {
        Ok(started) => started,
        // Reaped between the open and the read.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    // `btime` is whole seconds: a start within a second after the record's
    // is the record's own process.
    Ok(started <= started_at_ms.saturating_add(1_000))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ChildCommandExt;
    use std::os::unix::process::ExitStatusExt;
    use std::time::{Duration, Instant};

    struct ChildGuard(std::process::Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A recorded process reads running while it lives with its own start;
    /// a record older than the process behind its pid (a reused pid), an
    /// exited child (unreaped, then reaped) and a pid no process has read
    /// not running. Nothing is signalled by the reading.
    #[test]
    fn a_recorded_process_runs_only_while_its_own_incarnation_lives() {
        let mut owned = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("owned"),
        );
        let pid = owned.0.id();
        let start = ProcessHandle::open(pid)
            .expect("pin owned")
            .start_unix_ms()
            .expect("its start");
        assert!(
            recorded_process_runs(pid, start).expect("an answer"),
            "OBSERVED a live process with its own start read as ended"
        );
        assert!(
            !recorded_process_runs(pid, start.saturating_sub(60_000)).expect("an answer"),
            "OBSERVED a record older than the process behind its pid read as running"
        );
        owned.0.kill().expect("kill");
        let deadline = Instant::now() + Duration::from_secs(10);
        while recorded_process_runs(pid, start).expect("an answer") {
            assert!(
                Instant::now() < deadline,
                "OBSERVED an exited, unreaped child read as running"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        owned.0.wait().expect("reap");
        assert!(
            !recorded_process_runs(pid, start).expect("an answer"),
            "OBSERVED a reaped child read as running"
        );
    }

    /// A process a stop signal stopped is read as stopped through its
    /// handle, does not act on a terminate signal while it is stopped, and
    /// acts on it once the handle resumes it. A process that runs is not
    /// read as stopped.
    #[test]
    fn resume_lets_a_stopped_incarnation_act_on_a_pending_terminate() {
        let mut owned = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("owned"),
        );
        let handle = ProcessHandle::open(owned.0.id()).expect("pin owned");
        assert!(
            !handle.stopped_by_signal().expect("its state"),
            "a running process read as stopped"
        );
        let stop = crate::command::child_command("kill")
            .arg("-STOP")
            .arg(owned.0.id().to_string())
            .status()
            .expect("kill runs");
        assert!(stop.success(), "{stop}");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !handle.stopped_by_signal().expect("its state") {
            assert!(Instant::now() < deadline, "the process did not stop");
            std::thread::sleep(Duration::from_millis(10));
        }
        handle.terminate().expect("send SIGTERM");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_millis(200))
                .expect("wait"),
            ExitWait::DeadlinePassed,
            "a stopped process acted on a terminate signal before it was continued"
        );
        handle.resume().expect("send SIGCONT");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_secs(30))
                .expect("observe exit"),
            ExitWait::Exited
        );
        assert_eq!(
            owned.0.wait().expect("reap owned").signal(),
            Some(libc::SIGTERM)
        );
    }

    #[test]
    fn terminate_signals_only_the_pinned_incarnation() {
        let mut owned = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("owned"),
        );
        let mut control = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("control"),
        );
        let handle = ProcessHandle::open(owned.0.id()).expect("pin owned");
        handle.terminate().expect("send SIGTERM");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_secs(30))
                .expect("observe exit"),
            ExitWait::Exited
        );
        assert_eq!(
            owned.0.wait().expect("reap owned").signal(),
            Some(libc::SIGTERM)
        );
        handle.terminate().expect("SIGTERM after reap succeeds");
        assert!(control.0.try_wait().expect("control wait").is_none());
    }

    #[test]
    fn wait_exit_respects_deadlines_and_observes_zombies() {
        let mut child = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("child"),
        );
        let handle = ProcessHandle::open(child.0.id()).expect("pin child");
        let started = Instant::now();
        let interval = Duration::from_millis(50);
        assert_eq!(
            handle.wait_exit(started + interval).expect("deadline wait"),
            ExitWait::DeadlinePassed
        );
        assert!(started.elapsed() >= interval);
        let past = started - Duration::from_millis(1);
        assert_eq!(
            handle.wait_exit(past).expect("past live wait"),
            ExitWait::DeadlinePassed
        );
        handle.kill().expect("kill child");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_secs(30))
                .expect("observe exit"),
            ExitWait::Exited
        );
        assert_eq!(
            handle.wait_exit(past).expect("past zombie wait"),
            ExitWait::Exited
        );
        child.0.wait().expect("reap child");
    }

    #[test]
    fn ignored_sigterm_is_not_escalated() {
        let mut child = ChildGuard(
            crate::command::child_command("sh")
                .args(["-c", "trap \"\" TERM; while :; do sleep 1; done"])
                .spawn()
                .expect("shell"),
        );
        let handle = ProcessHandle::open(child.0.id()).expect("pin shell");
        // Wait for the shell to install its trap before sending SIGTERM.
        let ready_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let status =
                fs::read_to_string(format!("/proc/{}/status", child.0.id())).expect("shell status");
            let ignored = status
                .lines()
                .find_map(|line| {
                    line.strip_prefix("SigIgn:")
                        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
                })
                .expect("ignored signal mask");
            if ignored & (1_u64 << (libc::SIGTERM - 1)) != 0 {
                break;
            }
            assert!(
                Instant::now() < ready_deadline,
                "shell did not ignore SIGTERM"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        handle.terminate().expect("send ignored SIGTERM");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_millis(300))
                .expect("deadline wait"),
            ExitWait::DeadlinePassed
        );
        assert!(child.0.try_wait().expect("shell wait").is_none());
        handle.kill().expect("caller sends SIGKILL");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_secs(30))
                .expect("observe exit"),
            ExitWait::Exited
        );
        assert_eq!(
            child.0.wait().expect("reap shell").signal(),
            Some(libc::SIGKILL)
        );
    }

    #[test]
    fn this_process_started_before_now_on_the_unix_clock() {
        assert_eq!(
            parse_btime("cpu  1 2 3\nbtime 1794600000\nprocesses 9\n"),
            Some(1_794_600_000)
        );
        assert_eq!(parse_btime("cpu  1 2 3\n"), None);
        let handle = ProcessHandle::open(std::process::id()).expect("own pidfd");
        let started = handle.start_unix_ms().expect("start time");
        let now = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after the epoch")
                .as_millis(),
        )
        .expect("ms fit u64");
        // btime is whole seconds: allow one second either way.
        assert!(started <= now + 1_000, "{started} > {now}");
        assert!(started + 86_400_000 > now, "a test process started today");
    }

    #[test]
    fn start_ticks_and_open_birth_bind_the_recorded_incarnation() {
        let mut child = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .spawn()
                .expect("child"),
        );
        let pid = child.0.id();
        let handle = ProcessHandle::open(pid).expect("pin child");
        let ticks = handle.start_ticks().expect("start ticks");
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("child stat");
        assert_eq!(Some(ticks), parse_start_ticks(&stat));
        assert!(ProcessHandle::open_birth(pid, ticks)
            .expect("matching birth")
            .is_some());
        assert!(ProcessHandle::open_birth(pid, ticks + 1)
            .expect("different birth")
            .is_none());
        handle.kill().expect("kill child");
        assert_eq!(
            handle
                .wait_exit(Instant::now() + Duration::from_secs(30))
                .expect("observe exit"),
            ExitWait::Exited
        );
        child.0.wait().expect("reap child");
        let error = handle.start_ticks().expect_err("reaped start ticks");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("reaped"));
        assert!(ProcessHandle::open_birth(pid, ticks)
            .expect("reaped birth")
            .is_none());
    }

    #[test]
    fn start_ticks_parser_handles_command_parentheses_and_truncation() {
        let stat =
            "4242 (a name ) (with spaces) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 \
                    1 0 987654 1000 10 18446744073709551615";
        assert_eq!(parse_start_ticks(stat), Some(987_654));
        assert_eq!(parse_start_ticks("4242 (a name ) (with spaces) S 1"), None);
        assert_eq!(parse_start_ticks("no parenthesis"), None);
    }

    #[test]
    fn session_members_are_pinned_and_signals_leave_other_sessions_alone() {
        let mut owned = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .create_new_session()
                .spawn()
                .expect("owned"),
        );
        let mut control = ChildGuard(
            crate::command::child_command("sleep")
                .arg("300")
                .create_new_session()
                .spawn()
                .expect("control"),
        );
        let handles = session_members(owned.0.id()).expect("pin session members");
        assert_eq!(handles.len(), 1);
        assert!(!handles[0].has_exited().expect("live"));
        handles[0].kill().expect("signal through pidfd");
        let deadline = Instant::now() + Duration::from_secs(30);
        while !handles[0].has_exited().expect("observe exit") {
            assert!(Instant::now() < deadline, "the pinned process did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(control.0.try_wait().expect("control wait").is_none());
        assert!(!owned.0.wait().expect("reap owned").success());
        handles[0]
            .kill()
            .expect("a reaped handle cannot target another process");
        assert!(handles[0].has_exited().expect("still exited"));
        control.0.kill().expect("stop control");
        control.0.wait().expect("reap control");
        assert!(session_members(0).is_err());
        assert!(session_members(1).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_peer_handle_reads_the_peers_start_time() {
        use std::os::fd::AsRawFd as _;
        let (one, _two) = std::os::unix::net::UnixStream::pair().expect("pair");
        let pidfd = match crate::peer_process::peer_pidfd(one.as_raw_fd()) {
            Ok(pidfd) => pidfd,
            Err(error) => {
                assert_eq!(error.raw_os_error(), Some(libc::ENOPROTOOPT));
                return;
            }
        };
        let peer = ProcessHandle::from_pidfd(pidfd);
        assert_eq!(peer.pid().expect("peer pid"), std::process::id());
        assert_eq!(
            peer.start_ticks().expect("peer start ticks"),
            ProcessHandle::open(std::process::id())
                .expect("own pidfd")
                .start_ticks()
                .expect("own start ticks")
        );
    }
}
