//! Kernel-bound process handles for exit observation and signals on Linux.
//! No numeric pid sampled from a file is used as a signal target.

use std::fs;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// A pidfd. Signals and exit observations refer to this process incarnation,
/// even if its numeric pid is later reused.
#[derive(Debug)]
pub struct ProcessHandle {
    fd: OwnedFd,
}

impl ProcessHandle {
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

    /// Send SIGKILL to this incarnation. ESRCH is an already-ended process.
    pub fn kill(&self) -> io::Result<()> {
        // SAFETY: pidfd_send_signal acts on the held kernel handle and the
        // null siginfo pointer selects the ordinary signal form.
        let result = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                libc::SIGKILL,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::ChildCommandExt;
    use std::time::{Duration, Instant};

    #[test]
    fn session_members_are_pinned_and_signals_leave_other_sessions_alone() {
        let mut owned = std::process::Command::new("sleep")
            .arg("300")
            .create_new_session()
            .spawn()
            .expect("owned");
        let mut control = std::process::Command::new("sleep")
            .arg("300")
            .create_new_session()
            .spawn()
            .expect("control");
        let handles = session_members(owned.id()).expect("pin session members");
        assert_eq!(handles.len(), 1);
        assert!(!handles[0].has_exited().expect("live"));
        handles[0].kill().expect("signal through pidfd");
        let deadline = Instant::now() + Duration::from_secs(30);
        while !handles[0].has_exited().expect("observe exit") {
            assert!(Instant::now() < deadline, "the pinned process did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(control.try_wait().expect("control wait").is_none());
        assert!(!owned.wait().expect("reap owned").success());
        handles[0]
            .kill()
            .expect("a reaped handle cannot target another process");
        assert!(handles[0].has_exited().expect("still exited"));
        control.kill().expect("stop control");
        control.wait().expect("reap control");
        assert!(session_members(0).is_err());
        assert!(session_members(1).is_err());
    }
}
