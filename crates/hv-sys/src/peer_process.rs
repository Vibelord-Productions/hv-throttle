//! The executable of the process at the other end of a local stream socket,
//! opened so that its owner can digest the file it opened.
//!
//! This is the OS half of decision A48 (Throttle's local signer admits each
//! signing purpose by the caller's binary identity; team wave PR 7,
//! BEY-7685). The module makes **no admission decision**: it opens the peer's
//! executable and says how it identified the process. Hashing the file,
//! comparing the digest with the installed ReleaseSet and deciding a purpose
//! belong to the owner (`hv-inferenced`).
//!
//! Under architecture lock L24 A06, [`peer_executable`] identifies the peer
//! only through **`SO_PEERPIDFD`** (Linux 6.5 and later), a kernel-bound handle
//! to the connecting process. The pidfd's pid is read from
//! `/proc/self/fdinfo/<pidfd>`, `/proc/<pid>/exe` is opened, and the open is
//! kept only if the same pidfd still names a live process afterwards. A live
//! process's pid cannot name another process ([`IdentifiedBy::Pidfd`]).
//!
//! Identification fails closed when that handle is unavailable, expired or
//! reused. `ENOPROTOOPT` answers [`std::io::ErrorKind::Unsupported`]; every
//! other error also refuses. There is no `SO_PEERCRED` or start-time fallback:
//! two numeric-pid samples after connection never admit a peer (A06).
//!
//! The executable is opened through the `/proc/<pid>/exe` link (the kernel's
//! own reference to the mapped file), never by a path this module resolved.
//! [`PeerExecutable::path`] is the link's text at the time, for a reader
//! beside the digest, and proves nothing.
//!
//! Limits the owner must state: opening another process's `/proc/<pid>/exe`
//! needs `PTRACE_MODE_READ` access to it, so a same-uid peer that made itself
//! non-dumpable (`PR_SET_DUMPABLE = 0`) cannot be identified and is refused,
//! and an execute-only binary (mode `0111`) cannot be opened for reading.
//! Other platforms answer [`std::io::ErrorKind::Unsupported`], so an owner
//! that admits by binary identity fails closed there.

use std::fs::File;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd, RawFd};
use std::path::PathBuf;

/// How the peer's process was identified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentifiedBy {
    /// Through `SO_PEERPIDFD`: the connecting process itself.
    Pidfd,
}

impl IdentifiedBy {
    /// The spelling an audit record stores: `pidfd`.
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Pidfd => "pidfd",
        }
    }
}

/// The peer's executable, opened read-only through `/proc/<pid>/exe`.
#[derive(Debug)]
pub struct PeerExecutable {
    /// The executable file the kernel's link names.
    pub file: File,
    /// The peer's pid at identification.
    pub pid: u32,
    /// How the process was identified.
    pub identified_by: IdentifiedBy,
    /// The link's text when it was opened, when readable. Informational: a
    /// path proves nothing about the file.
    pub path: Option<PathBuf>,
}

/// What identification reads about a process: the kernel's `/proc`, or a
/// test's script.
pub trait ProcessProbe {
    /// The process's start time in clock ticks since boot (`/proc/<pid>/stat`
    /// field 22).
    #[cfg(test)]
    fn start_time(&self, pid: u32) -> io::Result<u64>;
    /// Open the process's executable through `/proc/<pid>/exe`, read-only.
    fn open_executable(&self, pid: u32) -> io::Result<File>;
    /// The text of `/proc/<pid>/exe`, when readable.
    fn executable_path(&self, pid: u32) -> Option<PathBuf>;
    /// The pid a pidfd refers to (`/proc/self/fdinfo/<fd>`, `Pid:`); an error
    /// when the process has exited or lives in another pid namespace.
    fn pidfd_pid(&self, pidfd: BorrowedFd<'_>) -> io::Result<u32>;
    /// Whether the process a pidfd refers to is still alive.
    fn pidfd_alive(&self, pidfd: BorrowedFd<'_>) -> io::Result<bool>;
}

/// The kernel's `/proc` on Linux; every read answers
/// [`std::io::ErrorKind::Unsupported`] elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelProbe;

/// The executable of the peer of the connected local stream socket `socket`.
/// Only its kernel-bound pidfd may identify it (L24 A06). The descriptor
/// stays owned by the caller; an unavailable handle fails closed.
pub fn peer_executable(socket: RawFd) -> io::Result<PeerExecutable> {
    executable_from_peer_pidfd(peer_pidfd(socket), &KernelProbe)
}

fn executable_from_peer_pidfd<P: ProcessProbe>(
    pidfd: io::Result<OwnedFd>,
    probe: &P,
) -> io::Result<PeerExecutable> {
    use std::os::fd::AsFd as _;
    let pidfd = pidfd.map_err(|error| {
        if error.raw_os_error() == Some(libc::ENOPROTOOPT) {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "A06: kernel-bound peer identity is unavailable; a pid sample never admits a peer",
            )
        } else {
            io::Error::new(
                error.kind(),
                format!("A06: kernel-bound peer identity is unavailable; a pid sample never admits a peer: {error}"),
            )
        }
    })?;
    executable_of_pidfd(pidfd.as_fd(), probe)
}

/// A pidfd for the peer of the connected local stream socket `socket`
/// (`SO_PEERPIDFD`). `ENOPROTOOPT` where the kernel does not offer it.
pub fn peer_pidfd(socket: RawFd) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd as _;
        let mut pidfd: libc::c_int = -1;
        let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>())
            .map_err(|_| io::Error::other("c_int size does not fit socklen_t"))?;
        // SAFETY: `pidfd` and `length` are live, correctly sized locals;
        // getsockopt writes at most `length` bytes into `pidfd` and updates
        // `length`. The socket descriptor is borrowed, never closed.
        let rc = unsafe {
            libc::getsockopt(
                socket,
                libc::SOL_SOCKET,
                libc::SO_PEERPIDFD,
                std::ptr::addr_of_mut!(pidfd).cast::<libc::c_void>(),
                &mut length,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        if pidfd < 0 {
            return Err(io::Error::other("SO_PEERPIDFD returned no descriptor"));
        }
        // SAFETY: the kernel installed `pidfd` in this process's table for
        // this call alone; nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(pidfd) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err(unsupported())
    }
}

/// A pidfd for the process `pid` (`pidfd_open(2)`, Linux 5.3 and later).
pub fn pidfd_open(pid: u32) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd as _;
        let pid = libc::pid_t::try_from(pid)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pid out of range"))?;
        // SAFETY: pidfd_open takes a pid and a flags word and touches no
        // memory of this process.
        let rc = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = RawFd::try_from(rc).map_err(|_| io::Error::other("pidfd out of range"))?;
        // SAFETY: the kernel installed `fd` for this call alone.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err(unsupported())
    }
}

/// The executable of the process `pidfd` refers to: its pid, then the open,
/// then a liveness check of the same pidfd. A process that is gone after the
/// open (its pid may name another process now) is refused.
pub fn executable_of_pidfd<P: ProcessProbe>(
    pidfd: BorrowedFd<'_>,
    probe: &P,
) -> io::Result<PeerExecutable> {
    if !probe.pidfd_alive(pidfd)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "A06: the kernel-bound peer has exited; a pid sample never admits a peer",
        ));
    }
    let pid = probe.pidfd_pid(pidfd)?;
    let file = probe.open_executable(pid)?;
    let path = probe.executable_path(pid);
    if !probe.pidfd_alive(pidfd)? {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "A06: the peer exited while it was identified; its pid may name another process",
        ));
    }
    Ok(PeerExecutable {
        file,
        pid,
        identified_by: IdentifiedBy::Pidfd,
        path,
    })
}

/// Sabotage only: two post-connect pid samples cannot establish which
/// process connected, even when the sampled start time stays unchanged.
#[cfg(test)]
fn executable_of_pid<P: ProcessProbe>(pid: u32, probe: &P) -> io::Result<File> {
    let before = probe.start_time(pid)?;
    let file = probe.open_executable(pid)?;
    let after = probe.start_time(pid)?;
    if before != after {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the peer's pid was reused while it was identified",
        ));
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "a peer's executable is not identified on this platform",
    )
}

impl ProcessProbe for KernelProbe {
    #[cfg(test)]
    fn start_time(&self, pid: u32) -> io::Result<u64> {
        #[cfg(target_os = "linux")]
        {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
            parse_start_time(&stat).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "unreadable /proc/<pid>/stat")
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            Err(unsupported())
        }
    }

    fn open_executable(&self, pid: u32) -> io::Result<File> {
        #[cfg(target_os = "linux")]
        {
            File::open(format!("/proc/{pid}/exe"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            Err(unsupported())
        }
    }

    fn executable_path(&self, pid: u32) -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            std::fs::read_link(format!("/proc/{pid}/exe")).ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pid;
            None
        }
    }

    fn pidfd_pid(&self, pidfd: BorrowedFd<'_>) -> io::Result<u32> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))?;
            match parse_fdinfo_pid(&info) {
                Some(pid) if pid > 0 => u32::try_from(pid)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "pid out of range")),
                Some(_) => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the pidfd's process has exited or lives in another pid namespace",
                )),
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the descriptor is not a pidfd",
                )),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pidfd;
            Err(unsupported())
        }
    }

    fn pidfd_alive(&self, pidfd: BorrowedFd<'_>) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            // SAFETY: pidfd_send_signal with signal 0 sends nothing; it takes
            // the borrowed pidfd, a null siginfo and a zero flags word, and
            // touches no memory of this process.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    0_i32,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
            if rc == 0 {
                return Ok(true);
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::ESRCH) => Ok(false),
                // The process exists but this one may not signal it.
                Some(libc::EPERM) => Ok(true),
                _ => Err(error),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = pidfd;
            Err(unsupported())
        }
    }
}

/// Field 22 (`starttime`) of a `/proc/<pid>/stat` line. The command name
/// (field 2) is parenthesised and may hold spaces and parentheses, so the
/// fields are counted after its last `)`.
#[cfg(test)]
fn parse_start_time(stat: &str) -> Option<u64> {
    let (_, rest) = stat.rsplit_once(')')?;
    // `rest` starts at field 3 (state); field 22 is the 20th after it.
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// The `Pid:` value of a pidfd's `/proc/self/fdinfo/<fd>` text: positive for
/// a live process, `0` in another pid namespace, `-1` once it exited.
pub fn parse_fdinfo_pid(info: &str) -> Option<i64> {
    info.lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|value| value.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A scripted probe: the start times it answers in turn, and a file
    /// standing for the executable.
    struct Script {
        start_times: Vec<u64>,
        reads: Cell<usize>,
        alive: bool,
        opens: Cell<usize>,
        expires_on_open: bool,
    }

    impl Script {
        fn new(start_times: &[u64], alive: bool) -> Self {
            Self {
                start_times: start_times.to_vec(),
                reads: Cell::new(0),
                alive,
                opens: Cell::new(0),
                expires_on_open: false,
            }
        }
    }

    impl ProcessProbe for Script {
        fn start_time(&self, _pid: u32) -> io::Result<u64> {
            let index = self.reads.get();
            self.reads.set(index + 1);
            Ok(self.start_times[index.min(self.start_times.len() - 1)])
        }
        fn open_executable(&self, _pid: u32) -> io::Result<File> {
            self.opens.set(self.opens.get() + 1);
            File::open(std::env::current_exe()?)
        }
        fn executable_path(&self, _pid: u32) -> Option<PathBuf> {
            None
        }
        fn pidfd_pid(&self, _pidfd: BorrowedFd<'_>) -> io::Result<u32> {
            Ok(4242)
        }
        fn pidfd_alive(&self, _pidfd: BorrowedFd<'_>) -> io::Result<bool> {
            Ok(self.alive && !(self.expires_on_open && self.opens.get() > 0))
        }
    }

    #[test]
    fn the_start_time_field_is_counted_after_the_last_parenthesis() {
        let stat = "4242 (a (weird) name) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 \
                    1 0 987654 1000 10 18446744073709551615";
        assert_eq!(parse_start_time(stat), Some(987_654));
        assert_eq!(parse_start_time("4242 (x) S"), None);
        assert_eq!(parse_start_time("no parenthesis"), None);
    }

    #[test]
    fn the_fdinfo_pid_reads_live_exited_and_foreign() {
        assert_eq!(
            parse_fdinfo_pid("pos:\t0\nflags:\t02000002\nPid:\t77\n"),
            Some(77)
        );
        assert_eq!(parse_fdinfo_pid("Pid:\t-1\n"), Some(-1));
        assert_eq!(parse_fdinfo_pid("Pid:\t0\n"), Some(0));
        assert_eq!(parse_fdinfo_pid("pos:\t0\n"), None);
    }

    #[test]
    fn a_peer_without_kernel_bound_identity_is_refused() {
        for errno in [libc::ENOPROTOOPT, libc::EBADF] {
            let probe = Script::new(&[100, 100], true);
            let error =
                executable_from_peer_pidfd(Err(io::Error::from_raw_os_error(errno)), &probe)
                    .expect_err("an unavailable kernel-bound handle must refuse");
            if errno == libc::ENOPROTOOPT {
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            }
            assert!(error.to_string().contains("A06"));
            assert!(error
                .to_string()
                .contains("a pid sample never admits a peer"));
            assert_eq!(probe.reads.get(), 0, "no start-time lookup");
            assert_eq!(probe.opens.get(), 0, "no executable opened by pid");
        }
        let file = File::open(std::env::current_exe().expect("exe")).expect("open");
        let probe = Script::new(&[100, 100], false);
        let error = executable_of_pidfd(std::os::fd::AsFd::as_fd(&file), &probe)
            .expect_err("an expired kernel-bound handle must refuse");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(error.to_string().contains("A06"));
        assert_eq!(probe.reads.get(), 0);
        assert_eq!(
            probe.opens.get(),
            0,
            "an expired peer is never opened by pid"
        );
    }

    #[test]
    fn sabotage_falling_back_to_a_start_time_pid_check_turns_the_test_red() {
        let probe = Script::new(&[100, 100], true);
        assert!(executable_from_peer_pidfd(
            Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT)),
            &probe,
        )
        .is_err());
        assert_eq!(probe.opens.get(), 0);
        // A reused numeric pid can have a stable start time at both reads
        // after connection. The withdrawn fallback would admit that process.
        assert!(executable_of_pid(4242, &probe).is_ok());
        assert_eq!(probe.reads.get(), 2);
        assert_eq!(probe.opens.get(), 1);
    }

    /// A48 condition 1 through a pidfd: a process that is gone after the open
    /// is refused (a script, then the kernel itself below).
    #[test]
    fn a_pidfd_whose_process_has_exited_is_refused() {
        let file = File::open(std::env::current_exe().expect("exe")).expect("open");
        let fd = std::os::fd::AsFd::as_fd(&file);
        assert!(executable_of_pidfd(fd, &Script::new(&[1], false)).is_err());
        let mut expires = Script::new(&[1], true);
        expires.expires_on_open = true;
        assert!(executable_of_pidfd(fd, &expires).is_err());
        assert_eq!(
            expires.opens.get(),
            1,
            "a peer exiting during the open is refused"
        );
        let live = executable_of_pidfd(fd, &Script::new(&[1], true)).expect("live");
        assert_eq!(live.identified_by, IdentifiedBy::Pidfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_kernel_refuses_a_pidfd_whose_child_was_reaped() {
        use std::os::fd::AsFd as _;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .spawn()
            .expect("spawn a child");
        let pidfd = match pidfd_open(child.id()) {
            Ok(pidfd) => pidfd,
            Err(error) => {
                let _ = child.wait();
                // pidfd_open is Linux 5.3 and later; say so rather than pass
                // silently.
                eprintln!("pidfd_open unavailable on this kernel: {error}");
                return;
            }
        };
        child.wait().expect("reap the child");
        assert!(
            executable_of_pidfd(pidfd.as_fd(), &KernelProbe).is_err(),
            "a reaped child's pidfd must not identify an executable"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_identified_through_its_own_pidfd() {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;
        let (client, server) = std::os::unix::net::UnixStream::pair().expect("pair");
        if let Err(error) = peer_pidfd(server.as_raw_fd()) {
            assert_eq!(error.raw_os_error(), Some(libc::ENOPROTOOPT));
            let refused =
                peer_executable(server.as_raw_fd()).expect_err("A06 refuses older kernels");
            assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
            assert!(refused.to_string().contains("A06"));
            return;
        }
        let peer = peer_executable(server.as_raw_fd()).expect("identify this process by pidfd");
        assert_eq!(peer.identified_by, IdentifiedBy::Pidfd);
        assert_eq!(peer.pid, std::process::id());
        let mut opened = Vec::new();
        let mut file = peer.file;
        file.read_to_end(&mut opened)
            .expect("read the opened executable");
        let expected = std::fs::read(std::env::current_exe().expect("exe")).expect("read");
        assert_eq!(opened, expected, "the file opened is this test binary");
        drop(client);
    }
}
