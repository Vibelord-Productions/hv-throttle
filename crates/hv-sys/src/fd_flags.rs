//! File-descriptor flags needed by the Reactor supervisor handoff.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// Set or clear `FD_CLOEXEC` on one descriptor.
pub fn set_cloexec(fd: RawFd, enabled: bool) -> io::Result<()> {
    // SAFETY: `F_GETFD` and `F_SETFD` inspect and update only the descriptor
    // flags for the caller-supplied open descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    let next = if enabled {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    // SAFETY: `next` contains only descriptor flags for this open descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, next) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Duplicate one descriptor with close-on-exec set.
pub fn duplicate_cloexec(fd: RawFd) -> io::Result<OwnedFd> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates only the caller-supplied descriptor.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a new, owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicate) })
}
