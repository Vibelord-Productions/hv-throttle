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

/// Make `target` refer to `source`'s open file, open across `exec`: the
/// way a caller hands one chosen descriptor to the program a child is
/// about to run. It calls only `dup2` and `fcntl`, so it may run between
/// `fork` and `exec`. When the two are the same descriptor, it clears
/// `FD_CLOEXEC` on it instead.
pub fn dup_onto(source: RawFd, target: RawFd) -> io::Result<()> {
    if source == target {
        return set_cloexec(target, false);
    }
    // SAFETY: `dup2` replaces only `target` with a duplicate of the
    // caller-supplied open descriptor, and the duplicate does not close on
    // exec.
    if unsafe { libc::dup2(source, target) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
