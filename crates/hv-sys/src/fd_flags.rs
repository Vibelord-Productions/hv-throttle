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

/// Set `FD_CLOEXEC` on every open descriptor above standard error except
/// `keep`, whoever opened it, so that an `exec` passes on only the standard
/// streams and the one descriptor the caller then hands over. The open
/// descriptors are read from `/proc/self/fd` on Linux and `/dev/fd`
/// elsewhere. The listing's own descriptor is closed by the time the flags
/// are set, and a descriptor closed meanwhile is skipped.
pub fn cloexec_all_except(keep: RawFd) -> io::Result<()> {
    let listing = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let mut open = Vec::new();
    for entry in std::fs::read_dir(listing)? {
        let name = entry?.file_name();
        let fd = name.to_str().and_then(|name| name.parse::<RawFd>().ok());
        if let Some(fd) = fd.filter(|&fd| fd > 2 && fd != keep) {
            open.push(fd);
        }
    }
    for fd in open {
        match set_cloexec(fd, true) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EBADF) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, OwnedFd};

    use super::*;

    /// `/dev/null` opened without close-on-exec, as a library might.
    fn inheritable() -> OwnedFd {
        // SAFETY: `open` with a NUL-terminated path; the result is checked.
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
        assert!(fd >= 0, "open /dev/null: {}", io::Error::last_os_error());
        // SAFETY: the kernel returned a new descriptor this test owns.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn closes_on_exec(fd: &OwnedFd) -> bool {
        // SAFETY: `F_GETFD` reads only this open descriptor's flags.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1, "F_GETFD: {}", io::Error::last_os_error());
        flags & libc::FD_CLOEXEC != 0
    }

    /// One test, so no sibling test in this module changes the flags of
    /// these descriptors between a step and its check.
    #[test]
    fn only_the_kept_and_handed_over_descriptors_cross_exec() {
        let source = inheritable();
        set_cloexec(source.as_raw_fd(), true).expect("close-on-exec source");
        let target = duplicate_cloexec(source.as_raw_fd()).expect("a free target");
        dup_onto(source.as_raw_fd(), target.as_raw_fd()).expect("dup_onto");
        assert!(closes_on_exec(&source), "the source keeps its flag");
        assert!(
            !closes_on_exec(&target),
            "dup_onto's target must cross exec"
        );

        let leaked = inheritable();
        assert!(!closes_on_exec(&leaked));
        cloexec_all_except(target.as_raw_fd()).expect("mark descriptors");
        assert!(
            closes_on_exec(&leaked),
            "a descriptor other than the kept one would cross exec"
        );
        assert!(!closes_on_exec(&target), "the kept descriptor was changed");
    }
}
