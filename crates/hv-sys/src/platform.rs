//! The C library this process runs on (VIBE-3082 1.4): the glibc version
//! a release's `platform_requirements` names (`glibc>=2.34`), read from the
//! running library itself, never from a file, a command or the environment.
//! Beside it, what the kernel gives that a release may need
//! (`kernel=peer-process-handle`, road (P) of the cutover switch's row
//! (a5)): the peer-process handle, asked of a socket pair, and the kernel's
//! release as the system reports it. The caller compares and decides; this
//! module decides nothing.

/// The running glibc's version (`2.39`), or `None` where the C library is
/// not glibc (musl) or off Linux.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn glibc_version() -> Option<String> {
    // SAFETY: gnu_get_libc_version takes no arguments and returns a pointer
    // to a static, NUL-terminated string the library owns for the life of
    // the process.
    let version = unsafe { libc::gnu_get_libc_version() };
    if version.is_null() {
        return None;
    }
    // SAFETY: non-null, NUL-terminated and static, as above.
    unsafe { std::ffi::CStr::from_ptr(version) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// The running glibc's version: `None` here, where the C library is not
/// glibc.
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn glibc_version() -> Option<String> {
    None
}

/// Whether this host gives a Unix socket's peer as a kernel-bound process
/// handle (`SO_PEERPIDFD`, Linux 6.5 and later): the handle decisions A48 and
/// A51 identify a peer's program by. Asked of a fresh socket pair of THIS
/// process: it shows whether the kernel gives the handle at all, and nothing
/// about identifying another process's program (that is the cutover probe's
/// two-process look). The error is what the system answered. The caller
/// decides.
#[cfg(unix)]
pub fn peer_process_handle() -> std::io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair()?;
    crate::peer_process::peer_pidfd(ours.as_raw_fd()).map(drop)
}

/// No Unix socket peer handle off Unix.
#[cfg(not(unix))]
pub fn peer_process_handle() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "a Unix socket's peer handle exists only on Unix",
    ))
}

/// The running kernel's release as the system reports it
/// (`/proc/sys/kernel/osrelease`, for example `6.8.0-47-generic`), or `None`
/// off Linux or when it cannot be read. The caller compares and decides.
#[cfg(target_os = "linux")]
pub fn kernel_release() -> Option<String> {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .map(|text| text.trim().to_owned())
        .filter(|text| !text.is_empty())
}

/// The running kernel's release: `None` off Linux.
#[cfg(not(target_os = "linux"))]
pub fn kernel_release() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    /// A glibc build reads its own library's dotted version.
    #[test]
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn a_glibc_build_reads_a_dotted_version() {
        let version = super::glibc_version().expect("a glibc build runs on glibc");
        assert!(
            version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit())),
            "{version}"
        );
        assert!(version.starts_with("2."), "{version}");
    }
}
