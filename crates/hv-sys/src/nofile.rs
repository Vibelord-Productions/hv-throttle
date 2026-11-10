//! Unix descriptor limits for this process and its children.
//!
//! The caller chooses the target. This module supplies no default limit.

use std::io;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

/// Read this process's `(soft, hard)` `RLIMIT_NOFILE` limits.
///
/// An unlimited value is returned as the platform's `libc::RLIM_INFINITY`
/// converted to `u64`. Its numeric value can differ between platforms.
#[allow(clippy::unnecessary_cast)] // rlim_t has different widths across Unix targets.
pub fn nofile_limits() -> io::Result<(u64, u64)> {
    let limits = read_nofile_limits()?;
    Ok((limits.rlim_cur as u64, limits.rlim_max as u64))
}

fn read_nofile_limits() -> io::Result<libc::rlimit> {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes to a valid rlimit on the stack. It retains no
    // pointer and changes no limits. This call is async-signal-safe.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limits) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limits)
}

/// Set the child's soft `RLIMIT_NOFILE` limit between fork and exec.
///
/// The soft limit becomes `min(target, hard)`, and the hard limit stays
/// unchanged. An infinite hard limit (`RLIM_INFINITY`) uses `target` directly.
/// A target that cannot fit the platform's `rlim_t` fails the spawn with
/// `EINVAL`. A kernel refusal fails the spawn with its OS error.
///
/// This can lower an existing soft limit. It never changes the parent's limits.
/// The callback reads the child's hard limit when it runs, so earlier pre-exec
/// operations can lower that limit. Later operations can change either limit.
#[allow(clippy::unnecessary_cast)] // rlim_t has different widths across Unix targets.
pub fn raise_nofile_soft_limit(command: &mut Command, target: u64) {
    // SAFETY: the callback uses only getrlimit and setrlimit, both
    // async-signal-safe, and stack values. It allocates nothing and takes no
    // lock. OS errors retain only errno. The callback changes only the child.
    unsafe {
        command.pre_exec(move || {
            let mut limits = read_nofile_limits()?;
            let soft = if limits.rlim_max == libc::RLIM_INFINITY {
                target
            } else {
                target.min(limits.rlim_max as u64)
            };
            #[allow(clippy::useless_conversion)] // rlim_t can be narrower than u64.
            let soft = libc::rlim_t::try_from(soft)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            limits.rlim_cur = soft;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &limits) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
