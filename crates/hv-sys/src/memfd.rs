//! Immutable, anonymous files for bundle delivery on Linux.
//!
//! A sealed memfd cannot change after [`sealed`] returns: writes, growth,
//! and shrinkage fail, and seals cannot be removed or changed.
//! A memfd is not a filesystem path, so Landlock path rules do not apply.
//! A reader may map it with `mmap` and `PROT_READ`.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

/// The four seals required for an immutable bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seals {
    /// Writes to the file are forbidden.
    pub write: bool,
    /// Growing the file is forbidden.
    pub grow: bool,
    /// Shrinking the file is forbidden.
    pub shrink: bool,
    /// Adding further seals is forbidden; seals can never be removed.
    pub seal: bool,
}

impl Seals {
    /// Whether all four seals are set.
    pub fn sealed(&self) -> bool {
        self.write && self.grow && self.shrink && self.seal
    }
}

/// Copy `bytes` into a new memfd and apply all four seals.
///
/// The returned descriptor has `FD_CLOEXEC` set and its offset is at EOF.
/// The name is diagnostic only; a name containing NUL is refused.
/// The caller chooses the bundle format and verifies its digest.
pub fn sealed(name: &str, bytes: &[u8]) -> io::Result<OwnedFd> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "memfd name contains NUL"))?;
    // A bundle never executes: ask for MFD_NOEXEC_SEAL, which kernels from
    // 6.3 require when `vm.memfd_noexec` is 2. Older kernels refuse the
    // unknown flag with EINVAL; only then retry without it.
    let create = |flags: libc::c_uint| {
        cvt_retry(|| {
            // SAFETY: name is a live NUL-terminated string. The syscall takes
            // that pointer and flags and returns a new descriptor or -1.
            unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) as libc::c_int }
        })
    };
    let base = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    let raw = match create(base | libc::MFD_NOEXEC_SEAL) {
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => create(base)?,
        other => other?,
    };
    // SAFETY: memfd_create returned a fresh descriptor with no other owner.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut file = File::from(fd);
    file.write_all(bytes)?;
    cvt_retry(|| {
        // SAFETY: file owns a live descriptor. F_ADD_SEALS takes an integer
        // bitmask, touches no user memory, and does not transfer ownership.
        unsafe {
            libc::fcntl(
                file.as_raw_fd(),
                libc::F_ADD_SEALS,
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL,
            )
        }
    })?;
    Ok(file.into())
}

/// Read the seals on a borrowed descriptor without changing it.
pub fn seals(fd: BorrowedFd<'_>) -> io::Result<Seals> {
    let flags = cvt_retry(|| {
        // SAFETY: fd remains live for the call. F_GET_SEALS has no pointer
        // arguments and does not transfer descriptor ownership.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) }
    })?;
    Ok(Seals {
        write: flags & libc::F_SEAL_WRITE != 0,
        grow: flags & libc::F_SEAL_GROW != 0,
        shrink: flags & libc::F_SEAL_SHRINK != 0,
        seal: flags & libc::F_SEAL_SEAL != 0,
    })
}

fn cvt_retry(mut call: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
    loop {
        let result = call();
        if result != -1 {
            return Ok(result);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    #[test]
    fn sealed_bytes_are_immutable_and_readable() {
        let bytes = b"a QuickJS bundle";
        let fd = sealed("bundle", bytes).unwrap();
        assert_eq!(
            seals(fd.as_fd()).unwrap(),
            Seals {
                write: true,
                grow: true,
                shrink: true,
                seal: true,
            }
        );
        assert!(seals(fd.as_fd()).unwrap().sealed());
        // SAFETY: fd is live and bytes supplies the readable byte range.
        let result = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        assert_eq!(result, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        for length in [0, bytes.len() as libc::off_t + 1] {
            // SAFETY: fd is live; ftruncate takes a length and no pointers.
            let result = unsafe { libc::ftruncate(fd.as_raw_fd(), length) };
            assert_eq!(result, -1);
            assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
        }
        assert_eq!(
            std::fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap(),
            bytes
        );
        // SAFETY: fd is live; F_GETFD reads flags and touches no user memory.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn a_name_with_nul_is_refused() {
        assert_eq!(
            sealed("bad\0name", b"bundle").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
