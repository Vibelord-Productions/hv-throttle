//! Anonymous files on Linux, in two kinds.
//!
//! A sealed memfd ([`sealed`]) cannot change after it returns: writes,
//! growth, and shrinkage fail, and seals cannot be removed or changed.
//! A writable memfd ([`writable`]) is sealable, and the caller chooses its
//! seal set with [`add_seals`]; its bytes change through [`pwrite_all`] and
//! [`truncate`]. Neither kind ever executes: both are created with
//! `MFD_NOEXEC_SEAL`. A memfd is not a filesystem path, so Landlock path
//! rules do not apply. A reader may map it with `mmap` and `PROT_READ`.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

fn create_memfd(name: &str) -> io::Result<OwnedFd> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "memfd name contains NUL"))?;
    let create = |flags: libc::c_uint| {
        cvt_retry(|| {
            // SAFETY: name is a live NUL-terminated string. The syscall reads
            // it and returns a fresh descriptor or -1.
            unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), flags) as libc::c_int }
        })
    };
    let base = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // Neither a bundle nor a token slot ever executes: ask for
    // MFD_NOEXEC_SEAL, which kernels from 6.3 require when `vm.memfd_noexec`
    // is 2. Older kernels refuse the unknown flag with EINVAL; only then
    // retry without it. On kernels that honour the flag the descriptor also
    // carries F_SEAL_EXEC, which [`seals`] ignores by design.
    let raw = match create(base | libc::MFD_NOEXEC_SEAL) {
        Err(error) if error.raw_os_error() == Some(libc::EINVAL) => create(base)?,
        other => other?,
    };
    // SAFETY: memfd_create returned a fresh descriptor with no other owner.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Create a writable memfd whose seal set the caller chooses.
///
/// The descriptor starts with `FD_CLOEXEC` and no seal except the exec seal
/// the kernel may add; the caller adds seals with [`add_seals`].
pub fn writable(name: &str) -> io::Result<OwnedFd> {
    create_memfd(name)
}

/// Write all bytes at `offset` without changing the descriptor's file offset.
pub fn pwrite_all(fd: BorrowedFd<'_>, bytes: &[u8], offset: u64) -> io::Result<()> {
    let mut written = 0usize;
    while written < bytes.len() {
        let position = offset
            .checked_add(u64::try_from(written).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "memfd write offset overflow")
            })?)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "memfd write offset overflow")
            })?;
        // SAFETY: fd is live and the remaining slice is readable for this call.
        let result = unsafe {
            libc::pwrite(
                fd.as_raw_fd(),
                bytes[written..].as_ptr().cast(),
                bytes.len() - written,
                libc::off_t::try_from(position).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "memfd write offset overflow")
                })?,
            )
        };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let count = usize::try_from(result)
            .map_err(|_| io::Error::other("memfd write returned an invalid length"))?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "memfd write made no progress",
            ));
        }
        written += count;
    }
    Ok(())
}

/// Set the slot length through the `ftruncate` syscall wrapper.
pub fn truncate(fd: BorrowedFd<'_>, length: u64) -> io::Result<()> {
    let length = libc::off_t::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "memfd length overflow"))?;
    cvt_retry(|| {
        // SAFETY: fd is live and ftruncate takes a length and no user pointer.
        unsafe { libc::ftruncate(fd.as_raw_fd(), length) }
    })
    .map(|_| ())
}

/// Add a supplied seal bitmask to the descriptor.
///
/// A request whose every bit the descriptor already carries answers `Ok`
/// without a syscall: kernels between 6.3 and the fix that stopped
/// `MFD_NOEXEC_SEAL` from implying `F_SEAL_SEAL` would otherwise refuse a
/// fresh slot's `F_SEAL_SEAL` with `EPERM`. A request carrying any bit the
/// descriptor lacks goes to the kernel as before, so a sealed descriptor
/// still refuses new seals.
pub fn add_seals(fd: BorrowedFd<'_>, seals: i32) -> io::Result<()> {
    let current = raw_seals(fd)?;
    if current & seals == seals {
        return Ok(());
    }
    cvt_retry(|| {
        // SAFETY: fd is live and F_ADD_SEALS reads only the integer bitmask.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) }
    })
    .map(|_| ())
}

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
    let fd = create_memfd(name)?;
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
///
/// The exec seal a kernel adds for `MFD_NOEXEC_SEAL` is not reported: it
/// is the module's own doing, never the caller's choice.
pub fn seals(fd: BorrowedFd<'_>) -> io::Result<Seals> {
    let flags = raw_seals(fd)?;
    Ok(Seals {
        write: flags & libc::F_SEAL_WRITE != 0,
        grow: flags & libc::F_SEAL_GROW != 0,
        shrink: flags & libc::F_SEAL_SHRINK != 0,
        seal: flags & libc::F_SEAL_SEAL != 0,
    })
}

fn raw_seals(fd: BorrowedFd<'_>) -> io::Result<libc::c_int> {
    cvt_retry(|| {
        // SAFETY: fd remains live for the call. F_GET_SEALS has no pointer
        // arguments and does not transfer descriptor ownership.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GET_SEALS) }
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

    #[test]
    fn writable_slot_supports_rotation_with_only_seal_seal() {
        let fd = writable("rotation-slot").unwrap();
        let path = format!("/proc/self/fd/{}", fd.as_raw_fd());
        pwrite_all(fd.as_fd(), b"first", 0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        add_seals(fd.as_fd(), libc::F_SEAL_SEAL).unwrap();
        pwrite_all(fd.as_fd(), b"second", 0).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        truncate(fd.as_fd(), 0).unwrap();
        assert!(std::fs::read(&path).unwrap().is_empty());
        // Exec is the kernel's seal under MFD_NOEXEC_SEAL and ignored by
        // design; the caller's set is F_SEAL_SEAL alone.
        assert_eq!(
            seals(fd.as_fd()).unwrap(),
            Seals {
                write: false,
                grow: false,
                shrink: false,
                seal: true,
            }
        );
    }

    #[test]
    fn add_seals_is_idempotent_for_held_bits_and_refuses_new_ones() {
        let fd = writable("guarded-slot").unwrap();
        add_seals(fd.as_fd(), libc::F_SEAL_SEAL).unwrap();
        // Every requested bit is held: answered without a syscall.
        add_seals(fd.as_fd(), libc::F_SEAL_SEAL).unwrap();
        // A bit the descriptor lacks still reaches the kernel, which refuses
        // it once F_SEAL_SEAL is set.
        let refused = add_seals(fd.as_fd(), libc::F_SEAL_WRITE).unwrap_err();
        assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
        assert!(!seals(fd.as_fd()).unwrap().write);
    }
}
