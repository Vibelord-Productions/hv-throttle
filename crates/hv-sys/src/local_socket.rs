//! Local stream sockets: bind one under a private directory and read the
//! credentials of the process at the other end.
//!
//! This is the code half of the one-bus local-socket convention (coordinator
//! design of 8 November 2026, section 2, "Local-socket convention"): sockets
//! live under `$HYPER_HOME/run/`, the directory is `0700`, the socket is
//! `0600`, and every connection's peer credentials are read before any byte
//! of it is. The module makes **no admission decision**. It returns the raw
//! [`PeerCred`]; each owner decides who it admits. The first owner is
//! Throttle's `hv-inferenced` (BEY-7522 wave 1 PR 3), which admits its own
//! user's processes as the local person (`local:<uid>`). Lanes already derives
//! an authenticated principal from the same kernel credential
//! (`lanes-runtime/src/dispatch/connection.rs`,
//! `AuthenticatedPrincipal::from_peer_credentials`, FC-D5/FC-X3); the two
//! admitters converge on this module after the witness.
//!
//! [`bind`] creates the parent directory with mode `0700` when it is absent,
//! tightens one this user owns to `0700`, and refuses one another user owns.
//! It binds the socket under a temporary name in that directory, sets it to
//! `0600`, and renames it over the final path, so the final path never names a
//! socket with a wider mode and a client never sees a half-made one. A stale
//! socket at the path (one nothing listens on) is replaced; a live one is
//! refused with [`std::io::ErrorKind::AddrInUse`]; anything that is not a
//! socket is refused and left untouched.
//!
//! [`peer_cred`] reads `SO_PEERCRED` on Linux (uid, gid and pid) and
//! `getpeereid(3)` on macOS (uid and gid; no pid). Other platforms answer
//! [`std::io::ErrorKind::Unsupported`], so an owner that admits by peer
//! credentials fails closed there.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// The mode of a socket's directory: owner only.
pub const DIRECTORY_MODE: u32 = 0o700;

/// The mode of a socket: owner read and write only.
pub const SOCKET_MODE: u32 = 0o600;

/// The credentials of the process at the other end of a local stream socket,
/// as the kernel recorded them when it connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// The peer's effective user id.
    pub uid: u32,
    /// The peer's effective group id.
    pub gid: u32,
    /// The peer's process id, where the platform reports it (Linux).
    pub pid: Option<u32>,
}

/// The effective user id of this process.
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// Bind a listening stream socket at `path` (see the module documentation
/// for the directory, mode and stale-socket rules).
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a local socket path needs a parent directory",
            )
        })?;
    let name = path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "a local socket path needs a file name",
        )
    })?;
    private_directory(parent)?;
    clear_stale(path)?;
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(format!(".{}.tmp", std::process::id()));
    let temporary: PathBuf = parent.join(temporary_name);
    // A temporary left by a crashed bind of this same pid is ours to remove.
    match std::fs::symlink_metadata(&temporary) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&temporary)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the temporary socket name is taken by a file that is not a socket",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(&temporary)?;
    let placed = std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(SOCKET_MODE))
        .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(error) = placed {
        let _ = std::fs::remove_file(&temporary);
        return Err(error);
    }
    Ok(listener)
}

/// The credentials of `stream`'s peer.
pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    peer_cred_fd(stream.as_raw_fd())
}

/// The credentials of the peer of the connected local stream socket `fd`.
/// The descriptor stays owned by the caller.
pub fn peer_cred_fd(fd: RawFd) -> io::Result<PeerCred> {
    #[cfg(target_os = "linux")]
    {
        let mut credential = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>())
            .map_err(|_| io::Error::other("ucred size does not fit socklen_t"))?;
        // SAFETY: `credential` and `length` are live, correctly sized locals;
        // getsockopt writes at most `length` bytes into `credential` and
        // updates `length`. The descriptor is borrowed, never closed.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                std::ptr::addr_of_mut!(credential).cast::<libc::c_void>(),
                &mut length,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCred {
            uid: credential.uid,
            gid: credential.gid,
            pid: u32::try_from(credential.pid).ok().filter(|pid| *pid != 0),
        })
    }
    #[cfg(target_os = "macos")]
    {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        // SAFETY: `uid` and `gid` are live locals getpeereid writes once each;
        // the descriptor is borrowed, never closed.
        let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCred {
            uid,
            gid,
            pid: None,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "peer credentials are not read on this platform",
        ))
    }
}

/// Create `dir` with [`DIRECTORY_MODE`] when absent; tighten it when this
/// user owns it; refuse it when another user does or when it is not a
/// directory.
fn private_directory(dir: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new()
        .recursive(true)
        .mode(DIRECTORY_MODE)
        .create(dir)
    {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket directory is not a directory",
        ));
    }
    if meta.uid() != effective_uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the socket directory belongs to another user",
        ));
    }
    if meta.mode() & 0o777 != DIRECTORY_MODE {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
    }
    Ok(())
}

/// Remove a stale socket at `path`; refuse a live socket or a file that is
/// not a socket.
fn clear_stale(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the socket path is taken by a file that is not a socket",
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "a live socket already listens at the path",
        )),
        Err(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A fresh private scratch directory with a short path (a socket path is
    /// bounded by `sun_path`, 108 bytes on Linux).
    fn scratch(tag: &str) -> PathBuf {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let leaf = format!(
            "hv-sys-ls-{}-{}-{tag}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let base = std::env::temp_dir();
        let base = if base.join(&leaf).as_os_str().len() > 80 {
            PathBuf::from("/tmp")
        } else {
            base
        };
        base.join(leaf)
    }

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn bind_makes_a_private_directory_and_an_owner_only_socket() {
        let dir = scratch("modes").join("run");
        let path = dir.join("s.sock");
        let listener = bind(&path).unwrap();
        assert_eq!(mode(&dir), DIRECTORY_MODE);
        assert_eq!(mode(&path), SOCKET_MODE);
        assert!(std::fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_socket());
        assert_eq!(
            std::fs::symlink_metadata(&path).unwrap().uid(),
            effective_uid()
        );
        // No temporary name is left beside it.
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("s.sock")]);
        drop(listener);
        std::fs::remove_dir_all(dir.parent().unwrap()).unwrap();
    }

    #[test]
    fn a_wider_directory_this_user_owns_is_tightened() {
        let dir = scratch("tighten");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = bind(&dir.join("s.sock")).unwrap();
        assert_eq!(mode(&dir), DIRECTORY_MODE);
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn peer_credentials_are_this_process_on_both_ends() {
        let dir = scratch("peer");
        let path = dir.join("s.sock");
        let listener = bind(&path).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let (mut served, _) = listener.accept().unwrap();
        let cred = peer_cred(&served).unwrap();
        assert_eq!(cred.uid, effective_uid());
        // SAFETY: getegid takes no arguments and cannot fail.
        assert_eq!(cred.gid, unsafe { libc::getegid() });
        if cfg!(target_os = "linux") {
            assert_eq!(cred.pid, Some(std::process::id()));
        }
        // The credential read consumed no byte of the stream.
        client.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        served.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(peer_cred(&client).unwrap().uid, effective_uid());
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stale_socket_is_replaced_and_a_live_one_refused() {
        let dir = scratch("stale");
        let path = dir.join("s.sock");
        let first = bind(&path).unwrap();
        // Live: something listens there.
        let error = bind(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        // Stale: the listener is gone, the file remains.
        drop(first);
        assert!(path.exists());
        let second = bind(&path).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        drop(second);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_is_not_a_socket_is_refused_and_kept() {
        let dir = scratch("file");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        std::fs::write(&path, b"keep me").unwrap();
        let error = bind(&path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_path_without_a_parent_is_refused() {
        let error = bind(Path::new("s.sock")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
