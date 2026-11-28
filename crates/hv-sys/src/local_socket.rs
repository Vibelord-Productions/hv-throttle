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
//! It first takes an exclusive `flock(2)` (`LOCK_EX | LOCK_NB`) on a sibling
//! lock file, `.<name>.lock` (mode `0600`), and holds it for the listener's
//! lifetime ([`LocalListener`], [`PathLock`]): the stale check and the
//! rename below run under that lock, so two binders of one path never race
//! between them, and a second binder is refused with
//! [`std::io::ErrorKind::AddrInUse`] for as long as the first one's listener
//! lives. The lock file is left in place when the lock is released (removing
//! it would reopen the race). Dropping the owner explicitly unlocks before
//! closing, so a descriptor inherited between fork and exec cannot extend
//! the owner's lock. The kernel also releases a crashed holder's lock once
//! every duplicate descriptor closes. Under the lock it binds the socket under a
//! temporary name in that directory, sets it to `0600`, and renames it over
//! the final path, so the final path never names a socket with a wider mode
//! and a client never sees a half-made one. A stale socket at the path (one
//! nothing listens on) is replaced; a live one is refused with
//! [`std::io::ErrorKind::AddrInUse`]; anything that is not a socket is
//! refused and left untouched. [`bind_after`] is [`bind`] with one step of the
//! caller's run under the lock, after the temporary socket is bound and before
//! the rename: an owner whose readiness is its socket's name takes there what
//! it must hold before it is ready.
//!
//! [`LocalListener`] shuts the shared socket down before releasing its lock.
//! After [`LocalListener::into_parts`], wrap the socket in [`ListenerGuard`]
//! and retain it until serving stops, before releasing [`PathLock`]. Async
//! runtimes can own a `try_clone()` duplicate while the guard retains the
//! shutdown duty. Shutdown affects every duplicate, including a child's
//! descriptor inherited between fork and exec, so none can keep it listening.
//!
//! [`peer_cred`] reads `SO_PEERCRED` on Linux (uid, gid and pid) and
//! `getpeereid(3)` on macOS (uid and gid; no pid). Other platforms answer
//! [`std::io::ErrorKind::Unsupported`], so an owner that admits by peer
//! credentials fails closed there.
//!
//! [`connect_within`] is a client's connect with a bound on Linux: the
//! kernel ends a connect that finds the listener's queue full for the whole
//! bound, and the stream it returns carries no time limit of its own.
//!
//! [`peer_closed`] asks whether a connection's other end has gone: one
//! `recv(2)` that peeks at one byte and never waits. It takes nothing off
//! the socket and changes nothing about it, so an owner may ask from one
//! thread while another is blocked reading the same connection.

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// The login name the account database gives `uid`, or `None` when it has no
/// entry for it or the name is not UTF-8. It is read from the system's
/// account database (`getpwuid_r`), never from `$USER`, `$LOGNAME` or any
/// value the process was given, and it names the account for display only:
/// identity is the uid.
pub fn account_login(uid: u32) -> Option<String> {
    let mut size = 1024_usize;
    loop {
        let mut buffer = vec![0_u8; size];
        // SAFETY: `passwd` is plain data the call fills; `result` is set to
        // null or to `&mut entry`. `buffer` outlives the call and its length
        // is passed, so every string the entry points to lies inside it.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let code = unsafe {
            libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if code == libc::ERANGE && size < 1 << 20 {
            size *= 4;
            continue;
        }
        if code != 0 || result.is_null() || entry.pw_name.is_null() {
            return None;
        }
        // SAFETY: on success `pw_name` points to a NUL-terminated string in
        // `buffer`, which is still alive here.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) };
        return name.to_str().ok().map(str::to_owned);
    }
}

/// The local principal id of the OS user `uid`: `local:<uid>`, the one
/// spelling every local-socket owner admits a same-user process under. An
/// owner seals the peer's credential through this function ([`PeerCred::uid`]
/// of the connection), and a client names itself through
/// [`local_principal`], so the two strings agree by construction, never
/// through an environment variable such as `USER`.
pub fn principal_for_uid(uid: u32) -> String {
    format!("local:{uid}")
}

/// The local principal id of this process: [`principal_for_uid`] of
/// [`effective_uid`], `local:<effective uid>`.
pub fn local_principal() -> String {
    principal_for_uid(effective_uid())
}

/// A listening socket [`bind`] placed, with the path lock it holds for as
/// long as it lives.
#[derive(Debug)]
pub struct LocalListener {
    listener: UnixListener,
    lock: PathLock,
}

impl LocalListener {
    /// The listening socket.
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    /// The socket and its path lock. The caller takes over shutdown: wrap
    /// the socket in [`ListenerGuard`] and keep both owners until serving
    /// stops. Drop the guard before releasing the path lock.
    pub fn into_parts(self) -> (UnixListener, PathLock) {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never dropped, and each field is read exactly
        // once, so both values move out without a double drop.
        unsafe { (std::ptr::read(&this.listener), std::ptr::read(&this.lock)) }
    }
}

impl Drop for LocalListener {
    /// Shuts the listening socket down before it closes. A forked child in
    /// its window before `exec`, or any other duplicate of the descriptor,
    /// shares the same socket and keeps it listening after this process
    /// closes its own descriptor; `connect` on the path then succeeds, and
    /// the next binder's stale check reports a live socket. Shutdown acts on
    /// the shared socket, so a later `connect` is refused whoever still holds
    /// a copy. The lock releases after this, in field order.
    fn drop(&mut self) {
        shutdown_listener(&self.listener);
    }
}

/// A listener owner that shuts the shared socket down before closing it.
/// Keep this guard alive while an async runtime serves a `try_clone()`
/// duplicate. Dropping the guard also stops that duplicate from listening.
#[derive(Debug)]
pub struct ListenerGuard {
    listener: UnixListener,
}

impl ListenerGuard {
    /// Take responsibility for shutting down `listener` when serving stops.
    pub fn new(listener: UnixListener) -> Self {
        Self { listener }
    }

    /// The socket, which can be duplicated for an async runtime.
    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }
}

impl std::ops::Deref for ListenerGuard {
    type Target = UnixListener;

    fn deref(&self) -> &Self::Target {
        self.listener()
    }
}

impl Drop for ListenerGuard {
    fn drop(&mut self) {
        shutdown_listener(&self.listener);
    }
}

fn shutdown_listener(listener: &UnixListener) {
    // SAFETY: an owned, open descriptor; a failed shutdown is harmless
    // because the descriptor closes next.
    let _ = unsafe { libc::shutdown(listener.as_raw_fd(), libc::SHUT_RDWR) };
}

/// The exclusive `flock(2)` on a socket path's sibling lock file. Dropping
/// it explicitly unlocks before closing the descriptor, so an inherited
/// duplicate cannot extend the owner's lock lifetime.
#[derive(Debug)]
pub struct PathLock {
    _file: std::fs::File,
}

impl Drop for PathLock {
    fn drop(&mut self) {
        // SAFETY: the file still owns this live descriptor. flock touches no
        // memory; LOCK_UN releases the shared open file description's lock,
        // including any duplicate inherited by a concurrent fork.
        let _ = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Set how many connections `listener` holds that it has not accepted yet,
/// by a second `listen(2)` on the bound socket. For tests: the standard
/// library asks for the kernel's largest queue, which a test cannot fill
/// inside a process's descriptor limit. With a length of 0 the kernel holds
/// one waiting connection and the next connect finds no room (measured on
/// Linux only; no other kernel's count is claimed).
///
/// Built for this crate's own tests and behind the `test-support` feature,
/// which no shipped build enables.
#[cfg(any(test, feature = "test-support"))]
pub fn set_backlog(listener: &UnixListener, backlog: i32) -> io::Result<()> {
    // SAFETY: the descriptor is the live listener's, borrowed for the call;
    // listen(2) on a listening socket changes its queue length only.
    let rc = unsafe { libc::listen(listener.as_raw_fd(), backlog) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Bind a listening stream socket at `path` (see the module documentation
/// for the lock, directory, mode and stale-socket rules).
pub fn bind(path: &Path) -> io::Result<LocalListener> {
    bind_after(path, || Ok::<(), io::Error>(())).map(|(listener, ())| listener)
}

/// [`bind`], with one step of the caller's run before the socket is placed
/// under its name (VIBE-3486, M28's mend).
///
/// For an owner whose readiness is its socket's name (the supervisor reads a
/// role ready when its declared path names another file than before the
/// start): what the owner must hold before it is ready, it takes in
/// `before_placing`. The order is fixed: the path lock is taken, a live
/// socket at the path is refused, the listener is bound under the temporary
/// name and set to `0600`, THEN `before_placing` runs, and the rename over
/// the final path is the call's last act. So while the step runs this
/// process holds the path lock, the path names no socket of this call (a
/// dead owner's socket is still the file there, and refuses a connect), and
/// a binder that loses the lock never runs the step.
///
/// An error of the step is returned unchanged: the temporary socket is
/// removed, the listener closes, the lock is released and nothing is placed
/// at `path`. The step's value comes back beside the listener.
pub fn bind_after<T, E: From<io::Error>>(
    path: &Path,
    before_placing: impl FnOnce() -> Result<T, E>,
) -> Result<(LocalListener, T), E> {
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
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lock");
    let lock = lock_path(&parent.join(lock_name))?;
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
            )
            .into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&temporary)?;
    if let Err(error) =
        std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(SOCKET_MODE))
    {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.into());
    }
    // The caller's step, before the socket has its name. On its error the
    // temporary goes, and the listener and then the lock drop with it.
    let value = match before_placing() {
        Ok(value) => value,
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            return Err(error);
        }
    };
    if let Err(error) = std::fs::rename(&temporary, path) {
        let _ = std::fs::remove_file(&temporary);
        return Err(error.into());
    }
    Ok((LocalListener { listener, lock }, value))
}

/// An exclusive, non-blocking `flock(2)` on the file at `path` (created with
/// mode `0600`, never followed through a symlink), held until the returned
/// lock drops; another holder answers [`std::io::ErrorKind::AddrInUse`], as
/// [`bind`]'s own path lock does. For a mutual exclusion that needs no
/// socket: no `sun_path` bound applies to `path`, where [`bind`]'s temporary
/// socket name adds `.<pid>.tmp` to an already long name.
pub fn exclusive_lock(path: &Path) -> io::Result<PathLock> {
    lock_path(path)
}

/// Open (creating with mode `0600`) the lock file at `path` and take an
/// exclusive, non-blocking `flock(2)` on it. A lock another descriptor
/// holds answers [`std::io::ErrorKind::AddrInUse`].
fn lock_path(path: &Path) -> io::Result<PathLock> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(SOCKET_MODE)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    // SAFETY: flock takes the live descriptor `file` owns and an operation
    // flag; it touches no memory. The descriptor stays owned by `file`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let error = io::Error::last_os_error();
        return Err(if error.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::AddrInUse,
                "another listener holds the socket path's lock",
            )
        } else {
            error
        });
    }
    Ok(PathLock { _file: file })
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

/// Connect to the local stream socket at `path`. On Linux the connect
/// waits at most `within`; on every other target it is the standard
/// library's connect and is not bounded by this function.
///
/// The standard library's connect has no bound: against a listener whose
/// queue is full it waits for as long as the queue stays full. Here, on
/// Linux, the kernel bounds the one connect: the socket's send time limit
/// (`SO_SNDTIMEO`) is set to `within` before `connect(2)`, and the kernel
/// answers a connect that found no room for that long with `EAGAIN`. That
/// answer is returned as [`io::ErrorKind::TimedOut`], so a caller can tell
/// it from a refused connect ([`io::ErrorKind::ConnectionRefused`]: nobody
/// listens) and from a path that is not there
/// ([`io::ErrorKind::NotFound`]). There is one connect and no second try:
/// a signal that interrupts the wait ends the call with
/// [`io::ErrorKind::Interrupted`], before the bound.
///
/// The limit is the connect's alone. It is taken off the socket again
/// before the stream is returned, so no later write of the caller is
/// bounded by it.
///
/// A `within` of zero is refused with [`io::ErrorKind::InvalidInput`]:
/// zero is the kernel's word for "no limit", and a caller that asked for a
/// bound must not get none. A bound below a microsecond is one microsecond.
/// A path that is empty, holds a NUL byte or does not fit a socket address
/// is refused the same way.
///
/// Measured on Linux only (the tests below run on the build's own kernel).
/// What another kernel does with a full queue is not measured on that
/// kernel, and no bound is claimed there.
pub fn connect_within(path: &Path, within: Duration) -> io::Result<UnixStream> {
    if within.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a connect bound of zero is no bound",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        connect_bounded(path, within)
    }
    #[cfg(not(target_os = "linux"))]
    {
        UnixStream::connect(path)
    }
}

/// [`connect_within`] where the kernel bounds the connect.
#[cfg(target_os = "linux")]
fn connect_bounded(path: &Path, within: Duration) -> io::Result<UnixStream> {
    use std::os::fd::{FromRawFd, OwnedFd};

    let address = unix_address(path)?;
    let length = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>())
        .map_err(|_| io::Error::other("sockaddr_un size does not fit socklen_t"))?;
    // SAFETY: socket(2) takes no pointer. A descriptor it returns is new
    // and owned by nobody else.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is the open descriptor socket(2) just returned, and
    // nothing else owns it. `OwnedFd` closes it on every way out.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    set_send_time_limit(socket.as_raw_fd(), Some(within))?;
    // SAFETY: `address` is a live, initialised `sockaddr_un` and `length`
    // is its size; connect(2) only reads it. The descriptor is `socket`'s,
    // borrowed for the call.
    let rc = unsafe {
        libc::connect(
            socket.as_raw_fd(),
            std::ptr::addr_of!(address).cast::<libc::sockaddr>(),
            length,
        )
    };
    if rc != 0 {
        let error = io::Error::last_os_error();
        // The kernel's word for a connect that found the listener's queue
        // full for the whole send time limit.
        return Err(if error.raw_os_error() == Some(libc::EAGAIN) {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "the listener's queue stayed full for the whole connect bound",
            )
        } else {
            error
        });
    }
    set_send_time_limit(socket.as_raw_fd(), None)?;
    Ok(UnixStream::from(socket))
}

/// The address of the pathname socket at `path`.
#[cfg(target_os = "linux")]
fn unix_address(path: &Path) -> io::Result<libc::sockaddr_un> {
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is plain data for which all-zero bytes are a
    // valid value.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    // One byte stays zero after the path: the kernel reads a pathname
    // address up to its first NUL.
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket path is empty, holds a NUL byte or does not fit a socket address",
        ));
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    Ok(address)
}

/// Set the send time limit of the socket `fd` (`SO_SNDTIMEO`), or take it
/// off with `None`. The descriptor stays owned by the caller.
#[cfg(target_os = "linux")]
fn set_send_time_limit(fd: RawFd, limit: Option<Duration>) -> io::Result<()> {
    // SAFETY: `timeval` is plain data for which all-zero bytes are a valid
    // value: no limit.
    let mut value: libc::timeval = unsafe { std::mem::zeroed() };
    if let Some(limit) = limit {
        value.tv_sec = limit.as_secs().try_into().unwrap_or(i32::MAX.into());
        value.tv_usec = limit.subsec_micros() as _;
        // The kernel reads a limit of nothing as "no limit": a bound below
        // a microsecond stays a bound.
        if value.tv_sec == 0 && value.tv_usec == 0 {
            value.tv_usec = 1;
        }
    }
    let length = libc::socklen_t::try_from(std::mem::size_of::<libc::timeval>())
        .map_err(|_| io::Error::other("timeval size does not fit socklen_t"))?;
    // SAFETY: `value` is a live, initialised `timeval` and `length` is its
    // size; setsockopt(2) only reads it. The descriptor is borrowed, never
    // closed.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            std::ptr::addr_of!(value).cast::<libc::c_void>(),
            length,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether the next read on `stream` would return end of file.
///
/// `true` means exactly that: the peer has closed the connection, or has
/// shut down its writing half, and nothing is waiting to be read. With a
/// byte waiting the answer is `false`, even when the peer has already
/// closed behind that byte. That is the safe side for a caller that
/// releases what a connection holds once its peer has gone: the connection
/// counts as open until its own reader has taken what the peer sent first.
///
/// The question is one `recv(2)` of one byte into a local buffer with
/// `MSG_PEEK | MSG_DONTWAIT`, on the descriptor borrowed from `stream`. It
/// takes nothing off the socket, sets no socket option and leaves the
/// blocking mode alone, so it may be asked while another handle to the same
/// socket is blocked in a read, and that read still gets what arrives next.
///
/// A call that would have to wait answers `false`: nothing is waiting and
/// the peer is still there. A call a signal interrupted is made again. A
/// reset connection (`ECONNRESET`) answers `true`: on a local stream socket
/// a peer that closes while bytes this side sent lie unread on its side
/// shows here as a reset, and the connection has ended either way. The
/// kernel reports a pending reset once, so after this answer the
/// connection's own reader may read end of file where it would have read
/// the reset. Every other error is returned.
pub fn peer_closed(stream: &UnixStream) -> io::Result<bool> {
    let mut byte = 0u8;
    loop {
        // SAFETY: `byte` is a live one-byte local and the length passed is 1,
        // so recv writes at most that byte. MSG_PEEK leaves the socket's
        // queue as it is and MSG_DONTWAIT applies to this call alone. The
        // descriptor is borrowed from `stream`, never closed.
        let n = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                std::ptr::addr_of_mut!(byte).cast::<libc::c_void>(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n >= 0 {
            return Ok(n == 0);
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => return Ok(false),
            io::ErrorKind::ConnectionReset => return Ok(true),
            _ => return Err(error),
        }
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

    /// The local principal id is `local:<effective uid>`, and the id sealed
    /// for a peer credential carrying this process's uid is the same string.
    #[test]
    fn local_principal_is_the_effective_uid_under_the_local_prefix() {
        let uid = effective_uid();
        assert_eq!(
            local_principal(),
            format!("local:{uid}"),
            "OBSERVED {}; EXPECTED local:{uid}",
            local_principal()
        );
        assert_eq!(principal_for_uid(uid), local_principal());
        assert_eq!(principal_for_uid(0), "local:0");
        assert!(local_principal().starts_with("local:"));
    }

    // exclusive_lock (public since 6a7f962e8; attach's per-session start lock).
    #[test]
    fn exclusive_lock_refuses_a_second_holder_with_addr_in_use() {
        let dir = scratch("xlock-busy");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("start.lock");
        let first = exclusive_lock(&path).expect("the first holder locks");
        let second = exclusive_lock(&path);
        assert_eq!(
            second.as_ref().map_err(io::Error::kind).err(),
            Some(io::ErrorKind::AddrInUse),
            "OBSERVED second lock {second:?}; EXPECTED AddrInUse while the first is held"
        );
        drop(first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exclusive_lock_is_free_again_after_the_holder_drops() {
        let dir = scratch("xlock-free");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("start.lock");
        drop(exclusive_lock(&path).expect("the first holder locks"));
        let again = exclusive_lock(&path);
        assert!(
            again.is_ok(),
            "OBSERVED {again:?}; EXPECTED the path to lock again once the holder dropped"
        );
        drop(again);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exclusive_lock_refuses_a_symlink_at_the_path() {
        let dir = scratch("xlock-link");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("elsewhere");
        std::fs::write(&target, b"").unwrap();
        let path = dir.join("start.lock");
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let locked = exclusive_lock(&path);
        assert!(
            locked.is_err(),
            "OBSERVED {locked:?}; EXPECTED O_NOFOLLOW to refuse a symlink at the lock path"
        );
        std::fs::remove_dir_all(&dir).unwrap();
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
        // No temporary name is left beside it: the socket and its lock file.
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                std::ffi::OsString::from(".s.sock.lock"),
                std::ffi::OsString::from("s.sock")
            ]
        );
        assert_eq!(mode(&dir.join(".s.sock.lock")), SOCKET_MODE);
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
        let bound = bind(&path).unwrap();
        let listener = bound.listener();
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
        drop(bound);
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

    /// What a step of [`bind_after`] saw of the socket's directory.
    #[derive(Debug, PartialEq, Eq)]
    struct Seen {
        /// The inode at the socket's path, when something is there.
        at_path: Option<u64>,
        /// Whether a connect to the path was accepted.
        connects: bool,
        /// What a second taker of the path lock was answered.
        second_lock: Option<io::ErrorKind>,
    }

    fn look(dir: &Path, path: &Path) -> Seen {
        Seen {
            at_path: std::fs::symlink_metadata(path).ok().map(|meta| meta.ino()),
            connects: UnixStream::connect(path).is_ok(),
            second_lock: exclusive_lock(&dir.join(".s.sock.lock"))
                .map(drop)
                .map_err(|error| error.kind())
                .err(),
        }
    }

    /// An owner's own error, to show the step's error comes back as it is.
    #[derive(Debug, PartialEq, Eq)]
    enum StepError {
        Io(io::ErrorKind),
        Refused(&'static str),
    }

    impl From<io::Error> for StepError {
        fn from(error: io::Error) -> Self {
            Self::Io(error.kind())
        }
    }

    // bind_after (VIBE-3486, M28's mend): an owner whose readiness is its
    // socket's name takes what it must hold before that name is placed.
    #[test]
    fn bind_after_runs_its_step_under_the_path_lock_before_the_socket_has_its_name() {
        let dir = scratch("after-fresh");
        let path = dir.join("s.sock");
        let (listener, seen) =
            bind_after(&path, || Ok::<_, io::Error>(look(&dir, &path))).expect("bound");
        assert_eq!(
            seen,
            Seen {
                at_path: None,
                connects: false,
                second_lock: Some(io::ErrorKind::AddrInUse),
            },
            "OBSERVED the step saw {seen:?}; EXPECTED nothing at the path yet, no connect, and the path lock held"
        );
        assert_eq!(mode(&path), SOCKET_MODE);
        assert!(
            UnixStream::connect(&path).is_ok(),
            "the socket listens once the call returned"
        );
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The supervisor reads a role ready when its declared path names
    /// another file than before the start. A dead owner's socket stays at
    /// the path, the same file, until the step has run.
    #[test]
    fn bind_after_leaves_a_dead_owners_socket_at_the_path_until_its_step_has_run() {
        let dir = scratch("after-stale");
        let path = dir.join("s.sock");
        drop(bind(&path).unwrap());
        let stale = std::fs::symlink_metadata(&path).unwrap().ino();
        let (listener, seen) =
            bind_after(&path, || Ok::<_, io::Error>(look(&dir, &path))).expect("bound");
        assert_eq!(
            seen,
            Seen {
                at_path: Some(stale),
                connects: false,
                second_lock: Some(io::ErrorKind::AddrInUse),
            },
            "OBSERVED the step saw {seen:?}; EXPECTED the dead owner's socket (inode {stale}) still at the path, refusing a connect, under the path lock"
        );
        let placed = std::fs::symlink_metadata(&path).unwrap().ino();
        assert_ne!(
            placed, stale,
            "the path names the new socket once the call returned"
        );
        assert!(UnixStream::connect(&path).is_ok());
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_step_that_fails_places_no_socket_frees_the_lock_and_its_error_comes_back_unchanged() {
        let dir = scratch("after-refused");
        let path = dir.join("s.sock");
        let refused = bind_after(&path, || {
            Err::<(), _>(StepError::Refused("the store is held"))
        });
        assert_eq!(
            refused.as_ref().map(|_| ()),
            Err(&StepError::Refused("the store is held")),
            "OBSERVED {refused:?}; EXPECTED the step's own error"
        );
        drop(refused);
        let mut left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [".s.sock.lock"],
            "OBSERVED {left:?} in the directory; EXPECTED the lock file only: no socket and no temporary"
        );
        let again = bind(&path);
        assert!(
            again.is_ok(),
            "OBSERVED {again:?}; EXPECTED the path to bind once the refused call returned"
        );
        drop(again);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bind_that_is_refused_never_runs_the_step() {
        let dir = scratch("after-busy");
        let path = dir.join("s.sock");
        let first = bind(&path).unwrap();
        let mut ran = false;
        let second = bind_after(&path, || {
            ran = true;
            Ok::<_, StepError>(())
        });
        assert_eq!(
            second.as_ref().map(|_| ()),
            Err(&StepError::Io(io::ErrorKind::AddrInUse)),
            "OBSERVED {second:?}; EXPECTED AddrInUse while the first listener lives"
        );
        drop(second);
        assert!(
            !ran,
            "OBSERVED the step ran; EXPECTED a binder that loses the path lock to run nothing of the caller's"
        );
        drop(first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn two_concurrent_binds_make_one_listener_and_one_addr_in_use() {
        let dir = scratch("race");
        for iteration in 0..16 {
            // A fork in a sibling test can temporarily inherit descriptors
            // before exec; no iteration shares a socket path with the last.
            let path = dir.join(format!("s-{iteration}.sock"));
            let start = std::sync::Arc::new(std::sync::Barrier::new(2));
            let binders: Vec<_> = (0..2)
                .map(|_| {
                    let start = start.clone();
                    let path = path.clone();
                    std::thread::spawn(move || {
                        start.wait();
                        bind(&path)
                    })
                })
                .collect();
            let results: Vec<_> = binders
                .into_iter()
                .map(|binder| binder.join().unwrap())
                .collect();
            let listeners: Vec<_> = results.iter().filter(|result| result.is_ok()).collect();
            assert_eq!(listeners.len(), 1, "exactly one bind wins: {results:?}");
            let refused: Vec<_> = results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .collect();
            assert_eq!(refused.len(), 1);
            assert_eq!(refused[0].kind(), io::ErrorKind::AddrInUse);
            // The winner's socket is the one at the path.
            assert!(UnixStream::connect(&path).is_ok());
            drop(results);
        }
        // While a listener lives, its lock refuses a later binder even
        // before the stale check would; once dropped, the path binds again.
        let path = dir.join("held.sock");
        let held = bind(&path).unwrap();
        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(held);
        drop(bind(&path).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_duplicate_descriptor_cannot_extend_the_dropped_owners_lock() {
        const PROBE: &str = "HV_SYS_DUPLICATE_LOCK_PROBE";
        if std::env::var_os(PROBE).is_none() {
            // A sibling test can fork while the listener lives. Its child
            // briefly keeps the socket live even after this owner drops it.
            // Run the same assertions alone, so only the explicit duplicate
            // can affect the lock lifetime this test measures.
            let output = crate::command::child_command(
                std::env::current_exe().expect("test executable"),
            )
            .args([
                "--exact",
                "local_socket::tests::a_duplicate_descriptor_cannot_extend_the_dropped_owners_lock",
                "--nocapture",
            ])
            .env(PROBE, "1")
            .output()
            .expect("run the duplicate-lock probe");
            assert!(
                output.status.success(),
                "duplicate-lock probe failed: {output:?}"
            );
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
                "the duplicate-lock probe must execute its assertions: {output:?}"
            );
            return;
        }
        let dir = scratch("duplicate-lock");
        let path = dir.join("s.sock");
        let owner = bind(&path).unwrap();
        // dup and fork share the same open file description and flock. Keep
        // that description alive without scheduling a child or waiting on exec.
        let inherited = owner.lock._file.try_clone().unwrap();
        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(owner);
        let next = bind(&path).expect("a duplicate cannot retain the dropped owner's lock");
        assert!(UnixStream::connect(&path).is_ok());
        // Closing the old duplicate must not release the new owner's lock.
        drop(inherited);
        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(next);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_forked_childs_copy_does_not_keep_the_dropped_listener_live() {
        let dir = scratch("fork-copy");
        let path = dir.join("s.sock");
        let owner = bind(&path).unwrap();
        // The test binary runs other tests that spawn children in parallel. A
        // child between fork and exec holds a copy of every descriptor, this
        // listener included. Model that window with a child that only sleeps.
        // SAFETY: the child calls only async-signal-safe functions (usleep,
        // then _exit) and never returns into Rust.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", io::Error::last_os_error());
        if child == 0 {
            // SAFETY: see the fork above; _exit skips every destructor.
            unsafe {
                libc::usleep(300_000);
                libc::_exit(0);
            }
        }
        drop(owner);
        let next = bind(&path).expect("a forked child's copy does not keep the path live");
        assert!(UnixStream::connect(&path).is_ok());
        drop(next);
        let mut status = 0;
        // SAFETY: reaping the child this test forked.
        let reaped = unsafe { libc::waitpid(child, &mut status, 0) };
        assert_eq!(reaped, child);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_forked_childs_copy_does_not_keep_the_dropped_guard_live() {
        let dir = scratch("guard-fork");
        let path = dir.join("s.sock");
        let (listener, lock) = bind(&path).unwrap().into_parts();
        let guard = ListenerGuard::new(listener);
        let runtime_copy = guard.listener().try_clone().unwrap();
        let (mut release, held) = std::os::unix::net::UnixStream::pair().unwrap();
        let held_fd = std::os::fd::AsRawFd::as_raw_fd(&held);
        // SAFETY: the child only calls read and _exit, both async-signal-safe.
        // It retains the inherited descriptors until the parent releases it.
        let child = unsafe { libc::fork() };
        assert!(child >= 0, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            let mut byte = 0u8;
            // SAFETY: held_fd is open and byte is a writable one-byte buffer.
            // _exit skips Rust destructors and never returns into the test runner.
            unsafe {
                let read = libc::read(held_fd, std::ptr::addr_of_mut!(byte).cast(), 1);
                libc::_exit(if read == 1 { 0 } else { 1 });
            }
        }
        drop(guard);
        drop(lock);
        let next = bind(&path);
        std::io::Write::write_all(&mut release, &[1]).unwrap();
        let mut status = 0;
        // SAFETY: reaping the child this test forked, with writable status storage.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert_eq!(status, 0, "child waited for the parent's release");
        let next = next.expect("the guard shuts down the child's copy before rebind");
        assert!(UnixStream::connect(&path).is_ok());
        drop(runtime_copy);
        assert_eq!(bind(&path).unwrap_err().kind(), io::ErrorKind::AddrInUse);
        drop(next);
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

    /// The bound of every wait in the `peer_closed` tests: a read of a byte
    /// that should be there, and the word of the thread that reads.
    const WAIT: std::time::Duration = std::time::Duration::from_secs(10);

    /// A connected pair whose reads give up after [`WAIT`]. The bound is the
    /// tests' own: `peer_closed` sets nothing on a socket.
    fn pair() -> (UnixStream, UnixStream) {
        let (near, far) = UnixStream::pair().unwrap();
        near.set_read_timeout(Some(WAIT)).unwrap();
        far.set_read_timeout(Some(WAIT)).unwrap();
        (near, far)
    }

    /// `peer_closed`'s answer with an error as its kind, so two answers
    /// compare.
    fn asked(stream: &UnixStream) -> Result<bool, io::ErrorKind> {
        peer_closed(stream).map_err(|error| error.kind())
    }

    #[test]
    fn peer_closed_is_false_for_an_open_connection_with_nothing_waiting() {
        let (near, _far) = pair();
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(false),
            "OBSERVED {answer:?} for an open, idle connection; EXPECTED Ok(false)"
        );
    }

    #[test]
    fn peer_closed_is_false_with_a_byte_waiting_and_takes_nothing_off_the_socket() {
        let (mut near, mut far) = pair();
        far.write_all(b"x").unwrap();
        // Asked twice: the first ask left the byte where it was.
        for ask in 1..=2 {
            let answer = asked(&near);
            assert_eq!(
                answer,
                Ok(false),
                "OBSERVED {answer:?} at ask {ask} with a byte waiting and the peer open; EXPECTED Ok(false)"
            );
        }
        let mut got = [0u8; 1];
        near.read_exact(&mut got).unwrap();
        assert_eq!(
            &got, b"x",
            "OBSERVED {got:?} read after the asks; EXPECTED the byte the peer wrote"
        );
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(false),
            "OBSERVED {answer:?} once the byte was read, the peer still open; EXPECTED Ok(false)"
        );
    }

    #[test]
    fn peer_closed_is_false_while_a_closed_peers_byte_waits_and_true_once_it_is_read() {
        let (mut near, mut far) = pair();
        far.write_all(b"x").unwrap();
        drop(far);
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(false),
            "OBSERVED {answer:?} with the peer closed behind one unread byte; EXPECTED Ok(false): the next read returns that byte"
        );
        let mut got = [0u8; 1];
        near.read_exact(&mut got).unwrap();
        assert_eq!(
            &got, b"x",
            "OBSERVED {got:?} read after the ask; EXPECTED the byte the peer wrote"
        );
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(true),
            "OBSERVED {answer:?} once the closed peer's byte was read; EXPECTED Ok(true)"
        );
    }

    #[test]
    fn peer_closed_is_true_once_the_peer_is_dropped() {
        let (mut near, far) = pair();
        drop(far);
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(true),
            "OBSERVED {answer:?} with the peer dropped and nothing waiting; EXPECTED Ok(true)"
        );
        // What the answer says: the next read is the end of file.
        let mut got = [0u8; 1];
        let read = near.read(&mut got).map_err(|error| error.kind());
        assert_eq!(
            read,
            Ok(0),
            "OBSERVED {read:?} from the read after the ask; EXPECTED end of file"
        );
    }

    #[test]
    fn peer_closed_is_true_when_the_peer_shut_down_its_writing_half_only() {
        let (near, far) = pair();
        far.shutdown(std::net::Shutdown::Write).unwrap();
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(true),
            "OBSERVED {answer:?} with the peer's writing half shut down and nothing waiting; EXPECTED Ok(true)"
        );
        drop(far);
    }

    #[test]
    fn peer_closed_is_true_when_the_peer_closed_with_this_sides_bytes_unread() {
        let (mut near, far) = pair();
        near.write_all(b"never read").unwrap();
        // The peer closes with those bytes unread on its side, which a local
        // stream socket shows this side as a reset where the platform does.
        drop(far);
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(true),
            "OBSERVED {answer:?} with the peer closed and this side's bytes unread on its side; EXPECTED Ok(true), for a reset as for an end of file"
        );
        // The connection's own read ends it, as an end of file or as the
        // reset.
        let mut got = [0u8; 1];
        let read = near.read(&mut got).map_err(|error| error.kind());
        assert!(
            matches!(read, Ok(0) | Err(io::ErrorKind::ConnectionReset)),
            "OBSERVED {read:?} from the read after the ask; EXPECTED end of file or the reset"
        );
    }

    #[test]
    fn peer_closed_answers_beside_a_blocked_read_which_still_gets_the_next_byte() {
        let (near, mut far) = pair();
        let mut reader = near.try_clone().unwrap();
        let (entering, entered) = std::sync::mpsc::channel();
        let (said, read) = std::sync::mpsc::channel();
        let blocked = std::thread::spawn(move || {
            let mut got = [0u8; 1];
            let _ = entering.send(());
            let byte = reader.read_exact(&mut got).map(|()| got[0]);
            let _ = said.send(byte.map_err(|error| error.kind()));
        });
        entered
            .recv_timeout(WAIT)
            .expect("the reading thread started");
        // The other handle is in its read now, or about to enter it. Either
        // way nothing waits on the socket and the peer is there.
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(false),
            "OBSERVED {answer:?} asked beside a handle that reads the same socket; EXPECTED Ok(false)"
        );
        far.write_all(b"y").unwrap();
        let got = read.recv_timeout(WAIT);
        assert_eq!(
            got,
            Ok(Ok(b'y')),
            "OBSERVED {got:?} from the read on the other handle; EXPECTED the byte the peer wrote after the ask"
        );
        blocked.join().unwrap();
        let answer = asked(&near);
        assert_eq!(
            answer,
            Ok(false),
            "OBSERVED {answer:?} once the other handle had read the byte; EXPECTED Ok(false)"
        );
    }
    /// What a connect answered, for a message: `Ok("connected")` or the
    /// error's kind.
    fn kind_of(outcome: &io::Result<UnixStream>) -> Result<&'static str, io::ErrorKind> {
        outcome
            .as_ref()
            .map(|_| "connected")
            .map_err(io::Error::kind)
    }

    /// A listener at a fresh path that accepts nothing and whose queue is
    /// full: the queue is set to nothing by a second `listen(2)` on the
    /// bound socket (the standard library asks for the kernel's largest
    /// queue), and one plain connect, which must succeed, fills it. The
    /// next connect finds no room. Returns the directory, the socket's
    /// path, the listener and the connection that fills the queue.
    #[cfg(target_os = "linux")]
    fn full_listener(tag: &str) -> (PathBuf, PathBuf, UnixListener, UnixStream) {
        let dir = scratch(tag);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        set_backlog(&listener, 0).expect("listen(fd, 0)");
        let filler = UnixStream::connect(&path);
        assert!(
            filler.is_ok(),
            "OBSERVED {:?} from the plain connect that fills the queue; EXPECTED a connection: without it the queue is not full and the connect under test is not timed",
            kind_of(&filler)
        );
        (dir, path, listener, filler.unwrap())
    }

    /// `connect_within` on a thread of its own, awaited for ten seconds: a
    /// connect that does not come back is reported as `None`, not waited
    /// for. With it, how long the connect took.
    #[cfg(target_os = "linux")]
    fn connect_on_a_thread(
        path: &Path,
        within: Duration,
    ) -> Option<(io::Result<UnixStream>, Duration)> {
        let (answer, answered) = std::sync::mpsc::channel();
        let path = path.to_path_buf();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let outcome = connect_within(&path, within);
            let _ = answer.send((outcome, started.elapsed()));
        });
        answered.recv_timeout(Duration::from_secs(10)).ok()
    }

    /// What [`connect_on_a_thread`] saw, for a message.
    #[cfg(target_os = "linux")]
    fn seen(answered: &Option<(io::Result<UnixStream>, Duration)>) -> String {
        match answered {
            None => "no answer in ten seconds".to_owned(),
            Some((outcome, took)) => format!("{:?} after {took:?}", kind_of(outcome)),
        }
    }

    /// The queue's length as tests of other crates set it: with a length
    /// of nothing the listener holds one connection it has not accepted and
    /// the next bounded connect ends timed out; set wider again, the next
    /// connect gets in.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_queue_set_to_nothing_holds_one_connection_and_gives_the_next_no_room() {
        let dir = scratch("backlog");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        set_backlog(&listener, 0).expect("the queue's length is set");

        let first = connect_on_a_thread(&path, Duration::from_secs(2));
        let first_seen = seen(&first);
        let within = Duration::from_millis(300);
        let second = connect_on_a_thread(&path, within);
        let second_seen = seen(&second);
        set_backlog(&listener, 8).expect("the queue's length is set again");
        let third = connect_on_a_thread(&path, Duration::from_secs(2));
        let third_seen = seen(&third);
        drop(listener);
        assert!(
            matches!(&first, Some((Ok(_), _))),
            "OBSERVED {first_seen}; EXPECTED the one connection a queue of nothing holds"
        );
        assert!(
            matches!(&second, Some((Err(error), _)) if error.kind() == io::ErrorKind::TimedOut),
            "OBSERVED {second_seen}; EXPECTED the timed-out kind after {within:?}: the queue is full"
        );
        assert!(
            matches!(&third, Some((Ok(_), _))),
            "OBSERVED {third_seen}; EXPECTED a connection once the queue is eight long"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The bound, on the kernel this test runs on: the listener's queue is
    /// full and it accepts nothing, so the connect can only wait. It must
    /// come back with the timed-out kind, not before a good part of its
    /// bound and well inside the guard.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_connect_to_a_full_queue_ends_timed_out_at_its_bound() {
        let (dir, path, listener, filler) = full_listener("bound");
        let within = Duration::from_millis(300);
        let answered = connect_on_a_thread(&path, within);
        let observed = seen(&answered);
        // A connect that is still waiting is let go before the verdict.
        drop(filler);
        drop(listener);
        assert!(
            matches!(
                &answered,
                Some((Err(error), took))
                    if error.kind() == io::ErrorKind::TimedOut
                        && *took >= within / 2
                        && *took < Duration::from_secs(5)
            ),
            "OBSERVED {observed}; EXPECTED the timed-out kind, no sooner than half of the bound of {within:?} and inside five seconds: the listener's queue is full and it accepts nothing"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A bound below a microsecond is still a bound: the kernel reads a
    /// send time limit of nothing as "no limit", and the function must not
    /// hand it one.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bound_below_a_microsecond_is_still_a_bound() {
        let (dir, path, listener, filler) = full_listener("tiny");
        let answered = connect_on_a_thread(&path, Duration::from_nanos(1));
        let observed = seen(&answered);
        drop(filler);
        drop(listener);
        assert!(
            matches!(
                &answered,
                Some((Err(error), took))
                    if error.kind() == io::ErrorKind::TimedOut && *took < Duration::from_secs(5)
            ),
            "OBSERVED {observed}; EXPECTED the timed-out kind inside five seconds for a bound of one nanosecond against a full queue"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The control for the wait itself: a connect that finds the queue full
    /// and gets room inside its bound succeeds.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_connect_that_gets_room_inside_its_bound_succeeds() {
        let (dir, path, listener, _filler) = full_listener("room");
        let accepting = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            // The filling connection first, then the one under test.
            let first = listener.accept().map(|(stream, _)| stream);
            let second = listener.accept().map(|(stream, _)| stream);
            (first.is_ok(), second.is_ok())
        });
        let answered = connect_on_a_thread(&path, Duration::from_secs(8));
        let observed = seen(&answered);
        assert!(
            matches!(&answered, Some((Ok(_), _))),
            "OBSERVED {observed}; EXPECTED a connection: the listener took one connection off its full queue inside the bound of eight seconds"
        );
        assert_eq!(accepting.join().unwrap(), (true, true));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The bound is the connect's alone: the stream it returns carries no
    /// send time limit, so no later write of the caller is bounded by a
    /// figure it did not ask for.
    #[test]
    fn a_connected_stream_carries_no_send_time_limit() {
        let dir = scratch("limit");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mut client = connect_within(&path, Duration::from_secs(5)).unwrap();
        let (mut served, _) = listener.accept().unwrap();
        let limit = client.write_timeout().unwrap();
        assert_eq!(
            limit, None,
            "OBSERVED the send time limit {limit:?} on the returned stream; EXPECTED none: the bound is the connect's alone"
        );
        client.write_all(b"ping").unwrap();
        let mut got = [0u8; 4];
        served.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A bound of zero is refused: zero is the kernel's word for "no
    /// limit", and a caller that asked for a bound must not get none.
    #[test]
    fn a_bound_of_zero_is_refused_as_invalid_input() {
        let dir = scratch("zero");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let outcome = connect_within(&path, Duration::ZERO);
        assert!(
            matches!(&outcome, Err(error) if error.kind() == io::ErrorKind::InvalidInput),
            "OBSERVED {:?}; EXPECTED invalid input for a bound of zero, with a listener that would have taken the connection",
            kind_of(&outcome)
        );
        drop(listener);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A caller can tell a connect that ran out of its time from one that
    /// was refused and from a path that is not there: neither of these two
    /// is the timed-out kind.
    #[test]
    fn a_missing_path_and_a_socket_nobody_listens_on_are_not_timed_out() {
        let dir = scratch("kinds");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let missing = connect_within(&path, Duration::from_secs(2));
        assert!(
            matches!(&missing, Err(error) if error.kind() == io::ErrorKind::NotFound),
            "OBSERVED {:?}; EXPECTED not found for a path that is not there",
            kind_of(&missing)
        );
        // The listener is gone and its socket file remains.
        drop(UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        // Asked again for a moment while it is taken: the tests of this
        // crate run as threads of one process and several start children. A
        // child made between the bind and the drop holds a copy of the
        // listener until its exec, and a connect in that moment is truly
        // taken. Any refusal ends the asking at once, whatever its kind.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let refused = loop {
            let outcome = connect_within(&path, Duration::from_secs(2));
            if outcome.is_err() || std::time::Instant::now() >= deadline {
                break outcome;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(
            matches!(&refused, Err(error) if error.kind() == io::ErrorKind::ConnectionRefused),
            "OBSERVED {:?}; EXPECTED connection refused for a socket nobody listens on",
            kind_of(&refused)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
