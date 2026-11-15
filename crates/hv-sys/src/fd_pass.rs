//! Pass one descriptor and its tag over a Linux Unix-domain socket pair.
//!
//! `SOCK_SEQPACKET` preserves message boundaries, so one tag pairs with one fd.
//! Tags are opaque bytes; callers check bundle seals and verify digests.
//!
//! A spawner calls [`pass_bundle_socket`] to pass the bundle socket as fd 3 and
//! to mark the child's environment with the spawner pid. The child calls
//! [`take_inherited_bundle_socket`] once at startup. The marker proves that fd 3
//! was passed at exec by its parent. While fd 3 stays open, no safe constructor
//! can create a second owner of it; closing it needs an owner, which only this
//! function creates, once per process. The residual assumption is that the
//! marker is set only by [`pass_bundle_socket`]. The marker stores the parent
//! pid because `std::process::Command` fixes the child's environment before
//! fork, so the spawner cannot write the child's own pid; `getppid()` gives the
//! same refusal to a grandchild that inherited the environment.
//!
//! The take also requires `FD_CLOEXEC` to be clear on fd 3. The descriptor
//! [`pass_bundle_socket`] places there always has it clear, while sockets made
//! by std, common socket crates and [`seqpacket_pair`] have it set. That closes
//! one concrete path: a grandchild orphaned and reparented to the spawner (a
//! subreaper) passes the parent check, its inherited fd 3 was closed at exec,
//! and the first socket safe code opens lands on fd 3. The remaining residual is
//! a safe crate that creates a socket without `FD_CLOEXEC`, combined with that
//! reparenting. No crate in the workspace sets `PR_SET_CHILD_SUBREAPER` today;
//! a spawner that becomes a subreaper must revisit this, or move to exact
//! `getpid()` matching through a custom exec path.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

/// The descriptor number a spawner passes the bundle socket on.
pub const BUNDLE_FD: RawFd = 3;

/// Set by the spawner to its own pid (the child's parent pid) when it passes fd 3.
pub const BUNDLE_FD_PARENT_ENV: &str = "HV_BUNDLE_FD_PARENT";

// SAFETY: CMSG_SPACE computes a size from a small constant; it dereferences nothing.
const CONTROL_LEN: usize = unsafe { libc::CMSG_SPACE(size_of::<libc::c_int>() as _) as usize };
// SAFETY: CMSG_LEN computes the header size; it dereferences nothing.
const HEADER_LEN: usize = unsafe { libc::CMSG_LEN(0) as usize };

// The union places both fields at offset zero and gives the byte storage
// cmsghdr alignment. The kernel sees exactly CONTROL_LEN bytes.
#[repr(C)]
union Control {
    _align: libc::cmsghdr,
    bytes: [u8; CONTROL_LEN],
}

/// Create a connected `SOCK_SEQPACKET` pair with `FD_CLOEXEC` on both ends.
pub fn seqpacket_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    cvt_retry(|| {
        // SAFETY: fds has room for both descriptors. socketpair writes them
        // only on success, and neither descriptor has another owner.
        unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            ) as libc::ssize_t
        }
    })?;
    // SAFETY: socketpair succeeded and returned two distinct, fresh descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Send one descriptor with a tag of 1 to 4096 bytes in one packet.
///
/// Use a connected Unix `SOCK_SEQPACKET` socket, such as [`seqpacket_pair`].
/// The sender keeps its descriptor. `MSG_NOSIGNAL` suppresses `SIGPIPE`.
pub fn send_fd(sock: BorrowedFd<'_>, fd: BorrowedFd<'_>, tag: &[u8]) -> io::Result<()> {
    if tag.is_empty() || tag.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fd tag must contain 1 to 4096 bytes",
        ));
    }
    let mut control = Control {
        bytes: [0; CONTROL_LEN],
    };
    let mut iov = libc::iovec {
        iov_base: tag.as_ptr().cast_mut().cast(),
        iov_len: tag.len(),
    };
    // SAFETY: zero is valid for every msghdr field, including null pointers.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = std::ptr::addr_of_mut!(control).cast();
    message.msg_controllen = CONTROL_LEN as _;
    // SAFETY: Control's repr(C) union aligns its storage for cmsghdr.
    // CMSG_SPACE reserves the header, one c_int, and padding. The header
    // and unaligned payload writes stay within that initialized storage.
    unsafe {
        let header = message.msg_control.cast::<libc::cmsghdr>();
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = (HEADER_LEN + size_of::<libc::c_int>()) as _;
        libc::CMSG_DATA(header)
            .cast::<libc::c_int>()
            .write_unaligned(fd.as_raw_fd());
    }
    let sent = cvt_retry(|| {
        // SAFETY: sock and fd remain live. message, iov, tag, and control
        // remain valid throughout sendmsg, which only reads these buffers.
        unsafe { libc::sendmsg(sock.as_raw_fd(), &message, libc::MSG_NOSIGNAL) }
    })?;
    if sent != tag.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "sendmsg did not send the complete fd tag",
        ));
    }
    Ok(())
}

/// A received descriptor and tag length, or an orderly peer shutdown.
#[derive(Debug)]
pub enum Received {
    /// One descriptor with `FD_CLOEXEC` set and its tag in the supplied buffer.
    Fd {
        /// The receiver owns this descriptor.
        fd: OwnedFd,
        /// The number of tag bytes written to the supplied buffer.
        tag_len: usize,
    },
    /// The peer closed its sending end.
    Closed,
}

/// Receive one packet that must carry a descriptor.
///
/// Exactly one `SOL_SOCKET` / `SCM_RIGHTS` control message must carry one fd.
/// A data-only packet is `InvalidData`; use [`recv_packet`] on a socket that
/// carries both. Truncated packets or control data return `InvalidData`.
/// Every delivered descriptor closes on rejection, including descriptors in
/// control padding. Linux closes any excess descriptors that do not fit the
/// control buffer. An empty packet without control data is indistinguishable
/// from EOF.
pub fn recv_fd(sock: BorrowedFd<'_>, tag: &mut [u8]) -> io::Result<Received> {
    match recv_packet(sock, tag)? {
        Packet::Fd { fd, tag_len } => Ok(Received::Fd { fd, tag_len }),
        Packet::Data { .. } => Err(invalid_data("packet has no fd")),
        Packet::Closed => Ok(Received::Closed),
    }
}

/// One received `SOCK_SEQPACKET` message.
#[derive(Debug)]
pub enum Packet {
    /// One descriptor, with `FD_CLOEXEC` set, and its tag in the buffer.
    Fd {
        /// The receiver owns this descriptor.
        fd: OwnedFd,
        /// The number of tag bytes written to the buffer.
        tag_len: usize,
    },
    /// Data without a descriptor, written to the buffer.
    Data {
        /// The number of bytes written to the buffer.
        len: usize,
    },
    /// The peer closed its sending end.
    Closed,
}

/// Send one data-only packet of 1 to 4096 bytes, with `MSG_NOSIGNAL`.
///
/// It pairs with [`recv_packet`], which tells it apart from [`send_fd`]'s
/// packets by the absence of a descriptor.
pub fn send_data(sock: BorrowedFd<'_>, data: &[u8]) -> io::Result<()> {
    if data.is_empty() || data.len() > 4096 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "data packet must contain 1 to 4096 bytes",
        ));
    }
    let sent = cvt_retry(|| {
        // SAFETY: sock is live and data is a readable slice of data.len()
        // bytes for the duration of the call; send only reads it.
        unsafe {
            libc::send(
                sock.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_NOSIGNAL,
            )
        }
    })?;
    if sent != data.len() {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "send did not send the complete data packet",
        ));
    }
    Ok(())
}

/// Receive one packet that may carry one descriptor or data alone.
///
/// A packet with a descriptor must carry exactly one, in one
/// `SOL_SOCKET` / `SCM_RIGHTS` control message, and a non-empty tag. Anything
/// else with control data, and any truncation, is `InvalidData`, with every
/// delivered descriptor closed. A packet with no control data is
/// [`Packet::Data`]. An empty packet without control data is
/// indistinguishable from EOF and reads as [`Packet::Closed`].
pub fn recv_packet(sock: BorrowedFd<'_>, tag: &mut [u8]) -> io::Result<Packet> {
    let mut control = Control {
        bytes: [0; CONTROL_LEN],
    };
    let mut iov = libc::iovec {
        iov_base: tag.as_mut_ptr().cast(),
        iov_len: tag.len(),
    };
    // SAFETY: zero is valid for every msghdr field, including null pointers.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = std::ptr::addr_of_mut!(control).cast();
    let tag_len = cvt_retry(|| {
        message.msg_controllen = CONTROL_LEN as _;
        message.msg_flags = 0;
        // SAFETY: sock is live. message points to a live iovec, the writable
        // tag slice, and CONTROL_LEN initialized bytes. Control's repr(C)
        // union provides cmsghdr alignment. recvmsg respects those bounds.
        unsafe { libc::recvmsg(sock.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) }
    })?;

    let mut fds = Vec::new();
    let mut controls = 0;
    let mut invalid = None;
    // SAFETY: successful recvmsg produced kernel-validated control headers
    // and lengths within Control's aligned storage, even with MSG_CTRUNC.
    // CMSG helpers traverse only that returned range. SCM_RIGHTS contains
    // fresh descriptors owned by this receiver; each is read once and
    // immediately transferred to OwnedFd. Payload reads use read_unaligned.
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            controls += 1;
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let length: usize = (*header).cmsg_len as _;
                let data_len = length.saturating_sub(HEADER_LEN);
                let count = data_len / size_of::<libc::c_int>();
                let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
                for index in 0..count {
                    fds.push(OwnedFd::from_raw_fd(data.add(index).read_unaligned()));
                }
                if data_len != size_of::<libc::c_int>() {
                    invalid = Some("SCM_RIGHTS must carry exactly one fd");
                }
            } else {
                invalid = Some("control message must be SOL_SOCKET/SCM_RIGHTS");
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    // Inspect all controls before returning so every delivered fd is owned
    // and closes on error. On 64-bit Linux, padding can hold a second fd.
    if message.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(invalid_data("MSG_CTRUNC: control data was truncated"));
    }
    if message.msg_flags & libc::MSG_TRUNC != 0 {
        return Err(invalid_data("MSG_TRUNC: fd tag was truncated"));
    }
    if tag_len == 0 && controls == 0 {
        return Ok(Packet::Closed);
    }
    if let Some(reason) = invalid {
        return Err(invalid_data(reason));
    }
    if controls == 0 {
        return Ok(Packet::Data { len: tag_len });
    }
    if controls != 1 {
        return Err(invalid_data(
            "packet must carry exactly one control message",
        ));
    }
    if fds.len() != 1 {
        return Err(invalid_data("packet must carry exactly one fd"));
    }
    if tag_len == 0 {
        return Err(invalid_data("fd tag is empty"));
    }
    match fds.pop() {
        Some(fd) => Ok(Packet::Fd { fd, tag_len }),
        None => Err(invalid_data("packet has no fd")),
    }
}

/// Spawner side: pass the socket to the child as fd 3 and set the marker.
///
/// The `Command` owns the socket until it is dropped, so the descriptor stays
/// open until spawn. One spawn per call: a second `spawn()` of the same
/// `Command` would hand the same socket to a second child under the same
/// marker. Call this again with a fresh socket for each child.
pub fn pass_bundle_socket(
    command: &mut std::process::Command,
    socket: OwnedFd,
) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt as _;

    command.env(BUNDLE_FD_PARENT_ENV, std::process::id().to_string());
    // SAFETY: the callback runs in the forked child before exec and calls only
    // dup2 or fcntl with integer arguments on the owned descriptor. Those
    // operations are async-signal-safe, and the closure performs no allocation,
    // locking, or other Rust runtime work.
    unsafe {
        command.pre_exec(move || {
            let raw = socket.as_raw_fd();
            if raw == BUNDLE_FD {
                // SAFETY: F_GETFD reads the flags of the owned descriptor.
                let flags = libc::fcntl(raw, libc::F_GETFD);
                if flags == -1 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: F_SETFD changes only the descriptor flags.
                if libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::dup2(raw, BUNDLE_FD) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

/// Set after the marker has passed its parent check. It remains set after any
/// later refusal, so a failed attempt cannot be retried with a changed fd.
static BUNDLE_TAKEN: AtomicBool = AtomicBool::new(false);

/// Child side: take the inherited bundle socket, at most once per process.
///
/// The marker check runs before the once guard, so a marker for another process
/// does not consume the one allowed attempt. Once the guard is set, it stays
/// set even if a later descriptor or socket check fails. The function checks
/// fd 3, requires an AF_UNIX SOCK_SEQPACKET socket, sets FD_CLOEXEC, and
/// returns the sole owner of that inherited descriptor.
pub fn take_inherited_bundle_socket() -> io::Result<OwnedFd> {
    let marker = std::env::var_os(BUNDLE_FD_PARENT_ENV)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no bundle socket was passed"))?;
    let parent = marker
        .to_str()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the bundle socket parent marker is not a decimal u32",
            )
        })?;
    // SAFETY: getppid takes no pointers and reads only this process's parent id.
    let actual_parent = unsafe { libc::getppid() };
    if u32::try_from(actual_parent).ok() != Some(parent) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the bundle socket was passed to another process",
        ));
    }
    if BUNDLE_TAKEN.swap(true, Ordering::SeqCst) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bundle socket was already taken",
        ));
    }

    // SAFETY: F_GETFD reads fd 3's flags and takes no pointer.
    let flags = unsafe { libc::fcntl(BUNDLE_FD, libc::F_GETFD) };
    if flags == -1 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::EBADF) => io::Error::new(
                io::ErrorKind::NotFound,
                "the bundle socket descriptor is not open",
            ),
            _ => error,
        });
    }
    // pass_bundle_socket's dup2 always leaves fd 3 without FD_CLOEXEC; a
    // descriptor with it set was not passed at exec (see the module docs).
    if flags & libc::FD_CLOEXEC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fd 3 has FD_CLOEXEC set, so it was not passed at exec",
        ));
    }
    let option = |name: libc::c_int| -> io::Result<libc::c_int> {
        let mut value = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value and len are live writable storage for one c_int;
        // getsockopt writes at most len bytes and updates len.
        let rc = unsafe {
            libc::getsockopt(
                BUNDLE_FD,
                libc::SOL_SOCKET,
                name,
                std::ptr::addr_of_mut!(value).cast(),
                &mut len,
            )
        };
        if rc == -1 {
            let error = io::Error::last_os_error();
            return Err(match error.raw_os_error() {
                Some(libc::ENOTSOCK) => io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "the bundle descriptor is not a socket",
                ),
                _ => error,
            });
        }
        Ok(value)
    };
    if option(libc::SO_DOMAIN)? != libc::AF_UNIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bundle socket is not AF_UNIX",
        ));
    }
    if option(libc::SO_TYPE)? != libc::SOCK_SEQPACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the bundle socket is not SOCK_SEQPACKET",
        ));
    }
    // SAFETY: F_SETFD changes only fd 3's descriptor flags.
    if unsafe { libc::fcntl(BUNDLE_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd 3 is open and passed by the parent checked above. The once
    // guard prevents this process from creating a second owner through this API.
    Ok(unsafe { OwnedFd::from_raw_fd(BUNDLE_FD) })
}

fn invalid_data(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn cvt_retry(mut call: impl FnMut() -> libc::ssize_t) -> io::Result<usize> {
    loop {
        let result = call();
        if result != -1 {
            return Ok(result as usize);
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
    use crate::memfd;
    use crate::process::ChildCommandExt;
    use std::io::Read;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    const CHILD_ROLE: &str = "HV_SYS_FD_PASS_CHILD_ROLE";
    const CHILD_TIMEOUT: Duration = Duration::from_secs(60);

    struct ChildGuard(Option<Child>);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn child_command(test: &str, role: &str) -> Command {
        let mut command =
            crate::command::child_command(std::env::current_exe().expect("current test binary"));
        command
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD_ROLE, role)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .create_new_session()
            .die_with_parent();
        command
    }

    fn finish_child(child: &mut ChildGuard) -> std::process::Output {
        let deadline = Instant::now() + CHILD_TIMEOUT;
        loop {
            if child
                .0
                .as_mut()
                .expect("child is still owned")
                .try_wait()
                .expect("wait for child")
                .is_some()
            {
                break;
            }
            assert!(Instant::now() < deadline, "fd pass child did not exit");
            std::thread::sleep(Duration::from_millis(10));
        }
        let child = child.0.as_mut().expect("child is still owned");
        let mut stdout = child.stdout.take().expect("child stdout pipe");
        let mut stdout_bytes = Vec::new();
        stdout
            .read_to_end(&mut stdout_bytes)
            .expect("collect child output");
        let status = child.wait().expect("reap child");
        std::process::Output {
            status,
            stdout: stdout_bytes,
            stderr: Vec::new(),
        }
    }

    #[test]
    fn a_sealed_bundle_and_tag_arrive_together() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        let bytes = b"a QuickJS bundle";
        let bundle = memfd::sealed("fd-pass", bytes).unwrap();
        let tag = [0x42; 32];
        send_fd(sender.as_fd(), bundle.as_fd(), &tag).unwrap();
        let mut received_tag = [0; 32];
        let Received::Fd { fd, tag_len } = recv_fd(receiver.as_fd(), &mut received_tag).unwrap()
        else {
            panic!("expected a descriptor");
        };
        assert_eq!(tag_len, tag.len());
        assert_eq!(received_tag, tag);
        assert_ne!(fd.as_raw_fd(), bundle.as_raw_fd());
        for descriptor in [&sender, &receiver, &fd] {
            // SAFETY: descriptor is live; F_GETFD only reads its flags.
            let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1);
            assert_ne!(flags & libc::FD_CLOEXEC, 0);
        }
        assert!(memfd::seals(fd.as_fd()).unwrap().sealed());
        assert_eq!(
            std::fs::read(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap(),
            bytes
        );
        drop(sender);
        assert!(matches!(
            recv_fd(receiver.as_fd(), &mut received_tag).unwrap(),
            Received::Closed
        ));
    }

    #[test]
    fn a_packet_without_a_descriptor_is_refused() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        let tag = b"no fd";
        // SAFETY: sender is live and tag supplies the readable byte range.
        let sent = unsafe {
            libc::send(
                sender.as_raw_fd(),
                tag.as_ptr().cast(),
                tag.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        assert_eq!(sent, tag.len() as libc::ssize_t);
        assert_eq!(
            recv_fd(receiver.as_fd(), &mut [0; 32]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    // Count only references to this memfd's inode. Other tests may open and
    // close unrelated descriptors concurrently, so total fd counts race.
    fn references(fd: BorrowedFd<'_>) -> usize {
        let target = std::fs::metadata(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|entry| std::fs::metadata(entry.unwrap().path()).ok())
            .filter(|meta| meta.dev() == target.dev() && meta.ino() == target.ino())
            .count()
    }

    #[test]
    fn extra_descriptors_are_refused_and_closed() {
        // Two fds fit the padding on 64-bit Linux. Three force MSG_CTRUNC.
        for count in [2, 3] {
            let (sender, receiver) = seqpacket_pair().unwrap();
            let bundles: Vec<_> = (0..count)
                .map(|_| memfd::sealed("extra-fd", b"bundle").unwrap())
                .collect();
            let before: Vec<_> = bundles.iter().map(|fd| references(fd.as_fd())).collect();
            send_many(sender.as_fd(), &bundles);
            let error = recv_fd(receiver.as_fd(), &mut [0; 32]).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            if count == 3 {
                assert!(error.to_string().contains("MSG_CTRUNC"));
            } else if CONTROL_LEN - HEADER_LEN >= 2 * size_of::<libc::c_int>() {
                assert!(error.to_string().contains("exactly one fd"));
            }
            let after: Vec<_> = bundles.iter().map(|fd| references(fd.as_fd())).collect();
            assert_eq!(after, before, "received descriptors leaked");
        }
    }

    fn send_many(sock: BorrowedFd<'_>, fds: &[OwnedFd]) {
        // SAFETY: CMSG_SPACE computes a size from a small constant without pointers.
        const SPACE: usize =
            unsafe { libc::CMSG_SPACE(3 * size_of::<libc::c_int>() as u32) as usize };
        #[repr(C)]
        union ManyControl {
            _align: libc::cmsghdr,
            bytes: [u8; SPACE],
        }
        let mut control = ManyControl { bytes: [0; SPACE] };
        let mut tag = [1u8; 32];
        let mut iov = libc::iovec {
            iov_base: tag.as_mut_ptr().cast(),
            iov_len: tag.len(),
        };
        // SAFETY: zero is valid for all msghdr fields.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = std::ptr::addr_of_mut!(control).cast();
        assert!(fds.len() <= 3);
        // SAFETY: ManyControl is cmsghdr-aligned and has space for three fds.
        // The asserted length bounds each payload write. All descriptors and
        // buffers remain live, and sendmsg only reads the initialized buffers.
        let sent = unsafe {
            message.msg_controllen =
                libc::CMSG_SPACE((fds.len() * size_of::<libc::c_int>()) as u32) as _;
            let header = message.msg_control.cast::<libc::cmsghdr>();
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = (HEADER_LEN + fds.len() * size_of::<libc::c_int>()) as _;
            let data = libc::CMSG_DATA(header).cast::<libc::c_int>();
            for (index, fd) in fds.iter().enumerate() {
                data.add(index).write_unaligned(fd.as_raw_fd());
            }
            libc::sendmsg(sock.as_raw_fd(), &message, libc::MSG_NOSIGNAL)
        };
        assert_eq!(sent, tag.len() as libc::ssize_t);
    }

    #[test]
    fn a_truncated_tag_closes_the_received_descriptor() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        let bundle = memfd::sealed("short-tag-buffer", b"bundle").unwrap();
        let before = references(bundle.as_fd());
        send_fd(sender.as_fd(), bundle.as_fd(), &[1; 32]).unwrap();
        let error = recv_fd(receiver.as_fd(), &mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("MSG_TRUNC"));
        assert_eq!(references(bundle.as_fd()), before);
    }

    #[test]
    fn empty_and_overlong_tags_are_refused() {
        let (sender, _receiver) = seqpacket_pair().unwrap();
        let bundle = memfd::sealed("invalid-tag", b"bundle").unwrap();
        for tag in [&[][..], &[0; 4097][..]] {
            assert_eq!(
                send_fd(sender.as_fd(), bundle.as_fd(), tag)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn offers_and_releases_interleave_in_order_on_one_socket() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        let bundle = memfd::sealed("packet", b"bundle bytes").unwrap();
        send_fd(sender.as_fd(), bundle.as_fd(), b"offer-1").unwrap();
        send_data(sender.as_fd(), b"release-1").unwrap();
        send_fd(sender.as_fd(), bundle.as_fd(), b"offer-2").unwrap();
        let mut buf = [0; 64];
        match recv_packet(receiver.as_fd(), &mut buf).unwrap() {
            Packet::Fd { fd, tag_len } => {
                assert_eq!(&buf[..tag_len], b"offer-1");
                assert!(memfd::seals(fd.as_fd()).unwrap().sealed());
            }
            other => panic!("expected an fd packet, got {other:?}"),
        }
        match recv_packet(receiver.as_fd(), &mut buf).unwrap() {
            Packet::Data { len } => assert_eq!(&buf[..len], b"release-1"),
            other => panic!("expected a data packet, got {other:?}"),
        }
        match recv_packet(receiver.as_fd(), &mut buf).unwrap() {
            Packet::Fd { tag_len, .. } => assert_eq!(&buf[..tag_len], b"offer-2"),
            other => panic!("expected an fd packet, got {other:?}"),
        }
        drop(sender);
        assert!(matches!(
            recv_packet(receiver.as_fd(), &mut buf).unwrap(),
            Packet::Closed
        ));
    }

    #[test]
    fn recv_fd_still_refuses_a_data_packet_from_send_data() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        send_data(sender.as_fd(), b"release").unwrap();
        assert_eq!(
            recv_fd(receiver.as_fd(), &mut [0; 32]).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn send_data_refuses_empty_and_overlong_packets() {
        let (sender, _receiver) = seqpacket_pair().unwrap();
        for data in [&[][..], &[7; 4097][..]] {
            assert_eq!(
                send_data(sender.as_fd(), data).unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[test]
    fn a_truncated_data_packet_is_refused() {
        let (sender, receiver) = seqpacket_pair().unwrap();
        send_data(sender.as_fd(), &[1; 64]).unwrap();
        assert_eq!(
            recv_packet(receiver.as_fd(), &mut [0; 8])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn a_child_takes_the_bundle_socket_and_receives_packets() {
        let (parent_socket, child_socket) = seqpacket_pair().unwrap();
        let mut command = child_command("fd_pass::tests::happy_path_child", "happy");
        pass_bundle_socket(&mut command, child_socket);
        let mut child = ChildGuard(Some(command.spawn().expect("spawn fd pass child")));

        let bundle = memfd::sealed("fd-pass-child", b"bundle bytes").unwrap();
        send_fd(parent_socket.as_fd(), bundle.as_fd(), b"offer").unwrap();
        send_data(parent_socket.as_fd(), b"release").unwrap();

        let output = finish_child(&mut child);
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn a_child_without_the_marker_reports_not_found() {
        let (_parent_socket, child_socket) = seqpacket_pair().unwrap();
        let mut command = child_command("fd_pass::tests::no_marker_child", "no-marker");
        pass_bundle_socket(&mut command, child_socket);
        command.env_remove(BUNDLE_FD_PARENT_ENV);
        let mut child = ChildGuard(Some(command.spawn().expect("spawn fd pass child")));

        let output = finish_child(&mut child);
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("NotFound"));
    }

    #[test]
    fn a_child_with_another_parent_marker_reports_permission_denied() {
        let (_parent_socket, child_socket) = seqpacket_pair().unwrap();
        let mut command = child_command("fd_pass::tests::wrong_marker_child", "wrong-marker");
        pass_bundle_socket(&mut command, child_socket);
        command.env(BUNDLE_FD_PARENT_ENV, "1");
        let mut child = ChildGuard(Some(command.spawn().expect("spawn fd pass child")));

        let output = finish_child(&mut child);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.matches("PermissionDenied").count() >= 2, "{stdout}");
    }

    #[test]
    fn a_child_rejects_a_non_seqpacket_socket() {
        let (_parent_socket, child_socket) = std::os::unix::net::UnixStream::pair().unwrap();
        let child_socket = OwnedFd::from(child_socket);
        let mut command = child_command("fd_pass::tests::not_seqpacket_child", "not-seqpacket");
        pass_bundle_socket(&mut command, child_socket);
        let mut child = ChildGuard(Some(command.spawn().expect("spawn fd pass child")));

        let output = finish_child(&mut child);
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("InvalidInput"));
    }

    #[test]
    fn a_child_refuses_fd_3_with_cloexec_set() {
        let (_parent_socket, child_socket) = seqpacket_pair().unwrap();
        let mut command = child_command("fd_pass::tests::cloexec_child", "cloexec");
        pass_bundle_socket(&mut command, child_socket);
        let mut child = ChildGuard(Some(command.spawn().expect("spawn fd pass child")));

        let output = finish_child(&mut child);
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("InvalidInput"));
    }

    #[test]
    fn cloexec_child() {
        if std::env::var(CHILD_ROLE).ok().as_deref() != Some("cloexec") {
            return;
        }
        // Stand in for a socket some safe crate opened on a free fd 3: those
        // carry FD_CLOEXEC, which the passed descriptor never does.
        // SAFETY: fd 3 is the inherited socket; F_GETFD and F_SETFD change only
        // its descriptor flags.
        unsafe {
            let flags = libc::fcntl(BUNDLE_FD, libc::F_GETFD);
            assert_ne!(flags, -1);
            assert_ne!(
                libc::fcntl(BUNDLE_FD, libc::F_SETFD, flags | libc::FD_CLOEXEC),
                -1
            );
        }
        let error = take_inherited_bundle_socket().expect_err("a CLOEXEC fd 3 must be refused");
        println!("{:?}", error.kind());
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn happy_path_child() {
        if std::env::var(CHILD_ROLE).ok().as_deref() != Some("happy") {
            return;
        }
        let socket = take_inherited_bundle_socket().expect("take inherited bundle socket");
        // SAFETY: fd 3 is live; F_GETFD reads its flags.
        let flags = unsafe { libc::fcntl(socket.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags, -1);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);

        let mut tag = [0; 64];
        match recv_packet(socket.as_fd(), &mut tag).expect("receive offer") {
            Packet::Fd { fd, tag_len } => {
                assert_eq!(&tag[..tag_len], b"offer");
                assert!(memfd::seals(fd.as_fd())
                    .expect("read bundle seals")
                    .sealed());
            }
            other => panic!("expected the offer fd, got {other:?}"),
        }
        match recv_packet(socket.as_fd(), &mut tag).expect("receive release") {
            Packet::Data { len } => assert_eq!(&tag[..len], b"release"),
            other => panic!("expected the release packet, got {other:?}"),
        }
        assert_eq!(
            take_inherited_bundle_socket().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn no_marker_child() {
        if std::env::var(CHILD_ROLE).ok().as_deref() != Some("no-marker") {
            return;
        }
        let error = take_inherited_bundle_socket().expect_err("marker must be required");
        println!("{:?}", error.kind());
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn wrong_marker_child() {
        if std::env::var(CHILD_ROLE).ok().as_deref() != Some("wrong-marker") {
            return;
        }
        for _ in 0..2 {
            let error = take_inherited_bundle_socket().expect_err("wrong marker must refuse");
            println!("{:?}", error.kind());
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn not_seqpacket_child() {
        if std::env::var(CHILD_ROLE).ok().as_deref() != Some("not-seqpacket") {
            return;
        }
        let error = take_inherited_bundle_socket().expect_err("stream must be refused");
        println!("{:?}", error.kind());
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
