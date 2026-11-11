//! Pass one descriptor and its tag over a Linux Unix-domain socket pair.
//!
//! `SOCK_SEQPACKET` preserves message boundaries, so one tag pairs with one fd.
//! Tags are opaque bytes; callers check bundle seals and verify digests.

use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;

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

/// Sockets already handed out by [`take_inherited_seqpacket`], by device and
/// inode, so one inherited socket is owned at most once per process.
static TAKEN: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

/// Take ownership of an inherited `AF_UNIX` `SOCK_SEQPACKET` socket.
///
/// For a process that may not use `unsafe` (the compat host's fd 3): the
/// descriptor must be open (`NotFound` otherwise), must be a socket of
/// family `AF_UNIX` and type `SOCK_SEQPACKET` (`InvalidInput` otherwise), and
/// gets `FD_CLOEXEC` before it is returned. Each socket, identified by its
/// device and inode, is taken at most once per process; a second take is
/// `InvalidInput`.
///
/// The caller must not own the descriptor through any other handle: this is
/// for a descriptor the process inherited at exec and has not wrapped. The
/// type check and the once-per-socket guard narrow misuse, but they cannot
/// see an owner hv-sys did not create.
pub fn take_inherited_seqpacket(fd: RawFd) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a descriptor number is not negative",
        ));
    }
    let mut taken = TAKEN.lock().unwrap_or_else(|error| error.into_inner());
    // SAFETY: F_GETFD reads the descriptor's flags; it takes no pointer and
    // changes nothing. EBADF means the number is not open.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 {
        let error = io::Error::last_os_error();
        return Err(match error.raw_os_error() {
            Some(libc::EBADF) => {
                io::Error::new(io::ErrorKind::NotFound, "the descriptor is not open")
            }
            _ => error,
        });
    }
    let option = |name: libc::c_int| -> io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value and len are live, writable and sized for one c_int;
        // getsockopt writes at most len bytes and updates len.
        let rc = unsafe {
            libc::getsockopt(
                fd,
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
                    "the descriptor is not a socket",
                ),
                _ => error,
            });
        }
        Ok(value)
    };
    if option(libc::SO_DOMAIN)? != libc::AF_UNIX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket is not AF_UNIX",
        ));
    }
    if option(libc::SO_TYPE)? != libc::SOCK_SEQPACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the socket is not SOCK_SEQPACKET",
        ));
    }
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: stat points to writable storage for one libc::stat; fstat
    // fills it on success and touches nothing else.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful fstat initialized the whole stat.
    let stat = unsafe { stat.assume_init() };
    let identity = (stat.st_dev as u64, stat.st_ino as u64);
    if taken.contains(&identity) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this socket was already taken",
        ));
    }
    if flags & libc::FD_CLOEXEC == 0 {
        // SAFETY: F_SETFD takes an integer flag word; no pointer, no ownership change.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    taken.push(identity);
    // SAFETY: fd is open (F_GETFD succeeded), is the inherited socket this
    // function checked, and hv-sys has handed it out for the first time
    // (the guard above); the caller asserts no other handle owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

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
    fn an_inherited_seqpacket_socket_is_taken_once_with_cloexec() {
        use std::os::fd::IntoRawFd;
        let (sender, receiver) = seqpacket_pair().unwrap();
        let raw = receiver.into_raw_fd();
        // Clear CLOEXEC, as an inherited descriptor would have it cleared.
        // SAFETY: raw is open and owned by this test; F_SETFD takes a flag word.
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_SETFD, 0) }, 0);
        let taken = take_inherited_seqpacket(raw).unwrap();
        // SAFETY: taken is live; F_GETFD only reads its flags.
        let flags = unsafe { libc::fcntl(taken.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
        assert_eq!(
            take_inherited_seqpacket(raw).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        send_data(sender.as_fd(), b"still the same socket").unwrap();
        let mut buf = [0; 32];
        assert!(matches!(
            recv_packet(taken.as_fd(), &mut buf).unwrap(),
            Packet::Data { len: 21 }
        ));
    }

    #[test]
    fn other_descriptors_are_not_taken() {
        use std::os::fd::IntoRawFd;
        let (stream, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let stream_raw = stream.into_raw_fd();
        assert_eq!(
            take_inherited_seqpacket(stream_raw).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // SAFETY: stream_raw is open and owned by this test alone.
        drop(unsafe { OwnedFd::from_raw_fd(stream_raw) });
        let file = std::fs::File::open("/proc/self/stat").unwrap();
        assert_eq!(
            take_inherited_seqpacket(file.as_raw_fd())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        // A number far above any descriptor limit is never open, so the
        // check is deterministic even with tests opening sockets in parallel.
        assert_eq!(
            take_inherited_seqpacket(1_000_000).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert_eq!(
            take_inherited_seqpacket(-1).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
