//! Terminal line-discipline primitives (unix): the modes of a terminal
//! descriptor, a raw copy of them, its window size, and a wake descriptor
//! that `SIGWINCH` makes readable.
//!
//! A terminal view (hv-terminal's claim, `input::reader::ClaimedTerminal`)
//! needs three OS calls this leaf owns so that no view reimplements them:
//! `tcgetattr` ([`modes`]), `tcsetattr` ([`set_modes`]) and `TIOCGWINSZ`
//! ([`window_size`]). [`raw`] is `cfmakeraw` over a saved [`Modes`]; the
//! caller keeps the saved value and puts it back. [`resize_wake`] installs
//! the process's one `SIGWINCH` handler, which only writes to a
//! [`WakeFd`](crate::poll_wake::WakeFd): a thread waits on it with
//! [`PollWait`](crate::poll_wake::PollWait) and reads the new size itself.
//! No policy lives here: which descriptor is the terminal, when to go raw
//! and what a size means are the caller's.
//!
//! # `unsafe`
//!
//! Each `unsafe` block is one libc call (`tcgetattr`, `tcsetattr`,
//! `cfmakeraw`, `ioctl`, `sigaction`, `write` in the handler), with the
//! invariant it relies on stated at the block. The `SIGWINCH` handler is
//! async-signal-safe: it does one `write(2)` to a descriptor held in an
//! atomic and touches nothing else.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, OnceLock};

use libc::c_int;

use crate::poll_wake::WakeFd;

/// A terminal's line-discipline settings, as `tcgetattr` read them.
#[derive(Clone, Copy)]
pub struct Modes(libc::termios);

impl std::fmt::Debug for Modes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Modes")
            .field("iflag", &self.0.c_iflag)
            .field("oflag", &self.0.c_oflag)
            .field("cflag", &self.0.c_cflag)
            .field("lflag", &self.0.c_lflag)
            .finish_non_exhaustive()
    }
}

fn cvt(rc: c_int) -> io::Result<c_int> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// The modes of the terminal `fd` (`tcgetattr`). `ENOTTY` when `fd` is not
/// a terminal.
pub fn modes(fd: BorrowedFd<'_>) -> io::Result<Modes> {
    // SAFETY: an all-zero termios is a valid value for tcgetattr to
    // overwrite; it is a plain C struct of integers and integer arrays.
    let mut settings: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `settings` is a live, writable termios for the call, and `fd`
    // is a borrowed open descriptor.
    cvt(unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut settings) })?;
    Ok(Modes(settings))
}

/// Set the modes of the terminal `fd` (`tcsetattr`, `TCSANOW`).
pub fn set_modes(fd: BorrowedFd<'_>, modes: &Modes) -> io::Result<()> {
    // SAFETY: `modes.0` is a valid termios the call only reads, and `fd` is
    // a borrowed open descriptor.
    cvt(unsafe { libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, &modes.0) })?;
    Ok(())
}

/// A raw copy of `modes` (`cfmakeraw`): no echo, no line editing, no
/// signal keys, no output processing, one byte at a time.
pub fn raw(modes: &Modes) -> Modes {
    let mut raw = *modes;
    // SAFETY: `raw.0` is a live, writable termios; cfmakeraw only edits its
    // flag fields.
    unsafe { libc::cfmakeraw(&mut raw.0) };
    Modes(raw.0)
}

/// The window size of the terminal `fd` as `(cols, rows)` (`TIOCGWINSZ`).
pub fn window_size(fd: BorrowedFd<'_>) -> io::Result<(u16, u16)> {
    // SAFETY: an all-zero winsize is a valid value for the ioctl to
    // overwrite.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ writes exactly one winsize through the pointer,
    // which refers to a live, writable winsize, and `fd` is a borrowed open
    // descriptor.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCGWINSZ, &mut size) })?;
    Ok((size.ws_col, size.ws_row))
}

/// The descriptor the `SIGWINCH` handler writes to; `-1` until
/// [`resize_wake`] installed it.
static RESIZE_FD: AtomicI32 = AtomicI32::new(-1);

/// The process's one resize wake, kept for the handler's lifetime.
static RESIZE_WAKE: OnceLock<io::Result<Arc<WakeFd>>> = OnceLock::new();

/// The handler: one write to the wake descriptor. Async-signal-safe: it
/// calls `write(2)` only, and ignores its result (a full pipe or an eventfd
/// at its maximum already holds a pending wake).
extern "C" fn on_resize(_signal: c_int) {
    let fd = RESIZE_FD.load(Ordering::Acquire);
    if fd < 0 {
        return;
    }
    let one: u64 = 1;
    // SAFETY: `fd` is the wake descriptor `resize_wake` installed, which the
    // `OnceLock` keeps open for the process's life; `one` is a live local of
    // 8 bytes, the write an eventfd needs (a pipe takes any length).
    let _ = unsafe { libc::write(fd, std::ptr::from_ref(&one).cast(), 8) };
}

/// The wake descriptor `SIGWINCH` makes readable: installed once per
/// process (every call returns the same one), with `SA_RESTART` so no other
/// call fails with `EINTR` for a resize. A waiter drains it and reads the
/// size with [`window_size`]; several resizes before a drain are one wake.
///
/// The wake is an eventfd on Linux and Android, where the handler's 8-byte
/// write is one count; on the other unix targets it is a pipe, where the
/// write is 8 wake bytes a drain empties at once.
pub fn resize_wake() -> io::Result<Arc<WakeFd>> {
    RESIZE_WAKE
        .get_or_init(install_resize_handler)
        .as_ref()
        .map(Arc::clone)
        .map_err(|error| io::Error::new(error.kind(), error.to_string()))
}

fn install_resize_handler() -> io::Result<Arc<WakeFd>> {
    let wake = Arc::new(WakeFd::new()?);
    RESIZE_FD.store(wake.write_fd().as_raw_fd(), Ordering::Release);
    // SAFETY: an all-zero sigaction is a valid value: no handler, an empty
    // mask, no flags and no restorer.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_resize as extern "C" fn(c_int) as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: sigemptyset writes only the mask it is handed, a field of a
    // live local.
    cvt(unsafe { libc::sigemptyset(&mut action.sa_mask) })?;
    // SAFETY: sigaction reads `action`, a live local, and writes no old
    // action (null); the handler only writes to the wake descriptor.
    cvt(unsafe { libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut()) })?;
    Ok(wake)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::time::Duration;

    use super::*;
    use crate::poll_wake::{PollWait, Polled};

    #[test]
    fn a_pipe_is_not_a_terminal() {
        let (read, _write) = io::pipe().expect("a pipe");
        let error = modes(read.as_fd()).expect_err("a pipe has no line discipline");
        assert_eq!(error.raw_os_error(), Some(libc::ENOTTY));
        let error = window_size(read.as_fd()).expect_err("a pipe has no window");
        assert_eq!(error.raw_os_error(), Some(libc::ENOTTY));
    }

    #[test]
    fn raw_clears_echo_and_canonical_input() {
        // SAFETY: an all-zero termios is a valid value.
        let mut cooked: libc::termios = unsafe { std::mem::zeroed() };
        cooked.c_lflag = libc::ECHO | libc::ICANON | libc::ISIG;
        cooked.c_oflag = libc::OPOST;
        let raw = raw(&Modes(cooked));
        assert_eq!(raw.0.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG), 0);
        assert_eq!(raw.0.c_oflag & libc::OPOST, 0);
        assert_eq!(raw.0.c_cc[libc::VMIN], 1);
        assert_eq!(raw.0.c_cc[libc::VTIME], 0);
    }

    /// The handler is installed once; a raised `SIGWINCH` wakes a waiter on
    /// the descriptor, and a second call returns the same descriptor.
    #[test]
    fn a_sigwinch_wakes_the_resize_descriptor_once_per_burst() {
        let wake = resize_wake().expect("the resize wake");
        let again = resize_wake().expect("the same wake");
        assert!(Arc::ptr_eq(&wake, &again));
        let (idle, _keep) = io::pipe().expect("an idle input");
        let mut wait = PollWait::new(idle, Arc::clone(&wake));
        assert_eq!(
            wait.wait(Some(Duration::ZERO)).expect("a look"),
            Polled::Timeout,
            "nothing before the signal"
        );
        // SAFETY: raise sends SIGWINCH to this process; the installed handler
        // only writes to the wake descriptor.
        assert_eq!(unsafe { libc::raise(libc::SIGWINCH) }, 0);
        // SAFETY: as above; two signals before a drain are one wake.
        assert_eq!(unsafe { libc::raise(libc::SIGWINCH) }, 0);
        assert_eq!(
            wait.wait(Some(Duration::from_secs(10))).expect("the wake"),
            Polled::Woken
        );
        assert_eq!(
            wait.wait(Some(Duration::ZERO)).expect("a look"),
            Polled::Timeout,
            "the burst was drained as one wake"
        );
    }
}
