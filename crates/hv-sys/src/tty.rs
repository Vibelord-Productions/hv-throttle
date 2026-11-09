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
//! # `SIGWINCH` ownership
//!
//! Once [`resize_wake`] has installed its handler, hv-sys owns `SIGWINCH`
//! for the process: the handler and its wake stay until the process ends
//! (the module has no drop path, so no earlier disposition is put back),
//! and nothing else in the process installs a handler for the signal,
//! since one more `sigaction` would take every resize away from the wake.
//! Installing fails closed: [`resize_wake`] first reads the disposition
//! (`sigaction` with no new action) and, when it is a handler (neither
//! `SIG_DFL` nor `SIG_IGN`), refuses with [`ResizeWakeError::WinchOwned`]
//! and leaves that handler in place; it never replaces or chains a host
//! process's handler. The default and ignore dispositions own nothing: the
//! handler replaces them for good. A handler that another thread installs
//! between that read and hv-sys's own `sigaction` is seen in the action the
//! install replaced, put back, and refused the same way. In `hyper` the
//! own view's attach is the only installer.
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
use std::sync::{Arc, Mutex, PoisonError};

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

/// Why [`resize_wake`] gave no wake.
#[derive(Debug)]
pub enum ResizeWakeError {
    /// `SIGWINCH` already has a handler that is not hv-sys's (a host
    /// process's own): hv-sys refuses to replace it and left it in place.
    WinchOwned,
    /// An OS call failed: the wake descriptor or `sigaction`.
    Os(io::Error),
}

impl std::fmt::Display for ResizeWakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResizeWakeError::WinchOwned => f.write_str(
                "SIGWINCH already has a handler in this process, and hv-sys does not replace it",
            ),
            ResizeWakeError::Os(error) => {
                write!(f, "the resize wake could not be installed: {error}")
            }
        }
    }
}

impl std::error::Error for ResizeWakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ResizeWakeError::WinchOwned => None,
            ResizeWakeError::Os(error) => Some(error),
        }
    }
}

impl From<io::Error> for ResizeWakeError {
    fn from(error: io::Error) -> Self {
        ResizeWakeError::Os(error)
    }
}

/// For an `io::Result` caller: the refusal is kind `ResourceBusy` and
/// carries the [`ResizeWakeError::WinchOwned`] value (its `get_ref`
/// downcasts to it); an OS failure is that OS error.
impl From<ResizeWakeError> for io::Error {
    fn from(error: ResizeWakeError) -> Self {
        match error {
            ResizeWakeError::WinchOwned => io::Error::new(io::ErrorKind::ResourceBusy, error),
            ResizeWakeError::Os(os) => os,
        }
    }
}

/// The descriptor the `SIGWINCH` handler writes to; `-1` until
/// [`resize_wake`] installed it, and again after an install that failed.
static RESIZE_FD: AtomicI32 = AtomicI32::new(-1);

/// The process's one resize wake once installed, kept for the handler's
/// lifetime. A refusal or a failure is not kept: the next call reads the
/// disposition again.
static RESIZE_WAKE: Mutex<Option<Arc<WakeFd>>> = Mutex::new(None);

/// The handler: one write to the wake descriptor. Async-signal-safe: it
/// calls `write(2)` only, and ignores its result (a full pipe or an eventfd
/// at its maximum already holds a pending wake).
extern "C" fn on_resize(_signal: c_int) {
    let fd = RESIZE_FD.load(Ordering::Acquire);
    if fd < 0 {
        return;
    }
    let one: u64 = 1;
    // SAFETY: `fd` is the wake descriptor `resize_wake` installed, which
    // `RESIZE_WAKE` keeps open for the process's life; `one` is a live local
    // of 8 bytes, the write an eventfd needs (a pipe takes any length).
    let _ = unsafe { libc::write(fd, std::ptr::from_ref(&one).cast(), 8) };
}

/// The wake descriptor `SIGWINCH` makes readable: installed once per
/// process (every call after the install returns the same one), with
/// `SA_RESTART` so no other call fails with `EINTR` for a resize. A waiter
/// drains it and reads the size with [`window_size`]; several resizes
/// before a drain are one wake.
///
/// Refused with [`ResizeWakeError::WinchOwned`], the host's handler left in
/// place, while `SIGWINCH` has a handler that is not hv-sys's; once
/// installed, hv-sys owns the signal for the process (the module doc's
/// "`SIGWINCH` ownership").
///
/// The wake is an eventfd on Linux and Android, where the handler's 8-byte
/// write is one count; on the other unix targets it is a pipe, where the
/// write is 8 wake bytes a drain empties at once.
pub fn resize_wake() -> Result<Arc<WakeFd>, ResizeWakeError> {
    let mut installed = RESIZE_WAKE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(wake) = installed.as_ref() {
        return Ok(Arc::clone(wake));
    }
    let wake = install_resize_handler()?;
    *installed = Some(Arc::clone(&wake));
    Ok(wake)
}

/// The current `SIGWINCH` disposition: `SIG_DFL`, `SIG_IGN` or a handler.
fn winch_disposition() -> io::Result<libc::sighandler_t> {
    // SAFETY: an all-zero sigaction is a valid value for sigaction to
    // overwrite.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: with a null new action sigaction changes nothing; it writes
    // the current action into `current`, a live local.
    cvt(unsafe { libc::sigaction(libc::SIGWINCH, std::ptr::null(), &mut current) })?;
    Ok(current.sa_sigaction)
}

/// Whether a disposition is a handler someone installed: neither the
/// default nor ignore.
fn is_handler(disposition: libc::sighandler_t) -> bool {
    disposition != libc::SIG_DFL && disposition != libc::SIG_IGN
}

fn install_resize_handler() -> Result<Arc<WakeFd>, ResizeWakeError> {
    if is_handler(winch_disposition()?) {
        return Err(ResizeWakeError::WinchOwned);
    }
    let wake = Arc::new(WakeFd::new()?);
    // SAFETY: an all-zero sigaction is a valid value: no handler, an empty
    // mask, no flags and no restorer.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = on_resize as extern "C" fn(c_int) as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: sigemptyset writes only the mask it is handed, a field of a
    // live local.
    cvt(unsafe { libc::sigemptyset(&mut action.sa_mask) })?;
    // SAFETY: as above, a valid value for sigaction to overwrite.
    let mut replaced: libc::sigaction = unsafe { std::mem::zeroed() };
    RESIZE_FD.store(wake.write_fd().as_raw_fd(), Ordering::Release);
    // SAFETY: sigaction reads `action` and writes the action it replaces
    // into `replaced`, both live locals; the handler only writes to the
    // wake descriptor stored above.
    let installed = cvt(unsafe { libc::sigaction(libc::SIGWINCH, &action, &mut replaced) });
    if let Err(error) = installed {
        RESIZE_FD.store(-1, Ordering::Release);
        return Err(error.into());
    }
    if is_handler(replaced.sa_sigaction) {
        // A handler arrived between the read and the install: put it back,
        // so this refusal too leaves the host's handler in place.
        // SAFETY: sigaction reads `replaced`, the live action it just
        // returned, and writes no old action (null).
        let restored =
            cvt(unsafe { libc::sigaction(libc::SIGWINCH, &replaced, std::ptr::null_mut()) });
        RESIZE_FD.store(-1, Ordering::Release);
        restored?;
        return Err(ResizeWakeError::WinchOwned);
    }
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

    /// A host process's own `SIGWINCH` handler (Linux). `SIGWINCH`'s
    /// disposition is the process's and the test above installs hv-sys's
    /// handler in this one, so the probe runs alone in a re-executed copy of
    /// the test binary, where `exec` reset every caught signal.
    #[cfg(target_os = "linux")]
    mod host_handler {
        use std::io;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use libc::c_int;

        use crate::poll_wake::{PollWait, Polled};
        use crate::tty::{is_handler, on_resize, resize_wake, winch_disposition, ResizeWakeError};

        /// Marks the re-executed copy that runs [`probe_helper`].
        const PROBE: &str = "HV_SYS_HOST_WINCH_PROBE";

        /// How often the host's handler ran in the probe.
        static HOST_CALLS: AtomicUsize = AtomicUsize::new(0);

        /// The host's handler: it counts (a lock-free atomic add is
        /// async-signal-safe).
        extern "C" fn host_on_resize(_signal: c_int) {
            HOST_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        /// Set the `SIGWINCH` disposition as a host process would, without
        /// hv-sys.
        fn set_disposition(disposition: libc::sighandler_t) {
            // SAFETY: an all-zero sigaction is a valid value: no handler, an
            // empty mask, no flags and no restorer.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = disposition;
            // SAFETY: sigemptyset writes only the mask of a live local.
            assert_eq!(unsafe { libc::sigemptyset(&mut action.sa_mask) }, 0);
            // SAFETY: sigaction reads `action`, a live local, and writes no
            // old action (null); the handler set is SIG_DFL, SIG_IGN or
            // `host_on_resize`, which only counts.
            let set = unsafe { libc::sigaction(libc::SIGWINCH, &action, std::ptr::null_mut()) };
            assert_eq!(set, 0, "set the SIGWINCH disposition");
        }

        /// Runs only in the copy [`a_host_sigwinch_handler_refuses_the_resize_wake`]
        /// starts, alone in its process.
        #[test]
        fn probe_helper() {
            if std::env::var_os(PROBE).is_none() {
                return;
            }
            let host = host_on_resize as extern "C" fn(c_int) as libc::sighandler_t;
            let ours = on_resize as extern "C" fn(c_int) as libc::sighandler_t;
            assert!(
                !is_handler(winch_disposition().expect("read the disposition")),
                "positive control: exec left no SIGWINCH handler in the copy"
            );
            set_disposition(host);

            let refused = resize_wake().expect_err("the host's handler owns SIGWINCH");
            assert!(
                matches!(refused, ResizeWakeError::WinchOwned),
                "the refusal is typed: {refused:?}"
            );
            assert_eq!(
                winch_disposition().expect("read the disposition"),
                host,
                "the refusal left the host's handler in place"
            );
            let as_io = io::Error::from(refused);
            assert_eq!(as_io.kind(), io::ErrorKind::ResourceBusy);
            assert!(
                as_io
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<ResizeWakeError>())
                    .is_some_and(|inner| matches!(inner, ResizeWakeError::WinchOwned)),
                "an io::Result caller can still tell the refusal: {as_io:?}"
            );
            // SAFETY: raise sends SIGWINCH to this thread; the installed
            // handler is the host's, which only counts.
            assert_eq!(unsafe { libc::raise(libc::SIGWINCH) }, 0);
            assert_eq!(
                HOST_CALLS.load(Ordering::SeqCst),
                1,
                "the host's handler still receives the signal"
            );
            assert!(
                matches!(resize_wake(), Err(ResizeWakeError::WinchOwned)),
                "a refusal is not kept as an install: the next call reads again and refuses"
            );

            // Ignore owns nothing: hv-sys installs over it, and from then on
            // owns SIGWINCH.
            set_disposition(libc::SIG_IGN);
            let wake = resize_wake().expect("SIG_IGN is not a handler");
            assert_eq!(
                winch_disposition().expect("read the disposition"),
                ours,
                "hv-sys's handler is installed"
            );
            let (idle, _keep) = io::pipe().expect("an idle input");
            let mut wait = PollWait::new(idle, wake);
            // SAFETY: raise sends SIGWINCH to this thread; the installed
            // handler is hv-sys's, which only writes to the wake descriptor.
            assert_eq!(unsafe { libc::raise(libc::SIGWINCH) }, 0);
            assert_eq!(
                wait.wait(Some(Duration::from_secs(10))).expect("the wake"),
                Polled::Woken
            );
            assert_eq!(
                HOST_CALLS.load(Ordering::SeqCst),
                1,
                "the host's handler is no longer called"
            );
        }

        /// A `SIGWINCH` handler the host installed first is never replaced:
        /// [`resize_wake`] refuses with `WinchOwned`, typed and as an
        /// `io::Error`, the host's handler stays installed and still runs,
        /// and the install succeeds once the disposition is `SIG_IGN`.
        #[test]
        fn a_host_sigwinch_handler_refuses_the_resize_wake() {
            let executable = std::env::current_exe().expect("resolve the test executable");
            let output = std::process::Command::new(executable)
                .args([
                    "--exact",
                    "tty::tests::host_handler::probe_helper",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(PROBE, "1")
                .output()
                .expect("spawn the SIGWINCH probe");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success(),
                "the SIGWINCH probe failed: {output:?}"
            );
            assert!(
                stdout.contains("running 1 test"),
                "the probe filter matched no test, so nothing was checked: {stdout}"
            );
        }
    }
}
