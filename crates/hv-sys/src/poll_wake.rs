//! Readiness of one input descriptor and one wake descriptor, through
//! `poll(2)`.
//!
//! A thread that blocks until its input is readable, and that another thread
//! must still be able to wake, waits on both descriptors at once:
//! [`PollWait::wait`] blocks in `poll(2)` until the input is readable, a
//! [`WakeFd::wake`] arrives or an optional timeout ends, and
//! [`PollWait::read`] then reads what will not block.
//!
//! The wake descriptor is an `eventfd(2)` on Linux and Android and a pipe
//! pair on the other unix targets ([`WakeFd::new`]). [`WakeFd::pipe`] makes
//! the pipe flavour on every unix target, so both flavours run on a Linux
//! test host. Every descriptor this module creates is close-on-exec and
//! non-blocking, is held as an [`OwnedFd`] and is closed when its owner is
//! dropped. On Apple targets the pipe's close-on-exec flag is not set
//! atomically, so the wake must be created before any concurrent spawn
//! ([`WakeFd::new`]).
//!
//! The input descriptor is the caller's. [`PollWait`] borrows it through
//! [`AsFd`] for each call and never changes its flags: a terminal's file
//! status flags are shared with every process the terminal is handed to.
//! It is closed on drop only when the caller handed over an owning value.
//!
//! OS primitives only: no policy, no async runtime and no thread. What a
//! wake or a hangup means is the caller's decision.
//!
//! # `unsafe`
//!
//! Each `unsafe` block is one libc call (`eventfd`, `fcntl`, `poll`, `read`,
//! `write`) or the adoption of a descriptor `eventfd` has just returned.
//! Each call passes only integers, a descriptor borrowed for the duration of
//! the call, and pointers into a local or exclusively borrowed buffer whose
//! length it passes with it. The `SAFETY` comment at each block names the
//! invariant it relies on. The tests add the signal and pseudo-terminal
//! calls their measurements need (`sigaction`, `sigemptyset`,
//! `pthread_kill`, `openpty`, `tcgetattr`, `cfmakeraw`, `tcsetattr`) and
//! the adoption of the two descriptors `openpty` returns, each with its own
//! `SAFETY` comment.

use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use libc::{c_int, c_short};

/// A condition `poll(2)` reported on the input descriptor in place of
/// readiness. [`PollWait::wait`] returns it inside an [`io::Error`] of the
/// kind [`PollFault::kind`] names, and [`PollFault::of`] recovers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollFault {
    /// `POLLHUP`: the other end is gone, as at a terminal hangup or when
    /// every writer of a pipe has closed. A read returns end of input (0) or
    /// the device's error. Kind [`io::ErrorKind::BrokenPipe`].
    Hangup,
    /// `POLLERR`: an error condition on the descriptor. Kind
    /// [`io::ErrorKind::Other`].
    Error,
    /// `POLLNVAL`: the descriptor is not open. Kind
    /// [`io::ErrorKind::InvalidInput`].
    Invalid,
}

impl PollFault {
    /// The [`io::ErrorKind`] of the error that carries this fault.
    pub fn kind(self) -> io::ErrorKind {
        match self {
            Self::Hangup => io::ErrorKind::BrokenPipe,
            Self::Error => io::ErrorKind::Other,
            Self::Invalid => io::ErrorKind::InvalidInput,
        }
    }

    /// The fault an error from [`PollWait::wait`] carries, if it carries
    /// one. An error the operating system returned carries none.
    pub fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }
}

impl fmt::Display for PollFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Hangup => "the input descriptor hung up (POLLHUP)",
            Self::Error => "the input descriptor reported an error condition (POLLERR)",
            Self::Invalid => "the input descriptor is not open (POLLNVAL)",
        })
    }
}

impl std::error::Error for PollFault {}

impl From<PollFault> for io::Error {
    fn from(fault: PollFault) -> Self {
        io::Error::new(fault.kind(), fault)
    }
}

/// What [`PollWait::wait`] saw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polled {
    /// The input is readable: a read does not block. It may return 0, at
    /// end of input.
    Input,
    /// A wake arrived, and the input is not readable. The wake is drained.
    /// A fault the input reported with the wake is left for the next wait.
    Woken,
    /// The input is readable and a wake arrived. The wake is drained; the
    /// input is not read.
    Both,
    /// The timeout ended with neither.
    Timeout,
}

/// The wake side of a [`PollWait`]: a descriptor another thread makes
/// readable.
///
/// Any number of [`WakeFd::wake`] calls between two drains leave it readable
/// once, and [`WakeFd::drain`] (which [`PollWait::wait`] calls when it
/// reports a wake) makes it unreadable again. It is `Send` and `Sync`: share
/// it in an [`Arc`] between the thread that waits and the threads that wake.
#[derive(Debug)]
pub struct WakeFd {
    backend: Backend,
}

#[derive(Debug)]
enum Backend {
    /// One descriptor: writes add to its counter and a read resets it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    EventFd(OwnedFd),
    /// A pipe: a wake writes one byte to `write` and a drain empties `read`.
    Pipe { read: OwnedFd, write: OwnedFd },
}

impl WakeFd {
    /// The platform's wake descriptor: an `eventfd(2)` with `EFD_CLOEXEC`
    /// and `EFD_NONBLOCK` on Linux and Android, and [`WakeFd::pipe`] on the
    /// other unix targets.
    ///
    /// On Apple targets that pipe is not made close-on-exec atomically:
    /// there is no `pipe2`, so the standard library calls `pipe()` and then
    /// sets `FIOCLEX` on each end, and a child another thread spawns between
    /// the two inherits both ends. Create the wake before any concurrent
    /// spawn.
    pub fn new() -> io::Result<Self> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            Self::eventfd()
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self::pipe()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn eventfd() -> io::Result<Self> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: eventfd takes two integers and returns a new descriptor or
        // -1; it touches no memory of this process.
        let raw = cvt(unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) })?;
        // SAFETY: `raw` is the open descriptor eventfd has just returned.
        // Nothing else holds it, so the `OwnedFd` is its only owner and the
        // only one to close it.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            backend: Backend::EventFd(fd),
        })
    }

    /// The portable wake descriptor: a pipe pair, both ends close-on-exec
    /// and non-blocking, on any unix target. The standard library creates
    /// the pair close-on-exec (atomically where `pipe2` exists; on Apple
    /// targets `pipe()` and then `FIOCLEX`, see [`WakeFd::new`]); this
    /// function checks the flag, sets it if it is missing, and sets
    /// `O_NONBLOCK` on both ends.
    pub fn pipe() -> io::Result<Self> {
        let (read, write) = io::pipe()?;
        let (read, write) = (OwnedFd::from(read), OwnedFd::from(write));
        set_cloexec_nonblocking(read.as_fd())?;
        set_cloexec_nonblocking(write.as_fd())?;
        Ok(Self {
            backend: Backend::Pipe { read, write },
        })
    }

    /// Make the descriptor readable, from any thread. A wake that finds it
    /// already readable as far as it can be (an eventfd counter at its
    /// maximum, a pipe full of wakes: `EAGAIN`) succeeds, because one
    /// pending wake is all a waiter sees. An interrupted write is retried.
    pub fn wake(&self) -> io::Result<()> {
        match &self.backend {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Backend::EventFd(fd) => write_wake(fd.as_fd(), &1_u64.to_ne_bytes()),
            Backend::Pipe { write, .. } => write_wake(write.as_fd(), &[1]),
        }
    }

    /// Consume every pending wake. Returns whether there was one; never
    /// blocks.
    pub fn drain(&self) -> io::Result<bool> {
        // At least the 8 bytes an eventfd read needs.
        let mut buffer = [0_u8; 64];
        let mut drained = false;
        loop {
            match read_fd(self.as_fd(), &mut buffer) {
                // A pipe whose write end has closed; this value holds it, so
                // it cannot happen while `self` lives.
                Ok(0) => return Ok(drained),
                Ok(_) => drained = true,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(drained),
                Err(error) => return Err(error),
            }
        }
    }

    /// The descriptor a wake writes to: the eventfd itself, or the pipe's
    /// write end. For a signal handler, which wakes with one `write(2)` of
    /// its own instead of [`WakeFd::wake`] (`tty::resize_wake`).
    pub fn write_fd(&self) -> BorrowedFd<'_> {
        match &self.backend {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Backend::EventFd(fd) => fd.as_fd(),
            Backend::Pipe { write, .. } => write.as_fd(),
        }
    }
}

/// The readable side: the descriptor a waiter polls.
impl AsFd for WakeFd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        match &self.backend {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Backend::EventFd(fd) => fd.as_fd(),
            Backend::Pipe { read, .. } => read.as_fd(),
        }
    }
}

/// A wait for one input descriptor or a wake, and the reads of that input.
///
/// `I` is the input: anything that lends its descriptor, such as
/// [`io::Stdin`] (borrowed, never closed here) or an [`OwnedFd`] (closed when
/// this value is dropped). A read goes to the descriptor directly, past any
/// buffer the value keeps. The wake is shared with the threads that wake the
/// wait.
#[derive(Debug)]
pub struct PollWait<I: AsFd> {
    input: I,
    wake: Arc<WakeFd>,
}

impl<I: AsFd> PollWait<I> {
    pub fn new(input: I, wake: Arc<WakeFd>) -> Self {
        Self { input, wake }
    }

    /// The input.
    pub fn input(&self) -> &I {
        &self.input
    }

    /// The wake this value waits on.
    pub fn wake(&self) -> &Arc<WakeFd> {
        &self.wake
    }

    /// The input and the wake, back.
    pub fn into_parts(self) -> (I, Arc<WakeFd>) {
        (self.input, self.wake)
    }

    /// Block until the input is readable, a wake arrives or `timeout` ends
    /// (`None` waits without a timeout; a zero timeout only looks).
    ///
    /// A wake it reports ([`Polled::Woken`], [`Polled::Both`]) is drained, so
    /// one or more wakes before a wait are reported once. Readable input
    /// takes precedence over a fault the same poll reports, so the bytes
    /// before a hangup are read first. A fault on the input
    /// ([`PollFault`]: `POLLHUP`, `POLLERR`, `POLLNVAL`) is an error,
    /// unless a wake arrived with it: then the wait reports
    /// [`Polled::Woken`] and the next wait the fault, which persists. A
    /// fault on the wake descriptor is an error of kind
    /// [`io::ErrorKind::Other`] that carries no [`PollFault`]. An
    /// interrupted `poll(2)` is retried with what is left of the timeout.
    pub fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Polled> {
        // A timeout beyond the clock's range waits without one.
        let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        loop {
            let millis = match deadline {
                Some(deadline) => poll_millis(deadline.saturating_duration_since(Instant::now())),
                None => -1,
            };
            let mut fds = [
                poll_entry(self.input.as_fd()),
                poll_entry(self.wake.as_fd()),
            ];
            // SAFETY: `fds` is a live local array of `fds.len()` pollfd
            // records for the whole call, and poll writes only their
            // `revents`. Both descriptors are borrowed from values `self`
            // holds and `&mut self` keeps alive, so they stay open for the
            // call (a closed one would only report POLLNVAL).
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                return Ok(Polled::Timeout);
            }
            if let Some(polled) = self.settle(fds[0].revents, fds[1].revents)? {
                return Ok(polled);
            }
        }
    }

    /// One read of at most `buffer.len()` bytes from the input: 0 at end of
    /// input, retried when interrupted. It blocks only if the input is a
    /// blocking descriptor with nothing to read, which a wait that reported
    /// [`Polled::Input`] rules out while this is the only reader. A
    /// non-blocking input with nothing to read fails with
    /// [`io::ErrorKind::WouldBlock`].
    pub fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        read_fd(self.input.as_fd(), buffer)
    }

    /// What one poll's `revents` mean; `None` when neither descriptor
    /// reported anything acted on, and the wait polls again.
    fn settle(&self, input: c_short, wake: c_short) -> io::Result<Option<Polled>> {
        if wake & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other(format!(
                "the wake descriptor reported poll events {wake:#x}"
            )));
        }
        let woken = wake & libc::POLLIN != 0;
        if woken {
            self.wake.drain()?;
        }
        match (input_state(input), woken) {
            (InputState::Readable, true) => Ok(Some(Polled::Both)),
            (InputState::Readable, false) => Ok(Some(Polled::Input)),
            (_, true) => Ok(Some(Polled::Woken)),
            (InputState::Fault(fault), false) => Err(fault.into()),
            (InputState::Idle, false) => Ok(None),
        }
    }
}

/// The input descriptor's state in one poll's `revents`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputState {
    Idle,
    Readable,
    Fault(PollFault),
}

/// `POLLNVAL` first (nothing can be read), then readable input (the bytes
/// before a hangup or an error come first), then `POLLERR`, then `POLLHUP`.
fn input_state(revents: c_short) -> InputState {
    if revents & libc::POLLNVAL != 0 {
        InputState::Fault(PollFault::Invalid)
    } else if revents & libc::POLLIN != 0 {
        InputState::Readable
    } else if revents & libc::POLLERR != 0 {
        InputState::Fault(PollFault::Error)
    } else if revents & libc::POLLHUP != 0 {
        InputState::Fault(PollFault::Hangup)
    } else {
        InputState::Idle
    }
}

/// The pollfd record that asks for readability of `fd`.
fn poll_entry(fd: BorrowedFd<'_>) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

/// `poll(2)`'s timeout for `left`: whole milliseconds rounded up, so a
/// timeout under a millisecond still waits rather than spinning, and capped
/// at `c_int::MAX`.
fn poll_millis(left: Duration) -> c_int {
    c_int::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(c_int::MAX)
}

/// One `read(2)` of `fd` into `buffer`, retried when interrupted.
fn read_fd(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<usize> {
    // read(2) takes at most SSIZE_MAX bytes.
    let len = buffer.len().min(isize::MAX.unsigned_abs());
    loop {
        // SAFETY: `buffer` is exclusively borrowed for the call and `len` is
        // at most its length, so read writes only inside it. `fd` is borrowed
        // open for the call.
        let n = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), len) };
        if let Ok(n) = usize::try_from(n) {
            return Ok(n);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// One wake write of `bytes` to `fd`: retried when interrupted, and done
/// when the descriptor cannot take more (`EAGAIN`).
fn write_wake(fd: BorrowedFd<'_>, bytes: &[u8]) -> io::Result<()> {
    loop {
        // SAFETY: `bytes` is a live slice for the call and its length is
        // passed with it, so write reads only inside it. `fd` is borrowed
        // open for the call.
        let n = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        if n >= 0 {
            // An eventfd write is all 8 bytes or an error; a 1-byte pipe
            // write is atomic.
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => return Ok(()),
            _ => return Err(error),
        }
    }
}

/// Set `FD_CLOEXEC` and `O_NONBLOCK` on `fd` where either is missing.
fn set_cloexec_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: F_GETFD takes integer arguments and only reads the descriptor
    // flags of `fd`, which is borrowed open for the call.
    let descriptor = cvt(unsafe { libc::fcntl(raw, libc::F_GETFD) })?;
    if descriptor & libc::FD_CLOEXEC == 0 {
        // SAFETY: F_SETFD takes integer arguments and changes only the
        // descriptor flags of `fd`, which is borrowed open for the call.
        cvt(unsafe { libc::fcntl(raw, libc::F_SETFD, descriptor | libc::FD_CLOEXEC) })?;
    }
    // SAFETY: F_GETFL takes integer arguments and only reads the status
    // flags of `fd`, which is borrowed open for the call.
    let status = cvt(unsafe { libc::fcntl(raw, libc::F_GETFL) })?;
    if status & libc::O_NONBLOCK == 0 {
        // SAFETY: F_SETFL takes integer arguments and changes only the status
        // flags of `fd`, which is borrowed open for the call.
        cvt(unsafe { libc::fcntl(raw, libc::F_SETFL, status | libc::O_NONBLOCK) })?;
    }
    Ok(())
}

/// A libc return value: -1 is the thread's `errno`.
fn cvt(rc: c_int) -> io::Result<c_int> {
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::os::fd::RawFd;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;

    /// How long a test waits for something that must not happen.
    const SHORT: Duration = Duration::from_millis(20);
    /// The bound on a wait for something that must happen.
    const LONG: Duration = Duration::from_secs(10);

    /// Both wake flavours: the platform's (an eventfd on Linux) and the
    /// portable pipe.
    fn flavours() -> [(&'static str, WakeFd); 2] {
        [
            ("platform", WakeFd::new().expect("the platform wake")),
            ("pipe", WakeFd::pipe().expect("the pipe wake")),
        ]
    }

    /// A wait over the read end of a new pipe and `wake`, with the pipe's
    /// write end (the keyboard) and the shared wake.
    fn input_with(wake: WakeFd) -> (PollWait<io::PipeReader>, io::PipeWriter, Arc<WakeFd>) {
        let (input, keys) = io::pipe().expect("an input pipe");
        let wake = Arc::new(wake);
        (PollWait::new(input, Arc::clone(&wake)), keys, wake)
    }

    #[test]
    fn a_wake_ends_a_blocked_wait_once() {
        for (name, wake) in flavours() {
            let (mut wait, _keys, wake) = input_with(wake);
            let (done, finished) = mpsc::channel();
            let waiter = thread::spawn(move || {
                let polled = wait.wait(None);
                let _ = done.send(());
                (polled, wait)
            });
            assert_eq!(
                finished.recv_timeout(Duration::from_millis(100)),
                Err(RecvTimeoutError::Timeout),
                "{name}: control: with no input and no wake the wait blocks"
            );
            wake.wake().expect("wake");
            finished
                .recv_timeout(LONG)
                .unwrap_or_else(|error| panic!("{name}: the wake did not end the wait: {error}"));
            let (polled, mut wait) = waiter.join().expect("the waiter");
            assert_eq!(polled.expect("the wait"), Polled::Woken, "{name}");
            assert_eq!(
                wait.wait(Some(SHORT)).expect("the next wait"),
                Polled::Timeout,
                "{name}: the wake was drained"
            );

            wake.wake().expect("wake");
            wake.wake().expect("wake again");
            assert_eq!(
                wait.wait(Some(LONG)).expect("wait"),
                Polled::Woken,
                "{name}"
            );
            assert_eq!(
                wait.wait(Some(SHORT)).expect("wait"),
                Polled::Timeout,
                "{name}: two wakes before a wait are one Woken"
            );
            assert!(!wake.drain().expect("drain"), "{name}: nothing left");
        }
    }

    #[test]
    fn readable_input_is_input_and_the_read_returns_it() {
        for (name, wake) in flavours() {
            let (mut wait, mut keys, _wake) = input_with(wake);
            keys.write_all(b"abc").expect("typed");
            assert_eq!(
                wait.wait(Some(LONG)).expect("wait"),
                Polled::Input,
                "{name}"
            );
            let mut buffer = [0_u8; 8];
            let n = wait.read(&mut buffer).expect("read");
            assert_eq!(&buffer[..n], b"abc", "{name}");
            assert_eq!(
                wait.wait(Some(SHORT)).expect("wait"),
                Polled::Timeout,
                "{name}: everything was read"
            );
        }
    }

    // req: LNS-FR-06
    #[test]
    fn input_and_a_wake_together_are_both_and_only_the_wake_is_drained() {
        for (name, wake) in flavours() {
            let (mut wait, mut keys, wake) = input_with(wake);
            keys.write_all(b"x").expect("typed");
            wake.wake().expect("wake");
            assert_eq!(wait.wait(Some(LONG)).expect("wait"), Polled::Both, "{name}");
            assert_eq!(
                wait.wait(Some(LONG)).expect("wait"),
                Polled::Input,
                "{name}: the input is still there, the wake is not"
            );
            let mut buffer = [0_u8; 8];
            assert_eq!(wait.read(&mut buffer).expect("read"), 1, "{name}");
            assert_eq!(buffer[0], b'x', "{name}");
            assert_eq!(
                wait.wait(Some(SHORT)).expect("wait"),
                Polled::Timeout,
                "{name}"
            );
        }
    }

    #[test]
    fn the_bytes_before_a_hangup_are_read_first_and_the_end_reads_zero() {
        for (name, wake) in flavours() {
            let (mut wait, mut keys, _wake) = input_with(wake);
            keys.write_all(b"tail").expect("typed");
            drop(keys);
            assert_eq!(
                wait.wait(Some(LONG)).expect("wait"),
                Polled::Input,
                "{name}: the bytes before the hangup come first"
            );
            let mut buffer = [0_u8; 8];
            let n = wait.read(&mut buffer).expect("read");
            assert_eq!(&buffer[..n], b"tail", "{name}");
            match wait.wait(Some(LONG)) {
                Err(fault) => {
                    assert_eq!(PollFault::of(&fault), Some(PollFault::Hangup), "{name}");
                    assert_eq!(fault.kind(), io::ErrorKind::BrokenPipe, "{name}");
                }
                // Linux reports a pipe without writers as POLLHUP alone; a
                // kernel that reports it readable at end of input is
                // accepted elsewhere.
                #[cfg(not(target_os = "linux"))]
                Ok(Polled::Input) => {}
                other => panic!("{name}: not a hangup: {other:?}"),
            }
            assert_eq!(
                wait.read(&mut buffer).expect("read at the end"),
                0,
                "{name}"
            );
            assert_eq!(wait.read(&mut buffer).expect("read again"), 0, "{name}");
        }
    }

    /// A real POLLERR: the write end of a pipe whose read end has closed,
    /// polled as an input. Linux reports POLLERR there and never POLLIN.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_input_that_reports_an_error_condition_fails_with_the_error_fault() {
        let (reader, writer) = io::pipe().expect("a pipe");
        drop(reader);
        let mut wait = PollWait::new(writer, Arc::new(WakeFd::new().expect("wake")));
        let fault = wait.wait(Some(LONG)).expect_err("POLLERR");
        assert_eq!(PollFault::of(&fault), Some(PollFault::Error));
        assert_eq!(fault.kind(), io::ErrorKind::Other);
    }

    /// How many SIGUSR1 signals [`count_signal`] has handled.
    #[cfg(target_os = "linux")]
    static SIGNALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// A SIGUSR1 handler that only counts: an atomic add is
    /// async-signal-safe.
    #[cfg(target_os = "linux")]
    extern "C" fn count_signal(_: c_int) {
        SIGNALS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Send SIGUSR1 to `thread`, and pthread_kill's result.
    #[cfg(target_os = "linux")]
    fn signal(thread: libc::pthread_t) -> c_int {
        // SAFETY: pthread_kill takes two integers. Every caller passes a
        // thread of this process that has not been joined, so the id is
        // valid, and SIGUSR1's handler only counts.
        unsafe { libc::pthread_kill(thread, libc::SIGUSR1) }
    }

    /// An interrupted `poll(2)` polls again: SIGUSR1, whose handler is
    /// installed without `SA_RESTART`, is sent five times to a thread
    /// blocked in [`PollWait::wait`]; each signal is handled and the wait
    /// goes on, and only the wake ends it, as [`Polled::Woken`].
    ///
    /// The control proves that the signal interrupts `poll(2)` on this host:
    /// a bare `poll(2)` signalled the same way fails with `EINTR`. A signal
    /// that lands before its thread enters `poll(2)` interrupts nothing, so
    /// the control signals until its poll returns, and the waiter is
    /// signalled only after 100 ms of blocking. Measured: the five signals
    /// are handled and the wait does not end. Inferred: at least one of them
    /// interrupted the waiter's `poll(2)`, as the control's did.
    ///
    /// Linux only: the plumbing is per target (`pthread_t` is an integer
    /// here and a pointer on Apple targets, and `sigaction`'s layout
    /// differs), and Linux is the one target measured. Elsewhere the retry
    /// is the same code, unmeasured.
    // req: LNS-FR-06
    #[cfg(target_os = "linux")]
    #[test]
    fn an_interrupted_poll_polls_again_until_the_wake() {
        use std::os::unix::thread::JoinHandleExt as _;
        use std::sync::atomic::Ordering;

        // SAFETY: an all-zero sigaction is a valid value: no handler, an
        // empty mask, no flags and no restorer.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = count_signal as extern "C" fn(c_int) as libc::sighandler_t;
        // No SA_RESTART: a call the handler interrupts fails with EINTR.
        action.sa_flags = 0;
        // SAFETY: sigemptyset writes only the mask it is handed, a field of
        // a live local.
        cvt(unsafe { libc::sigemptyset(&mut action.sa_mask) }).expect("an empty mask");
        // SAFETY: as for `action`.
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: sigaction reads `action` and writes `previous`, both live
        // locals for the call; the handler only adds to an atomic.
        cvt(unsafe { libc::sigaction(libc::SIGUSR1, &action, &mut previous) })
            .expect("install the SIGUSR1 handler");

        let (control, _control_keys) = io::pipe().expect("a control pipe");
        let (sent, returned) = mpsc::channel();
        let poller = thread::spawn(move || {
            let mut fds = [poll_entry(control.as_fd())];
            // SAFETY: `fds` is a live local array of one pollfd for the
            // call, and `control` keeps its descriptor open.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 1, 10_000) };
            let _ = sent.send((ready, io::Error::last_os_error().raw_os_error()));
        });
        let deadline = Instant::now() + LONG;
        let (ready, errno) = loop {
            let rc = signal(poller.as_pthread_t());
            assert!(rc == 0 || rc == libc::ESRCH, "control: pthread_kill: {rc}");
            match returned.recv_timeout(SHORT) {
                Ok(result) => break result,
                Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => {}
                Err(error) => panic!("control: the bare poll(2) never returned: {error}"),
            }
        };
        poller.join().expect("the control poller");
        assert_eq!(
            (ready, errno),
            (-1, Some(libc::EINTR)),
            "control: the signal interrupts a bare poll(2)"
        );

        let (mut wait, _keys, wake) = input_with(WakeFd::new().expect("wake"));
        let (done, finished) = mpsc::channel();
        let waiter = thread::spawn(move || {
            let _ = done.send(wait.wait(None));
        });
        assert!(
            matches!(
                finished.recv_timeout(Duration::from_millis(100)),
                Err(RecvTimeoutError::Timeout)
            ),
            "control: with no input and no wake the wait blocks"
        );
        let before = SIGNALS.load(Ordering::SeqCst);
        for round in 1..=5 {
            assert_eq!(signal(waiter.as_pthread_t()), 0, "signal {round}");
            let handled = Instant::now() + LONG;
            while SIGNALS.load(Ordering::SeqCst) < before + round {
                assert!(Instant::now() < handled, "signal {round} was never handled");
                thread::sleep(Duration::from_millis(1));
            }
            assert!(
                matches!(finished.recv_timeout(SHORT), Err(RecvTimeoutError::Timeout)),
                "signal {round}: the interrupted wait polls again"
            );
        }
        wake.wake().expect("wake");
        let polled = finished.recv_timeout(LONG).expect("the wake ends the wait");
        assert_eq!(polled.expect("the wait"), Polled::Woken);
        waiter.join().expect("the waiter");

        // SAFETY: sigaction reads `previous`, a live local, and writes no
        // old action (null).
        cvt(unsafe { libc::sigaction(libc::SIGUSR1, &previous, std::ptr::null_mut()) })
            .expect("restore the SIGUSR1 disposition");
    }

    /// A pseudo-terminal's slave as the input, in raw mode as a terminal
    /// reader holds it: what is written through the master is
    /// [`Polled::Input`] and the read returns the bytes as written; closing
    /// the master hangs the slave up, and then the wait reports the end and
    /// the read returns 0.
    ///
    /// On Linux this measures the character-device path: a hung-up tty
    /// polls readable together with `POLLHUP` and `POLLERR`, so the wait is
    /// [`Polled::Input`] (hv-terminal's adapter maps a
    /// [`PollFault::Hangup`] to input as well), and its read is end of
    /// input. Apple's `poll(2)` has a history of answering `POLLNVAL` for
    /// tty devices; that is inferred from its record, not measured, and
    /// macOS stays unmeasured until a runner exists. There a hangup fault
    /// is accepted in place of [`Polled::Input`]; a `POLLNVAL` fails this
    /// test by name.
    ///
    /// openpty's descriptors are not close-on-exec, so the test sets the
    /// flag at once: a child a sibling test spawned in between would hold
    /// the master open and delay the hangup past the bounded wait.
    // req: LNS-FR-06
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_pty_reads_what_its_master_writes_and_the_master_s_close_is_the_end() {
        use std::os::fd::FromRawFd as _;

        let (mut master, mut slave): (c_int, c_int) = (-1, -1);
        // SAFETY: openpty writes one descriptor into each of the two live
        // locals it is handed; the null name, settings and size ask it to
        // write no name and keep the defaults.
        cvt(unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut::<libc::termios>(),
                std::ptr::null_mut::<libc::winsize>(),
            )
        })
        .expect("a pseudo-terminal");
        let (master, slave) =
            // SAFETY: openpty has just returned both open descriptors and
            // nothing else holds them, so each `OwnedFd` is the only owner.
            unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
        for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
            // SAFETY: F_SETFD takes integers and changes only the flags of
            // `fd`, which is open for the call.
            cvt(unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) })
                .expect("close-on-exec");
        }
        // SAFETY: an all-zero termios is a valid value for tcgetattr to
        // overwrite.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: tcgetattr writes only `settings`, a live local; `slave` is
        // open for the call.
        cvt(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut settings) }).expect("the settings");
        // SAFETY: cfmakeraw changes only `settings`, a live local.
        unsafe { libc::cfmakeraw(&mut settings) };
        // SAFETY: tcsetattr reads only `settings`, a live local; `slave` is
        // open for the call.
        cvt(unsafe { libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &settings) })
            .expect("raw mode");

        let mut master = std::fs::File::from(master);
        let mut wait = PollWait::new(slave, Arc::new(WakeFd::new().expect("wake")));
        let typed = b"x\x1b[A\r";
        master.write_all(typed).expect("typed through the master");
        let mut buffer = [0_u8; 16];
        let mut read = Vec::new();
        while read.len() < typed.len() {
            assert_eq!(
                wait.wait(Some(LONG)).expect("wait"),
                Polled::Input,
                "after {read:?}"
            );
            let n = wait.read(&mut buffer).expect("read");
            assert_ne!(n, 0, "end of input after {read:?}");
            read.extend_from_slice(&buffer[..n]);
        }
        assert_eq!(
            read, typed,
            "raw mode: the bytes as written, CR untranslated"
        );
        assert_eq!(
            wait.wait(Some(SHORT)).expect("wait"),
            Polled::Timeout,
            "everything was read"
        );

        drop(master);
        match wait.wait(Some(LONG)) {
            Ok(Polled::Input) => {}
            #[cfg(not(target_os = "linux"))]
            Err(fault) if PollFault::of(&fault) == Some(PollFault::Hangup) => {}
            other => panic!("not the hangup: {other:?}"),
        }
        assert_eq!(
            wait.read(&mut buffer).expect("read at the hangup"),
            0,
            "end of input"
        );
    }

    #[test]
    fn a_wait_with_nothing_ready_times_out_after_its_timeout() {
        for (name, wake) in flavours() {
            let (mut wait, _keys, _wake) = input_with(wake);
            let started = Instant::now();
            assert_eq!(
                wait.wait(Some(SHORT)).expect("wait"),
                Polled::Timeout,
                "{name}"
            );
            assert!(
                started.elapsed() >= SHORT,
                "{name}: returned after {:?}",
                started.elapsed()
            );
            assert_eq!(
                wait.wait(Some(Duration::ZERO)).expect("look"),
                Polled::Timeout,
                "{name}: a zero timeout only looks"
            );
        }
    }

    #[test]
    fn poll_timeouts_round_up_to_whole_milliseconds() {
        assert_eq!(poll_millis(Duration::ZERO), 0);
        assert_eq!(poll_millis(Duration::from_nanos(1)), 1, "never a busy zero");
        assert_eq!(poll_millis(Duration::from_micros(1_500)), 2);
        assert_eq!(poll_millis(Duration::from_millis(20)), 20);
        assert_eq!(poll_millis(Duration::MAX), c_int::MAX);
    }

    #[test]
    fn poll_conditions_on_the_input_map_to_named_faults() {
        use libc::{POLLERR, POLLHUP, POLLIN, POLLNVAL};
        assert_eq!(input_state(0), InputState::Idle);
        assert_eq!(input_state(POLLIN), InputState::Readable);
        assert_eq!(
            input_state(POLLIN | POLLHUP),
            InputState::Readable,
            "the bytes before a hangup are read first"
        );
        assert_eq!(input_state(POLLIN | POLLERR), InputState::Readable);
        assert_eq!(input_state(POLLHUP), InputState::Fault(PollFault::Hangup));
        assert_eq!(input_state(POLLERR), InputState::Fault(PollFault::Error));
        assert_eq!(
            input_state(POLLERR | POLLHUP),
            InputState::Fault(PollFault::Error)
        );
        assert_eq!(
            input_state(POLLNVAL | POLLIN),
            InputState::Fault(PollFault::Invalid)
        );
        for (fault, kind) in [
            (PollFault::Hangup, io::ErrorKind::BrokenPipe),
            (PollFault::Error, io::ErrorKind::Other),
            (PollFault::Invalid, io::ErrorKind::InvalidInput),
        ] {
            let error = io::Error::from(fault);
            assert_eq!(error.kind(), kind, "{fault:?}");
            assert_eq!(PollFault::of(&error), Some(fault));
        }
        assert_eq!(
            PollFault::of(&io::Error::from_raw_os_error(libc::EPIPE)),
            None,
            "an operating-system error carries no fault"
        );
    }

    #[test]
    fn the_wake_is_shared_between_threads_and_the_wait_moves_to_one() {
        fn shared<T: Send + Sync>() {}
        fn moved<T: Send>() {}
        shared::<WakeFd>();
        moved::<PollWait<OwnedFd>>();
        moved::<PollWait<io::Stdin>>();
    }

    /// The variable that makes [`descriptors_close_on_drop_probe_helper`]
    /// run.
    const PROBE: &str = "HV_SYS_POLL_WAKE_DESCRIPTOR_PROBE";

    /// Every descriptor a wake holds.
    fn raw_fds(wake: &WakeFd) -> Vec<RawFd> {
        match &wake.backend {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Backend::EventFd(fd) => vec![fd.as_raw_fd()],
            Backend::Pipe { read, write } => vec![read.as_raw_fd(), write.as_raw_fd()],
        }
    }

    /// `fcntl(fd, command)`, or the error it returns.
    fn fcntl_get(fd: RawFd, command: c_int) -> io::Result<c_int> {
        // SAFETY: F_GETFD and F_GETFL take integers and read one
        // descriptor's flags; a number that is not open fails with EBADF.
        cvt(unsafe { libc::fcntl(fd, command) })
    }

    /// Runs only in the re-executed copy [`descriptors_close_on_drop`]
    /// starts, alone in its process: a sibling test opening a descriptor
    /// could reuse a closed number between the drop and the check.
    #[test]
    fn descriptors_close_on_drop_probe_helper() {
        if std::env::var_os(PROBE).is_none() {
            return;
        }
        let (input, keys) = io::pipe().expect("an input pipe");
        let input = OwnedFd::from(input);
        let input_fd = input.as_raw_fd();
        let platform = Arc::new(WakeFd::new().expect("the platform wake"));
        let pipe = WakeFd::pipe().expect("the pipe wake");
        let wake_fds: Vec<RawFd> = raw_fds(&platform)
            .into_iter()
            .chain(raw_fds(&pipe))
            .collect();
        for &fd in &wake_fds {
            let flags = fcntl_get(fd, libc::F_GETFD).expect("open before the drop");
            assert_ne!(flags & libc::FD_CLOEXEC, 0, "{fd} is close-on-exec");
            let status = fcntl_get(fd, libc::F_GETFL).expect("open before the drop");
            assert_ne!(status & libc::O_NONBLOCK, 0, "{fd} is non-blocking");
        }
        fcntl_get(input_fd, libc::F_GETFD).expect("the input is open before the drop");

        let wait = PollWait::new(input, Arc::clone(&platform));
        drop(platform);
        drop(wait);
        drop(pipe);
        for fd in std::iter::once(input_fd).chain(wake_fds) {
            let error = fcntl_get(fd, libc::F_GETFD).expect_err("closed by the drop");
            assert_eq!(error.raw_os_error(), Some(libc::EBADF), "{fd}");
        }
        fcntl_get(keys.as_raw_fd(), libc::F_GETFD)
            .expect("control: a descriptor still held stays open");
    }

    #[test]
    fn descriptors_close_on_drop() {
        let executable = std::env::current_exe().expect("resolve the test executable");
        let output = crate::command::child_command(executable)
            .args([
                "--exact",
                "poll_wake::tests::descriptors_close_on_drop_probe_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROBE, "1")
            .output()
            .expect("spawn the descriptor probe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "the descriptor probe failed: {output:?}"
        );
        assert!(
            stdout.contains("running 1 test"),
            "the probe filter matched no test, so nothing was checked: {stdout}"
        );
    }

    /// A read takes from the descriptor only what it returns: a second
    /// reader of the same input (a foreign process after a hand-off, here a
    /// duplicate of the read end) finds the rest. The duplicate is made
    /// non-blocking first, so a byte held back in a buffer would fail the
    /// test instead of hanging it.
    #[test]
    fn a_read_takes_only_what_it_returns_and_buffers_nothing() {
        let (mut wait, mut keys, _wake) = input_with(WakeFd::new().expect("wake"));
        let mut other = wait.input().try_clone().expect("a duplicate read end");
        keys.write_all(b"ab").expect("typed");
        let mut first = [0_u8; 1];
        assert_eq!(wait.read(&mut first).expect("read"), 1);
        set_cloexec_nonblocking(other.as_fd()).expect("a non-blocking duplicate");
        let mut rest = [0_u8; 4];
        assert_eq!(
            other.read(&mut rest).expect("the duplicate reads the rest"),
            1
        );
        assert_eq!(
            (first[0], rest[0]),
            (b'a', b'b'),
            "one byte each, none buffered"
        );
    }
}
