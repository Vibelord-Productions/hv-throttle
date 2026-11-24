//! Child-process OS primitives.
//!
//! [`ChildCommandExt`] installs the four reviewed pre-exec operations on a
//! [`std::process::Command`] that its owner has already constructed: a new
//! session, the parent-death signal, an inherited liveness descriptor and
//! fixed descriptor hand-over. None
//! of them accepts a caller callback, and none reads or edits the child's
//! environment. A Tokio command reaches the same operations through
//! `tokio::process::Command::as_std_mut`, because Tokio's `pre_exec` installs
//! the callback on that inner standard-library command; this crate therefore
//! needs no async runtime.
//!
//! [`kill_process_group`] and [`terminate_group`] are the in-process
//! `killpg(2)` with `SIGKILL` and with `SIGTERM`. Each sends one signal and
//! returns; neither waits, sleeps or escalates, because a grace period and
//! the escalation from one to the other are the supervisor's policy, read
//! from its settings. [`deny_same_uid_process_state_inspection`] wraps
//! `prctl`/`ptrace`.
//!
//! [`EndingWatch`] catches an interrupt, a termination or a hang-up of this
//! process while a helper runs, and [`pass_on_to_group`] sends that signal
//! on to the helper's process group; the last watch to end puts the earlier
//! handlers back and raises the signal again (VIBE-3605).
//!
//! This module never constructs a command. [`crate::command`] holds the raw
//! constructor and its fixed reserved-provider scrub. `throttle-base`
//! re-exports the synchronous ordinary builder from there; its Tokio builder
//! and its replacement-daemon constructor remain its own. The opaque
//! ordinary-child builders also scrub immediately before launch.

/// Deny same-UID process-state inspection of this process on the shipped
/// platforms.
///
/// Linux: `PR_SET_DUMPABLE = 0` makes `/proc/<pid>/{environ,mem,maps}`
/// root-only and denies same-UID `ptrace`/`process_vm_readv` (a non-dumpable
/// target requires `CAP_SYS_PTRACE`). This is deliberately independent of
/// Yama `ptrace_scope`: `/proc/<pid>/environ` reads are gated by a
/// `PTRACE_MODE_READ` check that Yama does not govern at any scope, so
/// dumpable=0 is the operative denial. macOS: `PT_DENY_ATTACH` refuses future
/// debugger attachment; this arm is compile-proved by the release-shape lane
/// while its runtime effect is inferred. Children are unaffected because
/// dumpable resets to 1 on `execve`. Other platforms are a no-op.
pub fn deny_same_uid_process_state_inspection() -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl(PR_SET_DUMPABLE, 0) takes only integer arguments,
        // touches no memory, and affects only this process's dumpable flag.
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0_u64, 0_u64, 0_u64, 0_u64) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: ptrace(PT_DENY_ATTACH) takes only integer/null arguments,
        // touches no memory, and affects only this process's traceability.
        let rc = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Send `SIGKILL` to every process in the process GROUP `pgid`, in-process.
///
/// A child spawned with `process_group(0)` leads a group whose id is its own
/// pid, and a timed-out child's helpers belong to that group. This is the
/// in-process `killpg(2)`: no `kill` binary is looked up on `PATH` — the
/// deployed RC runtime image carries none (no `procps`), and a spawn of a
/// missing binary is exactly the silent no-op this replaces. `ESRCH` (the
/// group is already gone) is success; any other failure is returned so the
/// caller can say so. Non-unix: an `Unsupported` error.
pub fn kill_process_group(pgid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        signal_process_group(pgid, libc::SIGKILL)
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process groups are a unix facility",
        ))
    }
}

/// Send `SIGTERM` to every process in the process GROUP `pgid`, in-process.
///
/// The catchable counterpart of [`kill_process_group`], with the same
/// in-process `killpg(2)`, the same refusals and the same errors: a pgid of 0
/// or 1, or one outside `pid_t`, is refused with `InvalidInput` and nothing
/// is signalled; `ESRCH` (the group is already gone) is success; any other
/// failure is returned so the caller can say so. Non-unix: an `Unsupported`
/// error.
///
/// It sends the one signal and returns. It does not wait for the group to
/// exit, sleep for a grace period or escalate to `SIGKILL`: those are the
/// supervisor's policy, read from its settings. A caller that must know the
/// group has ended reaps its leader and, on its own deadline, follows with
/// [`kill_process_group`].
pub fn terminate_group(pgid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        signal_process_group(pgid, libc::SIGTERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process groups are a unix facility",
        ))
    }
}

/// Send `SIGCONT` to the process group `pgid`: a group a stop signal stopped
/// runs again, and acts on whatever it was sent while it was stopped. A
/// group that runs is not changed by it.
///
/// It is for the supervisor's stop of a role the kernel shows stopped: the
/// stop request is followed by this, so the role can drain. It refuses the
/// same groups as [`kill_process_group`], and a group that is already gone
/// is no error.
pub fn continue_group(pgid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        signal_process_group(pgid, libc::SIGCONT)
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process groups are a unix facility",
        ))
    }
}

/// A signal [`signal_group_found`] sends to a process group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupSignal {
    /// `SIGTERM`: the catchable ending.
    Terminate,
    /// `SIGKILL`.
    Kill,
    /// Signal 0: nothing is sent; only whether the group has a member.
    Probe,
}

/// Send `signal` to every process in the process group `pgid`, in-process,
/// and say whether the group had a member to receive it: `Ok(true)` when it
/// had, `Ok(false)` when it had none (`ESRCH`). It is the same `killpg(2)` as
/// [`kill_process_group`] and [`terminate_group`], with the same refusals (a
/// pgid of 0 or 1, or one outside `pid_t`, is `InvalidInput` and nothing is
/// signalled), and no process is started for it. Any other failure, `EPERM`
/// among them, is returned so the caller can say so. Non-unix: an
/// `Unsupported` error.
pub fn signal_group_found(pgid: u32, signal: GroupSignal) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let number = match signal {
            GroupSignal::Terminate => libc::SIGTERM,
            GroupSignal::Kill => libc::SIGKILL,
            GroupSignal::Probe => 0,
        };
        let pgid = libc::pid_t::try_from(pgid).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "pgid out of range")
        })?;
        if pgid <= 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to signal process group 0 or 1",
            ));
        }
        // SAFETY: killpg takes two integers, touches no memory, and signals
        // only the named process group; `number` is SIGTERM, SIGKILL or 0.
        let rc = unsafe { libc::killpg(pgid, number) };
        if rc == 0 {
            return Ok(true);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        Err(error)
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, signal);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process groups are a unix facility",
        ))
    }
}

/// The one `killpg(2)` behind [`kill_process_group`] and [`terminate_group`],
/// so both refuse the same process groups and report the same errors. The
/// two callers pass a fixed signal; nothing outside this module names one.
#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: libc::c_int) -> std::io::Result<()> {
    let pgid = libc::pid_t::try_from(pgid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "pgid out of range"))?;
    // A pgid of 0 or 1 would signal this process's own group or init's;
    // neither is a child's group, so neither is ever signalled here.
    if pgid <= 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to signal process group 0 or 1",
        ));
    }
    // SAFETY: killpg takes two integers, touches no memory, and signals only
    // the named process group. `signal` is SIGKILL, SIGTERM, SIGCONT, or one
    // of the three [`Ending`] signals, fixed by this module's callers.
    let rc = unsafe { libc::killpg(pgid, signal) };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(());
    }
    Err(error)
}

#[cfg(unix)]
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

/// The reviewed pre-exec primitives of a child command, implemented for
/// [`std::process::Command`].
///
/// Each method installs one fixed operation that runs in the forked child
/// before `exec`. The trait exposes no arbitrary callback, and nothing here
/// touches the child's environment, so a policy owner that wraps a command
/// opaquely can offer these operations without giving up custody of it.
#[cfg(unix)]
pub trait ChildCommandExt {
    /// Make the child the leader of a new session (`setsid`), detaching it
    /// from the parent's session and controlling terminal. This is the
    /// pre-exec policy that detached ordinary workers need.
    fn create_new_session(&mut self) -> &mut Self;

    /// Install the parent-death policy of an owned helper (Lanes FC-C3; AR
    /// 12.3 O-8): the child asks the kernel for `SIGKILL` when the thread that
    /// spawned it ends, so a helper never outlives a host that was killed
    /// outright. Linux only; elsewhere this installs nothing.
    ///
    /// The signal follows the spawning *thread*, not the process: callers
    /// spawn helpers from a thread that outlives them (a Lanes job worker
    /// reaps every helper it owns before it ends). PDEATHSIG protects the
    /// direct child only, subject to signal delivery; it proves nothing about
    /// descendants the child forked, which the caller contains (process
    /// group) and proves gone separately.
    fn die_with_parent(&mut self) -> &mut Self;

    /// Ask the kernel for `SIGTERM` when the spawning thread dies. This is
    /// the catchable form of [`Self::die_with_parent`], with the same
    /// parent-changed race check and direct-child scope. Linux only;
    /// elsewhere this installs nothing.
    fn terminate_with_parent(&mut self) -> &mut Self;

    /// Write the child's native-endian `u32` pid at offset zero in an
    /// already-open file, then sync it, between fork and exec. The owner
    /// defines the record around those bytes and keeps the file open.
    fn record_pid_before_exec(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self>;

    /// Carry an already-held owner lock into an unattended child. The fixed
    /// pre-exec operation only clears CLOEXEC on a private duplicate; it cannot
    /// edit environment custody or run a caller-provided callback.
    fn inherit_liveness_lock(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self>;

    /// Hand private descriptors to the child on the requested targets. The
    /// targets must be above standard error, unique, and no more than four.
    /// The callback relocates inherited targets before it installs the private
    /// duplicates, so an inheritable descriptor already on a target survives.
    /// Register this operation after [`Self::inherit_liveness_lock`], because
    /// pre-exec callbacks run in registration order.
    ///
    /// A target is reserved while free, or its occupant recorded; a target
    /// that holds anything else at the fork is refused (`EBUSY`): std's
    /// exec-error channel may be on it, and replacing it would turn a failed
    /// exec into a successful spawn. The reservations and the private
    /// duplicates keep the handed files open in the parent until the command
    /// is dropped, so a caller drops it straight after the spawn.
    fn hand_over_descriptors(
        &mut self,
        descriptors: &[(BorrowedFd<'_>, RawFd)],
    ) -> std::io::Result<&mut Self>;
}

#[cfg(unix)]
impl ChildCommandExt for std::process::Command {
    fn create_new_session(&mut self) -> &mut Self {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: `setsid` is async-signal-safe and performs no allocation or
        // Rust runtime work between fork and exec.
        unsafe {
            self.pre_exec(|| {
                if libc::setsid() == -1 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        self
    }

    fn die_with_parent(&mut self) -> &mut Self {
        install_parent_death_signal(self, libc::SIGKILL);
        self
    }

    fn terminate_with_parent(&mut self) -> &mut Self {
        install_parent_death_signal(self, libc::SIGTERM);
        self
    }

    fn record_pid_before_exec(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt as _;
        let record = file.try_clone()?;
        // SAFETY: the callback uses only getpid, pwrite and fsync, with a
        // stack buffer and an owned descriptor. It allocates nothing and
        // takes no lock between fork and exec.
        unsafe {
            self.pre_exec(move || {
                let bytes = (libc::getpid() as u32).to_ne_bytes();
                if libc::pwrite(record.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0)
                    != bytes.len() as libc::ssize_t
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::fsync(record.as_raw_fd()) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(self)
    }

    fn inherit_liveness_lock(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt as _;
        let inherited = file.try_clone()?;
        // SAFETY: the callback runs in the forked child before exec and calls
        // only `fcntl(F_SETFD, 0)`, an async-signal-safe raw syscall with
        // integer arguments, on the private duplicate the closure owns; it
        // allocates nothing and touches no Rust runtime state.
        unsafe {
            self.pre_exec(move || {
                if libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(self)
    }

    fn hand_over_descriptors(
        &mut self,
        descriptors: &[(BorrowedFd<'_>, RawFd)],
    ) -> std::io::Result<&mut Self> {
        if descriptors.len() > 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "at most four descriptors can be handed over",
            ));
        }
        let mut max_target = 2;
        for (index, (_, target)) in descriptors.iter().enumerate() {
            if *target <= 2 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "descriptor targets must be above standard error",
                ));
            }
            if descriptors[..index]
                .iter()
                .any(|(_, previous)| previous == target)
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "descriptor targets must be unique",
                ));
            }
            max_target = max_target.max(*target);
        }
        let min_relocation = max_target.checked_add(1).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "descriptor target is too large",
            )
        })?;
        // Guard every target before taking the private duplicates: a free
        // target is reserved, so none of std's spawn descriptors (its stdio
        // pipes, its exec-error pipe) can be opened on it; an occupied one
        // has its file recorded, so the child can tell a changed occupant.
        let guards = descriptors
            .iter()
            .map(|(source, target)| guard_target(source.as_raw_fd(), *target))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut private = descriptors
            .iter()
            .map(|(source, target)| {
                crate::fd_flags::duplicate_cloexec(source.as_raw_fd()).map(|fd| (fd, *target))
            })
            .collect::<std::io::Result<Vec<_>>>()?;
        use std::os::unix::process::CommandExt as _;
        // SAFETY: the callback uses only fstat, fcntl, dup2 and close on
        // descriptors captured before fork. It allocates nothing and touches
        // no Rust runtime state between fork and exec.
        unsafe { self.pre_exec(move || hand_over_in_child(&mut private, &guards, min_relocation)) };
        Ok(self)
    }
}

/// What held a hand-over target when the hand-over was registered.
#[cfg(unix)]
enum TargetGuard {
    /// The target was free: this close-on-exec reservation holds it, in the
    /// parent until the command is dropped, and in the child until `dup2`.
    Reserved { _hold: OwnedFd },
    /// The target was open: the file it held then.
    Occupied {
        target: RawFd,
        device: libc::dev_t,
        inode: libc::ino_t,
    },
}

/// Reserve `target` while it is free, or record the file that holds it.
#[cfg(unix)]
fn guard_target(source: RawFd, target: RawFd) -> std::io::Result<TargetGuard> {
    for _ in 0..4 {
        // SAFETY: F_DUPFD_CLOEXEC duplicates the caller's open descriptor onto
        // the lowest free number at or above `target`.
        let reserved = unsafe { libc::fcntl(source, libc::F_DUPFD_CLOEXEC, target) };
        if reserved == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fcntl returned a fresh descriptor that nothing else owns.
        let reserved = unsafe { OwnedFd::from_raw_fd(reserved) };
        if reserved.as_raw_fd() == target {
            return Ok(TargetGuard::Reserved { _hold: reserved });
        }
        drop(reserved);
        match file_identity(target) {
            Ok((device, inode)) => {
                return Ok(TargetGuard::Occupied {
                    target,
                    device,
                    inode,
                });
            }
            // Closed meanwhile: try to reserve it again.
            Err(error) if error.raw_os_error() == Some(libc::EBADF) => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::from_raw_os_error(libc::EBUSY))
}

/// The `(st_dev, st_ino)` of the file `fd` holds. Only `fstat`, so it may run
/// between fork and exec.
#[cfg(unix)]
fn file_identity(fd: RawFd) -> std::io::Result<(libc::dev_t, libc::ino_t)> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat writes one stat structure for the descriptor into this
    // stack buffer, and nothing else.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fstat returned 0, so it initialised the structure.
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev, stat.st_ino))
}

#[cfg(unix)]
fn hand_over_in_child(
    descriptors: &mut [(OwnedFd, RawFd)],
    guards: &[TargetGuard],
    min_relocation: RawFd,
) -> std::io::Result<()> {
    // Refuse a target whose occupant changed since registration, before any
    // dup2: std's exec-error pipe may have been opened on a number that was
    // freed meanwhile, and std still reports through it by number, so the
    // refusal reaches the parent intact. A reserved target holds the
    // reservation; an empty one, or one of this closure's private duplicates,
    // holds nothing anyone needs.
    // handover-refuse-changed-target
    for guard in guards {
        let TargetGuard::Occupied {
            target,
            device,
            inode,
        } = guard
        else {
            continue;
        };
        if descriptors
            .iter()
            .any(|(private, _)| private.as_raw_fd() == *target)
        {
            continue;
        }
        match file_identity(*target) {
            Ok(found) if found == (*device, *inode) => {}
            Ok(_) => return Err(std::io::Error::from_raw_os_error(libc::EBUSY)),
            Err(error) if error.raw_os_error() == Some(libc::EBADF) => {}
            Err(error) => return Err(error),
        }
    }

    // First move every inheritable target out of the way. The new copy is
    // intentionally inheritable; it preserves the descriptor across exec.
    for (_, target) in descriptors.iter() {
        // SAFETY: F_GETFD reads flags from the target descriptor only.
        let flags = unsafe { libc::fcntl(*target, libc::F_GETFD) };
        if flags == -1 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EBADF) {
                continue;
            }
            return Err(error);
        }
        // handover-relocate-inheritable-target
        if flags & libc::FD_CLOEXEC == 0 {
            // SAFETY: F_DUPFD duplicates only the open target descriptor and
            // selects a free descriptor above every requested target.
            let relocated = unsafe { libc::fcntl(*target, libc::F_DUPFD, min_relocation) };
            if relocated == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: the target was just observed open and is not standard
            // input, output, or error by the parent validation above.
            if unsafe { libc::close(*target) } == -1 {
                return Err(std::io::Error::last_os_error());
            }
        }
    }

    // A private duplicate can itself have landed on a target. Move it above
    // all targets while it is still close-on-exec, then let OwnedFd close the
    // old number when the replacement is dropped.
    for index in 0..descriptors.len() {
        let private_raw = descriptors[index].0.as_raw_fd();
        if !descriptors.iter().any(|(_, target)| *target == private_raw) {
            continue;
        }
        let private = &mut descriptors[index].0;
        // SAFETY: F_DUPFD_CLOEXEC duplicates only the private descriptor and
        // keeps the replacement close-on-exec.
        let relocated =
            unsafe { libc::fcntl(private.as_raw_fd(), libc::F_DUPFD_CLOEXEC, min_relocation) };
        if relocated == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fcntl returned a fresh descriptor owned by this callback.
        let replacement = unsafe { OwnedFd::from_raw_fd(relocated) };
        let old = std::mem::replace(private, replacement);
        drop(old);
    }

    for (private, target) in descriptors.iter() {
        // SAFETY: dup2 copies the private descriptor onto the validated
        // target and leaves it open across exec.
        if unsafe { libc::dup2(private.as_raw_fd(), *target) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(unix)]
fn install_parent_death_signal(command: &mut std::process::Command, signal: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt as _;
        // Read in the parent before fork: the pid whose death the child
        // watches for.
        let parent = std::process::id();
        // SAFETY: the callback runs in the forked child before exec and
        // calls only `prctl(PR_SET_PDEATHSIG, signal)` and `getppid`,
        // both async-signal-safe raw syscalls with integer arguments; it
        // allocates nothing, takes no lock and touches no Rust runtime
        // state. `parent` is a plain `u32` copied into the closure. The
        // `getppid` check closes the race in which the parent died
        // between fork and `prctl` (the child was already reparented and
        // would never get the signal): the child then fails its exec.
        unsafe {
            command.pre_exec(move || {
                let unused: libc::c_ulong = 0;
                let signal = signal as libc::c_ulong;
                if libc::prctl(libc::PR_SET_PDEATHSIG, signal, unused, unused, unused) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if u32::try_from(libc::getppid()).ok() != Some(parent) {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (command, signal);
}

/// Observe a child's exit without reaping it. The child handle retains the
/// process identity, so its owner may fence the process group before the
/// kernel can reuse the leader's id. The caller then reaps with `Child::wait`.
/// Platforms without this primitive return `Unsupported`.
pub fn child_exit_observed(child: &std::process::Child) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: siginfo_t is a plain C struct for which all-zero bytes are
        // a valid value; waitid below overwrites it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: waitid writes a fully initialized siginfo_t into `info`,
        // and WNOWAIT leaves the child unreaped. The handle names this
        // caller's child.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == -1 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: waitid initialized the siginfo_t above. si_pid is zero
        // when WNOHANG found no exited child.
        Ok(unsafe { info.si_pid() } != 0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = child;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "observing a child without reaping it is not available",
        ))
    }
}

/// A signal that ends this process and that a helper's process group is
/// sent in turn: an interrupt (`SIGINT`, Ctrl-C), a termination (`SIGTERM`)
/// or a hang-up (`SIGHUP`, a closed terminal).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// `SIGINT`.
    Interrupt,
    /// `SIGTERM`.
    Terminate,
    /// `SIGHUP`.
    HangUp,
}

#[cfg(unix)]
impl Ending {
    const ALL: [Ending; 3] = [Ending::Interrupt, Ending::Terminate, Ending::HangUp];

    fn number(self) -> libc::c_int {
        match self {
            Ending::Interrupt => libc::SIGINT,
            Ending::Terminate => libc::SIGTERM,
            Ending::HangUp => libc::SIGHUP,
        }
    }

    fn of(number: libc::c_int) -> Option<Ending> {
        Ending::ALL
            .into_iter()
            .find(|ending| ending.number() == number)
    }
}

/// Send `ending` to every process in the process GROUP `pgid`, in-process,
/// with the refusals and errors of [`kill_process_group`]. Non-unix: an
/// `Unsupported` error.
pub fn pass_on_to_group(pgid: u32, ending: Ending) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        signal_process_group(pgid, ending.number())
    }
    #[cfg(not(unix))]
    {
        let _ = (pgid, ending);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "process groups are a unix facility",
        ))
    }
}

/// While at least one watch is alive, an interrupt, a termination or a
/// hang-up of this process is recorded instead of ending it, so that the
/// helper it runs can be ended first. When the last watch ends, the handlers
/// this process had before are put back, and a recorded signal is raised
/// again: the process then ends, or goes on, exactly as it would have. A
/// signal this process ignored when the first watch began stays ignored.
/// Non-unix: a watch records nothing.
pub struct EndingWatch {
    _private: (),
}

#[cfg(unix)]
mod ending_watch {
    use super::Ending;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::sync::Mutex;

    /// The signal recorded since the first watch began, or 0.
    pub(super) static CAUGHT: AtomicI32 = AtomicI32::new(0);

    /// How many watches are alive, and the handlers they replaced.
    pub(super) static WATCHES: Mutex<(usize, Vec<(libc::c_int, libc::sigaction)>)> =
        Mutex::new((0, Vec::new()));

    /// The handler: it only stores the signal's number, which is
    /// async-signal-safe.
    extern "C" fn record(signal: libc::c_int) {
        CAUGHT.store(signal, Ordering::SeqCst);
    }

    /// Install the recording handler for each ending signal this process
    /// does not ignore, and return the handlers it replaced.
    pub(super) fn install() -> std::io::Result<Vec<(libc::c_int, libc::sigaction)>> {
        let mut replaced = Vec::new();
        for ending in Ending::ALL {
            let number = ending.number();
            // SAFETY: an all-zero sigaction is a valid value: no handler, an
            // empty mask, no flags.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = record as extern "C" fn(libc::c_int) as libc::sighandler_t;
            // A call the handler interrupts is restarted, so the run's own
            // waits go on until the run looks at the record.
            action.sa_flags = libc::SA_RESTART;
            // SAFETY: sigemptyset writes only the mask it is handed, a field
            // of a live local.
            if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
                restore(&replaced);
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: as for `action`.
            let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: sigaction reads `action` and writes `previous`, both
            // live locals for the call; the handler only stores to an atomic.
            if unsafe { libc::sigaction(number, &action, &mut previous) } != 0 {
                let error = std::io::Error::last_os_error();
                restore(&replaced);
                return Err(error);
            }
            if previous.sa_sigaction == libc::SIG_IGN {
                // Ignored before: it stays ignored, and is never recorded.
                // SAFETY: as above; `previous` is the action just replaced.
                unsafe { libc::sigaction(number, &previous, std::ptr::null_mut()) };
                continue;
            }
            replaced.push((number, previous));
        }
        Ok(replaced)
    }

    /// Put back the handlers `install` replaced.
    pub(super) fn restore(replaced: &[(libc::c_int, libc::sigaction)]) {
        for (number, previous) in replaced {
            // SAFETY: sigaction reads `previous`, a live element of the
            // slice, and writes nothing.
            unsafe { libc::sigaction(*number, previous, std::ptr::null_mut()) };
        }
    }

    /// Raise `signal` in this process again, after `restore`.
    pub(super) fn raise(signal: libc::c_int) {
        // SAFETY: raise takes one integer, touches no memory, and sends the
        // signal to this thread under the handler now in place.
        unsafe { libc::raise(signal) };
    }
}

impl EndingWatch {
    /// Begin a watch; the first one alive installs the recording handlers.
    pub fn begin() -> std::io::Result<EndingWatch> {
        #[cfg(unix)]
        {
            let mut watches = ending_watch::WATCHES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if watches.0 == 0 {
                ending_watch::CAUGHT.store(0, std::sync::atomic::Ordering::SeqCst);
                watches.1 = ending_watch::install()?;
            }
            watches.0 += 1;
        }
        Ok(EndingWatch { _private: () })
    }

    /// The ending signal this process received since the first watch began.
    pub fn caught(&self) -> Option<Ending> {
        #[cfg(unix)]
        {
            Ending::of(ending_watch::CAUGHT.load(std::sync::atomic::Ordering::SeqCst))
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

impl Drop for EndingWatch {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            let mut watches = ending_watch::WATCHES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            watches.0 = watches.0.saturating_sub(1);
            if watches.0 == 0 {
                let replaced = std::mem::take(&mut watches.1);
                ending_watch::restore(&replaced);
                let caught = ending_watch::CAUGHT.swap(0, std::sync::atomic::Ordering::SeqCst);
                drop(watches);
                if caught != 0 {
                    ending_watch::raise(caught);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The catchable parent-death form must deliver SIGTERM. SIGKILL would
    /// fail this assertion even though the child also ended.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_can_receive_sigterm_when_its_spawning_thread_ends() {
        use std::os::unix::process::ExitStatusExt as _;
        let spawner = std::thread::spawn(|| {
            crate::command::child_command("sleep")
                .arg("300")
                .terminate_with_parent()
                .spawn()
                .expect("sleep spawns")
        });
        let mut child = spawner.join().expect("the spawning thread ends");
        let status = reap_within_hang_guard(&mut child);
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
    }

    /// Exit observation leaves the child waitable. A reaping observer
    /// would make this second waitid fail with ECHILD.
    #[cfg(target_os = "linux")]
    #[test]
    fn observing_an_exit_keeps_the_child_unreaped_until_wait() {
        let mut child = crate::command::child_command("sleep")
            .arg("300")
            .spawn()
            .expect("sleep spawns");
        assert!(!child_exit_observed(&child).expect("running child"));
        child.kill().expect("kill");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !child_exit_observed(&child).expect("observe") {
            assert!(std::time::Instant::now() < deadline, "no exit observed");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(child_exit_observed(&child).expect("still unreaped"));
        assert!(!child.wait().expect("reap").success());
    }

    /// FC-C3: a helper spawned with `die_with_parent` gets SIGKILL from the
    /// kernel when the thread that spawned it ends. Without the policy the
    /// sleeper runs for five minutes and the 30 s hang guard fails the test.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_that_dies_with_its_parent_is_killed_when_the_spawning_thread_ends() {
        use std::os::unix::process::ExitStatusExt as _;
        let spawner = std::thread::spawn(|| {
            let mut command = crate::command::child_command("sleep");
            command.arg("300").die_with_parent();
            command.spawn().expect("sleep spawns")
        });
        let mut child = spawner.join().expect("the spawning thread ends");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait") {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child outlived its spawning thread: no parent-death signal");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    /// The session id of a live `sleep` child spawned from `command`, with
    /// the child's pid. The child is killed and reaped before returning.
    #[cfg(target_os = "linux")]
    fn session_of_a_sleeping_child(
        command: &mut std::process::Command,
    ) -> (libc::pid_t, libc::pid_t) {
        let mut child = command.arg("300").spawn().expect("sleep spawns");
        let pid = libc::pid_t::try_from(child.id()).expect("a child pid fits pid_t");
        // SAFETY: getsid takes one integer and touches no memory.
        let session = unsafe { libc::getsid(pid) };
        let _ = child.kill();
        let _ = child.wait();
        (pid, session)
    }

    /// `create_new_session` makes the child lead its own session, so its
    /// session id is its pid. The control child, spawned without it, stays in
    /// this process's session, so the check cannot pass vacuously.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_session_child_leads_its_own_session_and_a_plain_child_does_not() {
        // SAFETY: getsid(0) reads this process's session id.
        let own_session = unsafe { libc::getsid(0) };
        assert!(own_session > 0, "getsid(0) failed");

        let mut detached = crate::command::child_command("sleep");
        let (pid, session) = session_of_a_sleeping_child(detached.create_new_session());
        assert_eq!(
            session, pid,
            "a new-session child must lead its own session"
        );

        let mut plain = crate::command::child_command("sleep");
        let (pid, session) = session_of_a_sleeping_child(&mut plain);
        assert_eq!(
            session, own_session,
            "control: a plain child keeps the parent's session"
        );
        assert_ne!(session, pid, "control: a plain child leads no session");
    }

    /// The child's open descriptors, as the paths they resolve to. The shell
    /// lists its own table (`$$`, not `self`, which would be `readlink`'s);
    /// the directory handle the glob itself opened is closed by the time
    /// `readlink` runs, so a vanished entry is skipped rather than failing.
    #[cfg(target_os = "linux")]
    fn descriptor_targets_of_a_shell_child(command: &mut std::process::Command) -> Vec<String> {
        let output = command
            .args([
                "-c",
                "for fd in /proc/$$/fd/*; do readlink \"$fd\" || :; done",
            ])
            .output()
            .expect("sh lists its descriptors");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout)
            .expect("descriptor listing is UTF-8")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// `inherit_liveness_lock` carries a duplicate of the lock descriptor
    /// across `exec`. The same file without it stays close-on-exec (the
    /// standard library opens every file with `O_CLOEXEC`), so the control
    /// child cannot see it and the positive result is not vacuous.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_inherited_liveness_lock_reaches_the_child_and_a_plain_descriptor_does_not() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .expect("the test host clock is after the epoch");
        let path = std::env::temp_dir().join(format!(
            "hv-sys-liveness-lock-{}-{nonce}",
            std::process::id()
        ));
        let lock = std::fs::File::create(&path).expect("create the lock file");
        let target = std::fs::canonicalize(&path)
            .expect("canonical lock path")
            .into_os_string()
            .into_string()
            .expect("UTF-8 temp path");

        let mut inheriting = crate::command::child_command("sh");
        inheriting
            .inherit_liveness_lock(&lock)
            .expect("duplicate the lock descriptor");
        let inherited = descriptor_targets_of_a_shell_child(&mut inheriting);
        let plain = descriptor_targets_of_a_shell_child(&mut crate::command::child_command("sh"));
        drop(lock);
        let _ = std::fs::remove_file(&path);

        assert!(
            inherited.contains(&target),
            "the liveness lock did not reach the child: {inherited:?}"
        );
        assert!(
            !plain.contains(&target),
            "control: a close-on-exec descriptor leaked into the child: {plain:?}"
        );
    }

    /// A new empty scratch file for one descriptor test, so its device and
    /// inode cannot be confused with anything the job environment passes on.
    #[cfg(target_os = "linux")]
    fn scratch_file(label: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hv-sys-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::File::create(&path).expect("scratch file");
        path
    }

    /// A file's `(device, inode)`.
    #[cfg(target_os = "linux")]
    fn file_id(path: &std::path::Path) -> (u64, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).expect("file metadata");
        (metadata.dev(), metadata.ino())
    }

    /// A helper's printed line without libtest's `test <name> ... ` prefix:
    /// libtest writes that prefix on the line where the test's own output
    /// starts, so the first printed record would otherwise not begin the
    /// line.
    #[cfg(target_os = "linux")]
    fn payload(line: &str) -> &str {
        line.rsplit_once(" ... ").map_or(line, |(_, rest)| rest)
    }

    /// `(fd, device, inode)` for each `HVFD` line a helper printed.
    #[cfg(target_os = "linux")]
    fn printed_descriptors(stdout: &[u8]) -> Vec<(i32, u64, u64)> {
        String::from_utf8(stdout.to_vec())
            .expect("helper output")
            .lines()
            .filter_map(|line| payload(line).strip_prefix("HVFD "))
            .map(|rest| {
                let fields: Vec<u64> = rest
                    .split_whitespace()
                    .map(|field| field.parse().expect("a number"))
                    .collect();
                assert_eq!(fields.len(), 3, "HVFD line: {rest}");
                (
                    i32::try_from(fields[0]).expect("fd number"),
                    fields[1],
                    fields[2],
                )
            })
            .collect()
    }

    /// The `(device, inode)` of every descriptor above standard error that
    /// this test process holds without close-on-exec: what any child inherits
    /// whatever the hand-over does (a job environment may pass some on). Read
    /// from `/proc/self/fdinfo`, whose `flags` are octal.
    #[cfg(target_os = "linux")]
    fn inheritable_files() -> std::collections::BTreeSet<(u64, u64)> {
        use std::os::unix::fs::MetadataExt as _;
        let entries: Vec<_> = std::fs::read_dir("/proc/self/fd")
            .expect("fd directory")
            .filter_map(Result::ok)
            .collect();
        let mut files = std::collections::BTreeSet::new();
        for entry in entries {
            let name = entry.file_name();
            let Some(fd) = name.to_str().and_then(|name| name.parse::<i32>().ok()) else {
                continue;
            };
            if fd <= 2 {
                continue;
            }
            let Ok(info) = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")) else {
                continue;
            };
            let flags = info
                .lines()
                .find_map(|line| line.strip_prefix("flags:"))
                .and_then(|flags| u64::from_str_radix(flags.trim(), 8).ok());
            let cloexec = u64::try_from(libc::O_CLOEXEC).expect("O_CLOEXEC");
            if flags.is_none_or(|flags| flags & cloexec != 0) {
                continue;
            }
            if let Ok(metadata) = std::fs::metadata(entry.path()) {
                files.insert((metadata.dev(), metadata.ino()));
            }
        }
        files
    }

    /// Run this test binary's `driver` test alone, single-threaded, with
    /// `flag` set and `vars` in its environment: hand-over cases that need
    /// exact descriptor numbers run there, away from other tests opening
    /// and closing files.
    #[cfg(target_os = "linux")]
    fn run_driver(
        driver: &str,
        flag: &str,
        vars: &[(&str, &std::path::Path)],
    ) -> std::process::Output {
        let mut command =
            crate::command::child_command(std::env::current_exe().expect("test binary"));
        command
            .args(["--exact", driver, "--nocapture", "--test-threads=1"])
            .env(flag, "1");
        for (name, value) in vars {
            command.env(name, value);
        }
        let output = command.output().expect("driver");
        assert!(output.status.success(), "{driver} failed: {output:?}");
        output
    }

    /// `(device, inode)` for each `HVINH` line a driver printed.
    #[cfg(target_os = "linux")]
    fn printed_inheritable(stdout: &[u8]) -> std::collections::BTreeSet<(u64, u64)> {
        String::from_utf8(stdout.to_vec())
            .expect("driver output")
            .lines()
            .filter_map(|line| payload(line).strip_prefix("HVINH "))
            .map(|rest| {
                let fields: Vec<u64> = rest
                    .split_whitespace()
                    .map(|field| field.parse().expect("a number"))
                    .collect();
                assert_eq!(fields.len(), 2, "HVINH line: {rest}");
                (fields[0], fields[1])
            })
            .collect()
    }

    /// The spawn results (`HVSPAWN ...`) a driver printed.
    #[cfg(target_os = "linux")]
    fn printed_spawns(stdout: &[u8]) -> Vec<String> {
        String::from_utf8(stdout.to_vec())
            .expect("driver output")
            .lines()
            .filter_map(|line| payload(line).strip_prefix("HVSPAWN "))
            .map(str::to_owned)
            .collect()
    }

    /// Make `target` a placeholder on /dev/null, whatever it held (drivers
    /// only: a re-executed single-threaded process this test owns), and own
    /// it, so the caller decides when the number is free again.
    #[cfg(target_os = "linux")]
    fn placeholder_on(target: RawFd) -> OwnedFd {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        // SAFETY: F_DUPFD_CLOEXEC duplicates the open /dev/null descriptor
        // onto a fresh number at or above 16, away from every target here.
        let high = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 16) };
        assert!(
            high >= 16,
            "duplicate /dev/null: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: fcntl returned a fresh descriptor that nothing else owns.
        let high = unsafe { OwnedFd::from_raw_fd(high) };
        drop(null);
        crate::fd_flags::dup_onto(high.as_raw_fd(), target).expect("placeholder");
        // SAFETY: dup2 just made `target` a descriptor that only this
        // single-threaded driver holds, and nothing else will close it.
        unsafe { OwnedFd::from_raw_fd(target) }
    }

    /// Spawn a program that does not exist, with inherited standard streams
    /// (so std opens no stdio pipes, only its exec-error pipe), through a
    /// hand-over of `handed` onto 3 and 4, after `prepare` ran between the
    /// registration and the spawn. Prints the outcome as an `HVSPAWN` line.
    #[cfg(target_os = "linux")]
    fn spawn_missing_program(handed: [&std::fs::File; 2], prepare: impl FnOnce()) {
        use std::os::fd::AsFd as _;
        let mut command = crate::command::child_command("/nonexistent/hv-sys-no-such-program");
        command
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit())
            .hand_over_descriptors(&[(handed[0].as_fd(), 3), (handed[1].as_fd(), 4)])
            .expect("register handover");
        prepare();
        match command.spawn() {
            Ok(mut child) => {
                let status = child.wait().expect("wait");
                println!("HVSPAWN ok {status}");
            }
            Err(error) => println!("HVSPAWN err {}", error.raw_os_error().unwrap_or(-1)),
        }
    }

    /// The hand-over passes exactly the requested files, each once and on
    /// its target. Every other descriptor the re-executed child sees is one
    /// the driver already lets any child inherit, so no private duplicate or
    /// reservation crosses.
    #[cfg(target_os = "linux")]
    #[test]
    fn handed_over_descriptors_are_the_only_new_ones_across_exec() {
        let first_path = scratch_file("handover-a");
        let second_path = scratch_file("handover-b");
        let (first_file, second_file) = (file_id(&first_path), file_id(&second_path));
        let output = run_driver(
            "process::tests::handover_exec_driver",
            "HV_SYS_HANDOVER_DRIVER",
            &[
                ("HV_SYS_HANDOVER_A", &first_path),
                ("HV_SYS_HANDOVER_B", &second_path),
            ],
        );
        let _ = std::fs::remove_file(&first_path);
        let _ = std::fs::remove_file(&second_path);
        eprintln!(
            "driver output:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let seen = printed_descriptors(&output.stdout);
        let inherited = printed_inheritable(&output.stdout);
        eprintln!("handover child descriptors {seen:?}; inheritable in the driver {inherited:?}");
        assert!(
            seen.contains(&(3, first_file.0, first_file.1)),
            "fd 3 is not the first handed file: {seen:?}"
        );
        assert!(
            seen.contains(&(4, second_file.0, second_file.1)),
            "fd 4 is not the second handed file: {seen:?}"
        );
        for file in [first_file, second_file] {
            assert_eq!(
                seen.iter()
                    .filter(|(_, device, inode)| (*device, *inode) == file)
                    .count(),
                1,
                "a handed file crossed more than once: {seen:?}"
            );
        }
        let unexpected: Vec<_> = seen
            .iter()
            .filter(|(fd, device, inode)| {
                *fd != 3 && *fd != 4 && !inherited.contains(&(*device, *inode))
            })
            .collect();
        assert!(
            unexpected.is_empty(),
            "descriptors crossed that the driver does not let children inherit: {unexpected:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handover_exec_driver() {
        if std::env::var_os("HV_SYS_HANDOVER_DRIVER").is_none() {
            return;
        }
        use std::os::fd::AsFd as _;
        let first = std::fs::File::open(std::env::var_os("HV_SYS_HANDOVER_A").expect("a"))
            .expect("first source");
        let second = std::fs::File::open(std::env::var_os("HV_SYS_HANDOVER_B").expect("b"))
            .expect("second source");
        let mut inherited = inheritable_files();
        print_descriptors("HVDRIVER");
        let mut command =
            crate::command::child_command(std::env::current_exe().expect("test binary"));
        command
            .args([
                "--exact",
                "process::tests::handover_exec_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HV_SYS_HANDOVER_HELPER", "1")
            .hand_over_descriptors(&[(first.as_fd(), 3), (second.as_fd(), 4)])
            .expect("register handover");
        let output = command.output().expect("handover helper");
        inherited.extend(inheritable_files());
        assert!(output.status.success(), "helper failed: {output:?}");
        for (device, inode) in &inherited {
            println!("HVINH {device} {inode}");
        }
        print!(
            "{}",
            String::from_utf8(output.stdout).expect("helper output")
        );
    }

    /// integration's case: targets 3 and 4 are held at registration and
    /// freed before the spawn, so std's exec-error pipe is opened on them.
    /// The changed occupant is refused (EBUSY) through the still-intact
    /// pipe, so the spawn fails visibly instead of a failed exec reading as
    /// a successful spawn.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_changed_target_occupant_is_refused_before_exec() {
        let output = run_driver(
            "process::tests::changed_occupant_driver",
            "HV_SYS_CHANGED_DRIVER",
            &[],
        );
        let spawns = printed_spawns(&output.stdout);
        assert_eq!(
            spawns,
            [format!("err {}", libc::EBUSY)],
            "the spawn was not refused with EBUSY"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn changed_occupant_driver() {
        if std::env::var_os("HV_SYS_CHANGED_DRIVER").is_none() {
            return;
        }
        let placeholders: Vec<OwnedFd> = (3..=6).map(placeholder_on).collect();
        let first = std::fs::File::open("/dev/zero").expect("first handed file");
        let second = std::fs::File::open("/dev/zero").expect("second handed file");
        assert!(first.as_raw_fd() > 6 && second.as_raw_fd() > 6);
        spawn_missing_program([&first, &second], move || drop(placeholders));
    }

    /// Targets that are free at registration are reserved, so std's
    /// exec-error pipe cannot be opened on them: a failed exec still
    /// reports its own error (NotFound), not EBUSY and not a spawn that
    /// seemed to succeed.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_free_target_is_reserved_so_a_failed_exec_still_reports() {
        let output = run_driver(
            "process::tests::free_target_driver",
            "HV_SYS_FREE_DRIVER",
            &[],
        );
        let spawns = printed_spawns(&output.stdout);
        assert_eq!(
            spawns,
            [format!("err {}", libc::ENOENT)],
            "the failed exec did not report NotFound"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn free_target_driver() {
        if std::env::var_os("HV_SYS_FREE_DRIVER").is_none() {
            return;
        }
        let placeholders: Vec<OwnedFd> = (3..=6).map(placeholder_on).collect();
        let first = std::fs::File::open("/dev/zero").expect("first handed file");
        let second = std::fs::File::open("/dev/zero").expect("second handed file");
        assert!(first.as_raw_fd() > 6 && second.as_raw_fd() > 6);
        // 3..=6 are free before the registration, so 3 and 4 are reserved.
        drop(placeholders);
        spawn_missing_program([&first, &second], || {});
    }

    /// The relocation leg keeps an inheritable descriptor that already
    /// occupies target 3 before the hand-over: after exec it is open at
    /// another number, and 3 holds the handed file.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_descriptor_already_on_a_target_is_relocated_not_lost() {
        let existing_path = scratch_file("relocate-existing");
        let handed_path = scratch_file("relocate-handed");
        let (existing_file, handed_file) = (file_id(&existing_path), file_id(&handed_path));
        let helper = std::env::current_exe().expect("test binary");
        let mut command = crate::command::child_command("sh");
        command
            .args([
                "-c",
                "exec 3<\"$2\"; exec \"$1\" --exact process::tests::relocate_exec_helper --nocapture --test-threads=1",
                "sh",
            ])
            .arg(helper)
            .arg(&existing_path)
            .env("HV_SYS_RELOCATE_HELPER", "1")
            .env("HV_SYS_RELOCATE_PATH", &handed_path);
        let output = command.output().expect("relocation helper");
        let _ = std::fs::remove_file(&existing_path);
        let _ = std::fs::remove_file(&handed_path);
        assert!(output.status.success(), "helper failed: {output:?}");
        eprintln!(
            "relocation output:\n{}",
            String::from_utf8_lossy(&output.stdout)
        );
        let seen = printed_descriptors(&output.stdout);
        eprintln!("relocation inspector descriptors {seen:?}");
        assert!(
            seen.contains(&(3, handed_file.0, handed_file.1)),
            "the handed descriptor did not occupy target 3: {seen:?}"
        );
        assert!(
            seen.iter()
                .any(|(fd, device, inode)| *fd != 3 && (*device, *inode) == existing_file),
            "the descriptor that sat on target 3 was lost instead of relocated: {seen:?}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn handover_exec_helper() {
        if std::env::var_os("HV_SYS_HANDOVER_HELPER").is_none() {
            return;
        }
        print_open_descriptors();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocate_exec_helper() {
        if std::env::var_os("HV_SYS_RELOCATE_HELPER").is_none() {
            return;
        }
        use std::os::fd::AsFd as _;

        let handed_path = std::env::var_os("HV_SYS_RELOCATE_PATH").expect("handed path");
        let handed = std::fs::File::open(handed_path).expect("handed source");
        print_descriptors("HVDRIVER");
        let helper = std::env::current_exe().expect("test binary");
        let mut command = crate::command::child_command(helper);
        command
            .args([
                "--exact",
                "process::tests::relocate_exec_inspector",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HV_SYS_RELOCATE_INSPECTOR", "1")
            .hand_over_descriptors(&[(handed.as_fd(), 3)])
            .expect("register handover");
        let output = command.output().expect("relocation inspector");
        assert!(output.status.success(), "inspector failed: {output:?}");
        print!(
            "{}",
            String::from_utf8(output.stdout).expect("inspector output")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relocate_exec_inspector() {
        if std::env::var_os("HV_SYS_RELOCATE_INSPECTOR").is_none() {
            return;
        }
        print_open_descriptors();
    }

    #[cfg(target_os = "linux")]
    fn print_open_descriptors() {
        print_descriptors("HVFD");
    }

    /// Print `PREFIX fd device inode` and `HVLINK fd target` for every open
    /// descriptor above standard error (the link lines are diagnostics).
    #[cfg(target_os = "linux")]
    fn print_descriptors(prefix: &str) {
        use std::os::unix::fs::MetadataExt as _;
        // Collect the numbers first: a DirEntry keeps the listing's own
        // directory descriptor open, so it is closed before anything is
        // stat()ed and never listed as one of this process's descriptors.
        let fds: Vec<i32> = std::fs::read_dir("/proc/self/fd")
            .expect("fd directory")
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        for fd in fds {
            if fd <= 2 {
                continue;
            }
            let path = format!("/proc/self/fd/{fd}");
            let link = std::fs::read_link(&path);
            match std::fs::metadata(&path) {
                Ok(metadata) => {
                    println!("{prefix} {fd} {} {}", metadata.dev(), metadata.ino());
                }
                // The listing's own descriptor (closed by now) reads EBADF
                // or ENOENT; anything else is printed as a diagnostic.
                Err(error) => println!("HVSTATERR {prefix} {fd} {error} link {link:?}"),
            }
            if let Ok(link) = link {
                println!("HVLINK {prefix} {fd} {}", link.display());
            }
        }
    }

    #[test]
    fn kill_process_group_refuses_this_group_init_and_out_of_range_ids() {
        for pgid in [0, 1, u32::MAX] {
            let error = kill_process_group(pgid).expect_err("never signalled");
            #[cfg(unix)]
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{pgid}");
            #[cfg(not(unix))]
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{pgid}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn kill_process_group_kills_a_child_group_leader() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        let mut child = crate::command::child_command("sleep")
            .arg("300")
            .process_group(0)
            .spawn()
            .expect("sleep spawns in its own process group");
        kill_process_group(child.id()).expect("signal the child's process group");
        let status = child.wait().expect("reap the child");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    #[test]
    fn signal_group_found_refuses_this_group_init_and_out_of_range_ids() {
        // The probe is asked first for every id. It sends nothing, so a
        // refusal that was lost fails this test before a real signal is
        // asked of this process's own group or of init's.
        for signal in [
            GroupSignal::Probe,
            GroupSignal::Terminate,
            GroupSignal::Kill,
        ] {
            // 1 << 31 is the first pgid outside pid_t; u32::MAX the last.
            for pgid in [0, 1, 1 << 31, u32::MAX] {
                let error = signal_group_found(pgid, signal).expect_err("never signalled");
                #[cfg(unix)]
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::InvalidInput,
                    "{pgid} {signal:?}"
                );
                #[cfg(not(unix))]
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::Unsupported,
                    "{pgid} {signal:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn signal_group_found_says_whether_the_group_had_a_member() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        let mut child = crate::command::child_command("sleep")
            .arg("300")
            .process_group(0)
            .spawn()
            .expect("sleep spawns in its own process group");
        let group = child.id();
        assert!(
            signal_group_found(group, GroupSignal::Probe).expect("probe a group that runs"),
            "a group that runs has a member"
        );
        assert!(
            signal_group_found(group, GroupSignal::Kill).expect("kill a group that runs"),
            "the kill had a member to reach"
        );
        let status = child.wait().expect("reap the child");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
        // Reaped, the group has no member. That is an answer, not an error.
        // Only the probe is asked of an id this test no longer holds.
        assert!(
            !signal_group_found(group, GroupSignal::Probe)
                .expect("a group that is gone is no error"),
            "a group that is gone has no member"
        );
    }

    /// The module's note says its group signals share one `killpg(2)`, so a
    /// refused group and a group that is gone are read in one place. A second
    /// call would carry its own copy of both.
    #[test]
    fn every_group_signal_goes_through_the_one_killpg_call() {
        let call = concat!("libc::", "killpg(");
        let calls = include_str!("process.rs").matches(call).count();
        assert_eq!(calls, 1, "{call} is written {calls} times in process.rs");
    }

    #[test]
    fn terminate_group_refuses_this_group_init_and_out_of_range_ids() {
        // 1 << 31 is the first pgid outside pid_t; u32::MAX the last.
        for pgid in [0, 1, 1 << 31, u32::MAX] {
            let error = terminate_group(pgid).expect_err("never signalled");
            #[cfg(unix)]
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{pgid}");
            #[cfg(not(unix))]
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{pgid}");
        }
    }

    #[test]
    fn continue_group_refuses_this_group_init_and_out_of_range_ids() {
        for pgid in [0, 1, 1 << 31, u32::MAX] {
            let error = continue_group(pgid).expect_err("never signalled");
            #[cfg(unix)]
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{pgid}");
            #[cfg(not(unix))]
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported, "{pgid}");
        }
    }

    /// The kernel's state letter of `pid` (`/proc/<pid>/stat`, the field
    /// after the command name).
    #[cfg(target_os = "linux")]
    fn state_letter(pid: u32) -> String {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("the process");
        stat.rsplit_once(')')
            .and_then(|(_, after)| after.split_whitespace().next())
            .expect("a state letter")
            .to_owned()
    }

    /// A group a stop signal stopped runs again after `continue_group`, and
    /// then acts on the terminate signal it was sent while it was stopped.
    #[cfg(target_os = "linux")]
    #[test]
    fn continue_group_lets_a_stopped_group_act_on_a_pending_terminate() {
        use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
        let mut child = crate::command::child_command("sleep")
            .arg("300")
            .process_group(0)
            .spawn()
            .expect("sleep spawns in its own process group");
        let stopped = crate::command::child_command("kill")
            .arg("-STOP")
            .arg(child.id().to_string())
            .status()
            .expect("kill runs");
        assert!(stopped.success(), "{stopped}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while state_letter(child.id()) != "T" {
            assert!(
                std::time::Instant::now() < deadline,
                "the child did not stop"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        terminate_group(child.id()).expect("the terminate signal is sent");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            child.try_wait().expect("wait").is_none(),
            "a stopped process acted on a terminate signal before it was continued"
        );
        continue_group(child.id()).expect("the continue signal is sent");
        let status = reap_within_hang_guard(&mut child);
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
    }

    /// Reap `child`, failing the test (after killing its process group) if it
    /// is still running after 30 s: a group that never got the signal would
    /// otherwise hold the test for the full five minutes of its `sleep`.
    #[cfg(unix)]
    fn reap_within_hang_guard(child: &mut std::process::Child) -> std::process::ExitStatus {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().expect("wait") {
                return status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = kill_process_group(child.id());
                let _ = child.wait();
                panic!("the child's process group outlived terminate_group");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// A `sleep` spawned through `create_new_session` leads its own session
    /// and so its own process group (pgid = pid), and `terminate_group` ends
    /// it by `SIGTERM`, not `SIGKILL`.
    #[cfg(unix)]
    #[test]
    fn terminate_group_ends_a_new_session_child_by_sigterm_not_sigkill() {
        use std::os::unix::process::ExitStatusExt as _;
        let mut child = crate::command::child_command("sleep")
            .arg("300")
            .create_new_session()
            .spawn()
            .expect("sleep spawns in a new session");
        let pid = libc::pid_t::try_from(child.id()).expect("a child pid fits pid_t");
        // SAFETY: getpgid takes one integer and touches no memory.
        let pgid = unsafe { libc::getpgid(pid) };
        assert_eq!(pgid, pid, "a new-session child leads its own process group");

        terminate_group(child.id()).expect("signal the child's process group");
        let status = reap_within_hang_guard(&mut child);
        assert_eq!(status.signal(), Some(libc::SIGTERM), "{status:?}");
    }

    /// The signal reaches every member of the group, and it is catchable. The
    /// group leader is a shell that traps TERM; its foreground member is a
    /// second shell that reports ready only after its own `exec`, so its TERM
    /// disposition is the default by then, and then becomes `sleep 300`. A
    /// trap runs only after the foreground member ends, so the trap firing
    /// within the hang guard shows the member got the signal too. The trap
    /// records `$?`, the member's status: 128 + SIGTERM. SIGKILL can be
    /// neither trapped by the leader nor reported as 128 + SIGTERM.
    #[cfg(unix)]
    #[test]
    fn terminate_group_reaches_every_member_and_the_leader_can_trap_it() {
        use std::io::BufRead as _;
        use std::os::unix::process::ExitStatusExt as _;
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .expect("the test host clock is after the epoch");
        let marker = std::env::temp_dir().join(format!(
            "hv-sys-terminate-group-{}-{nonce}",
            std::process::id()
        ));
        let mut child = crate::command::child_command("sh")
            .args([
                "-c",
                r#"trap 'printf "TERM %s" "$?" > "$1"; exit 0' TERM
sh -c 'echo ready; exec sleep 300'
exit 1"#,
                "sh",
            ])
            .arg(&marker)
            .stdout(std::process::Stdio::piped())
            .create_new_session()
            .spawn()
            .expect("sh spawns in a new session");
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut ready)
            .expect("read the member's readiness line");
        assert_eq!(ready, "ready\n", "the member reports ready after exec");

        terminate_group(child.id()).expect("signal the child's process group");
        let status = reap_within_hang_guard(&mut child);
        let recorded = std::fs::read_to_string(&marker);
        let _ = std::fs::remove_file(&marker);

        assert_eq!(
            status.signal(),
            None,
            "the leader must exit through its trap, not by a signal: {status:?}"
        );
        assert!(status.success(), "the TERM trap exits 0: {status:?}");
        assert_eq!(
            recorded.expect("the TERM trap wrote its marker"),
            format!("TERM {}", 128 + libc::SIGTERM),
            "the member must end by SIGTERM"
        );
    }

    /// Runs only in the re-executed copy that
    /// [`same_uid_process_state_inspection_denial_clears_the_dumpable_flag`]
    /// starts: flipping the shared test process non-dumpable would affect
    /// sibling tests.
    #[cfg(target_os = "linux")]
    #[test]
    fn dumpable_denial_probe_helper() {
        if std::env::var_os("HV_SYS_DUMPABLE_PROBE").is_none() {
            return;
        }
        // SAFETY: PR_GET_DUMPABLE takes only integer arguments and reads this
        // process's dumpable flag.
        let dumpable = || unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0_u64, 0_u64, 0_u64, 0_u64) };
        assert_eq!(
            dumpable(),
            1,
            "positive control: a fresh process is dumpable"
        );
        deny_same_uid_process_state_inspection().expect("deny same-UID inspection");
        assert_eq!(dumpable(), 0, "the denial must clear the dumpable flag");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_uid_process_state_inspection_denial_clears_the_dumpable_flag() {
        let executable = std::env::current_exe().expect("resolve current test executable");
        let output = crate::command::child_command(executable)
            .args([
                "--exact",
                "process::tests::dumpable_denial_probe_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HV_SYS_DUMPABLE_PROBE", "1")
            .output()
            .expect("spawn the dumpable probe");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "the dumpable probe failed: {output:?}"
        );
        assert!(
            stdout.contains("running 1 test"),
            "the probe filter matched no test, so the denial was never exercised: {stdout}"
        );
    }
}
