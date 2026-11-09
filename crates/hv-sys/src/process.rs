//! Child-process OS primitives.
//!
//! [`ChildCommandExt`] installs the three reviewed pre-exec operations on a
//! [`std::process::Command`] that its owner has already constructed: a new
//! session, the parent-death signal and an inherited liveness descriptor. None
//! of them accepts a caller callback, and none reads or edits the child's
//! environment. A Tokio command reaches the same operations through
//! `tokio::process::Command::as_std_mut`, because Tokio's `pre_exec` installs
//! the callback on that inner standard-library command; this crate therefore
//! needs no async runtime.
//!
//! [`kill_process_group`] is the in-process `killpg(2)`, and
//! [`deny_same_uid_process_state_inspection`] wraps `prctl`/`ptrace`.
//!
//! This module never constructs a command. Construction, and the
//! reserved-environment scrub applied at construction and again immediately
//! before launch, belong to the RC11 authority (`throttle-base` at this cut).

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
        let pgid = libc::pid_t::try_from(pgid).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "pgid out of range")
        })?;
        // A pgid of 0 or 1 would signal this process's own group or init's;
        // neither is a child's group, so neither is ever signalled here.
        if pgid <= 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to signal process group 0 or 1",
            ));
        }
        // SAFETY: killpg takes two integers, touches no memory, and signals
        // only the named process group.
        let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(error)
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

/// This process's effective user id (`geteuid(2)`), the uid the kernel
/// checks for its file access and reports to the peer of a Unix socket it
/// connects (`SO_PEERCRED`). A composition root names the local OS user's
/// principal from it; this function names nothing itself.
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments, touches no memory and cannot fail.
    unsafe { libc::geteuid() }
}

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

    /// Carry an already-held owner lock into an unattended child. The fixed
    /// pre-exec operation only clears CLOEXEC on a private duplicate; it cannot
    /// edit environment custody or run a caller-provided callback.
    fn inherit_liveness_lock(&mut self, file: &std::fs::File) -> std::io::Result<&mut Self>;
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
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::process::CommandExt as _;
            // Read in the parent before fork: the pid whose death the child
            // watches for.
            let parent = std::process::id();
            // SAFETY: the callback runs in the forked child before exec and
            // calls only `prctl(PR_SET_PDEATHSIG, SIGKILL)` and `getppid`,
            // both async-signal-safe raw syscalls with integer arguments; it
            // allocates nothing, takes no lock and touches no Rust runtime
            // state. `parent` is a plain `u32` copied into the closure. The
            // `getppid` check closes the race in which the parent died
            // between fork and `prctl` (the child was already reparented and
            // would never get the signal): the child then fails its exec.
            unsafe {
                self.pre_exec(move || {
                    let unused: libc::c_ulong = 0;
                    let signal = libc::SIGKILL as libc::c_ulong;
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
        self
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
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The effective uid is the one the kernel stamps on a file this
    /// process creates.
    #[cfg(unix)]
    #[test]
    fn effective_uid_owns_the_files_this_process_creates() {
        use std::os::unix::fs::MetadataExt as _;
        let path = std::env::temp_dir().join(format!("hv-sys-euid-{}", std::process::id()));
        std::fs::write(&path, b"").expect("a scratch file");
        let owner = std::fs::metadata(&path).expect("its metadata").uid();
        let _ = std::fs::remove_file(&path);
        assert_eq!(effective_uid(), owner);
    }

    /// FC-C3: a helper spawned with `die_with_parent` gets SIGKILL from the
    /// kernel when the thread that spawned it ends. Without the policy the
    /// sleeper runs for five minutes and the 30 s hang guard fails the test.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_that_dies_with_its_parent_is_killed_when_the_spawning_thread_ends() {
        use std::os::unix::process::ExitStatusExt as _;
        let spawner = std::thread::spawn(|| {
            let mut command = std::process::Command::new("sleep");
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

        let mut detached = std::process::Command::new("sleep");
        let (pid, session) = session_of_a_sleeping_child(detached.create_new_session());
        assert_eq!(
            session, pid,
            "a new-session child must lead its own session"
        );

        let mut plain = std::process::Command::new("sleep");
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

        let mut inheriting = std::process::Command::new("sh");
        inheriting
            .inherit_liveness_lock(&lock)
            .expect("duplicate the lock descriptor");
        let inherited = descriptor_targets_of_a_shell_child(&mut inheriting);
        let plain = descriptor_targets_of_a_shell_child(&mut std::process::Command::new("sh"));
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
        let mut child = std::process::Command::new("sleep")
            .arg("300")
            .process_group(0)
            .spawn()
            .expect("sleep spawns in its own process group");
        kill_process_group(child.id()).expect("signal the child's process group");
        let status = child.wait().expect("reap the child");
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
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
        let output = std::process::Command::new(executable)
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
