//! The OS boundary of a turn's shell command (VIBE-3915): the whole of the
//! program `hv-shell-boundary`, and the spawner's half of its status pipe.
//!
//! The node's shell port runs `hv-shell-boundary <plan> -- <shell> <args>` in
//! place of the shell. The program:
//!
//! 1. judges and makes the plan's made folders (each must sit in a folder
//!    that is the person's own and that no one else can write);
//! 2. calls `unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)` and maps the
//!    person's uid and gid to themselves (`setgroups` denied);
//! 3. forks once. The child is pid 1 of the new pid namespace. It makes `/`
//!    private, mounts a fresh `/proc`, covers each hidden folder with an empty
//!    read-only tmpfs and each hidden file with `/dev/null`, binds each
//!    read-only path read-only, applies Landlock's abstract-socket scope where
//!    the kernel has it (ABI 6, Linux 6.12 or later), and sets
//!    `no_new_privs`;
//! 4. writes [`CONTAINED`] on its status descriptor ([`STATUS_FD`]) and only
//!    then forks the shell, as pid 2;
//! 5. reaps every process of the namespace and, when the shell ends, hands
//!    its wait status to the outer process and exits. The kernel then ends
//!    every process still in the namespace, so a command that leaves its
//!    process group (`setsid`) still ends with the call.
//!
//! The outer process (the spawner's child and the process group's leader)
//! waits for that wait status and ends the same way: the same exit code, or
//! the same signal.
//!
//! **Fail closed.** Any step that fails before the shell starts writes one
//! line, `unavailable <step>: <why>`, on the status descriptor and exits
//! [`REFUSED_EXIT`]. Nothing runs half-contained. A spawner that reads no
//! [`CONTAINED`] line must treat the call as refused.
//!
//! Absent paths are skipped, except made folders: a folder that does not
//! exist holds nothing to hide. A hidden or read-only path that is a symbolic
//! link is resolved first, so the mount covers what the link names.
//!
//! What this boundary does not close is the spawner's to name: the network
//! (loopback included) stays reachable, and on kernels below 6.12 so do
//! abstract Unix sockets.
//!
//! The program is single-threaded: every fork here is of a process with one
//! thread, so the child may allocate.

use std::ffi::OsString;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

/// The descriptor the program writes its status line on.
pub const STATUS_FD: RawFd = 3;
/// The status line's word when the boundary holds and the shell is starting.
pub const CONTAINED: &str = "contained";
/// The status line's first word when the boundary could not be set up.
pub const UNAVAILABLE: &str = "unavailable";
/// The program's exit code when it refused before the shell started.
pub const REFUSED_EXIT: i32 = 125;
/// The one `unshare(2)` the program makes. No other namespace is asked for:
/// the command keeps the network.
#[cfg(target_os = "linux")]
pub const NAMESPACE_FLAGS: libc::c_int =
    libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
/// The longest status line a spawner needs to read.
pub const STATUS_MAX_BYTES: usize = 4096;

const HIDE: &str = "--hide";
const HIDE_MADE: &str = "--hide-made";
const HIDE_FILE: &str = "--hide-file";
const READ_ONLY: &str = "--read-only";

/// What the boundary hides and what it keeps read-only. Every path is
/// absolute.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Folders covered by an empty, read-only tmpfs. Absent ones are skipped.
    pub hide: Vec<PathBuf>,
    /// Folders made (mode 0700) when absent, then covered like `hide`. The
    /// folder that holds each must exist, be the person's own and be
    /// writable by no one else; otherwise the boundary refuses.
    pub hide_made: Vec<PathBuf>,
    /// Files covered by `/dev/null`. Absent ones are skipped.
    pub hide_files: Vec<PathBuf>,
    /// Paths bound read-only. Absent ones are skipped.
    pub read_only: Vec<PathBuf>,
}

impl Plan {
    /// The plan as the program's arguments, before its `--`.
    pub fn to_args(&self) -> Vec<OsString> {
        let mut args = Vec::new();
        for (flag, paths) in [
            (HIDE, &self.hide),
            (HIDE_MADE, &self.hide_made),
            (HIDE_FILE, &self.hide_files),
            (READ_ONLY, &self.read_only),
        ] {
            for path in paths {
                args.push(OsString::from(flag));
                args.push(path.as_os_str().to_owned());
            }
        }
        args
    }

    /// Read the program's arguments: the plan, `--`, then the program to run
    /// and its arguments.
    ///
    /// # Errors
    ///
    /// Why the arguments are refused: an unknown flag, a flag without its
    /// path, a path that is not absolute, no `--`, or nothing after it.
    pub fn parse(args: Vec<OsString>) -> Result<(Plan, Vec<OsString>), String> {
        let mut plan = Plan::default();
        let mut args = args.into_iter();
        loop {
            let Some(flag) = args.next() else {
                return Err("no `--` before the program".to_owned());
            };
            if flag == "--" {
                break;
            }
            let list = match flag.to_str() {
                Some(HIDE) => &mut plan.hide,
                Some(HIDE_MADE) => &mut plan.hide_made,
                Some(HIDE_FILE) => &mut plan.hide_files,
                Some(READ_ONLY) => &mut plan.read_only,
                _ => {
                    return Err(format!("unknown argument {}", flag.to_string_lossy()));
                }
            };
            let Some(path) = args.next() else {
                return Err(format!("{} names no path", flag.to_string_lossy()));
            };
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(format!(
                    "{} {} is not an absolute path",
                    flag.to_string_lossy(),
                    path.display()
                ));
            }
            list.push(path);
        }
        let program: Vec<OsString> = args.collect();
        match program.first() {
            None => Err("no program after `--`".to_owned()),
            Some(first) if !Path::new(first).is_absolute() => Err(format!(
                "the program {} is not an absolute path",
                first.to_string_lossy()
            )),
            Some(_) => Ok((plan, program)),
        }
    }
}

/// One refused step: its word and why.
#[derive(Debug)]
pub struct Refusal {
    pub step: &'static str,
    pub why: String,
}

impl Refusal {
    pub(crate) fn new(step: &'static str, why: impl Into<String>) -> Self {
        Self {
            step,
            why: why.into(),
        }
    }

    pub(crate) fn io(step: &'static str, what: &Path, error: &io::Error) -> Self {
        Self::new(step, format!("{}: {error}", what.display()))
    }

    /// The status line: `unavailable <step>: <why>`, on one line.
    pub fn line(&self) -> String {
        let why: String = self
            .why
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        format!("{UNAVAILABLE} {}: {why}\n", self.step)
    }
}

/// What a spawner read on the status pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// The boundary holds and the shell is starting.
    Contained,
    /// The boundary refused: the line after `unavailable `.
    Unavailable(String),
    /// The pipe ended, or held something else, before a whole line.
    NoWord(String),
}

impl Status {
    /// Read one status line as the spawner sees it.
    pub fn read(bytes: &[u8]) -> Self {
        let Some(end) = bytes.iter().position(|&b| b == b'\n') else {
            return Self::NoWord(if bytes.is_empty() {
                "the boundary program ended without a word".to_owned()
            } else {
                "the boundary program's word was cut short".to_owned()
            });
        };
        let line = String::from_utf8_lossy(&bytes[..end]);
        if line == CONTAINED {
            Self::Contained
        } else if let Some(rest) = line
            .strip_prefix(UNAVAILABLE)
            .and_then(|r| r.strip_prefix(' '))
        {
            Self::Unavailable(rest.to_owned())
        } else {
            Self::NoWord("the boundary program wrote a word it does not use".to_owned())
        }
    }
}

/// Spawner side: hand `write_end` to the child as [`STATUS_FD`], open across
/// exec.
pub fn pass_status_pipe(
    command: &mut std::process::Command,
    write_end: OwnedFd,
) -> &mut std::process::Command {
    use std::os::unix::process::CommandExt as _;

    // SAFETY: the callback runs in the forked child before exec and calls only
    // dup2 or fcntl with integer arguments on the owned descriptor. Those
    // operations are async-signal-safe, and the closure performs no allocation,
    // locking, or other Rust runtime work.
    unsafe {
        command.pre_exec(move || {
            let raw = write_end.as_raw_fd();
            if raw == STATUS_FD {
                // SAFETY: F_GETFD reads the flags of the owned descriptor.
                let flags = libc::fcntl(raw, libc::F_GETFD);
                if flags == -1 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: F_SETFD changes only the descriptor flags.
                if libc::fcntl(raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::dup2(raw, STATUS_FD) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command
}

/// The program itself: Linux only.
#[cfg(target_os = "linux")]
mod program {
    use super::{Plan, Refusal, CONTAINED, NAMESPACE_FLAGS, REFUSED_EXIT, STATUS_FD};
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    use std::path::{Path, PathBuf};

    /// The program's `main`: run the boundary and the program after `--`. It
    /// never returns.
    pub fn main() -> ! {
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        let Some(status) = take_status_fd() else {
            let _ = writeln!(
                io::stderr(),
                "hv-shell-boundary: descriptor {STATUS_FD} is not a status pipe; nothing was run"
            );
            std::process::exit(REFUSED_EXIT);
        };
        let mut status = File::from(status);
        let (plan, program) = match Plan::parse(args) {
            Ok(parsed) => parsed,
            Err(why) => refuse(&mut status, &Refusal::new("arguments", why)),
        };
        match outer(&plan, &program, status) {
            Ok(never) => match never {},
            Err((mut status, refusal)) => refuse(&mut status, &refusal),
        }
    }

    enum Never {}

    fn refuse(status: &mut File, refusal: &Refusal) -> ! {
        let _ = status.write_all(refusal.line().as_bytes());
        std::process::exit(REFUSED_EXIT)
    }

    /// Take descriptor 3, only when it is an open pipe, and close it at exec.
    fn take_status_fd() -> Option<OwnedFd> {
        // SAFETY: fstat writes into a zeroed, correctly sized buffer and reads
        // nothing else; an unopened descriptor answers EBADF.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::fstat(STATUS_FD, &mut stat) } != 0 {
            return None;
        }
        if stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return None;
        }
        crate::fd_flags::set_cloexec(STATUS_FD, true).ok()?;
        // SAFETY: descriptor 3 is open (fstat succeeded), was inherited at exec,
        // and nothing else in this single-threaded program owns it.
        Some(unsafe { OwnedFd::from_raw_fd(STATUS_FD) })
    }

    type Refused = (File, Refusal);

    /// Everything before the fork, then the outer process's wait.
    fn outer(plan: &Plan, program: &[OsString], status: File) -> Result<Never, Refused> {
        let made = match make_folders(&plan.hide_made) {
            Ok(made) => made,
            Err(refusal) => return Err((status, refusal)),
        };
        let resolved = Resolved {
            hide: plan
                .hide
                .iter()
                .map(PathBuf::as_path)
                .filter_map(resolve)
                .chain(made)
                .collect(),
            hide_files: plan
                .hide_files
                .iter()
                .map(PathBuf::as_path)
                .filter_map(resolve)
                .collect(),
            read_only: plan
                .read_only
                .iter()
                .map(PathBuf::as_path)
                .filter_map(resolve)
                .collect(),
        };
        // SAFETY: getuid and getgid cannot fail and touch no memory.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        // SAFETY: unshare takes a flag word and touches no memory.
        if unsafe { libc::unshare(NAMESPACE_FLAGS) } != 0 {
            let error = io::Error::last_os_error();
            return Err((status, Refusal::new("unshare", error.to_string())));
        }
        for (file, text) in [
            ("/proc/self/setgroups", "deny".to_owned()),
            ("/proc/self/uid_map", format!("{uid} {uid} 1")),
            ("/proc/self/gid_map", format!("{gid} {gid} 1")),
        ] {
            if let Err(error) = std::fs::write(file, text) {
                return Err((status, Refusal::io("identity", Path::new(file), &error)));
            }
        }
        let (relay_read, relay_write) = match pipe() {
            Ok(pair) => pair,
            Err(error) => return Err((status, Refusal::new("pipe", error.to_string()))),
        };
        // SAFETY: this program has one thread, so the child may allocate.
        let child = unsafe { libc::fork() };
        if child < 0 {
            let error = io::Error::last_os_error();
            return Err((status, Refusal::new("fork", error.to_string())));
        }
        if child == 0 {
            drop(relay_read);
            init(&resolved, program, status, File::from(relay_write));
        }
        // The outer process keeps no copy of the status pipe: the spawner reads
        // end of file once the namespace's first process has written or died.
        drop(status);
        drop(relay_write);
        ignore_endings();
        let relayed = read_status(File::from(relay_read));
        let own = wait_for(child);
        let ended = relayed.or(own);
        end_as(ended)
    }

    struct Resolved {
        hide: Vec<PathBuf>,
        hide_files: Vec<PathBuf>,
        read_only: Vec<PathBuf>,
    }

    /// The canonical path of `path`, or `None` when it does not exist.
    fn resolve(path: &Path) -> Option<PathBuf> {
        std::fs::canonicalize(path).ok()
    }

    /// Judge and make each made folder. A folder that holds one must be the
    /// person's own, not a symbolic link, and writable by no one else (so not
    /// sticky either); the made folder itself, when it already exists, the same.
    pub(super) fn make_folders(folders: &[PathBuf]) -> Result<Vec<PathBuf>, Refusal> {
        // SAFETY: getuid cannot fail and touches no memory.
        let uid = unsafe { libc::getuid() };
        let mut made = Vec::with_capacity(folders.len());
        for folder in folders {
            let Some(parent) = folder.parent() else {
                return Err(Refusal::new(
                    "folder",
                    format!("{} has no folder above it", folder.display()),
                ));
            };
            judge_folder(parent, uid)?;
            match std::fs::DirBuilder::new().mode(0o700).create(folder) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(Refusal::io("folder", folder, &error)),
            }
            judge_folder(folder, uid)?;
            made.push(folder.clone());
        }
        Ok(made)
    }

    fn judge_folder(folder: &Path, uid: u32) -> Result<(), Refusal> {
        let meta =
            std::fs::symlink_metadata(folder).map_err(|e| Refusal::io("folder", folder, &e))?;
        let refused = |why: &str| Refusal::new("folder", format!("{} {why}", folder.display()));
        if meta.file_type().is_symlink() {
            return Err(refused("is a symbolic link"));
        }
        if !meta.is_dir() {
            return Err(refused("is not a folder"));
        }
        if meta.uid() != uid {
            return Err(refused("is not the person's own"));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(refused("can be written by others"));
        }
        if meta.mode() & 0o1000 != 0 {
            return Err(refused("is sticky"));
        }
        Ok(())
    }

    fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: pipe2 writes two descriptors into the two-element array.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 succeeded and returned two fresh descriptors with no owner.
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    /// The outer process outlives a group-wide SIGTERM, SIGINT, SIGHUP or
    /// SIGQUIT: the shell gets the same signal, and the outer process ends as
    /// the shell did. A SIGKILL still ends it at once.
    fn ignore_endings() {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT] {
            // SAFETY: SIG_IGN is a valid disposition for these signals.
            unsafe {
                libc::signal(signal, libc::SIG_IGN);
            }
        }
    }

    /// The shell's wait status as the namespace's first process relayed it.
    fn read_status(mut relay: File) -> Option<libc::c_int> {
        let mut bytes = [0_u8; 4];
        relay.read_exact(&mut bytes).ok()?;
        Some(libc::c_int::from_ne_bytes(bytes))
    }

    /// The wait status of `pid`, retried across interruptions.
    fn wait_for(pid: libc::pid_t) -> Option<libc::c_int> {
        loop {
            let mut status = 0;
            // SAFETY: waitpid writes the status into the local integer.
            let reaped = unsafe { libc::waitpid(pid, &mut status, 0) };
            if reaped == pid {
                return Some(status);
            }
            if reaped == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
    }

    /// End this process as a wait status says: the same exit code or signal.
    fn end_as(status: Option<libc::c_int>) -> ! {
        let Some(status) = status else {
            std::process::exit(REFUSED_EXIT)
        };
        if libc::WIFEXITED(status) {
            std::process::exit(libc::WEXITSTATUS(status));
        }
        if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            // SAFETY: restoring the default disposition, unblocking and raising
            // one signal touch no memory beyond the local set.
            unsafe {
                libc::signal(signal, libc::SIG_DFL);
                let mut set: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, signal);
                libc::sigprocmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                libc::raise(signal);
            }
            std::process::exit(128 + signal);
        }
        std::process::exit(REFUSED_EXIT)
    }

    /// The namespace's first process: build the boundary, report, start the
    /// shell, reap, relay, end.
    fn init(resolved: &Resolved, program: &[OsString], mut status: File, mut relay: File) -> ! {
        if let Err(refusal) = contain(resolved) {
            let _ = status.write_all(refusal.line().as_bytes());
            // SAFETY: _exit ends this forked process without running the
            // parent's exit handlers twice.
            unsafe { libc::_exit(REFUSED_EXIT) }
        }
        let argv = match exec_argv(program) {
            Ok(argv) => argv,
            Err(refusal) => {
                let _ = status.write_all(refusal.line().as_bytes());
                // SAFETY: as above.
                unsafe { libc::_exit(REFUSED_EXIT) }
            }
        };
        if status
            .write_all(format!("{CONTAINED}\n").as_bytes())
            .is_err()
        {
            // The spawner is gone: start nothing.
            // SAFETY: as above.
            unsafe { libc::_exit(REFUSED_EXIT) }
        }
        drop(status);
        // SAFETY: this process has one thread, so the child may allocate; it
        // only calls execv or _exit.
        let shell = unsafe { libc::fork() };
        if shell < 0 {
            // SAFETY: as above.
            unsafe { libc::_exit(REFUSED_EXIT) }
        }
        if shell == 0 {
            drop(relay);
            exec(&argv);
        }
        let ended = reap_until(shell);
        let _ = relay.write_all(&ended.to_ne_bytes());
        drop(relay);
        // SAFETY: as above. The kernel ends every process still in this pid
        // namespace once its first process exits.
        unsafe { libc::_exit(0) }
    }

    /// Reap every child of the namespace until `shell` ends; its wait status.
    fn reap_until(shell: libc::pid_t) -> libc::c_int {
        loop {
            let mut status = 0;
            // SAFETY: waitpid writes the status into the local integer.
            let reaped = unsafe { libc::waitpid(-1, &mut status, 0) };
            if reaped == shell {
                return status;
            }
            if reaped == -1 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                // No child is left: the shell cannot be waited for.
                return 127 << 8;
            }
        }
    }

    struct ExecArgv {
        _strings: Vec<CString>,
        pointers: Vec<*const libc::c_char>,
    }

    fn exec_argv(program: &[OsString]) -> Result<ExecArgv, Refusal> {
        let strings = program
            .iter()
            .map(|arg| CString::new(arg.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Refusal::new("arguments", "a program argument holds NUL"))?;
        let mut pointers: Vec<*const libc::c_char> = strings.iter().map(|s| s.as_ptr()).collect();
        pointers.push(std::ptr::null());
        Ok(ExecArgv {
            _strings: strings,
            pointers,
        })
    }

    fn exec(argv: &ExecArgv) -> ! {
        // SAFETY: argv holds NUL-terminated strings that outlive the call and
        // ends with a null pointer; execv replaces the process or returns.
        unsafe {
            libc::execv(argv.pointers[0], argv.pointers.as_ptr());
        }
        let error = io::Error::last_os_error();
        let _ = writeln!(
            io::stderr(),
            "hv-shell-boundary: could not start the shell: {error}"
        );
        // SAFETY: _exit ends this forked process.
        unsafe { libc::_exit(127) }
    }

    /// Every mount, Landlock's scope and `no_new_privs`, in that order.
    fn contain(resolved: &Resolved) -> Result<(), Refusal> {
        let root = Path::new("/");
        mount(None, root, None, libc::MS_REC | libc::MS_PRIVATE, None)
            .map_err(|e| Refusal::io("private", root, &e))?;
        let proc = Path::new("/proc");
        mount(
            Some(OsStr::new("proc")),
            proc,
            Some("proc"),
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            None,
        )
        .map_err(|e| Refusal::io("proc", proc, &e))?;
        for folder in &resolved.hide {
            mount(
                Some(OsStr::new("tmpfs")),
                folder,
                Some("tmpfs"),
                libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
                Some("mode=0500,size=4k"),
            )
            .map_err(|e| Refusal::io("hide", folder, &e))?;
        }
        let null = Path::new("/dev/null");
        for file in &resolved.hide_files {
            mount(Some(null.as_os_str()), file, None, libc::MS_BIND, None)
                .map_err(|e| Refusal::io("hide_file", file, &e))?;
        }
        for path in &resolved.read_only {
            mount(
                Some(path.as_os_str()),
                path,
                None,
                libc::MS_BIND | libc::MS_REC,
                None,
            )
            .map_err(|e| Refusal::io("read_only", path, &e))?;
            remount_read_only(path).map_err(|e| Refusal::io("read_only", path, &e))?;
        }
        no_new_privs()?;
        scope_abstract_sockets()?;
        Ok(())
    }

    fn cstring(text: &OsStr) -> io::Result<CString> {
        CString::new(text.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a mount argument"))
    }

    fn mount(
        source: Option<&OsStr>,
        target: &Path,
        fstype: Option<&str>,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let source = source.map(cstring).transpose()?;
        let target = cstring(target.as_os_str())?;
        let fstype = fstype.map(|s| cstring(OsStr::new(s))).transpose()?;
        let data = data.map(|s| cstring(OsStr::new(s))).transpose()?;
        let null = std::ptr::null();
        // SAFETY: mount(2) reads NUL-terminated strings that live for the
        // duration of the call (or null where the flag combination ignores them)
        // and touches no other memory.
        let rc = unsafe {
            libc::mount(
                source.as_ref().map_or(null, |s| s.as_ptr()),
                target.as_ptr(),
                fstype.as_ref().map_or(null, |s| s.as_ptr()),
                flags,
                data.as_ref()
                    .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>()),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Remount the bind at `target` read-only, keeping every flag the kernel
    /// would refuse to drop inside a user namespace (`nosuid`, `nodev`,
    /// `noexec`, the atime family).
    fn remount_read_only(target: &Path) -> io::Result<()> {
        let path = cstring(target.as_os_str())?;
        // SAFETY: statvfs writes into a zeroed, correctly sized buffer.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: the path is NUL-terminated and outlives the call.
        if unsafe { libc::statvfs(path.as_ptr(), &mut stat) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let kept = [
            (libc::ST_NOSUID, libc::MS_NOSUID),
            (libc::ST_NODEV, libc::MS_NODEV),
            (libc::ST_NOEXEC, libc::MS_NOEXEC),
            (libc::ST_NOATIME, libc::MS_NOATIME),
            (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
            (libc::ST_RELATIME, libc::MS_RELATIME),
        ]
        .iter()
        .filter(|(st, _)| stat.f_flag & *st != 0)
        .fold(0, |acc, (_, ms)| acc | *ms);
        mount(
            None,
            target,
            None,
            libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | kept,
            None,
        )
    }

    fn no_new_privs() -> Result<(), Refusal> {
        // SAFETY: PR_SET_NO_NEW_PRIVS takes scalar arguments and touches no memory.
        let rc = unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(Refusal::new(
                "no_new_privs",
                io::Error::last_os_error().to_string(),
            ))
        }
    }

    // Linux UAPI, include/uapi/linux/landlock.h: the ruleset attribute through
    // ABI 6, which added `scoped`.
    #[repr(C)]
    struct ScopedRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1;
    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1;
    /// The first Landlock ABI with the abstract-socket scope (Linux 6.12).
    pub const SCOPE_ABI: i64 = 6;

    /// The Landlock ABI this kernel reports, or 0 without Landlock.
    pub fn landlock_abi() -> i64 {
        // SAFETY: the VERSION query takes a null pointer and zero size and
        // touches no memory.
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<ScopedRulesetAttr>(),
                0_usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        abi.max(0)
    }

    /// Confine abstract-socket connects to this domain where the kernel can
    /// (ABI 6 or later). Below that, nothing is applied: the named limit.
    fn scope_abstract_sockets() -> Result<(), Refusal> {
        if landlock_abi() < SCOPE_ABI {
            return Ok(());
        }
        let attr = ScopedRulesetAttr {
            handled_access_fs: 0,
            handled_access_net: 0,
            scoped: LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET,
        };
        // SAFETY: attr is an initialized C-layout UAPI struct passed with its
        // exact size; the kernel copies it and returns a new descriptor.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const ScopedRulesetAttr,
                std::mem::size_of::<ScopedRulesetAttr>(),
                0_u32,
            )
        };
        if fd == -1 {
            return Err(Refusal::new(
                "landlock",
                io::Error::last_os_error().to_string(),
            ));
        }
        // SAFETY: the successful syscall returned a fresh descriptor with no owner.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
        // SAFETY: restrict_self takes the ruleset descriptor and a zero flag word.
        let rc =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32) };
        if rc != 0 {
            return Err(Refusal::new(
                "landlock",
                io::Error::last_os_error().to_string(),
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use program::{landlock_abi, main, SCOPE_ABI};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_plan_reads_back_from_its_own_arguments() {
        let plan = Plan {
            hide: vec!["/h/.hyper/run".into(), "/run/user/1000".into()],
            hide_made: vec!["/h/Downloads/hypervibe-web-open".into()],
            hide_files: vec!["/h/.codex/auth.json".into()],
            read_only: vec!["/h/.hyper/bin".into(), "/h/.bashrc".into()],
        };
        let mut args = plan.to_args();
        args.extend(os(&["--", "/bin/sh", "-c", "true"]));
        let (read, program) = Plan::parse(args).expect("its own arguments");
        assert_eq!(read, plan);
        assert_eq!(program, os(&["/bin/sh", "-c", "true"]));
    }

    #[test]
    fn every_malformed_argument_list_is_refused() {
        for (args, why) in [
            (os(&["/bin/sh"]), "unknown argument"),
            (os(&["--hide"]), "names no path"),
            (
                os(&["--hide", "relative", "--", "/bin/sh"]),
                "not an absolute path",
            ),
            (os(&["--hide", "/a"]), "no `--`"),
            (os(&["--hide", "/a", "--"]), "no program"),
            (os(&["--", "sh"]), "not an absolute path"),
        ] {
            let refused = Plan::parse(args.clone()).expect_err("refused");
            assert!(refused.contains(why), "{args:?}: {refused}");
        }
    }

    #[test]
    fn the_status_line_reads_as_the_spawner_needs() {
        assert_eq!(Status::read(b"contained\n"), Status::Contained);
        assert_eq!(
            Status::read(b"unavailable unshare: Operation not permitted (os error 1)\n"),
            Status::Unavailable("unshare: Operation not permitted (os error 1)".into())
        );
        assert!(matches!(Status::read(b""), Status::NoWord(_)));
        assert!(matches!(Status::read(b"contained"), Status::NoWord(_)));
        assert!(matches!(Status::read(b"containedx\n"), Status::NoWord(_)));
        assert!(matches!(Status::read(b"unavailable\n"), Status::NoWord(_)));
    }

    #[test]
    fn a_refusal_is_one_line() {
        let line = Refusal::new("hide", "a\nb\rc").line();
        assert_eq!(line, "unavailable hide: a b c\n");
    }

    #[test]
    fn a_made_folder_is_refused_where_its_folder_is_not_the_persons_own() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!(
            "hv-boundary-folders-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir(&base).expect("a scratch folder");
        let folder = |name: &str, mode: u32| {
            let path = base.join(name);
            std::fs::create_dir(&path).expect("a folder");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("its mode");
            path
        };
        let shared = folder("shared", 0o777);
        let sticky = folder("sticky", 0o1700);
        let own = folder("own", 0o700);
        std::os::unix::fs::symlink(&own, base.join("link")).expect("a link");
        let refused = |path: PathBuf, why: &str| {
            let refusal = program::make_folders(std::slice::from_ref(&path)).expect_err(why);
            assert_eq!(refusal.step, "folder");
            assert!(
                refusal.why.contains(why),
                "{}: {}",
                path.display(),
                refusal.why
            );
            assert!(!path.exists(), "nothing was made under a refused folder");
        };
        refused(base.join("missing/x"), "No such file");
        refused(shared.join("x"), "can be written by others");
        refused(sticky.join("x"), "is sticky");
        refused(base.join("link/x"), "is a symbolic link");
        let made = program::make_folders(&[own.join("x")]).expect("the person's own folder");
        assert_eq!(made, vec![own.join("x")]);
        let mode = std::fs::metadata(own.join("x"))
            .expect("made")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "made private");
        std::fs::remove_dir_all(&base).expect("the scratch folder is removed");
    }

    #[test]
    fn the_namespace_flags_are_the_three_the_plan_names() {
        assert_eq!(NAMESPACE_FLAGS, 0x3002_0000);
    }
}
